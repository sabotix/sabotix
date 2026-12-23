"""FEED-ENRICH-01 part 2c: advisory ingest coverage.

- A malicious-package record (MAL-*) lists `affected[].versions` and carries no range. The ingest writes one `== x`
  row per listed version, so the readers see exactly those versions as affected (it used to write one range-less row,
  which `version_in_ranges` reads as every version). Only for a record no verdict can look up (no CVE, not a GHSA);
  a record the gates can read keeps today's row. A record over `OSV_EXACT_VERSIONS_PER_RECORD_MAX` versions, or with
  a version a range cannot carry, keeps it too.
- An advisory that gains a CVE between two syncs leaves no `cve=''` row for the package the CVE rows now describe.
- SBOM-01-F2: a range-less entry of any other record keeps its listed versions in `affected_versions` (migration 253).
"""
import json
import unittest
from unittest import mock

from app import create_app
from models import db
from models.native import NativeAdvisoryIntel
from services import vuln_intel_service as vis
from services.advisory_content_service import version_in_ranges
from services.advisory_verdict_service import _version_affected
from services.no_fix_outcome import version_in_range
from services.vuln_intel_service import (
    OSV_EXACT_VERSIONS_PER_RECORD_MAX, _parse_osv_record, _upsert_advisory_batch, ingest_advisory_file,
)

MAL_ID = 'MAL-2026-2144'
GHSA = 'GHSA-69x8-hrgq-fjj8'


def _mal(ecosystem='PyPI', package='litellm', versions=('1.82.7', '1.82.8'), advisory_id=MAL_ID, aliases=(), **extra):
    return dict({'id': advisory_id, 'aliases': list(aliases), 'summary': 'Malicious code in ' + package,
                 'affected': [{'package': {'name': package, 'ecosystem': ecosystem}, 'versions': list(versions)}]},
                **extra)


def _ranges_of(session, advisory_id, package):
    return sorted(r.vulnerable_version_range or '' for r in session.query(NativeAdvisoryIntel)
                  .filter_by(advisory_id=advisory_id, package_name=package))


class _Base(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app_context = cls.app.app_context()
        cls.app_context.push()

    @classmethod
    def tearDownClass(cls):
        cls.app_context.pop()

    def setUp(self):
        db.create_all()
        db.session.query(NativeAdvisoryIntel).delete()
        db.session.commit()

    def tearDown(self):
        db.session.rollback()

    def ingest(self, *records):
        return ingest_advisory_file(json.dumps(list(records)).encode(), db.session)


class ListedVersionsTestCase(_Base):

    def test_parse_writes_one_exact_row_per_version(self):
        rows = _parse_osv_record(_mal())
        self.assertEqual([(r['cve'], r['vulnerable_version_range'], r['first_patched_version']) for r in rows],
                         [('', '== 1.82.7', None), ('', '== 1.82.8', None)])

    def test_pypi_reader_sees_only_the_listed_versions(self):
        self.ingest(_mal())
        ranges = _ranges_of(db.session, MAL_ID, 'litellm')
        self.assertEqual(ranges, ['== 1.82.7', '== 1.82.8'])
        for version, expected in (('1.82.7', True), ('1.82.8', True), ('1.82.6', False), ('1.83.0', False)):
            with self.subTest(version=version):
                self.assertIs(version_in_ranges('pypi', version, ranges), expected)
                # The verdict's comparator and the no-fix outcome's read the same rows alike.
                self.assertIs(version_in_range(version, ranges[0], 'pypi') or version_in_range(version, ranges[1], 'pypi'),
                              expected)
                self.assertIs(any(_version_affected(version, None, r) for r in ranges), expected)

    def test_npm_record_likewise(self):
        record = _mal(ecosystem='npm', package='evil-pkg', versions=('1.0.0', '1.0.1-beta.1'),
                      advisory_id='MAL-2026-9001')
        self.ingest(record)
        ranges = _ranges_of(db.session, 'MAL-2026-9001', 'evil-pkg')
        self.assertEqual(ranges, ['== 1.0.0', '== 1.0.1-beta.1'])
        for version, expected in (('1.0.0', True), ('1.0.1-beta.1', True), ('0.9.9', False), ('1.0.2', False)):
            with self.subTest(version=version):
                self.assertIs(version_in_ranges('npm', version, ranges), expected)

    def test_maven_record_likewise(self):
        record = _mal(ecosystem='Maven', package='org.evil:evil', versions=('2.1.0', '2.1.1'),
                      advisory_id='MAL-2026-9002')
        self.ingest(record)
        ranges = _ranges_of(db.session, 'MAL-2026-9002', 'org.evil:evil')
        for version, expected in (('2.1.0', True), ('2.1.1', True), ('2.0.9', False), ('2.2.0', False)):
            with self.subTest(version=version):
                self.assertIs(version_in_ranges('maven', version, ranges), expected)

    def test_a_row_the_old_parser_wrote_is_replaced(self):
        db.session.add(NativeAdvisoryIntel(advisory_id=MAL_ID, cve='', ecosystem='pypi', package_name='litellm',
                                           vulnerable_version_range=None, source='osv'))
        db.session.commit()
        self.ingest(_mal())
        self.assertEqual(_ranges_of(db.session, MAL_ID, 'litellm'), ['== 1.82.7', '== 1.82.8'])
        # A later sync with another list drops the versions the source no longer names.
        self.ingest(_mal(versions=('1.82.8', '1.82.9')))
        self.assertEqual(_ranges_of(db.session, MAL_ID, 'litellm'), ['== 1.82.8', '== 1.82.9'])

    def test_an_entry_with_a_range_is_untouched_by_its_versions(self):
        record = _mal(advisory_id='PYSEC-2026-77')
        record['affected'][0]['ranges'] = [{'type': 'ECOSYSTEM', 'events': [{'introduced': '1.0'}, {'fixed': '1.5'}]}]
        rows = _parse_osv_record(record)
        self.assertEqual([(r['vulnerable_version_range'], r['first_patched_version']) for r in rows],
                         [('>= 1.0, < 1.5', '1.5')])

    def test_a_git_only_entry_with_versions_counts_as_having_no_usable_range(self):
        record = _mal(advisory_id='PYSEC-2026-78')
        record['affected'][0]['ranges'] = [{'type': 'GIT', 'events': [{'introduced': 'abc'}, {'fixed': 'def'}]}]
        self.assertEqual([r['vulnerable_version_range'] for r in _parse_osv_record(record)],
                         ['== 1.82.7', '== 1.82.8'])

    def test_a_record_a_gate_can_look_up_keeps_its_range_less_row(self):
        # Gates read n_advisory_intel by a CVE or a GHSA id: narrowing those rows could turn a blocked closure into an
        # allowed one, so they stay as they were.
        with_cve = _mal(aliases=['CVE-2026-0001'])
        ghsa = _mal(advisory_id=GHSA)
        for record in (with_cve, ghsa):
            with self.subTest(record=record['id']):
                rows = _parse_osv_record(record)
                self.assertEqual([r['vulnerable_version_range'] for r in rows], [None])

    def test_the_version_bound(self):
        at_bound = [f'1.0.{n}' for n in range(OSV_EXACT_VERSIONS_PER_RECORD_MAX)]
        rows = _parse_osv_record(_mal(versions=at_bound))
        self.assertEqual(len(rows), OSV_EXACT_VERSIONS_PER_RECORD_MAX)
        over = at_bound + ['2.0.0']
        with self.assertLogs(vis.logger, level='DEBUG') as logs:
            rows = _parse_osv_record(_mal(versions=over))
        self.assertEqual([r['vulnerable_version_range'] for r in rows], [None])
        self.assertTrue(any(MAL_ID in line for line in logs.output))

    def test_the_bound_counts_all_entries_of_the_record(self):
        half = [f'1.0.{n}' for n in range(OSV_EXACT_VERSIONS_PER_RECORD_MAX // 2 + 1)]
        record = _mal(versions=half)
        record['affected'].append({'package': {'name': 'other', 'ecosystem': 'PyPI'}, 'versions': half})
        rows = _parse_osv_record(record)
        self.assertEqual({r['vulnerable_version_range'] for r in rows}, {None})

    def test_a_version_a_range_cannot_carry_leaves_the_record_as_it_was(self):
        for bad in ('1.0, 2.0', '1.0 beta', '', 'x' * 101, 7):
            with self.subTest(bad=bad):
                rows = _parse_osv_record(_mal(versions=('1.82.7', bad)))
                self.assertEqual([r['vulnerable_version_range'] for r in rows], [None])

    def test_duplicate_versions_make_one_row(self):
        rows = _parse_osv_record(_mal(versions=('1.0', '1.0', ' 1.0 ')))
        self.assertEqual([r['vulnerable_version_range'] for r in rows], ['== 1.0'])

    def test_the_ingest_flushes_in_batches(self):
        records = [_mal(package=f'evil-{n}', versions=('1.0.0', '1.0.1'), advisory_id=f'MAL-2026-{n}')
                   for n in range(700)]
        sizes = []
        real = _upsert_advisory_batch

        def spy(session, batch):
            sizes.append(len(batch))
            return real(session, batch)

        with mock.patch.object(vis, '_upsert_advisory_batch', side_effect=spy):
            self.ingest(*records)
        self.assertGreater(len(sizes), 1)
        self.assertLess(max(sizes), 600)
        self.assertEqual(db.session.query(NativeAdvisoryIntel).count(), 1400)


class AffectedVersionsTestCase(_Base):
    """SBOM-01-F2: a range-less entry keeps its explicit `versions` in `affected_versions`; every other column is what
    it was, so the gates that read the range-less row see no change."""

    def _stored(self, advisory_id):
        db.session.expire_all()
        return [(r.cve, r.vulnerable_version_range, r.affected_versions) for r in db.session.query(NativeAdvisoryIntel)
                .filter_by(advisory_id=advisory_id).order_by(NativeAdvisoryIntel.id)]

    def test_a_record_with_a_cve_keeps_its_range_less_row_and_its_list(self):
        record = _mal(ecosystem='npm', package='debug', versions=('4.4.2',), advisory_id='MAL-2025-46974',
                      aliases=['CVE-2025-59144'])
        rows = _parse_osv_record(record)
        self.assertEqual([(r['vulnerable_version_range'], r['first_patched_version'], r['affected_versions'])
                          for r in rows], [(None, None, ['4.4.2'])])
        self.ingest(record)
        self.assertEqual(self._stored('MAL-2025-46974'), [('CVE-2025-59144', None, ['4.4.2'])])

    def test_the_next_ingest_replaces_the_list_and_fills_an_old_row(self):
        base = {'advisory_id': 'MAL-2025-46975', 'cve': 'CVE-2025-59330', 'ecosystem': 'npm',
                'package_name': 'error-ex', 'vulnerable_version_range': None, 'first_patched_version': None,
                'summary': None, 'advisory_url': None, 'source': 'osv'}
        _upsert_advisory_batch(db.session, [base])                    # the row as the ingest wrote it before
        db.session.commit()
        self.assertEqual(self._stored('MAL-2025-46975'), [('CVE-2025-59330', None, None)])
        record = _mal(ecosystem='npm', package='error-ex', versions=('1.3.3',), advisory_id='MAL-2025-46975',
                      aliases=['CVE-2025-59330'])
        self.ingest(record)
        self.assertEqual(self._stored('MAL-2025-46975'), [('CVE-2025-59330', None, ['1.3.3'])])
        record['affected'][0]['versions'] = ['1.3.3', '1.3.2']
        self.ingest(record)
        self.assertEqual(self._stored('MAL-2025-46975'), [('CVE-2025-59330', None, ['1.3.3', '1.3.2'])])
        del record['affected'][0]['versions']
        self.ingest(record)
        self.assertEqual(self._stored('MAL-2025-46975'), [('CVE-2025-59330', None, None)])

    def test_a_ranged_entry_keeps_no_list(self):
        record = _mal(aliases=['CVE-2026-0002'])
        record['affected'][0]['ranges'] = [{'type': 'ECOSYSTEM', 'events': [{'introduced': '1.0'}, {'fixed': '2.0'}]}]
        self.assertEqual([r['affected_versions'] for r in _parse_osv_record(record)], [None])

    def test_the_exact_rows_of_a_record_without_a_cve_keep_no_list(self):
        self.assertEqual({r['affected_versions'] for r in _parse_osv_record(_mal())}, {None})

    def test_an_unreadable_or_oversized_list_is_no_list(self):
        for versions in (('1.0', ''), ('1.0', 7), ('x' * 101,),
                         tuple(f'1.0.{n}' for n in range(vis.OSV_AFFECTED_VERSIONS_MAX + 1))):
            with self.subTest(n=len(versions)):
                rows = _parse_osv_record(_mal(versions=versions, aliases=['CVE-2026-0003']))
                self.assertEqual([(r['vulnerable_version_range'], r['affected_versions']) for r in rows],
                                 [(None, None)])

    def test_two_entries_of_one_package_add_up(self):
        record = _mal(ecosystem='npm', package='debug', versions=('4.4.2',), aliases=['CVE-2026-0004'])
        record['affected'].append({'package': {'name': 'debug', 'ecosystem': 'npm'}, 'versions': ['4.4.1', '4.4.2']})
        self.ingest(record)
        self.assertEqual(self._stored(MAL_ID), [('CVE-2026-0004', None, ['4.4.2', '4.4.1'])])


class StaleEmptyCveTestCase(_Base):

    @staticmethod
    def _ghsa(cve=None, package='telnyx', ecosystem='PyPI', fixed='4.87.3'):
        return {'id': GHSA, 'aliases': [cve] if cve else [], 'summary': 'telnyx',
                'affected': [{'package': {'name': package, 'ecosystem': ecosystem},
                              'ranges': [{'type': 'ECOSYSTEM', 'events': [{'introduced': '4.87.1'}, {'fixed': fixed}]}]}]}

    def _rows(self):
        return sorted((r.cve, r.package_name) for r in db.session.query(NativeAdvisoryIntel)
                      .filter_by(advisory_id=GHSA))

    def test_an_advisory_that_gains_a_cve_leaves_no_empty_cve_row_for_that_package(self):
        self.ingest(self._ghsa())
        self.assertEqual(self._rows(), [('', 'telnyx')])
        self.ingest(self._ghsa(cve='CVE-2026-1234'))
        self.assertEqual(self._rows(), [('CVE-2026-1234', 'telnyx')])

    def test_an_advisory_that_never_gains_a_cve_keeps_its_row(self):
        self.ingest(self._ghsa())
        self.ingest(self._ghsa(fixed='4.87.3'))
        self.assertEqual(self._rows(), [('', 'telnyx')])

    def test_only_the_same_ecosystem_and_package_are_cleaned(self):
        base = {'vulnerable_version_range': None, 'first_patched_version': None, 'summary': None,
                'advisory_url': None, 'source': 'github_advisory', 'advisory_id': GHSA}
        _upsert_advisory_batch(db.session, [
            dict(base, cve='', ecosystem='pypi', package_name='other-package'),
            dict(base, cve='', ecosystem='npm', package_name='telnyx'),
            dict(base, cve='', ecosystem='pypi', package_name='telnyx'),
        ])
        db.session.commit()
        _upsert_advisory_batch(db.session, [dict(base, cve='CVE-2026-1234', ecosystem='pypi', package_name='telnyx')])
        db.session.commit()
        rows = sorted((r.cve, r.ecosystem, r.package_name) for r in db.session.query(NativeAdvisoryIntel))
        self.assertEqual(rows, [('', 'npm', 'telnyx'), ('', 'pypi', 'other-package'),
                                ('CVE-2026-1234', 'pypi', 'telnyx')])

    def test_another_advisorys_empty_row_is_untouched(self):
        base = {'vulnerable_version_range': None, 'first_patched_version': None, 'summary': None,
                'advisory_url': None, 'source': 'osv'}
        _upsert_advisory_batch(db.session, [dict(base, advisory_id='GHSA-aaaa-bbbb-cccc', cve='',
                                                 ecosystem='pypi', package_name='telnyx')])
        db.session.commit()
        _upsert_advisory_batch(db.session, [dict(base, advisory_id=GHSA, cve='CVE-2026-1234',
                                                 ecosystem='pypi', package_name='telnyx')])
        db.session.commit()
        self.assertEqual(db.session.query(NativeAdvisoryIntel).filter_by(advisory_id='GHSA-aaaa-bbbb-cccc').count(), 1)

    def test_a_row_written_in_the_same_batch_is_not_deleted(self):
        base = {'vulnerable_version_range': None, 'first_patched_version': None, 'summary': None,
                'advisory_url': None, 'source': 'osv', 'advisory_id': GHSA, 'ecosystem': 'pypi',
                'package_name': 'telnyx'}
        _upsert_advisory_batch(db.session, [dict(base, cve=''), dict(base, cve='CVE-2026-1234')])
        db.session.commit()
        self.assertEqual(self._rows(), [('', 'telnyx'), ('CVE-2026-1234', 'telnyx')])


if __name__ == '__main__':
    unittest.main()
