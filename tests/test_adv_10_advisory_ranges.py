"""ADV-10 — n_advisory_intel keeps every vulnerable interval of a package, not only the first.

GHSA-69r9-qgr7-g2wj (CVE-2026-34486) names Tomcat 9.0.116, 10.1.53 and 11.0.20, fixed in 9.0.117, 10.1.54
and 11.0.21. The OSV parser kept the first `fixed` event and no range, and the table held one row per
package, so production stored "first patched 9.0.117" and nothing else: a 10.1.53 install was compared
with 9.0.117 alone. Production had a range on 3 of 284,764 rows.
"""
import json
import unittest
from datetime import date

from sqlalchemy import text

from app import create_app
from models import db
from models.native import (
    NativeAdvisoryIntel, NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeScanTool, NativeTest,
)
from services.advisory_verdict_service import evaluate_single_finding
from services.migration_service import _migrate_137_advisory_intel_unique_per_range, run_migrations
from services.vuln_intel_service import _osv_intervals, _parse_osv_record, _upsert_advisory_batch, ingest_advisory_file
from tests import pg_support

CVE = 'CVE-2026-34486'
GHSA = 'GHSA-69r9-qgr7-g2wj'


def _three_lines():
    return [{'type': 'ECOSYSTEM', 'events': [{'introduced': lo}, {'fixed': hi}]}
            for lo, hi in (('11.0.20', '11.0.21'), ('10.1.53', '10.1.54'), ('9.0.116', '9.0.117'))]


def _record(ecosystem='Maven', packages=('org.apache.tomcat:tomcat-tribes', 'org.apache.tomcat:tomcat'),
            ranges=None, aliases=(CVE,)):
    return {
        'id': GHSA, 'aliases': list(aliases), 'summary': 'Apache Tomcat EncryptInterceptor bypass',
        'affected': [{'package': {'ecosystem': ecosystem, 'name': name}, 'ranges': ranges or _three_lines()}
                     for name in packages],
    }


class OsvIntervalsTestCase(unittest.TestCase):

    def test_each_interval_in_githubs_form(self):
        cases = [
            ([{'type': 'ECOSYSTEM', 'events': [{'introduced': '0'}, {'fixed': '2.0'}]}], [('< 2.0', '2.0')]),
            ([{'type': 'SEMVER', 'events': [{'introduced': '1.0'}, {'fixed': '1.4.1'}]}],
             [('>= 1.0, < 1.4.1', '1.4.1')]),
            ([{'type': 'ECOSYSTEM', 'events': [{'introduced': '1.0'}, {'last_affected': '1.4'}]}],
             [('>= 1.0, <= 1.4', None)]),
            ([{'type': 'ECOSYSTEM', 'events': [{'introduced': '3.0'}]}], [('>= 3.0', None)]),
            ([{'type': 'ECOSYSTEM', 'events': [{'introduced': '0'}]}], [(None, None)]),
            ([{'type': 'GIT', 'events': [{'introduced': 'abc123'}, {'fixed': 'def456'}]}], []),
            # Two intervals in one range object, and the same interval twice.
            ([{'type': 'ECOSYSTEM', 'events': [{'introduced': '1.0'}, {'fixed': '1.2'},
                                               {'introduced': '2.0'}, {'fixed': '2.3'}]},
              {'type': 'ECOSYSTEM', 'events': [{'introduced': '1.0'}, {'fixed': '1.2'}]}],
             [('>= 1.0, < 1.2', '1.2'), ('>= 2.0, < 2.3', '2.3')]),
        ]
        for ranges, expected in cases:
            with self.subTest(ranges=ranges):
                self.assertEqual(_osv_intervals(ranges), expected)

    def test_a_record_on_three_release_lines_gives_one_row_per_line(self):
        rows = _parse_osv_record(_record())
        self.assertEqual(len(rows), 6)
        tribes = sorted((r['vulnerable_version_range'], r['first_patched_version'])
                        for r in rows if r['package_name'] == 'org.apache.tomcat:tomcat-tribes')
        self.assertEqual(tribes, [('>= 10.1.53, < 10.1.54', '10.1.54'), ('>= 11.0.20, < 11.0.21', '11.0.21'),
                                  ('>= 9.0.116, < 9.0.117', '9.0.117')])

    def test_a_record_without_ranges_keeps_the_database_specific_fix(self):
        record = {'id': 'GHSA-aaaa-bbbb-cccc', 'aliases': ['CVE-2026-1'],
                  'affected': [{'package': {'ecosystem': 'PyPI', 'name': 'x'}, 'versions': ['1.0'],
                                'database_specific': {'first_patched_version': '1.1'}}]}
        rows = _parse_osv_record(record)
        self.assertEqual([(r['vulnerable_version_range'], r['first_patched_version']) for r in rows], [(None, '1.1')])


class _Registry:
    ok = True
    latest_version = None
    registry_name = 'pypi.org'
    registry_profile_id = None


def _evidence(source, patched):
    from datetime import datetime, timezone
    return {'source': source, 'lookup_status': 'found', 'package_match': True, 'advisory_ids': [GHSA],
            'advisory_urls': [], 'machine_verified_package_mismatch': False,
            'fetched_at': datetime.now(timezone.utc).isoformat(),
            'affected_packages': [{'ecosystem': 'pip', 'name': 'tomlib', 'first_patched_version': patched,
                                   'vulnerable_version_range': '>= 3.1.0'}]}


class NoFixLocalRangesGateTestCase(unittest.TestCase):
    """Local feed ranges may not accept risk until NO_FIX_TRUST_LOCAL_ADVISORY_RANGES is on."""

    def _classify(self, evidence, trust, publication_check=None):
        from services import no_fix_outcome as nfo
        return nfo.classify(registry_result=_Registry(), advisory=evidence, ecosystem='pypi', package_name='tomlib',
                            installed_version='3.1.1', publication_check=publication_check,
                            trust_local_ranges=trust)

    def test_local_no_fix_evidence_does_not_accept_while_the_gate_is_off(self):
        from services import no_fix_outcome as nfo
        outcome, reason, evidence = self._classify(_evidence('local_advisory_database', None), trust=False)
        self.assertEqual(outcome, nfo.UNKNOWN)
        self.assertFalse(nfo.may_auto_accept(outcome))
        self.assertIn('NO_FIX_TRUST_LOCAL_ADVISORY_RANGES', reason)
        self.assertIs(evidence['local_ranges_trusted'], False)

    def test_local_no_fix_evidence_accepts_once_the_gate_is_on(self):
        from services import no_fix_outcome as nfo
        outcome, _, _ = self._classify(_evidence('local_advisory_database', None), trust=True)
        self.assertEqual(outcome, nfo.CONFIRMED_NO_FIX)

    def test_live_github_evidence_is_not_gated(self):
        from services import no_fix_outcome as nfo
        outcome, _, _ = self._classify(_evidence('github_advisory_database', None), trust=False)
        self.assertEqual(outcome, nfo.CONFIRMED_NO_FIX)

    def test_a_published_fix_from_local_evidence_still_reopens(self):
        from services import no_fix_outcome as nfo
        outcome, _, _ = self._classify(_evidence('local_advisory_database', '3.1.2'), trust=False,
                                       publication_check=lambda version: version == '3.1.2')
        self.assertEqual(outcome, nfo.CONFIRMED_FIX_AVAILABLE)

    def test_the_service_reads_the_setting_and_defaults_to_off(self):
        from unittest.mock import MagicMock, patch
        from services import no_fix_auto_ra_service as svc
        app = create_app()
        row = MagicMock(finding_id=1, ecosystem='pypi', package_name='tomlib', installed_version='3.1.1')
        for value, expected in ((None, False), ('false', False), ('true', True), (' TRUE ', True)):
            with self.subTest(value=value), app.app_context():
                settings = MagicMock()
                settings.get.side_effect = lambda key, default=None, v=value: (
                    (default if v is None else v) if key == 'NO_FIX_TRUST_LOCAL_ADVISORY_RANGES' else default)
                app.config['SETTINGS_SERVICE'] = settings
                session = MagicMock()
                session.get.return_value = MagicMock(cve=CVE)
                with patch('services.advisory_evidence_service.collect_advisory_evidence', return_value={}), \
                        patch.object(svc.no_fix_outcome, 'classify', return_value=('x', 'y', {})) as classify:
                    svc._classify_no_fix_outcome(session, row, _Registry())
                self.assertIs(classify.call_args.kwargs['trust_local_ranges'], expected)


class AdvisoryRangesDbTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        with cls.app.app_context():
            run_migrations(cls.app)
            portfolio = NativeProduct(name='adv10')
            db.session.add(portfolio)
            db.session.flush()
            project = NativeProject(name='adv10-backend', prod_type_id=portfolio.id)
            db.session.add(project)
            db.session.flush()
            env = NativeEnvironment(name='Tag Release', product_id=project.id)
            tool = NativeScanTool(name='Dependency Check ADV10')
            db.session.add_all([env, tool])
            db.session.flush()
            test = NativeTest(title='SCA', environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            db.session.add(test)
            db.session.commit()
            cls.test_id = test.id
            db.session.remove()

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()

    def tearDown(self):
        db.session.rollback()
        for table in ('n_finding_advisory_verdict', 'n_finding', 'n_advisory_intel', 'n_cve_source_record'):
            db.session.execute(text(f'DELETE FROM {table}'))
        db.session.commit()
        db.session.remove()
        self.ctx.pop()

    def _rows(self):
        db.session.expire_all()
        return sorted((r.cve, r.package_name, r.vulnerable_version_range, r.first_patched_version)
                      for r in db.session.query(NativeAdvisoryIntel).all())

    def test_ingest_writes_one_row_per_interval_and_a_second_ingest_changes_nothing(self):
        payload = json.dumps(_record()).encode()
        ingest_advisory_file(payload, db.session)
        first = self._rows()
        self.assertEqual(len(first), 6)
        ingest_advisory_file(payload, db.session)
        self.assertEqual(self._rows(), first)

    def test_ingest_replaces_the_range_less_row_the_old_parser_wrote(self):
        db.session.add(NativeAdvisoryIntel(advisory_id=GHSA, cve=CVE, ecosystem='maven',
                                           package_name='org.apache.tomcat:tomcat-tribes',
                                           first_patched_version='9.0.117', vulnerable_version_range=None,
                                           source='github_advisory'))
        db.session.commit()
        ingest_advisory_file(json.dumps(_record()).encode(), db.session)
        rows = self._rows()
        self.assertEqual(len(rows), 6)
        self.assertNotIn((CVE, 'org.apache.tomcat:tomcat-tribes', None, '9.0.117'), rows)

    def test_a_batch_for_one_cve_keeps_the_advisorys_rows_for_another_cve(self):
        # A live GitHub lookup caches the advisory for the one CVE it asked about.
        ingest_advisory_file(json.dumps(_record(aliases=(CVE, 'CVE-2026-99999'))).encode(), db.session)
        self.assertEqual(len(self._rows()), 12)
        live = [r for r in _parse_osv_record(_record()) if r['package_name'] == 'org.apache.tomcat:tomcat-tribes']
        _upsert_advisory_batch(db.session, live)
        db.session.commit()
        rows = self._rows()
        self.assertEqual(len([r for r in rows if r[0] == 'CVE-2026-99999']), 6)
        # The live batch named only tribes for CVE: the full-distribution rows of that pair are gone.
        self.assertEqual(sorted({r[1] for r in rows if r[0] == CVE}), ['org.apache.tomcat:tomcat-tribes'])

    def _finding(self, name, version, cve):
        f = NativeFinding(title=f'{name}:{version} | {cve}', severity='High', active=True, mitigated=None,
                          false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
                          component_name=name, component_version=version, cve=cve, file_path='requirements.txt',
                          test_id=self.test_id, date=date.today())
        db.session.add(f)
        db.session.flush()
        return f

    def _pypi_two_lines(self):
        # A PyPI package vulnerable on two release lines: 2.0.0-2.0.4 and 3.1.0-3.1.1.
        ranges = [{'type': 'ECOSYSTEM', 'events': [{'introduced': '2.0.0'}, {'fixed': '2.0.5'}]},
                  {'type': 'ECOSYSTEM', 'events': [{'introduced': '3.1.0'}, {'fixed': '3.1.2'}]}]
        ingest_advisory_file(json.dumps(_record(ecosystem='PyPI', packages=('tomlib',), ranges=ranges)).encode(),
                             db.session)

    def test_a_named_package_on_the_second_release_line_is_affected(self):
        # Before: one row, "first patched 2.0.5", so 3.1.1 read as patched.
        self._pypi_two_lines()
        mismatch = self._finding('tomlib-extras', '0.1.0', CVE)
        self._finding('tomlib', '3.1.1', 'CVE-2026-00001')
        db.session.commit()
        status = evaluate_single_finding(mismatch, db.session)['named_package_status']
        self.assertEqual(status['state'], 'affected_untracked')
        self.assertIs(status['packages'][0]['affected'], True)
        self.assertEqual(status['packages'][0]['fixed_in'], ['2.0.5', '3.1.2'])

    def test_a_version_between_the_lines_is_patched(self):
        self._pypi_two_lines()
        mismatch = self._finding('tomlib-extras', '0.1.0', CVE)
        self._finding('tomlib', '2.5.0', 'CVE-2026-00001')
        db.session.commit()
        self.assertEqual(evaluate_single_finding(mismatch, db.session)['named_package_status']['state'], 'patched')

    def test_migration_137_converts_the_old_key_and_runs_again(self):
        with db.engine.begin() as conn:
            conn.execute(text('ALTER TABLE n_advisory_intel DROP CONSTRAINT uq_advisory_cve_package_range'))
            conn.execute(text('ALTER TABLE n_advisory_intel ADD CONSTRAINT uq_advisory_cve_package '
                              'UNIQUE (advisory_id, cve, ecosystem, package_name)'))
        _migrate_137_advisory_intel_unique_per_range(self.app)
        _migrate_137_advisory_intel_unique_per_range(self.app)
        names = {r[0] for r in db.session.execute(text(
            "SELECT conname FROM pg_constraint WHERE conrelid = 'n_advisory_intel'::regclass"))}
        self.assertIn('uq_advisory_cve_package_range', names)
        self.assertNotIn('uq_advisory_cve_package', names)
        # A range-less row is still unique under NULLS NOT DISTINCT.
        row = dict(advisory_id=GHSA, cve=CVE, ecosystem='maven', package_name='p', source='osv')
        db.session.add(NativeAdvisoryIntel(**row))
        db.session.commit()
        db.session.add(NativeAdvisoryIntel(**row))
        with self.assertRaises(Exception):
            db.session.commit()
        db.session.rollback()


if __name__ == '__main__':
    unittest.main()
