"""`n_advisory_intel.cve` is stored upper case, so readers compare the column directly and an index serves them.

Production, 2026-10-17: `SELECT upper(cve), ecosystem, package_name FROM n_advisory_intel WHERE upper(cve) IN (...)`
(the CPE check's D4 index) read the whole table, 398 ms on average. `upper(cve)` cannot use `ix_advisory_cve_eco_pkg`.

Checked here, against PostgreSQL:
- the one writer (`_upsert_advisory_batch`, reached by every ingest) stores upper case for a lower or mixed case CVE,
  and collapses the same CVE written in two cases into one row;
- the advisory read of the D4 index (`advisory_packages_by_cve`) gives the same result as the old `upper()` form (kept
  below as the oracle) for mixed case input, duplicates, unknown CVEs and more than one chunk;
- that read emits no `upper(n_advisory_intel.cve)`, and the index's `_load` goes through it.
"""
import os
import sys
import unittest
from collections import defaultdict
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import func  # noqa: E402

from services import cpe_check_service as ccs  # noqa: E402
from tests import pg_support, sql_counter  # noqa: E402
from tests.intel_feed_support import osv_record, osv_zip  # noqa: E402

PRODUCT = 'vendor:product'
BASE = {'vulnerable_version_range': None, 'first_patched_version': None, 'summary': None, 'advisory_url': None,
        'source': 'osv'}


def _advisory(advisory_id, cve, ecosystem, package):
    return dict(BASE, advisory_id=advisory_id, cve=cve, ecosystem=ecosystem, package_name=package)


class _Base(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        with cls.app.app_context():
            run_migrations(cls.app)

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        from models import db
        from models.native import NativeAdvisoryIntel, NativeNvdCve
        self.db = db
        self.addCleanup(db.session.remove)
        for model in (NativeAdvisoryIntel, NativeNvdCve):
            db.session.query(model).delete()
        db.session.commit()


class WriterTestCase(_Base):

    def _stored(self):
        from models.native import NativeAdvisoryIntel
        return sorted((r.advisory_id, r.cve) for r in self.db.session.query(NativeAdvisoryIntel))

    def test_the_upsert_stores_upper_case_for_lower_mixed_and_padded_input(self):
        from services.vuln_intel_service import _upsert_advisory_batch
        _upsert_advisory_batch(self.db.session, [
            _advisory('GHSA-aaaa', 'cve-2026-0001', 'pypi', 'a'),
            _advisory('GHSA-bbbb', 'Cve-2026-0002', 'pypi', 'b'),
            _advisory('GHSA-cccc', '  CVE-2026-0003 ', 'pypi', 'c'),
            _advisory('GHSA-dddd', None, 'pypi', 'd'),
            _advisory('GHSA-eeee', '', 'pypi', 'e'),
        ])
        self.db.session.commit()
        self.assertEqual(self._stored(), [('GHSA-aaaa', 'CVE-2026-0001'), ('GHSA-bbbb', 'CVE-2026-0002'),
                                          ('GHSA-cccc', 'CVE-2026-0003'), ('GHSA-dddd', ''), ('GHSA-eeee', '')])

    def test_one_cve_written_in_two_cases_is_one_row_and_a_later_upsert_updates_it(self):
        from models.native import NativeAdvisoryIntel
        from services.vuln_intel_service import _upsert_advisory_batch
        _upsert_advisory_batch(self.db.session, [_advisory('GHSA-aaaa', 'cve-2026-0001', 'pypi', 'a'),
                                                 _advisory('GHSA-aaaa', 'CVE-2026-0001', 'pypi', 'a')])
        self.db.session.commit()
        self.assertEqual(self._stored(), [('GHSA-aaaa', 'CVE-2026-0001')])
        _upsert_advisory_batch(self.db.session, [dict(_advisory('GHSA-aaaa', 'cve-2026-0001', 'pypi', 'a'),
                                                      summary='later')])
        self.db.session.commit()
        rows = self.db.session.query(NativeAdvisoryIntel).all()
        self.assertEqual([(r.cve, r.summary) for r in rows], [('CVE-2026-0001', 'later')])

    def test_an_ingest_of_a_record_with_a_lower_case_alias_stores_upper_case(self):
        from services.vuln_intel_service import ingest_advisory_file
        record = osv_record('GHSA-wxyz-aaaa-bbbb', 'cve-2026-0100', 'npm', 'left-pad', '2.0.0')
        ingest_advisory_file(osv_zip([record]), self.db.session, mode='manual')
        self.assertEqual(self._stored(), [('GHSA-wxyz-aaaa-bbbb', 'CVE-2026-0100')])


class ReaderTestCase(_Base):

    def _advisories(self, rows):
        from models.native import NativeAdvisoryIntel
        for advisory_id, cve, ecosystem, package in rows:
            self.db.session.add(NativeAdvisoryIntel(advisory_id=advisory_id, cve=cve, ecosystem=ecosystem,
                                                    package_name=package, source='osv'))
        self.db.session.commit()

    def _nvd(self, cves):
        from models.native import NativeNvdCve
        for cve in cves:
            self.db.session.add(NativeNvdCve(cve=cve, source='api', app_product_count=1))
        self.db.session.commit()

    def _oracle(self, cves):
        """The query as it was before: `upper()` on the column, in the select list and in the filter."""
        from models.native import NativeAdvisoryIntel
        from services.advisory_ecosystems import canonical_ecosystem
        # A blank input is not a CVE: the new read drops it, where the old filter would have matched the `cve=''` rows
        # of advisories without a CVE. The D4 index never passes one (its CVEs come from n_nvd_cve keys).
        wanted = sorted({c.strip().upper() for c in cves} - {''})
        named = defaultdict(set)
        for cve, ecosystem, package in (self.db.session.query(func.upper(NativeAdvisoryIntel.cve),
                                                              NativeAdvisoryIntel.ecosystem,
                                                              NativeAdvisoryIntel.package_name)
                                        .filter(func.upper(NativeAdvisoryIntel.cve).in_(wanted)).all()):
            eco = canonical_ecosystem(ecosystem)
            if eco and package:
                named[cve].add((eco, ccs._normal(eco, package), package.strip()))
        return dict(named)

    def _statements(self, call):
        with sql_counter.statements(self.db.engine) as seen:
            result = call()
        return result, list(seen)

    def _data(self):
        self._advisories([
            ('GHSA-1', 'CVE-2026-0001', 'pypi', 'Flask'), ('GHSA-1', 'CVE-2026-0001', 'PyPI', 'jinja2'),
            ('GHSA-1b', 'CVE-2026-0001', 'pip', 'flask'),           # an alias ecosystem: canonical in the result
            ('GHSA-2', 'CVE-2026-0002', 'npm', 'left-pad'), ('GHSA-3', 'CVE-2026-0003', 'maven', 'g:a'),
            ('GHSA-3b', 'CVE-2026-0003', 'pypi', 'second'),
            ('GHSA-4', 'CVE-2026-0004', 'packagist', 'a/b'), ('GHSA-5', '', 'npm', 'no-cve'),
            ('GHSA-6', 'CVE-2026-0099', 'npm', 'not-asked-for'),
        ])

    def test_the_result_equals_the_upper_form(self):
        self._data()
        cves = ['CVE-2026-%04d' % n for n in range(1, 8)]          # 0005..0007 are unknown
        result = ccs.advisory_packages_by_cve(self.db.session, cves)
        self.assertEqual(dict(result), self._oracle(cves))
        self.assertEqual(sorted(result), ['CVE-2026-0001', 'CVE-2026-0002', 'CVE-2026-0003', 'CVE-2026-0004'])
        self.assertEqual(len(result['CVE-2026-0003']), 2)
        self.assertIn(('pypi', 'flask', 'Flask'), result['CVE-2026-0001'])

    def test_mixed_case_input_duplicates_and_unknown_cves_give_the_same_result(self):
        self._data()
        messy = ['cve-2026-0001', 'CVE-2026-0001', 'Cve-2026-0002', ' CVE-2026-0002 ', 'CVE-2026-0404', '', None]
        result = ccs.advisory_packages_by_cve(self.db.session, [c for c in messy if c is not None])
        self.assertEqual(dict(result), self._oracle([c for c in messy if c is not None]))
        self.assertEqual(sorted(result), ['CVE-2026-0001', 'CVE-2026-0002'])
        self.assertEqual(ccs.advisory_packages_by_cve(self.db.session, []), {})

    def test_more_than_one_chunk_gives_the_same_result_in_that_many_reads(self):
        self._data()
        cves = ['CVE-2026-%04d' % n for n in range(1, 8)]
        with mock.patch.object(ccs, 'ADVISORY_CVE_CHUNK', 3):
            result, statements = self._statements(lambda: ccs.advisory_packages_by_cve(self.db.session, cves))
        self.assertEqual(len([s for s in statements if 'FROM n_advisory_intel' in s]), 3)   # 7 CVEs: 3 + 3 + 1
        self.assertEqual(dict(result), self._oracle(cves))
        self.assertEqual(len(result), 4)

    def test_the_read_emits_no_upper_of_the_cve_column(self):
        self._data()
        _, statements = self._statements(
            lambda: ccs.advisory_packages_by_cve(self.db.session, ['cve-2026-0001', 'CVE-2026-0002']))
        reads = [s for s in statements if 'n_advisory_intel' in s]
        self.assertEqual(len(reads), 1)
        self.assertNotIn('upper(', reads[0].lower())
        # the oracle does, which is what gives the check its meaning
        _, old = self._statements(lambda: self._oracle(['CVE-2026-0001']))
        self.assertTrue(any('upper(n_advisory_intel.cve)' in s.lower() for s in old))

    def test_the_d4_index_reads_through_it_with_the_same_result_as_before(self):
        self._data()
        cves = ['CVE-2026-0001', 'CVE-2026-0002', 'CVE-2026-0003', 'CVE-2026-0005']
        self._nvd(cves)
        index = ccs.D4Index(self.db.session)
        index._cves = defaultdict(set, {PRODUCT: set(cves)})        # what `_load` reads from the findings first
        (_, __), statements = self._statements(lambda: (index._load(PRODUCT), None))
        siblings, named = index._by_product[PRODUCT]
        self.assertEqual(siblings, cves)
        self.assertEqual(dict(named), self._oracle(siblings))
        self.assertFalse([s for s in statements if 'upper(' in s.lower() and 'n_advisory_intel' in s])


if __name__ == '__main__':
    unittest.main()
