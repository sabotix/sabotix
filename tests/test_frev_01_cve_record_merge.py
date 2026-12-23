"""
FREV-01 part 3: the CVE record merge.

D1: among NVD-authority values (NVD's own `nvd` row, and a scanner row carrying NVD text, dates or CVSS) the newer
`modified_at` wins; a missing date loses to a present one; a tie goes to the `nvd` row. The order across authorities
is unchanged.
D2: `upsert_source_records` replaces a field the record sent (even an empty list) and keeps one it did not send; the
parsers and feed writers pass only the keys their input really has.
"""
import os
import sys
import unittest
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support

CVE = "CVE-2026-61001"
OLD, NEW = datetime(2026, 9, 1), datetime(2026, 10, 1)
V31_A = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
V31_B = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N'


def _scanner(modified_at=None, **kw):
    row = {'cve': CVE, 'source': 'dependency_check', 'description': 'scanner copy of the NVD text',
           'extra': {'description_provider': 'nvd'}, 'published_at': datetime(2026, 8, 1),
           'modified_at': modified_at, 'updated_at': NEW, 'seen_at': NEW,
           'cvss': [{'version': '3.1', 'score': 9.8, 'vector': V31_A, 'provider': 'nvd'}]}
    row.update(kw)
    return row


def _nvd(modified_at=None, **kw):
    row = {'cve': CVE, 'source': 'nvd', 'description': "NVD's own row", 'extra': {'description_provider': 'nvd'},
           'published_at': datetime(2026, 8, 2), 'modified_at': modified_at, 'updated_at': OLD, 'seen_at': OLD,
           'cvss': [{'version': '3.1', 'score': 5.3, 'vector': V31_B, 'provider': 'nvd', 'nvd_type': 'Primary'}]}
    row.update(kw)
    return row


class NvdFreshnessTest(unittest.TestCase):
    """D1, pure: no database."""

    def _merge(self, *rows):
        from services.cve_record_service import merge
        return merge(CVE, list(rows))

    def test_a_fresh_nvd_row_beats_an_older_scanner_copy_in_every_field(self):
        record = self._merge(_scanner(OLD), _nvd(NEW))
        self.assertEqual(record.description.source, 'nvd')
        self.assertEqual(record.published_at.source, 'nvd')
        self.assertEqual(record.modified_at.source, 'nvd')
        self.assertEqual([t.source for t in record.texts], ['nvd', 'dependency_check'])
        # NVD rescored the CVE to 5.3; the old copy's 9.8 must not stay primary.
        self.assertEqual((record.cvss[0].score, record.cvss[0].primary), (5.3, True))
        self.assertEqual(sorted(e.score for e in record.cvss), [5.3, 9.8])

    def test_an_older_nvd_row_loses_to_a_newer_scanner_copy(self):
        record = self._merge(_nvd(OLD), _scanner(NEW))
        self.assertEqual(record.description.source, 'dependency_check')
        self.assertEqual(record.published_at.source, 'dependency_check')
        self.assertEqual((record.cvss[0].score, record.cvss[0].sources), (9.8, ['dependency_check']))

    def test_a_missing_date_loses_to_a_present_one(self):
        self.assertEqual(self._merge(_scanner(None), _nvd(OLD)).description.source, 'nvd')
        self.assertEqual(self._merge(_nvd(None), _scanner(OLD)).description.source, 'dependency_check')

    def test_a_tie_goes_to_the_nvd_row(self):
        self.assertEqual(self._merge(_scanner(NEW), _nvd(NEW)).description.source, 'nvd')
        record = self._merge(_scanner(None), _nvd(None))
        self.assertEqual((record.description.source, record.published_at.source), ('nvd', 'nvd'))
        self.assertEqual(record.cvss[0].score, 5.3)

    def test_the_order_across_authorities_is_unchanged(self):
        ghsa = {'cve': CVE, 'source': 'advisory:GHSA-aaaa-bbbb-cccc', 'description': 'GHSA text',
                'modified_at': datetime(2026, 12, 1), 'updated_at': NEW, 'seen_at': NEW}
        trivy = {'cve': CVE, 'source': 'trivy', 'description': 'plain scanner text', 'modified_at': datetime(2026, 12, 1),
                 'updated_at': NEW, 'seen_at': NEW}
        record = self._merge(ghsa, trivy, _nvd(OLD))
        self.assertEqual([t.source for t in record.texts], ['nvd', 'advisory:GHSA-aaaa-bbbb-cccc', 'trivy'])

    def test_a_scanner_without_nvd_text_is_not_nvd_authority_for_the_description(self):
        trivy = {'cve': CVE, 'source': 'trivy', 'description': 'plain scanner text', 'modified_at': NEW,
                 'updated_at': NEW, 'seen_at': NEW}
        self.assertEqual(self._merge(trivy, _nvd(OLD)).description.source, 'nvd')


class UpsertSentVersusAbsentTest(unittest.TestCase):
    """D2 against PostgreSQL."""

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)

    def setUp(self):
        from models import db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def _row(self, cve, source):
        from models.native import NativeCveSourceRecord as Record
        self.db.session.expire_all()
        return self.db.session.query(Record).filter_by(cve=cve, source=source).one()

    def _upsert(self, *records):
        from services.cve_record_service import upsert_source_records
        written = upsert_source_records(self.db.session, list(records))
        self.db.session.commit()
        return written

    def test_a_source_sending_an_empty_cwe_list_clears_its_own_cwe(self):
        cve = "CVE-2026-61011"
        self._upsert({'cve': cve, 'source': 'trivy', 'cwe_ids': ['CWE-176'], 'description': 'text'})
        self._upsert({'cve': cve, 'source': 'trivy', 'cwe_ids': []})
        row = self._row(cve, 'trivy')
        self.assertIsNone(row.cwe_ids)
        self.assertEqual(row.description, 'text', "a field the second record did not send is kept")

    def test_a_source_omitting_the_cwe_keeps_it(self):
        cve = "CVE-2026-61012"
        self._upsert({'cve': cve, 'source': 'trivy', 'cwe_ids': ['CWE-22']})
        self._upsert({'cve': cve, 'source': 'trivy', 'description': 'later text', 'cwe_ids': None})
        row = self._row(cve, 'trivy')
        self.assertEqual((row.cwe_ids, row.description), (['CWE-22'], 'later text'))

    def test_a_source_correcting_a_cwe_replaces_it_whole(self):
        cve = "CVE-2026-61013"
        self._upsert({'cve': cve, 'source': 'trivy', 'cwe_ids': ['CWE-176', 'CWE-20']})
        self._upsert({'cve': cve, 'source': 'trivy', 'cwe_ids': ['CWE-22']})
        self.assertEqual(self._row(cve, 'trivy').cwe_ids, ['CWE-22'])

    def test_records_with_different_key_sets_in_one_batch_each_write_their_own_keys(self):
        stored = [{'cve': f"CVE-2026-6102{i}", 'source': 'trivy', 'title': f'old {i}', 'cwe_ids': ['CWE-1']}
                  for i in range(4)]
        self._upsert(*stored)
        self._upsert(
            {'cve': 'CVE-2026-61020', 'source': 'trivy', 'title': 'new 0'},                  # keeps the CWE
            {'cve': 'CVE-2026-61021', 'source': 'trivy', 'cwe_ids': []},                      # clears the CWE
            {'cve': 'CVE-2026-61022', 'source': 'trivy', 'title': 'new 2', 'cwe_ids': ['CWE-2']},
            {'cve': 'CVE-2026-61023', 'source': 'trivy', 'title': ''},                        # clears the title
            {'cve': 'CVE-2026-61024', 'source': 'trivy', 'title': 'inserted'})                # a new row
        got = {i: self._row(f"CVE-2026-6102{i}", 'trivy') for i in range(5)}
        self.assertEqual([(got[i].title, got[i].cwe_ids) for i in range(5)],
                         [('new 0', ['CWE-1']), ('old 1', None), ('new 2', ['CWE-2']), (None, ['CWE-1']),
                          ('inserted', None)])

    def test_within_a_batch_a_non_empty_value_beats_an_empty_one_in_any_order(self):
        cve = "CVE-2026-61030"
        self._upsert({'cve': cve, 'source': 'trivy', 'cwe_ids': ['CWE-79']},
                     {'cve': cve, 'source': 'trivy', 'cwe_ids': []},
                     {'cve': cve, 'source': 'trivy', 'description': ''})
        row = self._row(cve, 'trivy')
        self.assertEqual((row.cwe_ids, row.description), (['CWE-79'], None))

    def test_the_nvd_source_still_cannot_use_the_field_wise_upsert(self):
        with self.assertRaises(ValueError):
            self._upsert({'cve': 'CVE-2026-61040', 'source': 'nvd', 'description': 'x'})


class WritersPassOnlyTheirKeysTest(unittest.TestCase):
    """D2, pure: which writers tell an absent field from an empty one."""

    def test_keep_present_keeps_a_named_empty_key_and_drops_the_rest(self):
        from services.parsers.cve_payload import keep_present
        rec = {'cve': CVE, 'source': 'trivy', 'description': '', 'cwe_ids': [], 'cvss': [], 'extra': None,
               'published_at': None}
        self.assertEqual(keep_present(rec, {'cwe_ids', 'extra'}),
                         {'cve': CVE, 'source': 'trivy', 'cwe_ids': [], 'extra': {}})
        self.assertIsNone(keep_present(rec, ()))

    def test_dependency_check_json_sends_cwes_only_when_the_entry_has_them(self):
        from services.parsers.owasp_dep_check import _cve_record_json
        base = {'name': CVE, 'description': 'text', 'source': 'NVD', 'references': []}
        with_empty = _cve_record_json(dict(base, cwes=[]), CVE)
        without = _cve_record_json(base, CVE)
        self.assertEqual(with_empty['cwe_ids'], [])
        self.assertNotIn('cwe_ids', without)
        self.assertEqual(with_empty['reference_links'], [], "a present empty references list is sent")
        self.assertEqual(with_empty['extra'], {'description_provider': 'nvd'})

    def test_dependency_check_json_without_a_references_key_does_not_send_references(self):
        from services.parsers.owasp_dep_check import _cve_record_json
        record = _cve_record_json({'name': CVE, 'description': 'text', 'source': 'NVD'}, CVE)
        self.assertNotIn('reference_links', record)
        self.assertNotIn('cvss', record)

    def test_a_description_without_a_provider_clears_an_earlier_provider_label(self):
        from services.parsers.owasp_dep_check import _cve_record_json
        record = _cve_record_json({'name': CVE, 'description': 'text'}, CVE)
        self.assertEqual((record['description'], record['extra']), ('text', {}))

    def test_trivy_sends_an_empty_cwe_list_it_has_and_not_one_it_lacks(self):
        from services.parsers.trivy import TrivyParser
        parser = TrivyParser()
        has = parser._cve_record({'Title': 't', 'CweIDs': [], 'References': ['https://example.test/a']}, CVE)
        lacks = parser._cve_record({'Title': 't', 'References': ['https://example.test/a']}, CVE)
        self.assertEqual(has['cwe_ids'], [])
        self.assertNotIn('cwe_ids', lacks)
        self.assertNotIn('cvss', lacks)
        self.assertEqual(lacks['title'], 't')

    def test_osv_advisory_sends_the_fields_it_has(self):
        from services.vuln_intel_service import _osv_source_records
        advisory = {'id': 'GHSA-aaaa-bbbb-cccc', 'aliases': [CVE], 'summary': 'S', 'references': [],
                    'database_specific': {'cwe_ids': []}}
        row = _osv_source_records(advisory, 'osv')[0]
        self.assertEqual((row['cwe_ids'], row['reference_links'], row['title']), ([], [], 'S'))
        self.assertNotIn('description', row, "no `details` key: the stored description stays")
        self.assertNotIn('cvss', row)

    def test_osv_advisory_with_only_unreadable_cwes_keeps_the_stored_ones(self):
        from services.vuln_intel_service import _osv_source_records
        base = {'id': 'GHSA-aaaa-bbbb-cccc', 'aliases': [CVE], 'summary': 'S'}
        unreadable = _osv_source_records(dict(base, database_specific={'cwe_ids': ['9' * 5000, 'bogus']}), 'osv')[0]
        emptied = _osv_source_records(dict(base, database_specific={'cwe_ids': []}), 'osv')[0]
        readable = _osv_source_records(dict(base, database_specific={'cwe_ids': ['CWE-79']}), 'osv')[0]
        self.assertNotIn('cwe_ids', unreadable, "an unreadable-only list is no statement: the stored CWEs stay")
        self.assertEqual(emptied['cwe_ids'], [], "an empty list still clears them")
        self.assertEqual(readable['cwe_ids'], ['CWE-79'])

    def test_kev_catalog_with_only_unreadable_cwes_keeps_the_stored_ones(self):
        from unittest import mock
        from services.vuln_intel_service import _write_kev_source_records
        entry = {'cveID': CVE, 'vulnerabilityName': 'N', 'shortDescription': 'D'}
        with mock.patch('services.cve_record_service.upsert_source_records') as upsert:
            _write_kev_source_records(mock.MagicMock(), [dict(entry, cwes=['9' * 5000])], set())
            _write_kev_source_records(mock.MagicMock(), [dict(entry, cwes=[])], set())
            _write_kev_source_records(mock.MagicMock(), [dict(entry, cwes=['CWE-79'])], set())
        unreadable, emptied, readable = (call.args[1][0] for call in upsert.call_args_list)
        self.assertNotIn('cwe_ids', unreadable)
        self.assertEqual(emptied['cwe_ids'], [])
        self.assertEqual(readable['cwe_ids'], ['CWE-79'])


if __name__ == '__main__':
    unittest.main()
