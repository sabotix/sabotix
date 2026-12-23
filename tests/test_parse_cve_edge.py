"""PARSE-CVE-EDGE: a date, CWE id or CVSS score a report writes out of range loses that value, never the report.

Three values the CVE-level helpers (`services/parsers/cve_payload.py`) and the report-metadata reader
(`services/parsers/scan_meta.py`) used to let raise or pass through:

- A timestamp such as `0001-01-01T00:00:00+05:00` is valid ISO-8601, but its UTC form is before year 1, so
  `astimezone` raised OverflowError. Nothing caught it: the whole Trivy, OSV-Scanner or Dependency-Check parse
  failed, and a single-record OSV upload was refused as `not_json`. The date now reads as absent.
- A CWE id of 5000 digits made `int()` raise ValueError (Python's 4300-digit limit). Ids are at most six digits.
- `json.loads` accepts NaN and Infinity. PostgreSQL's JSONB refuses them, so the source record carrying such a score
  could not be stored. Only finite scores in 0..10 are kept; any other score is dropped and the entry's vector stays.

The advisory ingest also builds its CVE records best effort: a record whose payload cannot be read keeps its package
rows.

Parser tests are pure; the import and ingest tests use the database (`pg_support`).
"""
import io
import json
import os
import sys
import unittest
from datetime import datetime
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support

#: Valid ISO-8601, but before year 1 in UTC.
YEAR_ONE = "0001-01-01T00:00:00+05:00"
#: Past year 9999 in UTC.
YEAR_TEN_THOUSAND = "9999-12-31T23:59:59-05:00"
LONG_CWE = "CWE-" + "9" * 5000
V3_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"


def trivy_report(**vuln):
    entry = {"VulnerabilityID": "CVE-2026-11111", "PkgName": "lib", "InstalledVersion": "1.0",
             "FixedVersion": "1.1", "Severity": "HIGH", "Title": "A flaw", "Description": "Denial of service.",
             "PublishedDate": "2026-01-01T00:00:00Z", "LastModifiedDate": "2026-02-01T00:00:00Z",
             "CweIDs": ["CWE-79"]}
    entry.update(vuln)
    return json.dumps({"SchemaVersion": 2, "CreatedAt": "2026-03-01T00:00:00Z", "ArtifactName": "app",
                       "ArtifactType": "filesystem",
                       "Results": [{"Target": "requirements.txt", "Class": "lang-pkgs", "Type": "pip",
                                    "Vulnerabilities": [entry]}]}).encode()


def osv_scanner_report(**vuln):
    entry = {"id": "GHSA-7488-6r32-c95q", "aliases": ["CVE-2026-59822"], "summary": "A bypass",
             "details": "An attacker could reach tooling.", "published": "2026-07-08T00:00:00Z",
             "modified": "2026-09-03T12:30:00Z",
             "severity": [{"type": "CVSS_V3", "score": V3_VECTOR}],
             "database_specific": {"cwe_ids": ["CWE-287"]}}
    entry.update(vuln)
    return json.dumps({"results": [{"source": {"path": "/app/requirements.txt", "type": "lockfile"},
                                    "packages": [{"package": {"name": "litellm", "version": "1.80.0",
                                                              "ecosystem": "PyPI"},
                                                  "vulnerabilities": [entry]}]}]}).encode()


def dependency_check_xml(*, report_date="2026-03-01T00:00:00Z", base_score="7.5", cwe="CWE-400"):
    return f"""<?xml version="1.0"?>
<analysis xmlns="https://jeremylong.github.io/DependencyCheck/dependency-check.4.0.xsd">
 <projectInfo><name>app</name><reportDate>{report_date}</reportDate></projectInfo>
 <dependencies><dependency>
  <fileName>lib-1.0.jar</fileName><filePath>/app/lib-1.0.jar</filePath>
  <vulnerabilities><vulnerability source="NVD">
   <name>CVE-2026-11111</name><severity>HIGH</severity>
   <cvssV3><baseScore>{base_score}</baseScore><attackVector>NETWORK</attackVector><attackComplexity>LOW</attackComplexity>
    <privilegesRequired>NONE</privilegesRequired><userInteraction>NONE</userInteraction><scope>UNCHANGED</scope>
    <confidentialityImpact>NONE</confidentialityImpact><integrityImpact>NONE</integrityImpact>
    <availabilityImpact>HIGH</availabilityImpact><baseSeverity>HIGH</baseSeverity><version>3.1</version></cvssV3>
   <cwes><cwe>{cwe}</cwe></cwes>
   <description>Denial of service in lib.</description>
  </vulnerability></vulnerabilities>
 </dependency></dependencies>
</analysis>""".encode()


class DateTest(unittest.TestCase):

    def test_parse_datetime_reads_an_unrepresentable_date_as_absent(self):
        from services.parsers.cve_payload import parse_datetime
        self.assertIsNone(parse_datetime(YEAR_ONE))
        self.assertIsNone(parse_datetime(YEAR_TEN_THOUSAND))

    def test_parse_datetime_still_reads_the_dates_it_read(self):
        from services.parsers.cve_payload import parse_datetime
        self.assertEqual(parse_datetime("2026-07-08T00:00:00Z"), datetime(2026, 7, 8))
        self.assertEqual(parse_datetime("2026-07-08T03:00:00+03:00"), datetime(2026, 7, 8))
        self.assertEqual(parse_datetime("0001-01-01T00:00:00Z"), datetime(1, 1, 1))     # in range: kept
        self.assertEqual(parse_datetime("2026-07-08"), datetime(2026, 7, 8))
        self.assertIsNone(parse_datetime("not a date"))
        self.assertIsNone(parse_datetime(None))

    def test_iso_utc_reads_an_unrepresentable_date_as_absent(self):
        from services.parsers import scan_meta
        self.assertIsNone(scan_meta.iso_utc(YEAR_ONE))
        self.assertIsNone(scan_meta.iso_utc(YEAR_TEN_THOUSAND))
        self.assertIsNone(scan_meta.iso_utc(datetime.fromisoformat(YEAR_ONE)))

    def test_iso_utc_still_reads_the_dates_it_read(self):
        from services.parsers import scan_meta
        self.assertEqual(scan_meta.iso_utc("2026-07-08T03:00:00+03:00"), "2026-07-08T00:00:00Z")
        self.assertEqual(scan_meta.iso_utc("2026-07-08T00:00:00Z"), "2026-07-08T00:00:00Z")
        self.assertEqual(scan_meta.iso_utc("2026-07-08 00:00:00"), "2026-07-08T00:00:00Z")
        self.assertIsNone(scan_meta.iso_utc("not a date"))
        self.assertIsNone(scan_meta.iso_utc(None))


class CweTest(unittest.TestCase):

    def test_a_cwe_id_of_thousands_of_digits_is_ignored_not_fatal(self):
        from services.parsers.cve_payload import cwe_ids
        self.assertEqual(cwe_ids([LONG_CWE, "9" * 5000, "CWE-79"]), ["CWE-79"])

    def test_ordinary_ids_are_unchanged(self):
        from services.parsers.cve_payload import cwe_ids
        self.assertEqual(cwe_ids(["CWE-079", " 287 ", "cwe-1321", "CWE-79", "NVD-CWE-noinfo", "CWE-1234567"]),
                         ["CWE-79", "CWE-287", "CWE-1321"])


class CvssScoreTest(unittest.TestCase):

    def entry(self, score, vector=V3_VECTOR):
        from services.parsers.cve_payload import cvss_entry
        return cvss_entry(version='3.1', score=score, vector=vector, provider='nvd')

    def test_a_score_that_is_not_finite_or_not_in_0_to_10_is_dropped_and_the_vector_kept(self):
        for score in (float('nan'), float('inf'), float('-inf'), 11.0, -0.1, 10 ** 400, 'NaN', 'Infinity'):
            with self.subTest(score=score):
                entry = self.entry(score)
                self.assertEqual((entry['score'], entry['vector'], entry['severity']), (None, V3_VECTOR, ''))
                json.dumps(entry, allow_nan=False)      # what PostgreSQL's JSONB accepts

    def test_an_entry_with_no_vector_and_a_bad_score_carries_nothing(self):
        self.assertIsNone(self.entry(float('nan'), vector=''))
        self.assertIsNone(self.entry(11.0, vector=None))

    def test_a_score_in_range_is_kept(self):
        for score, expected in ((0, 0.0), (7.5, 7.5), ('9.8', 9.8), (10, 10.0)):
            with self.subTest(score=score):
                self.assertEqual(self.entry(score)['score'], expected)
        self.assertEqual(self.entry(7.5)['severity'], 'High')


class ParserPayloadTest(unittest.TestCase):
    """Each scanner parser, with the values above in its report. No database."""

    def test_trivy_keeps_the_report_and_loses_only_the_date(self):
        from services.parsers.trivy import TrivyParser
        raw = trivy_report(PublishedDate=YEAR_ONE, CweIDs=[LONG_CWE, "CWE-79"])
        findings = TrivyParser().parse(io.BytesIO(raw), "trivy.json")
        self.assertEqual(len(findings), 1)
        record = findings[0].cve_record
        self.assertNotIn('published_at', record)
        self.assertEqual(record['modified_at'], datetime(2026, 2, 1))
        self.assertEqual(record['cwe_ids'], ['CWE-79'])
        self.assertEqual(record['title'], 'A flaw')

    def test_trivy_report_with_an_unreadable_created_at_keeps_its_findings_and_other_metadata(self):
        from services.parsers.trivy import TrivyParser
        raw = json.loads(trivy_report())
        raw['CreatedAt'] = YEAR_ONE
        findings = TrivyParser().parse(io.BytesIO(json.dumps(raw).encode()), "trivy.json")
        self.assertEqual(len(findings), 1)

    def test_trivy_drops_a_nan_score_and_keeps_the_vector(self):
        from services.parsers.trivy import TrivyParser
        raw = trivy_report(CVSS={"nvd": {"V3Score": float('nan'), "V3Vector": V3_VECTOR},
                                 "ghsa": {"V3Score": 11.0, "V3Vector": V3_VECTOR}})
        findings = TrivyParser().parse(io.BytesIO(raw), "trivy.json")
        cvss = findings[0].cve_record['cvss']
        self.assertEqual([(c['provider'], c['score'], c['vector']) for c in cvss],
                         [('ghsa', None, V3_VECTOR), ('nvd', None, V3_VECTOR)])
        json.dumps(findings[0].cve_record, allow_nan=False, default=str)

    def test_osv_scanner_keeps_the_report_and_loses_only_the_date(self):
        from services.parsers.osv import OSVParser
        raw = osv_scanner_report(published=YEAR_ONE, database_specific={"cwe_ids": [LONG_CWE, "CWE-287"]})
        findings = OSVParser().parse(io.BytesIO(raw), "osv.json")
        self.assertEqual(len(findings), 1)
        record = findings[0].cve_record
        self.assertNotIn('published_at', record)
        self.assertEqual(record['modified_at'], datetime(2026, 9, 3, 12, 30))
        self.assertEqual(record['cwe_ids'], ['CWE-287'])
        self.assertEqual(record['cvss'][0]['vector'], V3_VECTOR)

    def test_osv_scanner_report_with_both_dates_unreadable_keeps_the_finding(self):
        from services.parsers.osv import OSVParser
        raw = osv_scanner_report(published=YEAR_ONE, modified=YEAR_TEN_THOUSAND)
        findings = OSVParser().parse(io.BytesIO(raw), "osv.json")
        self.assertEqual((len(findings), findings[0].cve), (1, 'CVE-2026-59822'))
        self.assertNotIn('modified_at', findings[0].cve_record)

    def test_dependency_check_keeps_the_report_with_an_unreadable_report_date(self):
        from services.parsers.owasp_dep_check import DependencyCheckParser
        findings = DependencyCheckParser().parse(io.BytesIO(dependency_check_xml(report_date=YEAR_ONE)), "dc.xml")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].cve_record['cwe_ids'], ['CWE-400'])

    def test_dependency_check_ignores_a_long_cwe_and_drops_a_nan_score(self):
        from services.parsers.owasp_dep_check import DependencyCheckParser
        raw = dependency_check_xml(base_score="NaN", cwe="9" * 5000)
        findings = DependencyCheckParser().parse(io.BytesIO(raw), "dc.xml")
        self.assertEqual(len(findings), 1)
        record = findings[0].cve_record
        self.assertNotIn('cwe_ids', record)
        self.assertTrue(record['cvss'])
        self.assertTrue(all(c['score'] is None for c in record['cvss']))
        json.dumps(record, allow_nan=False, default=str)

    def test_an_unreadable_cwe_list_is_not_a_statement_that_there_is_none(self):
        """FREV-01 D2 lets a sent empty `cwe_ids` clear the stored one; a list whose only entry is unreadable must not
        (the parse above), while an empty list or an NVD placeholder still does."""
        from services.parsers.cve_payload import cwe_list_stated
        from services.parsers.owasp_dep_check import _cve_record_json
        base = {'name': 'CVE-2026-11111', 'description': 'text', 'source': 'NVD'}
        self.assertNotIn('cwe_ids', _cve_record_json(dict(base, cwes=['9' * 5000]), 'CVE-2026-11111'))
        self.assertEqual(_cve_record_json(dict(base, cwes=['NVD-CWE-noinfo']), 'CVE-2026-11111')['cwe_ids'], [])
        self.assertEqual(_cve_record_json(dict(base, cwes=['9' * 5000, 'CWE-79']), 'CVE-2026-11111')['cwe_ids'],
                         ['CWE-79'])
        self.assertEqual([cwe_list_stated(v) for v in ([], [' '], ['x'], 'CWE-79', None)],
                         [True, True, False, False, False])

    def test_trivy_unreadable_cwe_list_does_not_clear_stored_cwes(self):
        """CWE-LIST-STATED-01: a `CweIDs` of only unreadable entries sends no `cwe_ids`; an empty list still sends the
        empty one (it clears), an NVD placeholder too, and a readable entry is kept."""
        from services.parsers.trivy import TrivyParser

        def record(**vuln):
            return TrivyParser().parse(io.BytesIO(trivy_report(**vuln)), "trivy.json")[0].cve_record
        self.assertNotIn('cwe_ids', record(CweIDs=["9" * 5000]))
        self.assertEqual(record(CweIDs=[])['cwe_ids'], [])
        self.assertEqual(record(CweIDs=["NVD-CWE-noinfo"])['cwe_ids'], [])
        self.assertEqual(record(CweIDs=["9" * 5000, "CWE-79"])['cwe_ids'], ['CWE-79'])

    def test_osv_scanner_unreadable_cwe_list_does_not_clear_stored_cwes(self):
        """CWE-LIST-STATED-01, the same for `database_specific.cwe_ids` of an OSV-Scanner advisory."""
        from services.parsers.osv import OSVParser

        def record(**vuln):
            return OSVParser().parse(io.BytesIO(osv_scanner_report(**vuln)), "osv.json")[0].cve_record
        self.assertNotIn('cwe_ids', record(database_specific={"cwe_ids": ["9" * 5000]}))
        self.assertEqual(record(database_specific={"cwe_ids": []})['cwe_ids'], [])
        self.assertEqual(record(database_specific={"cwe_ids": ["NVD-CWE-Other"]})['cwe_ids'], [])
        self.assertEqual(record(database_specific={"cwe_ids": ["9" * 5000, "CWE-287"]})['cwe_ids'], ['CWE-287'])
        self.assertNotIn('cwe_ids', record(database_specific={"severity": "HIGH"}))

    def test_dependency_check_reads_an_ordinary_report_as_before(self):
        from services.parsers.owasp_dep_check import DependencyCheckParser
        findings = DependencyCheckParser().parse(io.BytesIO(dependency_check_xml()), "dc.xml")
        record = findings[0].cve_record
        self.assertEqual(record['cwe_ids'], ['CWE-400'])
        self.assertEqual(record['cvss'][0]['score'], 7.5)


class OsvFeedRecordTest(unittest.TestCase):
    """The feed's record reader; no database."""

    GHSA = {"id": "GHSA-7488-6r32-c95q", "aliases": ["CVE-2026-59822"], "summary": "A bypass", "details": "d",
            "published": YEAR_ONE, "modified": "2026-09-03T12:30:00Z",
            "severity": [{"type": "CVSS_V3", "score": V3_VECTOR}],
            "database_specific": {"cwe_ids": [LONG_CWE, "CWE-287"]}}

    def test_a_year_one_offset_date_and_a_long_cwe_lose_only_themselves(self):
        from services.vuln_intel_service import _osv_source_records
        rows = _osv_source_records(self.GHSA, 'github_advisory')
        self.assertEqual(len(rows), 1)
        self.assertNotIn('published_at', rows[0])
        self.assertEqual(rows[0]['modified_at'], datetime(2026, 9, 3, 12, 30))
        self.assertEqual(rows[0]['cwe_ids'], ['CWE-287'])


class IngestAndImportTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import db
            db.session.remove()

    def setUp(self):
        from models import db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def _import(self, raw, scan_type, project, filename):
        from services.import_service import ImportService
        return ImportService(self.db.session).import_scan(
            product_name=project, project_name=project, environment_name="prod", scan_type=scan_type,
            file_obj=io.BytesIO(raw), filename=filename, scan_scope='vuln' if scan_type == 'Trivy Scan' else None)

    def _findings(self, project):
        from models.native import NativeEnvironment, NativeFinding, NativeProject, NativeTest
        return (self.db.session.query(NativeFinding).join(NativeTest).join(NativeEnvironment)
                .join(NativeProject, NativeProject.id == NativeEnvironment.product_id)
                .filter(NativeProject.name == project).all())

    def _records(self, source):
        from models.native import NativeCveSourceRecord as R
        return self.db.session.query(R).filter(R.source == source).all()

    def test_trivy_imports_with_a_year_one_date_and_stores_the_rest(self):
        self._import(trivy_report(PublishedDate=YEAR_ONE, CweIDs=[LONG_CWE, "CWE-79"]), "Trivy Scan",
                     "edge-trivy", "trivy.json")
        self.assertEqual(len(self._findings("edge-trivy")), 1)
        [record] = self._records('trivy')
        self.assertIsNone(record.published_at)
        self.assertEqual(record.modified_at, datetime(2026, 2, 1))
        self.assertEqual(record.cwe_ids, ['CWE-79'])

    def test_osv_scanner_imports_with_a_year_one_date_and_stores_the_rest(self):
        self._import(osv_scanner_report(published=YEAR_ONE), "OSV Scan", "edge-osv", "osv.json")
        self.assertEqual(len(self._findings("edge-osv")), 1)
        [record] = self._records('osv_scanner:GHSA-7488-6r32-c95q')
        self.assertIsNone(record.published_at)
        self.assertEqual(record.modified_at, datetime(2026, 9, 3, 12, 30))

    def test_dependency_check_imports_with_a_nan_score_and_stores_the_record(self):
        self._import(dependency_check_xml(report_date=YEAR_ONE, base_score="NaN"), "Dependency Check Scan",
                     "edge-dc", "dc.xml")
        self.assertEqual(len(self._findings("edge-dc")), 1)
        [record] = self._records('dependency_check')
        self.assertEqual(record.cwe_ids, ['CWE-400'])
        self.assertTrue(all(c['score'] is None for c in record.cvss))

    def test_a_single_osv_record_with_a_year_one_date_is_ingested(self):
        """Before: the OverflowError reached the single-record path, and the upload was refused as `not_json`."""
        from models.native import NativeAdvisoryIntel
        from services.vuln_intel_service import ingest_advisory_file
        record = {"id": "GHSA-edge-edge-0001", "aliases": ["CVE-2026-70001"], "summary": "s", "details": "d",
                  "published": YEAR_ONE, "modified": "2026-09-03T12:30:00Z",
                  "affected": [{"package": {"ecosystem": "PyPI", "name": "edgelib"},
                                "ranges": [{"type": "ECOSYSTEM",
                                            "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}]}],
                  "database_specific": {"cwe_ids": [LONG_CWE, "CWE-287"]}}
        result = ingest_advisory_file(json.dumps(record).encode(), self.db.session)
        self.assertGreaterEqual(result['processed'], 1)
        self.assertTrue(self.db.session.query(NativeAdvisoryIntel).filter_by(advisory_id="GHSA-edge-edge-0001").count())
        [row] = self._records('advisory:GHSA-edge-edge-0001')
        self.assertIsNone(row.published_at)
        self.assertEqual(row.cwe_ids, ['CWE-287'])

    def test_a_record_whose_cve_payload_cannot_be_read_keeps_its_package_rows(self):
        """The CVE payload is best effort: one record raising in it loses that payload, not the import."""
        from models.native import NativeAdvisoryIntel
        from services import vuln_intel_service

        def advisory(advisory_id, cve, package):
            return {"id": advisory_id, "aliases": [cve], "summary": "s", "details": "d",
                    "affected": [{"package": {"ecosystem": "PyPI", "name": package},
                                  "ranges": [{"type": "ECOSYSTEM",
                                              "events": [{"introduced": "0"}, {"fixed": "2.0"}]}]}]}

        real = vuln_intel_service._osv_source_records

        def raising_for_the_first(data, feed):
            if data.get('id') == 'GHSA-edge-edge-0002':
                raise AttributeError("unreadable payload")
            return real(data, feed)

        records = [advisory("GHSA-edge-edge-0002", "CVE-2026-70002", "edgelib2"),
                   advisory("GHSA-edge-edge-0003", "CVE-2026-70003", "edgelib3")]
        with patch.object(vuln_intel_service, '_osv_source_records', raising_for_the_first):
            vuln_intel_service.ingest_advisory_file(json.dumps(records).encode(), self.db.session)
        for advisory_id in ("GHSA-edge-edge-0002", "GHSA-edge-edge-0003"):
            self.assertTrue(self.db.session.query(NativeAdvisoryIntel).filter_by(advisory_id=advisory_id).count(),
                            advisory_id)
        self.assertEqual(self._records('advisory:GHSA-edge-edge-0002'), [])
        self.assertEqual(len(self._records('advisory:GHSA-edge-edge-0003')), 1)


if __name__ == "__main__":
    unittest.main()
