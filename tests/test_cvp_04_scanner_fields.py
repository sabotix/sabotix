"""
CVP-04 (with OWASP-06): scanner reports' CVE-level data goes to
`n_cve_source_record`, not to the finding.

Pins, per parser, what the synthetic sample reports in `tests/fixtures/synthetic_reports/` produce (dates,
CVSS per provider with vectors, CWE ids, references; every value in them is invented and the totals are counted
from the file, see `tests/synthetic_reports.py`); that no SCA parser writes
`finding.cwe` any more and the import never derives an OWASP tag from an SCA
finding's CWE while SAST and DAST still do; that a reimport of the same report
opens no finding and changes no hash; and the transaction boundary (CVP-03
review, J2): the records are written after the import commits, in a session of
their own, and a failure there does not fail the import.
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

from tests import pg_support, synthetic_reports

TRIVY_REPORT = synthetic_reports.path("trivy-container-report.json")
DC_REPORT = synthetic_reports.path("dependency-check-report.json")

OSV_SCANNER_REPORT = json.dumps({"results": [{"source": {"path": "/app/requirements.txt", "type": "lockfile"},
    "packages": [{"package": {"name": "litellm", "version": "1.80.0", "ecosystem": "PyPI"},
                  "vulnerabilities": [{
                      "id": "GHSA-7488-6r32-c95q", "aliases": ["CVE-2026-59822", "PYSEC-2026-3479"],
                      "summary": "LiteLLM: MCP Authentication Bypass",
                      "details": "An unauthenticated attacker could reach MCP tooling (CWE-287).",
                      "published": "2026-07-08T00:00:00Z", "modified": "2026-09-03T12:30:00Z",
                      "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"}],
                      "database_specific": {"cwe_ids": ["CWE-287", "CWE-306"], "severity": "HIGH"},
                      "references": [{"type": "FIX", "url": "https://github.com/BerriAI/litellm/pull/26463"},
                                     {"type": "WEB", "url": "javascript:alert(1)"}]}]}]}]}).encode()

DC_XML = b"""<?xml version="1.0"?>
<analysis xmlns="https://jeremylong.github.io/DependencyCheck/dependency-check.4.0.xsd">
 <dependencies><dependency>
  <fileName>lib-1.0.jar</fileName><filePath>/app/lib-1.0.jar</filePath>
  <vulnerabilities><vulnerability source="NVD">
   <source>NVD</source><name>CVE-2026-11111</name><severity>HIGH</severity>
   <cvssV3><baseScore>7.5</baseScore><attackVector>NETWORK</attackVector><attackComplexity>LOW</attackComplexity>
    <privilegesRequired>NONE</privilegesRequired><userInteraction>NONE</userInteraction><scope>UNCHANGED</scope>
    <confidentialityImpact>NONE</confidentialityImpact><integrityImpact>NONE</integrityImpact>
    <availabilityImpact>HIGH</availabilityImpact><baseSeverity>HIGH</baseSeverity><version>3.1</version></cvssV3>
   <cwes><cwe>CWE-400</cwe><cwe>NVD-CWE-noinfo</cwe></cwes>
   <description>Denial of service in lib.</description>
   <references><reference><source>MISC</source><url>https://lib.test/advisory</url><name>PATCH,VENDOR_ADVISORY</name></reference></references>
  </vulnerability></vulnerabilities>
 </dependency></dependencies>
</analysis>"""


#: CPE-02 part 2: the shape Dependency-Check really writes, the source as an attribute only (its 4.x schema
#: requires it; DC_XML above also carries a `<source>` child, which no real report has).
DC_XML_SOURCE_ATTRIBUTE = DC_XML.replace(b"<source>NVD</source>", b"").replace(b'source="NVD"', b'source="OSSINDEX"')


def _read(path):
    with open(path, 'rb') as fh:
        return fh.read()


class ParserPayloadTest(unittest.TestCase):
    """Parsers only: no database."""

    def test_trivy_sample_report(self):
        from services.parsers.trivy import TrivyParser
        findings = TrivyParser().parse(io.BytesIO(_read(TRIVY_REPORT)), "trivy.json")
        records = [f.cve_record for f in findings if f.cve_record]
        self.assertEqual(len(records), 10)
        self.assertTrue(all(r['source'] == 'trivy' for r in records))
        self.assertEqual({f.cwe for f in findings}, {''})
        r = next(r for r in records if r['cve'] == 'CVE-2099-10001')
        self.assertEqual(r['published_at'], datetime(2026, 2, 10, 16, 16, 31, 70000))
        self.assertEqual(r['modified_at'], datetime(2026, 2, 24, 18, 10, 57, 370000))
        self.assertEqual(r['cwe_ids'], ['CWE-117', 'CWE-684'])
        self.assertEqual(len(r['reference_links']), 10)
        by_provider = {(c['provider'], c['version']): c for c in r['cvss']}
        self.assertEqual(set(by_provider), {('ghsa', '4.0'), ('nvd', '3.1'), ('redhat', '3.1')})
        self.assertEqual(by_provider[('nvd', '3.1')]['vector'], 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N')
        self.assertEqual(by_provider[('nvd', '3.1')]['score'], 7.5)
        # DataSource names the advisory the package matched, not whose text Description is.
        self.assertNotIn('description_provider', r.get('extra', {}))
        self.assertEqual(r['extra'], {'data_source': 'ghsa', 'severity_source': 'ghsa'})
        # Totals across the sample, so a parser change that drops data shows up here.
        # Counted from the file independently (2026-12-20): 16 CVSS blocks, 11 CWE ids, 58 URLs.
        self.assertEqual(sum(len(r.get('cvss', [])) for r in records), 16)
        self.assertEqual(sum(len(r.get('cwe_ids', [])) for r in records), 11)
        self.assertEqual(sum(len(r.get('reference_links', [])) for r in records), 58)

    def test_dependency_check_sample_report(self):
        from services.parsers.owasp_dep_check import DependencyCheckParser
        findings = DependencyCheckParser().parse(io.BytesIO(_read(DC_REPORT)), "dc.json")
        records = [f.cve_record for f in findings if f.cve_record]
        self.assertEqual(len(records), 7)
        self.assertEqual({f.cwe for f in findings}, {''})       # OWASP-06: no CWE on the finding
        self.assertTrue(all(r['extra'] == {'description_provider': 'nvd'} for r in records))
        r = next(r for r in records if r['cve'] == 'CVE-2099-20003')
        by_provider = {(c['provider'], c['version']): c for c in r['cvss']}
        self.assertEqual(by_provider[('nvd', '3.1')]['vector'], 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H')
        self.assertEqual(by_provider[('ghsa', '4.0')]['score'], 8.7)
        self.assertEqual(r['cwe_ids'], ['CWE-835'])
        self.assertIn('PATCH', r['reference_links'][0]['tags'])
        # A URL the report lists twice is one reference (CVE-2099-20007 lists three entries, two distinct URLs).
        twice = next(r for r in records if r['cve'] == 'CVE-2099-20007')
        self.assertEqual(len(twice['reference_links']), 2)
        # Counted from the file: 9 cvssv3/v4 blocks, 9 CWE ids, 15 distinct reference URLs.
        self.assertEqual(sum(len(r.get('cvss', [])) for r in records), 9)
        self.assertEqual(sum(len(r.get('cwe_ids', [])) for r in records), 9)
        self.assertEqual(sum(len(r.get('reference_links', [])) for r in records), 15)

    def test_dependency_check_xml(self):
        from services.parsers.owasp_dep_check import DependencyCheckParser
        findings = DependencyCheckParser().parse(io.BytesIO(DC_XML), "dc.xml")
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.cwe, '')
        r = f.cve_record
        self.assertEqual(r['cwe_ids'], ['CWE-400'])      # NVD-CWE-noinfo is not a CWE
        self.assertEqual(r['cvss'][0]['vector'], 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H')
        self.assertEqual(r['reference_links'], [{'url': 'https://lib.test/advisory', 'type': '',
                                                 'tags': ['PATCH', 'VENDOR_ADVISORY']}])

    def test_dependency_check_xml_reads_the_source_attribute(self):
        from services.parsers.owasp_dep_check import DependencyCheckParser
        self.assertNotIn(b"<source>NVD</source>", DC_XML_SOURCE_ATTRIBUTE)
        findings = DependencyCheckParser().parse(io.BytesIO(DC_XML_SOURCE_ATTRIBUTE), "dc.xml")
        self.assertEqual(findings[0].cve_record['extra'], {'description_provider': 'ossindex'})
        findings = DependencyCheckParser().parse(io.BytesIO(DC_XML), "dc.xml")
        self.assertEqual(findings[0].cve_record['extra'], {'description_provider': 'nvd'})

    def test_osv_scanner_report(self):
        from services.parsers.osv import OSVParser
        findings = OSVParser().parse(io.BytesIO(OSV_SCANNER_REPORT), "osv.json")
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual((f.cve, f.cwe), ('CVE-2026-59822', ''))
        r = f.cve_record
        self.assertEqual(r['source'], 'osv_scanner:GHSA-7488-6r32-c95q')     # not the feed's advisory: key
        self.assertEqual(r['cwe_ids'], ['CWE-287', 'CWE-306'])
        self.assertEqual(r['published_at'], datetime(2026, 7, 8))
        self.assertEqual(r['reference_links'], [{'url': 'https://github.com/BerriAI/litellm/pull/26463',
                                                 'type': 'FIX', 'tags': []}])     # javascript: dropped
        self.assertEqual(r['cvss'][0]['vector'], 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N')

    def test_the_universal_parser_sets_no_cve_record(self):
        """Its input is user-written; the page shows source records unscoped (CVP-03 rule)."""
        from services.parsers.base import ParsedFinding
        self.assertIsNone(ParsedFinding(title='t', severity='High', description='d').cve_record)
        import services.parsers.universal as universal
        with open(universal.__file__) as fh:
            self.assertNotIn('cve_record', fh.read())


class OwaspGuardTest(unittest.TestCase):

    def test_only_code_findings_may_turn_a_cwe_into_an_owasp_tag(self):
        from services.import_service import _cwe_may_imply_owasp
        from services.parsers.base import ParsedFinding

        def pf(**kw):
            base = dict(title='t', severity='High', description='d', cwe='79')
            base.update(kw)
            return ParsedFinding(**base)

        self.assertTrue(_cwe_may_imply_owasp(pf(file_path='src/app.py', tags=['semgrep']), 'Semgrep'))
        self.assertTrue(_cwe_may_imply_owasp(pf(file_path='https://app.test/login'), 'ZAP Scan'))
        self.assertFalse(_cwe_may_imply_owasp(pf(file_path='package-lock.json', tags=['trivy', 'sca']), 'Trivy Scan'))
        self.assertFalse(_cwe_may_imply_owasp(pf(file_path='/app/lib-1.0.jar'), 'Dependency Check Scan'))
        self.assertFalse(_cwe_may_imply_owasp(pf(file_path='debian 12', tags=['trivy', 'os-package']), 'Trivy Scan'))


class _ImportCase(unittest.TestCase):
    """The database, the import call and the readers; the tests are in `ImportTest` (and, in the private tree, in
    `test_cvp_04_scanner_fields_real_reports.py`)."""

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

    def _import(self, raw, scan_type, project, filename, reimport=False, **kw):
        from services.import_service import ImportService
        svc = ImportService(self.db.session)
        call = svc.reimport_scan if reimport else svc.import_scan
        return call(product_name=project, project_name=project, environment_name="prod", scan_type=scan_type,
                    file_obj=io.BytesIO(raw), filename=filename, scan_scope='vuln' if scan_type == 'Trivy Scan' else None,
                    **kw)

    def _findings(self, project):
        from models.native import NativeFinding, NativeTest, NativeEnvironment, NativeProject
        return (self.db.session.query(NativeFinding).join(NativeTest).join(NativeEnvironment)
                .join(NativeProject, NativeProject.id == NativeEnvironment.product_id)
                .filter(NativeProject.name == project).all())

    def _records(self, source):
        from models.native import NativeCveSourceRecord as R
        return self.db.session.query(R).filter(R.source == source).all()


class ImportTest(_ImportCase):

    def test_trivy_import_writes_records_not_finding_cwe_and_reimport_changes_nothing(self):
        raw = _read(TRIVY_REPORT)
        self._import(raw, "Trivy Scan", "cvp04-trivy", "trivy.json")
        findings = self._findings("cvp04-trivy")
        self.assertEqual(len(findings), 10)
        self.assertEqual({f.cwe or '' for f in findings}, {''})
        self.assertFalse(any('OWASP' in str(t) for f in findings for t in (f.tags or [])))
        before = {f.id: (f.hash_code, f.description, f.refs, f.cvssv3_score) for f in findings}
        records = self._records('trivy')
        self.assertEqual(len(records), 8)          # 10 findings, 8 distinct CVEs: one record per (cve, source)
        r = next(r for r in records if r.cve == 'CVE-2099-10001')
        self.assertEqual(r.cwe_ids, ['CWE-117', 'CWE-684'])
        self.assertEqual(len(r.cvss), 3)

        self._import(raw, "Trivy Scan", "cvp04-trivy", "trivy.json", reimport=True)
        self.db.session.expire_all()
        after = {f.id: (f.hash_code, f.description, f.refs, f.cvssv3_score) for f in self._findings("cvp04-trivy")}
        self.assertEqual(after, before)                 # no new finding, no hash or column change
        self.assertEqual(len(self._records('trivy')), 8)

    def test_dependency_check_import(self):
        self._import(_read(DC_REPORT), "Dependency Check Scan", "cvp04-dc", "dc.json")
        findings = self._findings("cvp04-dc")
        self.assertEqual({f.cwe or '' for f in findings}, {''})
        self.assertFalse(any('OWASP' in str(t) for f in findings for t in (f.tags or [])))
        self.assertEqual(len(self._records('dependency_check')), 7)

    def test_an_sca_finding_that_carries_a_cwe_still_gets_no_owasp_tag(self):
        """The central guard, not the parsers, is what keeps the rule (a future SCA parser may write cwe)."""
        from services.parsers.trivy import TrivyParser
        real = TrivyParser._parse_vulnerability

        def with_cwe(self, *a, **k):
            pf = real(self, *a, **k)
            pf.cwe = '79'
            return pf
        with patch.object(TrivyParser, '_parse_vulnerability', with_cwe):
            self._import(_read(TRIVY_REPORT), "Trivy Scan", "cvp04-guard", "trivy.json")
        findings = self._findings("cvp04-guard")
        self.assertTrue(all(f.cwe == '79' for f in findings))
        self.assertFalse(any('OWASP' in str(t) for f in findings for t in (f.tags or [])))

    # --- transaction boundary (CVP-03 review, J2) ------------------------------------

    def test_records_are_written_after_the_import_commits_in_their_own_session(self):
        from sqlalchemy import create_engine, text
        from services import cve_record_service
        real = cve_record_service.upsert_source_records
        observed = {}

        def spy(session, records):
            observed['own_session'] = session is not self.db.session
            # The import must already be visible to anyone: it committed first.
            engine = create_engine(pg_support.schema_url())
            try:
                with engine.connect() as conn:
                    observed['committed_findings'] = conn.execute(text(
                        "SELECT count(*) FROM n_finding f JOIN n_test t ON t.id = f.test_id "
                        "JOIN n_environment e ON e.id = t.environment_id JOIN n_product p ON p.id = e.product_id "
                        "WHERE p.name = 'cvp04-boundary'")).scalar()
            finally:
                engine.dispose()
            return real(session, records)

        with patch.object(cve_record_service, 'upsert_source_records', spy):
            self._import(_read(DC_REPORT), "Dependency Check Scan", "cvp04-boundary", "dc.json")
        self.assertTrue(observed['own_session'])
        self.assertEqual(observed['committed_findings'], 7)

    def test_a_record_write_failure_does_not_fail_the_import(self):
        from services import cve_record_service
        with patch.object(cve_record_service, 'upsert_source_records', side_effect=RuntimeError("boom")), \
                self.assertLogs('services.import_service', level='WARNING') as logs:
            result = self._import(_read(DC_REPORT), "Dependency Check Scan", "cvp04-fail", "dc.json")
        self.assertIsNotNone(result)
        self.assertEqual(len(self._findings("cvp04-fail")), 7)
        self.assertTrue(any('CVE source records not written' in line for line in logs.output))


if __name__ == "__main__":
    unittest.main()
