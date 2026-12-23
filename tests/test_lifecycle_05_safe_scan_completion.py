"""
Lifecycle 05 — Geçerli tarama ve güvenli close-old sözleşmesi testleri.

Test Senaryoları:
1. Trivy/SARIF `{}` ve yanlış-format payload hiçbir eski finding'i kapatmaz;
   import 'format_invalid' olarak kaydedilir ve API'de temiz scan'den ayrışır.
2. Geçerli sıfır-bulgulu rapor desteği korunur: aynı stream'de eksik finding'i
   kapatır, başka stream'e dokunmaz.
3. minimum_severity yazılan bulguyu daraltır, görülen bulguyu değil: High+
   reimportta raporda duran Medium finding kapatılmaz.
4. Tamamlanmamış tarama (SARIF executionSuccessful=false, ZAP site'sız) ve
   format doğrulaması yapamayan parser close-old yetkisi almaz.
5. Parser exception, boş/bozuk payload ve adet limiti: kısmi veri yazılmaz.
"""
import io
import json
import os
import sys
import unittest
from datetime import date
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")


def _file(content) -> io.BytesIO:
    if isinstance(content, str):
        content = content.encode()
    return io.BytesIO(content)


TRIVY_TWO = json.dumps({
    "SchemaVersion": 2,
    "ArtifactName": "app:latest",
    "Results": [{
        "Target": "package-lock.json",
        "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2021-0001", "PkgName": "lodash",
             "InstalledVersion": "4.17.15", "Severity": "HIGH", "Description": "high one"},
            {"VulnerabilityID": "CVE-2021-0002", "PkgName": "express",
             "InstalledVersion": "4.17.0", "Severity": "MEDIUM", "Description": "medium one"},
        ],
    }],
}).encode()

TRIVY_ONLY_HIGH = json.dumps({
    "SchemaVersion": 2,
    "ArtifactName": "app:latest",
    "Results": [{
        "Target": "package-lock.json",
        "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2021-0001", "PkgName": "lodash",
             "InstalledVersion": "4.17.15", "Severity": "HIGH", "Description": "high one"},
        ],
    }],
}).encode()

TRIVY_CLEAN = json.dumps({"SchemaVersion": 2, "ArtifactName": "app:latest", "Results": []}).encode()
TRIVY_CLEAN_NULL_RESULTS = json.dumps({"SchemaVersion": 2, "ArtifactName": "app:latest",
                                       "Results": None}).encode()
EMPTY_OBJECT = b"{}"
NOT_JSON = b"<html><body>502 Bad Gateway</body></html>"

SARIF_CLEAN = json.dumps({
    "version": "2.1.0",
    "runs": [{"tool": {"driver": {"name": "semgrep", "rules": []}}, "results": []}],
}).encode()

SARIF_FAILED_RUN = json.dumps({
    "version": "2.1.0",
    "runs": [{
        "tool": {"driver": {"name": "semgrep", "rules": []}},
        "results": [],
        "invocations": [{
            "executionSuccessful": False,
            "toolExecutionNotifications": [{"message": {"text": "ran out of memory"}}],
        }],
    }],
}).encode()

SARIF_ONE = json.dumps({
    "version": "2.1.0",
    "runs": [{
        "tool": {"driver": {"name": "semgrep", "rules": [
            {"id": "rule.1", "shortDescription": {"text": "Hardcoded secret"}}]}},
        "results": [{
            "ruleId": "rule.1", "level": "error",
            "message": {"text": "Hardcoded secret"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "app.py"}, "region": {"startLine": 10}}}],
        }],
    }],
}).encode()

from tests import pg_support


class Lifecycle05SafeScanCompletionTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db
        self.db = db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _svc(self):
        from services.import_service import ImportService
        return ImportService(self.db.session)

    def _seed(self, payload=TRIVY_TWO, scan_type="Trivy Scan", **kw):
        """One initial import, so there is something a bad reimport could close."""
        return self._svc().import_scan(
            product_name="MyApp", project_name="backend", environment_name="dev",
            scan_type=scan_type, file_obj=_file(payload), filename="scan.json", **kw)

    def _reimport(self, payload, scan_type="Trivy Scan", **kw):
        return self._svc().reimport_scan(
            product_name="MyApp", project_name="backend", environment_name="dev",
            scan_type=scan_type, file_obj=_file(payload), filename="scan.json", **kw)

    def _active(self):
        from models import NativeFinding
        return self.db.session.query(NativeFinding).filter_by(active=True).all()

    # -----------------------------------------------------------------------
    # 1. An unusable report closes nothing
    # -----------------------------------------------------------------------

    def test_trivy_empty_object_closes_nothing(self):
        self._seed()
        self.assertEqual(len(self._active()), 2)

        result = self._reimport(EMPTY_OBJECT)

        self.assertEqual(len(self._active()), 2, "'{}' is not a clean Trivy scan")
        self.assertEqual(result.status, 'format_invalid')
        self.assertEqual(result.findings_closed, 0)
        self.assertIn('Trivy report markers', result.diagnostics)

    def test_sarif_empty_object_closes_nothing(self):
        self._seed(SARIF_ONE, scan_type="SARIF")
        self.assertEqual(len(self._active()), 1)

        result = self._reimport(EMPTY_OBJECT, scan_type="SARIF")

        self.assertEqual(len(self._active()), 1)
        self.assertEqual(result.status, 'format_invalid')
        self.assertIn('runs', result.diagnostics)

    def test_wrong_scanner_payload_closes_nothing(self):
        """A SARIF document handed to the Trivy parser parses to zero findings.
        Without format validation that is indistinguishable from a clean scan."""
        self._seed()
        result = self._reimport(SARIF_ONE)

        self.assertEqual(len(self._active()), 2)
        self.assertEqual(result.status, 'format_invalid')

    def test_non_json_payload_closes_nothing(self):
        """A proxy error page saved as scan.json — the shape a broken CI job
        actually produces."""
        self._seed()
        result = self._reimport(NOT_JSON)

        self.assertEqual(len(self._active()), 2)
        self.assertEqual(result.status, 'format_invalid')
        self.assertIn('not valid JSON', result.diagnostics)

    def test_empty_file_closes_nothing(self):
        self._seed()
        result = self._reimport(b"")
        self.assertEqual(len(self._active()), 2)
        self.assertEqual(result.status, 'format_invalid')

    def test_rejected_report_creates_no_findings(self):
        from models import NativeFinding
        result = self._seed(EMPTY_OBJECT)
        self.assertEqual(result.status, 'format_invalid')
        self.assertEqual(result.findings_new, 0)
        self.assertEqual(self.db.session.query(NativeFinding).count(), 0)

    # -----------------------------------------------------------------------
    # 2. A genuine clean report still closes what it no longer reports
    # -----------------------------------------------------------------------

    def test_valid_clean_trivy_report_closes_missing_findings(self):
        self._seed(build_id='1')
        result = self._reimport(TRIVY_CLEAN, build_id='2')

        self.assertEqual(result.status, 'ok')
        self.assertEqual(result.findings_closed, 2)
        self.assertEqual(len(self._active()), 0)

    def test_trivy_null_results_is_a_valid_clean_scan(self):
        """Trivy writes "Results": null when it scanned a target and found
        nothing. That is a real clean scan, not a broken report."""
        self._seed(build_id='1')
        result = self._reimport(TRIVY_CLEAN_NULL_RESULTS, build_id='2')
        self.assertEqual(result.status, 'ok')
        self.assertEqual(result.findings_closed, 2)

    def test_valid_clean_sarif_report_closes_missing_findings(self):
        self._seed(SARIF_ONE, scan_type="SARIF", build_id='1')
        result = self._reimport(SARIF_CLEAN, scan_type="SARIF", build_id='2')
        self.assertEqual(result.status, 'ok')
        self.assertEqual(result.findings_closed, 1)

    def test_clean_report_does_not_touch_another_scan_stream(self):
        from models import NativeFinding
        self._seed(build_id='1')
        # A second, unrelated stream in the same environment.
        self._svc().import_scan(
            product_name="MyApp", project_name="backend", environment_name="dev",
            scan_type="SARIF", file_obj=_file(SARIF_ONE), filename="sast.sarif")
        self.assertEqual(len(self._active()), 3)

        self._reimport(TRIVY_CLEAN, build_id='2')

        remaining = self._active()
        self.assertEqual(len(remaining), 1)
        self.assertEqual(remaining[0].title, "Hardcoded secret (app.py:10)")

    # -----------------------------------------------------------------------
    # 3. minimum_severity narrows what is written, never what is seen
    # -----------------------------------------------------------------------

    def test_high_only_reimport_does_not_close_a_still_reported_medium(self):
        """The report still contains the Medium finding; the caller only asked
        not to have sub-High findings written. Closing it would claim the
        scanner stopped reporting something it reported."""
        from models import NativeFinding
        self._seed()
        medium = self.db.session.query(NativeFinding).filter_by(severity='Medium').one()

        result = self._reimport(TRIVY_TWO, minimum_severity='High')

        self.db.session.refresh(medium)
        self.assertTrue(medium.active, "a still-reported Medium must survive a High-only reimport")
        self.assertEqual(result.findings_closed, 0)

    def test_high_only_reimport_still_closes_a_genuinely_gone_medium(self):
        """The distinction that matters: gone from the report is not the same as
        filtered out of it."""
        from models import NativeFinding
        self._seed(build_id='1')
        medium = self.db.session.query(NativeFinding).filter_by(severity='Medium').one()

        result = self._reimport(TRIVY_ONLY_HIGH, minimum_severity='High', build_id='2')

        self.db.session.refresh(medium)
        self.assertFalse(medium.active)
        self.assertEqual(result.findings_closed, 1)

    def test_minimum_severity_still_suppresses_new_low_findings(self):
        from models import NativeFinding
        self._seed(TRIVY_TWO, minimum_severity='High')
        severities = {f.severity for f in self.db.session.query(NativeFinding).all()}
        self.assertEqual(severities, {'High'}, "sub-threshold findings are still not written")

    def test_threshold_lowered_later_reactivates_nothing_unexpected(self):
        """Import High-only, then reimport with no threshold: the Medium arrives
        as a new finding and the High is untouched."""
        from models import NativeFinding
        self._seed(TRIVY_TWO, minimum_severity='High')
        result = self._reimport(TRIVY_TWO)

        self.assertEqual(result.findings_closed, 0)
        self.assertEqual(result.findings_new, 1)
        self.assertEqual(len(self._active()), 2)

    # -----------------------------------------------------------------------
    # 4. Incomplete or unverifiable scans have no close-old authority
    # -----------------------------------------------------------------------

    def test_sarif_failed_invocation_closes_nothing(self):
        self._seed(SARIF_ONE, scan_type="SARIF")
        result = self._reimport(SARIF_FAILED_RUN, scan_type="SARIF")

        self.assertEqual(result.status, 'incomplete')
        self.assertEqual(result.findings_closed, 0)
        self.assertEqual(len(self._active()), 1)
        self.assertIn('ran out of memory', result.diagnostics)

    def test_zap_report_without_a_site_is_incomplete(self):
        from services.parsers.zap import ZAPParser
        fv, complete, diagnostics, coverage = ZAPParser().describe_report(
            _file(b"<OWASPZAPReport></OWASPZAPReport>"), "zap.xml")
        self.assertTrue(fv)
        self.assertFalse(complete, "no <site> means nothing was scanned")

    def test_parser_that_cannot_validate_gets_no_close_authority(self):
        """The base default is 'unknown', and unknown is not permission — a
        parser added later fails closed instead of inheriting authority."""
        from services.parsers.base import BaseScanParser, ScanParseResult

        class NewParser(BaseScanParser):
            def parse(self, file_obj, filename):
                return []

        result = NewParser().parse_report(_file(b"{}"), "x.json")
        self.assertEqual(result.status, 'unknown')
        self.assertFalse(result.may_close_old)

    def test_unknown_status_report_does_not_close(self):
        from services.parsers.base import ScanParseResult
        self._seed()
        unknown = ScanParseResult(findings=[], format_valid=True, scan_complete=None,
                                  diagnostics=['cannot determine completeness'])
        with patch('services.parsers.trivy.TrivyParser.parse_report', return_value=unknown):
            result = self._reimport(TRIVY_CLEAN)

        self.assertEqual(result.status, 'unknown')
        self.assertEqual(result.findings_closed, 0)
        self.assertEqual(len(self._active()), 2)

    def test_may_close_old_requires_both_flags(self):
        from services.parsers.base import ScanParseResult
        self.assertTrue(ScanParseResult([], True, True).may_close_old)
        self.assertFalse(ScanParseResult([], True, None).may_close_old)
        self.assertFalse(ScanParseResult([], None, True).may_close_old)
        self.assertFalse(ScanParseResult([], False, True).may_close_old)

    # -----------------------------------------------------------------------
    # 5. Failures and limits
    # -----------------------------------------------------------------------

    def test_parser_exception_writes_no_findings_and_closes_nothing(self):
        self._seed()
        with patch('services.parsers.trivy.TrivyParser.parse', side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                self._reimport(TRIVY_CLEAN)
        self.db.session.rollback()
        self.assertEqual(len(self._active()), 2)

    def test_report_above_the_size_limit_is_refused_not_truncated(self):
        from services.import_service import ScanValidationError
        self._seed()
        self.app.config['SETTINGS_SERVICE'].set('SCAN_IMPORT_MAX_FINDINGS', '1')

        with self.assertRaises(ScanValidationError):
            self._reimport(TRIVY_TWO)
        self.db.session.rollback()
        self.assertEqual(len(self._active()), 2, "a refused import closes nothing")

    def test_diagnostics_are_recorded_on_the_import_row(self):
        from models.native import NativeTestImport
        self._seed()
        self._reimport(NOT_JSON)
        row = (self.db.session.query(NativeTestImport)
               .order_by(NativeTestImport.id.desc()).first())
        self.assertEqual(row.status, 'format_invalid')
        self.assertTrue(row.diagnostics)

    def test_successful_import_is_recorded_as_ok(self):
        result = self._seed()
        self.assertEqual(result.status, 'ok')
        self.assertIsNone(result.diagnostics)


    # -----------------------------------------------------------------------
    # Rework R1 — a recognisable envelope is not a completed scan
    #
    # Round 1 rejected only `{}`. Everything carrying a marker still counted as
    # proof of a clean run, so `{"Metadata": {}}` (Trivy) and `{"runs": [{}]}`
    # (SARIF) closed every open finding in the stream. Format validity and the
    # authority to close are now separate answers, and only positive evidence
    # of a reported result set grants the second.
    # -----------------------------------------------------------------------

    def test_trivy_envelope_without_results_cannot_close_old(self):
        self._seed(payload=TRIVY_TWO, scan_type="Trivy Scan")
        before = len(self._active())
        self.assertGreater(before, 0)

        self._reimport(json.dumps({"Metadata": {}}).encode(),
                       scan_type="Trivy Scan", close_old_findings=True)
        self.assertEqual(len(self._active()), before)

    def test_trivy_schema_envelope_without_results_cannot_close_old(self):
        self._seed(payload=TRIVY_TWO, scan_type="Trivy Scan")
        before = len(self._active())
        self._reimport(json.dumps({"SchemaVersion": 2, "ArtifactName": "img"}).encode(),
                       scan_type="Trivy Scan", close_old_findings=True)
        self.assertEqual(len(self._active()), before)

    def test_trivy_null_results_still_closes_old(self):
        """The legitimate clean report must keep working: Trivy writes
        "Results": null for a target it scanned and found nothing in."""
        self._seed(payload=TRIVY_TWO, scan_type="Trivy Scan", build_id='1')
        self.assertGreater(len(self._active()), 0)
        self._reimport(json.dumps({
            "SchemaVersion": 2, "ArtifactName": "img", "Results": None,
        }).encode(), scan_type="Trivy Scan", close_old_findings=True, build_id='2')
        self.assertEqual(len(self._active()), 0)

    def test_sarif_run_without_tool_is_not_a_sarif_run(self):
        self._seed(payload=SARIF_ONE, scan_type="SARIF")
        before = len(self._active())
        self.assertGreater(before, 0)
        self._reimport(json.dumps({"runs": [{}]}).encode(),
                       scan_type="SARIF", close_old_findings=True)
        self.assertEqual(len(self._active()), before)

    def test_sarif_run_omitting_results_cannot_close_old(self):
        """SARIF makes `results` optional, and its absence means "no results
        are available" — explicitly not "the tool found nothing"."""
        self._seed(payload=SARIF_ONE, scan_type="SARIF")
        before = len(self._active())
        self._reimport(json.dumps({
            "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "semgrep"}}}],
        }).encode(), scan_type="SARIF", close_old_findings=True)
        self.assertEqual(len(self._active()), before)

    def test_sarif_empty_results_array_still_closes_old(self):
        self._seed(payload=SARIF_ONE, scan_type="SARIF", build_id='1')
        self.assertGreater(len(self._active()), 0)
        self._reimport(json.dumps({
            "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "semgrep"}}, "results": []}],
        }).encode(), scan_type="SARIF", close_old_findings=True, build_id='2')
        self.assertEqual(len(self._active()), 0)

    def test_sarif_log_with_no_runs_cannot_close_old(self):
        self._seed(payload=SARIF_ONE, scan_type="SARIF")
        before = len(self._active())
        self._reimport(json.dumps({"version": "2.1.0", "runs": []}).encode(),
                       scan_type="SARIF", close_old_findings=True)
        self.assertEqual(len(self._active()), before)

    def test_failed_invocation_still_blocks_closing(self):
        """The round-1 guarantee must survive the round-2 tightening."""
        self._seed(payload=SARIF_ONE, scan_type="SARIF")
        before = len(self._active())
        self._reimport(json.dumps({
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "semgrep"}},
                "results": [],
                "invocations": [{"executionSuccessful": False}],
            }],
        }).encode(), scan_type="SARIF", close_old_findings=True)
        self.assertEqual(len(self._active()), before)

    def test_report_above_the_byte_limit_is_refused_before_parsing(self):
        """Rework note: SCAN_IMPORT_MAX_FINDINGS bounds the result of parsing,
        which is too late — the artifact is already in memory by then."""
        from services.import_service import ScanValidationError
        self._seed(payload=TRIVY_TWO, scan_type="Trivy Scan")
        before = len(self._active())

        self.app.config['SETTINGS_SERVICE'].set('SCAN_IMPORT_MAX_BYTES', '10')
        with patch('services.parsers.trivy.TrivyParser.parse_report') as never:
            with self.assertRaises(ScanValidationError) as ctx:
                self._reimport(TRIVY_TWO, scan_type="Trivy Scan", close_old_findings=True)
        never.assert_not_called()
        self.assertIn('SCAN_IMPORT_MAX_BYTES', str(ctx.exception))
        self.assertEqual(len(self._active()), before)

    def test_a_report_within_the_byte_limit_imports_normally(self):
        self.app.config['SETTINGS_SERVICE'].set('SCAN_IMPORT_MAX_BYTES', str(10 * 1024 * 1024))
        self._seed(payload=TRIVY_TWO, scan_type="Trivy Scan")
        self.assertGreater(len(self._active()), 0)


    # -----------------------------------------------------------------------
    # Tur 3 R1 — a Results entry must be a scanned target, not just an object
    # -----------------------------------------------------------------------

    def test_empty_result_object_cannot_close_old(self):
        """Tur 3 R1: `Results` present and a list was enough for complete=True,
        so `{"Results": [{}]}` closed everything — the same "marker present,
        therefore clean scan" hole one level further down."""
        self._seed(payload=TRIVY_TWO, scan_type="Trivy Scan")
        before = len(self._active())
        self.assertGreater(before, 0)

        self._reimport(json.dumps({"Results": [{}]}).encode(),
                       scan_type="Trivy Scan", close_old_findings=True)
        self.assertEqual(len(self._active()), before)

    def test_result_entry_without_a_result_array_cannot_close_old(self):
        """A named target with no result array reported nothing about itself."""
        self._seed(payload=TRIVY_TWO, scan_type="Trivy Scan")
        before = len(self._active())
        self._reimport(json.dumps({
            "SchemaVersion": 2, "ArtifactName": "img",
            "Results": [{"Target": "app", "Type": "npm"}],
        }).encode(), scan_type="Trivy Scan", close_old_findings=True)
        self.assertEqual(len(self._active()), before)

    def test_result_entry_without_a_target_cannot_close_old(self):
        self._seed(payload=TRIVY_TWO, scan_type="Trivy Scan")
        before = len(self._active())
        self._reimport(json.dumps({
            "SchemaVersion": 2, "ArtifactName": "img",
            "Results": [{"Vulnerabilities": []}],
        }).encode(), scan_type="Trivy Scan", close_old_findings=True)
        self.assertEqual(len(self._active()), before)

    def test_one_unusable_entry_among_valid_ones_blocks_closing(self):
        """Partial coverage is not coverage: a report whose targets are only
        partly described cannot say what no longer exists."""
        self._seed(payload=TRIVY_TWO, scan_type="Trivy Scan")
        before = len(self._active())
        self._reimport(json.dumps({
            "SchemaVersion": 2, "ArtifactName": "img",
            "Results": [
                {"Target": "app", "Type": "npm", "Vulnerabilities": []},
                {},
            ],
        }).encode(), scan_type="Trivy Scan", close_old_findings=True)
        self.assertEqual(len(self._active()), before)

    def test_a_real_clean_trivy_report_still_closes_old(self):
        """The shape Trivy actually writes for a scanned-and-clean target."""
        self._seed(payload=TRIVY_TWO, scan_type="Trivy Scan", build_id='1')
        self.assertGreater(len(self._active()), 0)
        self._reimport(json.dumps({
            "SchemaVersion": 2,
            "ArtifactName": "app-image:latest",
            "ArtifactType": "container_image",
            "Results": [{"Target": "app-image:latest (alpine 3.19)",
                         "Class": "os-pkgs", "Type": "alpine",
                         "Vulnerabilities": []}],
        }).encode(), scan_type="Trivy Scan", close_old_findings=True, build_id='2')
        self.assertEqual(len(self._active()), 0)

    def test_a_real_clean_trivy_report_with_packages_and_no_vulnerabilities_closes_old(self):
        """When Trivy finds 0 vulnerabilities, Go json.Marshal omits Vulnerabilities entirely,
        emitting Packages: [...] instead. Such targets must be recognized as complete and close old findings."""
        self._seed(payload=TRIVY_TWO, scan_type="Trivy Scan", build_id='1')
        self.assertGreater(len(self._active()), 0)
        self._reimport(json.dumps({
            "SchemaVersion": 2,
            "ArtifactName": "app-image:latest",
            "ArtifactType": "container_image",
            "Results": [{"Target": "app-image:latest (ubuntu 24.04)",
                         "Class": "os-pkgs", "Type": "ubuntu",
                         "Packages": [{"Name": "libssl3", "Version": "3.0.13"}]}],
        }).encode(), scan_type="Trivy Scan", close_old_findings=True, build_id='2')
        self.assertEqual(len(self._active()), 0)

    def test_an_empty_results_list_needs_the_scan_envelope(self):
        """Trivy emits SchemaVersion/ArtifactName on every real run. Without
        them an empty list proves nothing was scanned, not that nothing was
        found — with them it is the documented clean result."""
        self._seed(payload=TRIVY_TWO, scan_type="Trivy Scan", build_id='1')
        before = len(self._active())
        self._reimport(json.dumps({"Results": []}).encode(),
                       scan_type="Trivy Scan", close_old_findings=True, build_id='2')
        self.assertEqual(len(self._active()), before)

        self._reimport(json.dumps({
            "SchemaVersion": 2, "ArtifactName": "img", "ArtifactType": "container_image",
            "Results": [],
        }).encode(), scan_type="Trivy Scan", close_old_findings=True, build_id='3')
        self.assertEqual(len(self._active()), 0)


class Lifecycle05ParserValidationTestCase(unittest.TestCase):
    """describe_report() for every parser this app ships — the default is
    fail-closed, so each one has to be explicitly audited."""

    def _describe(self, parser, payload):
        return parser.describe_report(_file(payload), "report")

    def test_every_shipped_parser_implements_validation(self):
        from services.parsers.base import BaseScanParser
        from services.parsers.trivy import TrivyParser
        from services.parsers.sarif import SARIFParser
        from services.parsers.snyk import SnykParser
        from services.parsers.cyclonedx import CycloneDXParser
        from services.parsers.secrets import GitleaksParser
        from services.parsers.owasp_dep_check import DependencyCheckParser
        from services.parsers.zap import ZAPParser
        from services.parsers.fortify import FortifyParser
        from services.parsers.universal import UniversalParser

        for cls in (TrivyParser, SARIFParser, SnykParser, CycloneDXParser, GitleaksParser,
                    DependencyCheckParser, ZAPParser, FortifyParser, UniversalParser):
            self.assertIsNot(cls.describe_report, BaseScanParser.describe_report,
                             f"{cls.__name__} still inherits the fail-closed default")

    def test_gitleaks_empty_array_is_valid_but_not_authority_to_close(self):
        """Rework R1: `[]` is what a clean Gitleaks run writes — and equally
        what a truncated write or a failed job writes. The format has no
        envelope, tool name or run metadata to tell them apart, so it parses
        (new findings still import) but may not close what an earlier scan
        found."""
        from services.parsers.secrets import GitleaksParser
        fv, complete, diagnostics, _c = self._describe(GitleaksParser(), b"[]")
        self.assertTrue(fv)
        self.assertIsNone(complete)
        self.assertIn('no run metadata', ' '.join(diagnostics))

    def test_gitleaks_empty_array_is_complete_only_when_the_runner_proved_the_run_ended(self):
        """GITLEAKS-CLEAN-01: the one thing that tells a clean `[]` from a cut-off one is the runner's exit code 0, which
        only the manual scan callback declares (`scan_meta.scanner_ran_to_end`). Not declared, or declared false, the
        array stays unknown; a decode that replaced bytes is never complete, proof or not."""
        from services.parsers import scan_meta
        from services.parsers.secrets import GitleaksParser
        with scan_meta.scanner_ran_to_end(True):
            fv, complete, diagnostics, coverage = self._describe(GitleaksParser(), b"[]")
        self.assertTrue(fv)
        self.assertTrue(complete)
        self.assertEqual(coverage, {'secrets': 0})
        self.assertNotIn('no run metadata', ' '.join(diagnostics))
        with scan_meta.scanner_ran_to_end(False):
            _fv, complete, diagnostics, _c = self._describe(GitleaksParser(), b"[]")
        self.assertIsNone(complete)
        self.assertIn('no run metadata', ' '.join(diagnostics))
        # the declaration ends with its block: a later bare `[]` is unknown again
        _fv, complete, _d, _c = self._describe(GitleaksParser(), b"[]")
        self.assertIsNone(complete)
        # a report that is not Gitleaks' is refused whatever was declared
        with scan_meta.scanner_ran_to_end(True):
            fv, _complete, _d, _c = self._describe(GitleaksParser(), b"{}")
        self.assertFalse(fv)

    def test_gitleaks_with_findings_is_a_complete_scan(self):
        from services.parsers.secrets import GitleaksParser
        payload = json.dumps([{"RuleID": "aws-key", "File": "a.py", "Secret": "x"}]).encode()
        fv, complete, _d, _c = self._describe(GitleaksParser(), payload)
        self.assertTrue(fv)
        self.assertTrue(complete)

    def test_gitleaks_rejects_an_object(self):
        from services.parsers.secrets import GitleaksParser
        fv, _c, _d, _cov = self._describe(GitleaksParser(), b"{}")
        self.assertFalse(fv)

    def test_snyk_clean_project_is_valid(self):
        from services.parsers.snyk import SnykParser
        payload = json.dumps({"ok": True, "projectName": "app", "vulnerabilities": []}).encode()
        fv, complete, _d, _c = self._describe(SnykParser(), payload)
        self.assertTrue(fv)
        self.assertTrue(complete)

    def test_snyk_rejects_empty_object(self):
        from services.parsers.snyk import SnykParser
        fv, _c, _d, _cov = self._describe(SnykParser(), b"{}")
        self.assertFalse(fv)

    def test_sbom_without_vulnerabilities_cannot_close_findings(self):
        """Rework R1: producing an SBOM proves the build was walked. It proves
        nothing about whether anything was scanned for vulnerabilities, so a
        components-only BOM is a valid document with no closing authority."""
        from services.parsers.cyclonedx import CycloneDXParser
        payload = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5",
                              "components": []}).encode()
        fv, complete, diagnostics, _c = self._describe(CycloneDXParser(), payload)
        self.assertTrue(fv)
        self.assertIsNone(complete)
        self.assertIn('SBOM is not evidence', ' '.join(diagnostics))

    def test_cyclonedx_with_a_vulnerabilities_array_is_a_complete_scan(self):
        from services.parsers.cyclonedx import CycloneDXParser
        payload = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5",
                              "components": [], "vulnerabilities": []}).encode()
        fv, complete, _d, _c = self._describe(CycloneDXParser(), payload)
        self.assertTrue(fv)
        self.assertTrue(complete, "an explicitly empty vulnerabilities array IS a clean result")

    def test_cyclonedx_rejects_empty_object(self):
        from services.parsers.cyclonedx import CycloneDXParser
        fv, _c, _d, _cov = self._describe(CycloneDXParser(), b"{}")
        self.assertFalse(fv)

    def test_dependency_check_json_and_xml_are_recognised(self):
        """Rework R1: Dependency-Check writes one entry per file it examined, so
        zero entries means it examined nothing — a scan with no coverage, not a
        project with no vulnerabilities."""
        from services.parsers.owasp_dep_check import DependencyCheckParser
        p = DependencyCheckParser()

        fv, complete, _d, _c = self._describe(p, json.dumps({"dependencies": []}).encode())
        self.assertTrue(fv)
        self.assertIsNone(complete)

        analysed = json.dumps({"dependencies": [
            {"fileName": "left-pad-1.0.0.tgz", "vulnerabilities": []}]}).encode()
        fv2, complete2, _d2, _c2 = self._describe(p, analysed)
        self.assertTrue(fv2)
        self.assertTrue(complete2)

        fv3, complete3, _d3, _c3 = self._describe(p, b"<analysis></analysis>")
        self.assertTrue(fv3)
        self.assertIsNone(complete3)

        fv4, complete4, _d4, _c4 = self._describe(
            p, b"<analysis><dependencies><dependency><fileName>a.jar</fileName>"
               b"</dependency></dependencies></analysis>")
        self.assertTrue(fv4)
        self.assertTrue(complete4)

        fv5, _c5, _d5, _cov5 = self._describe(p, b"{}")
        self.assertFalse(fv5, "an object with no dependencies key is not a DC report")

    def test_fortify_zip_without_fvdl_is_rejected(self):
        import zipfile
        from services.parsers.fortify import FortifyParser
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w') as zf:
            zf.writestr('readme.txt', 'nothing here')
        fv, _c, diagnostics, _cov = self._describe(FortifyParser(), buf.getvalue())
        self.assertFalse(fv)
        self.assertIn('.fvdl', diagnostics[0])

    def test_universal_parser_never_claims_completeness(self):
        from services.parsers.universal import UniversalParser
        from models import NativeParserDefinition
        parser_def = NativeParserDefinition(name="custom", file_format="json",
                                            findings_path="$", field_mappings={})
        fv, complete, _d, _c = self._describe(UniversalParser(parser_def), b'{"a": 1}')
        self.assertTrue(fv)
        self.assertIsNone(complete, "a custom definition cannot vouch for a finished scan")


if __name__ == '__main__':
    unittest.main()
