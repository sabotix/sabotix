"""
FDI-08: Trivy licence findings, and class-scoped import completeness.

Why this file starts with the class tests: before it, a `trivy --scanners
license` report was a *complete, authoritative* Trivy report that mentioned no
vulnerabilities, so importing it into the same stream mitigated every open
vulnerability the stream had. The licence changes are the visible feature; that
is the bug.

Part A is pure — parser and class arithmetic, no database.
Part B imports real reports and checks what actually happened to stored rows.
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

from services.parsers.base import (  # noqa: E402
    CLASS_LICENSE,
    CLASS_SECRET,
    CLASS_VULNERABILITY,
    scan_class_from_tags,
)
from services.parsers.trivy import TrivyParser  # noqa: E402

from tests import pg_support  # noqa: E402


def _file(content) -> io.BytesIO:
    if isinstance(content, str):
        content = content.encode()
    return io.BytesIO(content)


#: A licence scan (`trivy fs --scanners license`), written with
#: `--list-all-pkgs` so the package enumeration is present too. That combination
#: is deliberate: it is the case that made "Packages means the vulnerability
#: scanner ran" an unsafe assumption.
LICENSE_ONLY_REPORT = json.dumps({
    "SchemaVersion": 2,
    "ArtifactName": "requirements.txt",
    "ArtifactType": "filesystem",
    "Results": [{
        "Target": "requirements.txt",
        "Class": "lang-pkgs",
        "Type": "pip",
        "Licenses": [
            {"Name": "GPL-3.0", "Confidence": 0.9, "Severity": "HIGH",
             "Category": "restricted", "PkgName": "copyleft-lib",
             "PkgID": "copyleft-lib@1.2.3", "FilePath": "requirements.txt",
             "Link": "https://www.gnu.org/licenses/gpl-3.0.html"},
            {"Name": "MIT", "Confidence": 1.0, "Severity": "LOW",
             "Category": "notice", "PkgName": "permissive-lib",
             "PkgID": "permissive-lib@2.0.0", "FilePath": "requirements.txt"},
        ],
        "Packages": [
            {"ID": "copyleft-lib@1.2.3", "Name": "copyleft-lib", "Version": "1.2.3"},
            {"ID": "permissive-lib@2.0.0", "Name": "permissive-lib", "Version": "2.0.0"},
        ],
    }],
}).encode()

#: A vulnerability scan: the same stream identity, one open vulnerability.
VULN_REPORT = json.dumps({
    "SchemaVersion": 2,
    "ArtifactName": "app:v1",
    "Results": [{
        "Target": "requirements.txt",
        "Class": "lang-pkgs",
        "Type": "pip",
        "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2021-0001", "PkgName": "copyleft-lib",
             "InstalledVersion": "1.0.0", "Severity": "HIGH",
             "Description": "vuln 1"},
        ],
    }],
}).encode()


class TrivyLicenseParserTestCase(unittest.TestCase):
    """Part A — parsing and class arithmetic, no database."""

    def setUp(self):
        self.parser = TrivyParser()

    def _describe(self, payload):
        return self.parser.parse_report(_file(payload), 'trivy.json')

    # -- Class scoping: the regression condition ---------------------------

    def test_a_license_only_report_declares_only_the_license_class(self):
        """Even carrying `Packages`, it is a licence report and nothing else."""
        result = self._describe(LICENSE_ONLY_REPORT)
        self.assertTrue(result.may_close_old)
        self.assertEqual(result.scanned_classes, frozenset({CLASS_LICENSE}))

    def test_a_vulnerability_report_is_read_as_a_default_run(self):
        """No licence evidence: Trivy's default scanners, vulnerability + secret (FDI-R6, 2026-09-27)."""
        result = self._describe(VULN_REPORT)
        self.assertEqual(result.scanned_classes, frozenset({CLASS_VULNERABILITY, CLASS_SECRET}))

    def test_a_secret_only_report_still_vouches_for_vulnerabilities(self):
        """A default run that found secrets and no vulnerabilities: fixed vulnerabilities must close."""
        secrets = json.dumps({
            "SchemaVersion": 2, "ArtifactName": "app:v1",
            "Results": [{"Target": "config.env", "Class": "secret",
                         "Secrets": [{"RuleID": "aws-access-key-id", "Title": "AWS Access Key ID",
                                      "Severity": "CRITICAL", "StartLine": 3}]}],
        }).encode()
        self.assertEqual(self._describe(secrets).scanned_classes,
                         frozenset({CLASS_VULNERABILITY, CLASS_SECRET}))

    def test_a_license_full_file_result_is_licence_evidence(self):
        """`--license-full` writes `Class: license-file`, possibly with no `Licenses` array."""
        report = json.dumps({
            "SchemaVersion": 2, "ArtifactName": ".",
            "Results": [{"Target": "poetry.lock", "Class": "lang-pkgs", "Type": "poetry",
                         "Packages": [{"ID": "flask@3.0.0", "Name": "flask", "Version": "3.0.0"}]},
                        {"Target": "Loose File License(s)", "Class": "license-file"}],
        }).encode()
        self.assertEqual(self._describe(report).scanned_classes, frozenset({CLASS_LICENSE}))

    def test_a_report_carrying_both_arrays_declares_both_classes(self):
        both = json.dumps({
            "SchemaVersion": 2, "ArtifactName": "app:v1",
            "Results": [{
                "Target": "requirements.txt", "Class": "lang-pkgs", "Type": "pip",
                "Vulnerabilities": [{"VulnerabilityID": "CVE-2021-0001",
                                     "PkgName": "lodash", "Severity": "HIGH"}],
                "Licenses": [{"Name": "MIT", "PkgName": "lodash",
                              "Category": "notice", "Severity": "LOW"}],
            }],
        }).encode()
        result = self._describe(both)
        self.assertEqual(result.scanned_classes,
                         frozenset({CLASS_VULNERABILITY, CLASS_LICENSE}))

    def test_a_null_results_report_is_a_clean_default_run(self):
        """`"Results": null` is a genuine clean scan: it vouches for the default
        scanners' classes, never for licences."""
        result = self._describe(
            b'{"SchemaVersion":2,"ArtifactName":"app:latest","Results":null}')
        self.assertTrue(result.may_close_old)
        self.assertEqual(result.scanned_classes, frozenset({CLASS_VULNERABILITY, CLASS_SECRET}))

    def test_a_clean_scan_that_only_enumerated_packages_is_a_default_run(self):
        """`Packages` alone is how a clean default run looks (Trivy 0.68); it is
        not licence evidence, so licences are never in its scope."""
        clean = json.dumps({
            "SchemaVersion": 2, "ArtifactName": "app:v1",
            "Results": [{
                "Target": "requirements.txt", "Class": "lang-pkgs", "Type": "pip",
                "Packages": [{"ID": "lodash@4.17.21", "Name": "lodash",
                              "Version": "4.17.21"}],
            }],
        }).encode()
        result = self._describe(clean)
        self.assertTrue(result.may_close_old)
        self.assertEqual(result.scanned_classes, frozenset({CLASS_VULNERABILITY, CLASS_SECRET}))

    def test_parsers_that_do_not_declare_classes_stay_unscoped(self):
        """Any parser other than Trivy makes no claim, so nothing narrows."""
        from services.parsers.snyk import SnykParser
        self.assertIsNone(
            SnykParser().parse_report(_file(b'{}'), 'x.json').scanned_classes)

    # -- Licence findings --------------------------------------------------

    def test_license_findings_carry_their_fields(self):
        findings = self._describe(LICENSE_ONLY_REPORT).findings
        gpl = next(f for f in findings if f.license_category == 'restricted')

        self.assertEqual(gpl.title, 'GPL-3.0 license in copyleft-lib')
        self.assertEqual(gpl.component_name, 'copyleft-lib')
        # The version comes from the same target's package enumeration: Trivy's
        # licence entry names the package but not its version.
        self.assertEqual(gpl.component_version, '1.2.3')
        self.assertEqual(gpl.file_path, 'requirements.txt')
        self.assertEqual(gpl.severity, 'High')
        self.assertAlmostEqual(gpl.license_confidence, 0.9)
        self.assertIn('license', gpl.tags)
        # LIC-01: the licence's own name, for the organisation's licence policy.
        self.assertEqual(gpl.license_name, 'GPL-3.0')
        # A licence is not a vulnerability (FDI-00 Decision 7).
        self.assertEqual(gpl.cve, '')
        self.assertEqual(scan_class_from_tags(gpl.tags), CLASS_LICENSE)

    def test_license_identity_ignores_the_version_but_tracks_the_licence(self):
        base = next(f for f in self._describe(LICENSE_ONLY_REPORT).findings
                    if f.component_name == 'copyleft-lib')

        bumped = json.loads(LICENSE_ONLY_REPORT)
        bumped['Results'][0]['Licenses'][0]['PkgID'] = 'copyleft-lib@9.9.9'
        bumped['Results'][0]['Packages'][0]['Version'] = '9.9.9'
        version_bumped = next(
            f for f in self._describe(json.dumps(bumped).encode()).findings
            if f.component_name == 'copyleft-lib')
        self.assertEqual(version_bumped.unique_id_from_tool,
                         base.unique_id_from_tool)
        # LIC-01: the new field is not identity; the uid and hash inputs are what they were.
        self.assertEqual(base.unique_id_from_tool, 'license|requirements.txt|copyleft-lib|GPL-3.0')
        self.assertEqual(base.license_name, 'GPL-3.0')
        self.assertEqual(version_bumped.license_name, base.license_name)

        relicensed = json.loads(LICENSE_ONLY_REPORT)
        relicensed['Results'][0]['Licenses'][0]['Name'] = 'AGPL-3.0'
        relicensed['Results'][0]['Licenses'][0]['Category'] = 'forbidden'
        relicensed_finding = next(
            f for f in self._describe(json.dumps(relicensed).encode()).findings
            if f.component_name == 'copyleft-lib')
        self.assertNotEqual(relicensed_finding.unique_id_from_tool,
                            base.unique_id_from_tool)

    def test_a_vulnerability_report_still_parses_as_before(self):
        findings = self._describe(VULN_REPORT).findings
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].cve, 'CVE-2021-0001')
        self.assertEqual(scan_class_from_tags(findings[0].tags),
                         CLASS_VULNERABILITY)


class TrivyLicenseImportTestCase(unittest.TestCase):
    """Part B — what an import actually does to stored rows."""

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)

    def tearDown(self):
        from models import db
        db.session.remove()
        self.ctx.pop()

    def _import(self, payload, **kw):
        from models import db
        from services.import_service import ImportService
        svc = ImportService(db.session)
        kw.setdefault('product_name', 'SecApp')
        kw.setdefault('project_name', 'backend')
        kw.setdefault('environment_name', 'main')
        kw.setdefault('scan_type', 'Trivy Scan')
        kw.setdefault('branch_tag', 'main')
        reimport = kw.pop('reimport', False)
        call = svc.reimport_scan if reimport else svc.import_scan
        return call(file_obj=_file(payload), filename='trivy.json', **kw)

    def _active_of_class(self, class_name):
        from models import db, NativeFinding
        return [f for f in db.session.query(NativeFinding).filter_by(active=True).all()
                if scan_class_from_tags(f.tags) == class_name]

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_a_license_only_report_does_not_close_open_vulnerabilities(self, _ai, _n):
        """THE regression: a `--scanners license` report must never read as
        "this stream has no vulnerabilities any more"."""
        self._import(VULN_REPORT, commit_hash='a' * 40, build_id='100',
                     scan_date=date.today())
        vulns = self._active_of_class(CLASS_VULNERABILITY)
        self.assertEqual(len(vulns), 1)
        vuln_id = vulns[0].id

        self._import(LICENSE_ONLY_REPORT, commit_hash='b' * 40, build_id='200',
                     scan_date=date.today(), reimport=True, close_old_findings=True)

        from models import db, NativeFinding
        vuln = db.session.get(NativeFinding, vuln_id)
        self.assertTrue(vuln.active, 'a licence report closed a vulnerability')
        self.assertIsNone(vuln.mitigated)
        # ...while the licences that report does describe were created.
        self.assertEqual(len(self._active_of_class(CLASS_LICENSE)), 2)

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_a_vulnerability_report_does_not_close_license_findings(self, _ai, _n):
        """The other direction: a vulnerability report has no say over licences."""
        self._import(LICENSE_ONLY_REPORT, commit_hash='a' * 40, build_id='100',
                     scan_date=date.today())
        license_ids = {f.id for f in self._active_of_class(CLASS_LICENSE)}
        self.assertEqual(len(license_ids), 2)

        self._import(VULN_REPORT, commit_hash='b' * 40, build_id='200',
                     scan_date=date.today(), reimport=True, close_old_findings=True)

        from models import db, NativeFinding
        for finding_id in license_ids:
            self.assertTrue(db.session.get(NativeFinding, finding_id).active,
                            'a vulnerability report closed a licence finding')

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_a_clean_default_report_closes_vulnerabilities_but_not_licences(self, _ai, _n):
        """FDI-R6 decision: a clean CI scan (Packages only, no scope declared)
        closes the fixed vulnerability; the licences stay open."""
        self._import(VULN_REPORT, commit_hash='a' * 40, build_id='100', scan_date=date.today())
        self._import(LICENSE_ONLY_REPORT, commit_hash='b' * 40, build_id='200', scan_date=date.today(),
                     reimport=True, close_old_findings=True)
        vuln_id = self._active_of_class(CLASS_VULNERABILITY)[0].id
        license_ids = {f.id for f in self._active_of_class(CLASS_LICENSE)}

        clean = json.dumps({
            "SchemaVersion": 2, "ArtifactName": "app:v1", "ArtifactType": "filesystem",
            "Results": [{"Target": "requirements.txt", "Class": "lang-pkgs", "Type": "pip",
                         "Packages": [{"ID": "lodash@4.17.21", "Name": "lodash", "Version": "4.17.21"}]}],
        }).encode()
        self._import(clean, commit_hash='c' * 40, build_id='300', scan_date=date.today(),
                     reimport=True, close_old_findings=True)

        from models import db, NativeFinding
        db.session.expire_all()
        self.assertFalse(db.session.get(NativeFinding, vuln_id).active, 'a clean scan left the fixed vulnerability open')
        for finding_id in license_ids:
            self.assertTrue(db.session.get(NativeFinding, finding_id).active, 'a clean scan closed a licence')

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_reimporting_the_license_report_does_not_duplicate_findings(self, _ai, _n):
        self._import(LICENSE_ONLY_REPORT, commit_hash='a' * 40, build_id='100',
                     scan_date=date.today())
        before = {f.id for f in self._active_of_class(CLASS_LICENSE)}

        self._import(LICENSE_ONLY_REPORT, commit_hash='b' * 40, build_id='200',
                     scan_date=date.today(), reimport=True)

        after = {f.id for f in self._active_of_class(CLASS_LICENSE)}
        self.assertEqual(after, before)
        self.assertEqual(len(after), 2)

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_license_findings_get_no_sla_and_no_ai_review(self, mock_ai, _n):
        """FDI-00 Decision 7: no remediation deadline, no AI assessment."""
        self._import(LICENSE_ONLY_REPORT, commit_hash='a' * 40, build_id='100',
                     scan_date=date.today())
        license_findings = self._active_of_class(CLASS_LICENSE)
        self.assertEqual(len(license_findings), 2)
        for finding in license_findings:
            self.assertIsNone(finding.sla_expiration_date,
                              'a licence is not a vulnerability with a deadline')

        reviewed_ids = set()
        for call in mock_ai.call_args_list:
            for entry in (call.args[1] if len(call.args) > 1 else []):
                reviewed_ids.add(entry['id'])
        self.assertFalse(reviewed_ids & {f.id for f in license_findings},
                         'licence findings must not enter AI review')

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_stored_license_metadata_round_trips(self, _ai, _n):
        self._import(LICENSE_ONLY_REPORT, commit_hash='a' * 40, build_id='100',
                     scan_date=date.today())
        gpl = next(f for f in self._active_of_class(CLASS_LICENSE)
                   if f.component_name == 'copyleft-lib')
        self.assertEqual(gpl.license_category, 'restricted')
        self.assertAlmostEqual(gpl.license_confidence, 0.9)
        self.assertEqual(gpl.component_version, '1.2.3')
        self.assertEqual(gpl.license_name, 'GPL-3.0')

    @patch("services.notification_service.NotificationService.schedule_scan_notification")
    @patch("services.ai_review_service.trigger_batch_ai_review")
    def test_a_reimport_fills_the_name_in_on_a_row_stored_without_it(self, _ai, _n):
        # LIC-01 K3: a row imported before migration 249 has no name; its title still gives it, and a reimport fills it.
        from models import db, NativeFinding
        from services.oss_licence_policy_service import licence_name_of
        self._import(LICENSE_ONLY_REPORT, commit_hash='a' * 40, build_id='100', scan_date=date.today())
        for finding in self._active_of_class(CLASS_LICENSE):
            finding.license_name = None
        db.session.commit()
        old = db.session.query(NativeFinding).filter_by(component_name='copyleft-lib').one()
        self.assertEqual(licence_name_of(old), 'GPL-3.0')
        uid = old.unique_id_from_tool
        self._import(LICENSE_ONLY_REPORT, reimport=True, commit_hash='b' * 40, build_id='101',
                     scan_date=date.today())
        db.session.expire_all()
        again = db.session.query(NativeFinding).filter_by(component_name='copyleft-lib').one()
        self.assertEqual((again.license_name, again.unique_id_from_tool), ('GPL-3.0', uid))


if __name__ == '__main__':
    unittest.main()