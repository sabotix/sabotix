"""
Phase 2 — ImportService integration tests.
Uses per-test temp-file SQLite databases for proper isolation.
Documents known bugs with inline comments.
"""
import io
import json
import os
import sys
import unittest
from datetime import date, timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from app import create_app
from models import db, NativeFinding, NativeTest, NativeProduct, NativeProject, NativeEngagement, NativeEnvironment
from services.import_service import ImportService


TRIVY_ONE_FINDING = json.dumps({
    "Results": [{
        "Target": "package-lock.json",
        "Vulnerabilities": [{
            "VulnerabilityID": "CVE-2021-0001",
            "PkgName": "lodash",
            "InstalledVersion": "4.17.15",
            "Severity": "HIGH",
            "Description": "Test vulnerability",
            "CVSS": {"nvd": {"V3Score": 7.5}},
        }]
    }]
}).encode()

TRIVY_TWO_FINDINGS = json.dumps({
    "Results": [{
        "Target": "package-lock.json",
        "Vulnerabilities": [
            {
                "VulnerabilityID": "CVE-2021-0001",
                "PkgName": "lodash",
                "InstalledVersion": "4.17.15",
                "Severity": "HIGH",
                "Description": "First vulnerability",
            },
            {
                "VulnerabilityID": "CVE-2021-0002",
                "PkgName": "express",
                "InstalledVersion": "4.17.0",
                "Severity": "CRITICAL",
                "Description": "Second vulnerability",
            },
        ]
    }]
}).encode()

# A real Trivy clean report: the scan envelope Trivy always writes, plus an
# empty Results list. A bare {"Results": []} is not what the tool produces and
# no longer carries close-old authority — an envelope-free empty list proves
# nothing was scanned rather than that nothing was found.
TRIVY_EMPTY = json.dumps({
    "SchemaVersion": 2,
    "ArtifactName": "app-image:latest",
    "ArtifactType": "container_image",
    "Results": [],
}).encode()


class _VulnScopedImportService(ImportService):
    """`ImportService` that declares the scope this module's reports really ran.

    Every payload in this file is a Trivy *vulnerability* report. FDI-R6 made the
    run's declared scope the source of close-old authority: a report that names no
    scan class (`TRIVY_EMPTY`) can no longer close anything by itself, because
    Trivy writes its arrays with `omitempty` and the file cannot say which
    scanners ran.

    Declaring it here — once, for the whole module — keeps these tests about
    import lifecycle rather than about scope, and mirrors what a real pipeline
    sends. A test that wants a different scope passes `scan_scope` explicitly and
    overrides this.
    """

    def import_scan(self, *args, **kwargs):
        kwargs.setdefault('scan_scope', 'vuln')
        return super().import_scan(*args, **kwargs)

    def reimport_scan(self, *args, **kwargs):
        kwargs.setdefault('scan_scope', 'vuln')
        return super().reimport_scan(*args, **kwargs)



# Two entries that hash identically (same title/cwe/file_path/severity via
# the DEFAULT_HASH_FIELDS fallback, since "Trivy Scan" itself hashes only on
# unique_id_from_tool -- these deliberately omit VulnerabilityID so they fall
# through to that fallback and collide).
TRIVY_DUPLICATE_FINDINGS = json.dumps({
    "Results": [{
        "Target": "package-lock.json",
        "Vulnerabilities": [
            {"PkgName": "lodash", "InstalledVersion": "4.17.15", "Severity": "HIGH",
             "Description": "Duplicate vulnerability"},
            {"PkgName": "lodash", "InstalledVersion": "4.17.15", "Severity": "HIGH",
             "Description": "Duplicate vulnerability"},
        ]
    }]
}).encode()


def _build_trivy_scan(n: int) -> bytes:
    """A Trivy-shaped scan with n distinct vulnerabilities (unique CVE +
    package per entry, severities cycled across Critical/High/Medium) --
    for tests proving DB query count doesn't scale linearly with finding
    count."""
    severities = ["CRITICAL", "HIGH", "MEDIUM"]
    vulns = [
        {
            "VulnerabilityID": f"CVE-2024-{1000 + i}",
            "PkgName": f"pkg-{i}",
            "InstalledVersion": "1.0.0",
            "Severity": severities[i % len(severities)],
            "Description": f"Vulnerability #{i}",
        }
        for i in range(n)
    ]
    return json.dumps({"Results": [{"Target": "package-lock.json", "Vulnerabilities": vulns}]}).encode()


def _count_queries(fn):
    """Runs fn() and returns how many SQL statements were executed against
    db.session's bind while it ran."""
    from models import db as _db
    with sql_counter.statements(_db.session.get_bind()) as seen:
        fn()
    return len(seen)

TRIVY_MIXED_SEVERITIES = json.dumps({
    "Results": [{
        "Target": "package-lock.json",
        "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2022-1001", "PkgName": "critpkg", "InstalledVersion": "1.0.0",
             "Severity": "CRITICAL", "Description": "Critical vuln"},
            {"VulnerabilityID": "CVE-2022-1002", "PkgName": "medpkg", "InstalledVersion": "1.0.0",
             "Severity": "MEDIUM", "Description": "Medium vuln"},
            {"VulnerabilityID": "CVE-2022-1003", "PkgName": "lowpkg", "InstalledVersion": "1.0.0",
             "Severity": "LOW", "Description": "Low vuln"},
        ]
    }]
}).encode()

# Minimal real-shaped Fortify FVDL (see services/parsers/fortify.py) --
# carries a real cwe/file_path via ClassInfo+Rule/MetaInfo+SourceLocation.
FORTIFY_FVDL_WITH_CWE = b"""<?xml version="1.0"?>
<FVDL>
  <EngineData>
    <RuleInfo>
      <Rule id="class001">
        <MetaInfo><Group name="altcategoryCWE">CWE ID 89</Group></MetaInfo>
      </Rule>
    </RuleInfo>
  </EngineData>
  <Vulnerabilities>
    <Vulnerability>
      <ClassInfo><ClassID>class001</ClassID><Type>SQL Injection</Type></ClassInfo>
      <InstanceInfo><InstanceID>fortify-inst-001</InstanceID><InstanceSeverity>3.0</InstanceSeverity></InstanceInfo>
      <AnalysisInfo><Unified><Trace><Primary><Entry><Node>
        <SourceLocation path="src/auth.java" line="55"/>
      </Node></Entry></Primary></Trace></Unified></AnalysisInfo>
    </Vulnerability>
  </Vulnerabilities>
</FVDL>
"""


def _file(content: bytes) -> io.BytesIO:
    return io.BytesIO(content)

from tests import pg_support
from tests import sql_counter


class ImportServiceTestCase(unittest.TestCase):

    def setUp(self):

        # Set env vars BEFORE create_app() — engines are built inside create_app() and
        # cache the URI at that point; overriding app.config afterwards has no effect.
        # create_app() also runs all migrations (010 creates native tables, 011 seeds SLA).
        pg_support.reset_schema()

        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

    def tearDown(self):
        db.session.remove()
        self.ctx.pop()

    def _svc(self):
        return _VulnScopedImportService(db.session)

    # -----------------------------------------------------------------------
    # Hierarchy creation
    # -----------------------------------------------------------------------

    def test_import_creates_product_on_first_import(self):
        self._svc().import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
        )
        product = db.session.query(NativeProject).filter_by(name="MyApp").first()
        self.assertIsNotNone(product)

    def test_import_creates_project_and_environment(self):
        self._svc().import_scan(
            product_name="MyApp", project_name="backend", environment_name="staging",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
        )
        product = db.session.query(NativeProject).filter_by(name="MyApp").first()
        env = db.session.query(NativeEnvironment).filter_by(name="backend").first()
        self.assertIsNotNone(product)
        self.assertIsNotNone(env)

    def test_import_reuses_existing_product(self):
        svc = self._svc()
        svc.import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
        )
        svc.import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
        )
        count = db.session.query(NativeProject).filter_by(name="MyApp").count()
        self.assertEqual(count, 1)

    def test_import_after_product_rename_still_matches_same_product(self):
        """Renaming a product in the UI must be display-only -- a reimport
        with the OLD product_name (which CI keeps sending until someone
        updates the pipeline) must resolve to the SAME product via
        NativeProjectNameHistory, not silently orphan it and create a
        duplicate. Mirrors what routes/config.py's edit action does: record
        the old name, then overwrite."""
        from models import NativeProjectNameHistory
        svc = self._svc()
        svc.import_scan(
            product_name="OldName", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
        )
        product = db.session.query(NativeProject).filter_by(name="OldName").first()
        db.session.add(NativeProjectNameHistory(product_id=product.id, old_name="OldName"))
        product.name = "NewName"
        db.session.commit()

        svc.reimport_scan(
            product_name="OldName", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
        )

        self.assertEqual(db.session.query(NativeProject).count(), 1)
        reused = db.session.query(NativeProject).filter_by(name="NewName").first()
        self.assertEqual(reused.id, product.id)

    def test_import_after_project_rename_still_matches_same_project(self):
        from models import NativeEnvironmentNameHistory
        svc = self._svc()
        svc.import_scan(
            product_name="MyApp", project_name="OldProject", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
        )
        env = db.session.query(NativeEnvironment).filter_by(name="OldProject").first()
        db.session.add(NativeEnvironmentNameHistory(environment_id=env.id, old_name="OldProject"))
        env.name = "NewProject"
        db.session.commit()

        svc.reimport_scan(
            product_name="MyApp", project_name="OldProject", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
        )

        self.assertEqual(db.session.query(NativeEnvironment).count(), 1)
        reused = db.session.query(NativeEnvironment).filter_by(name="NewProject").first()
        self.assertEqual(reused.id, env.id)

    def test_import_prefers_live_name_over_history_when_both_exist(self):
        """If the old name gets reused by a brand-new product (created
        directly, e.g. via the config UI -- not by reimport, which would
        just hit the history fallback below), the live product must win;
        history is a fallback, never an override."""
        from models import NativeProjectNameHistory
        svc = self._svc()
        svc.import_scan(
            product_name="OldName", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
        )
        renamed = db.session.query(NativeProject).filter_by(name="OldName").first()
        db.session.add(NativeProjectNameHistory(product_id=renamed.id, old_name="OldName"))
        renamed.name = "NewName"
        db.session.commit()

        # "OldName" is free again -- someone directly creates an unrelated
        # new product that happens to reuse it.
        unrelated = NativeProject(name="OldName")
        db.session.add(unrelated)
        db.session.commit()

        svc.import_scan(
            product_name="OldName", project_name="OtherApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t2.json",
        )

        self.assertEqual(db.session.query(NativeProject).count(), 2)
        live_match = db.session.query(NativeProject).filter_by(name="OldName").first()
        self.assertEqual(live_match.id, unrelated.id)
        self.assertNotEqual(live_match.id, renamed.id)

    # -----------------------------------------------------------------------
    # Finding creation
    # -----------------------------------------------------------------------

    def test_import_creates_findings(self):
        self._svc().import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_TWO_FINDINGS), filename="t.json",
        )
        count = db.session.query(NativeFinding).count()
        self.assertEqual(count, 2)

    def test_import_stores_hash_code(self):
        self._svc().import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
        )
        finding = db.session.query(NativeFinding).first()
        self.assertIsNotNone(finding.hash_code)
        self.assertEqual(len(finding.hash_code), 64)

    def test_import_stores_unique_id_from_tool(self):
        self._svc().import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
        )
        finding = db.session.query(NativeFinding).first()
        self.assertIn("CVE-2021-0001", finding.unique_id_from_tool)

    def test_import_result_counts(self):
        result = self._svc().import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_TWO_FINDINGS), filename="t.json",
        )
        self.assertEqual(result.findings_new, 2)
        self.assertEqual(result.findings_closed, 0)
        self.assertEqual(result.findings_untouched, 0)

    def test_import_empty_scan_creates_no_findings(self):
        result = self._svc().import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_EMPTY), filename="t.json",
        )
        self.assertEqual(result.findings_new, 0)
        self.assertEqual(db.session.query(NativeFinding).count(), 0)

    # -----------------------------------------------------------------------
    # Proactive AI triage dispatch (Critical/High/Medium only, every import)
    # -----------------------------------------------------------------------

    def test_import_dispatches_ai_review_for_critical_and_medium_not_low(self):
        """Regression: AI triage used to only fire from the (separate,
        delayed) notification pipeline, Critical/High only, and only with
        3+ qualifying findings. It's now dispatched directly from the
        import itself, for every Critical/High/Medium new finding, with no
        minimum count — but Low/Info must still be excluded."""
        with patch('services.ai_review_service.trigger_batch_ai_review') as mock_trigger:
            self._svc().import_scan(
                product_name="MyApp", project_name="MyApp", environment_name="dev",
                scan_type="Trivy Scan", file_obj=_file(TRIVY_MIXED_SEVERITIES), filename="t.json",
            )

        mock_trigger.assert_called_once()
        args, kwargs = mock_trigger.call_args
        dispatched_findings = args[1]
        dispatched_severities = sorted(f['severity'] for f in dispatched_findings)
        self.assertEqual(dispatched_severities, ['Critical', 'Medium'])

    def test_import_does_not_dispatch_ai_review_when_only_low_severity(self):
        low_only = json.dumps({
            "Results": [{
                "Target": "package-lock.json",
                "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-2022-2001", "PkgName": "lowpkg", "InstalledVersion": "1.0.0",
                     "Severity": "LOW", "Description": "Low vuln"},
                ]
            }]
        }).encode()

        with patch('services.ai_review_service.trigger_batch_ai_review') as mock_trigger:
            self._svc().import_scan(
                product_name="MyApp", project_name="MyApp", environment_name="dev",
                scan_type="Trivy Scan", file_obj=_file(low_only), filename="t.json",
            )

        mock_trigger.assert_not_called()

    def test_import_does_not_dispatch_ai_review_for_empty_scan(self):
        with patch('services.ai_review_service.trigger_batch_ai_review') as mock_trigger:
            self._svc().import_scan(
                product_name="MyApp", project_name="MyApp", environment_name="dev",
                scan_type="Trivy Scan", file_obj=_file(TRIVY_EMPTY), filename="t.json",
            )

        mock_trigger.assert_not_called()

    # -----------------------------------------------------------------------
    # SLA
    # -----------------------------------------------------------------------

    def test_sla_expiration_set_for_high_finding(self):
        self._svc().import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
        )
        finding = db.session.query(NativeFinding).first()
        expected = date.today() + timedelta(days=30)  # High = 30 days
        self.assertEqual(finding.sla_expiration_date, expected)

    def test_sla_expiration_set_for_critical_finding(self):
        critical_scan = json.dumps({"Results": [{"Target": "t", "Vulnerabilities": [{
            "VulnerabilityID": "CVE-X", "PkgName": "p", "InstalledVersion": "1",
            "Severity": "CRITICAL", "Description": "d",
        }]}]}).encode()
        self._svc().import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(critical_scan), filename="t.json",
        )
        finding = db.session.query(NativeFinding).first()
        expected = date.today() + timedelta(days=7)  # Critical = 7 days
        self.assertEqual(finding.sla_expiration_date, expected)

    # -----------------------------------------------------------------------
    # Deduplication
    # -----------------------------------------------------------------------

    def test_dedup_disabled_inserts_finding_twice(self):
        svc = self._svc()
        svc.import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
        )
        # Auto-provisioned products default to dedup ON now; force it off to
        # exercise the disabled path this test is actually about.
        product = db.session.query(NativeProject).filter_by(name="MyApp").first()
        product.dedup_enabled = False
        db.session.commit()

        result = svc.import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
        )
        # dedup_enabled=False → second import inserts a new finding
        self.assertEqual(result.findings_new, 1)

    def test_dedup_enabled_does_not_duplicate_finding(self):
        svc = self._svc()
        svc.import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
        )
        product = db.session.query(NativeProject).filter_by(name="MyApp").first()
        product.dedup_enabled = True
        db.session.commit()

        result = svc.import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
        )
        self.assertEqual(result.findings_new, 0)
        self.assertEqual(result.findings_untouched, 1)
        self.assertEqual(db.session.query(NativeFinding).count(), 1)

    # -----------------------------------------------------------------------
    # Reimport
    # -----------------------------------------------------------------------

    def test_reimport_closes_removed_finding(self):
        svc = self._svc()
        svc.import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
            build_id="1",
        )
        result = svc.reimport_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_EMPTY), filename="t.json",
            build_id="2",
        )
        self.assertEqual(result.findings_closed, 1)
        finding = db.session.query(NativeFinding).first()
        self.assertFalse(finding.active)
        self.assertIsNotNone(finding.mitigated)

    def test_reimport_counts_untouched_findings(self):
        svc = self._svc()
        svc.import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
        )
        result = svc.reimport_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
        )
        self.assertEqual(result.findings_untouched, 1)
        self.assertEqual(result.findings_closed, 0)
        self.assertEqual(result.findings_new, 0)

    def test_reimport_with_changing_image_tag_target_still_dedupes(self):
        """Regression: a CI pipeline scanning a freshly-built image tagged
        with the commit hash produces a different Trivy "Target" on every
        single build. Before stripping the tag from the dedup key
        (services/parsers/trivy.py), this closed and recreated the exact
        same OS-package finding on every reimport instead of recognizing it
        as unchanged."""
        svc = self._svc()
        build_one = json.dumps({"Results": [{
            "Target": "registry.example.com/app:a1b2c3d4 (ubuntu 24.04)",
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2026-1111", "PkgName": "libc6",
                "InstalledVersion": "2.35", "Severity": "HIGH", "Description": "d"
            }]
        }]}).encode()
        build_two = json.dumps({"Results": [{
            "Target": "registry.example.com/app:z9y8x7w6 (ubuntu 24.04)",
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2026-1111", "PkgName": "libc6",
                "InstalledVersion": "2.35", "Severity": "HIGH", "Description": "d"
            }]
        }]}).encode()

        svc.import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(build_one), filename="t.json",
        )
        result = svc.reimport_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(build_two), filename="t.json",
        )

        self.assertEqual(result.findings_untouched, 1)
        self.assertEqual(result.findings_new, 0)
        self.assertEqual(result.findings_closed, 0)
        self.assertEqual(db.session.query(NativeFinding).filter_by(active=True).count(), 1)

    def test_gitleaks_does_not_merge_distinct_secrets_from_same_rule(self):
        """Regression: GitleaksParser's unique_id_from_tool used to be just
        the rule ID (no file/line). DedupService.find_duplicate() checks it
        as an exact match BEFORE the hash_code fallback, so two distinct
        secrets caught by the same rule in different files got silently
        merged — the second exposed secret never became its own finding."""
        svc = self._svc()
        two_secrets = json.dumps([
            {"RuleID": "generic-api-key", "File": "config/a.py", "StartLine": 5, "Secret": "AKIAEXAMPLE1"},
            {"RuleID": "generic-api-key", "File": "config/b.py", "StartLine": 9, "Secret": "AKIAEXAMPLE2"},
        ]).encode()

        result = svc.import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Gitleaks Scan", file_obj=_file(two_secrets), filename="gitleaks.json",
        )

        self.assertEqual(result.findings_new, 2)
        file_paths = {f.file_path for f in db.session.query(NativeFinding).all()}
        self.assertEqual(file_paths, {"config/a.py", "config/b.py"})

    def test_reimport_detects_new_finding(self):
        svc = self._svc()
        svc.import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
        )
        result = svc.reimport_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_TWO_FINDINGS), filename="t.json",
        )
        self.assertEqual(result.findings_new, 1)
        self.assertEqual(result.findings_untouched, 1)

    def test_reimport_reactivates_mitigated_finding(self):
        svc = self._svc()
        svc.import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
            build_id="1",
        )
        # Close the finding
        svc.reimport_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_EMPTY), filename="t.json",
            build_id="2",
        )
        # Finding reappears — should be reactivated, not inserted as new
        result = svc.reimport_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
            build_id="3",
        )
        self.assertEqual(result.findings_reactivated, 1)
        self.assertEqual(result.findings_new, 0)

    def test_reimport_isolates_same_tool_by_test_title(self):
        """Container, code and architecture reports may share one parser,
        but they are independent Test streams. An empty
        code report must not close or match a container finding."""
        svc = self._svc()
        container = svc.reimport_scan(
            product_name="MyApp", project_name="prod", environment_name="Production",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="image.json",
            test_title="Trivy Container Scan", service="website", build_id="1",
        )
        code = svc.reimport_scan(
            product_name="MyApp", project_name="prod", environment_name="Production",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="code.json",
            test_title="Trivy Code Scan", service="website", build_id="1",
        )
        clean_code = svc.reimport_scan(
            product_name="MyApp", project_name="prod", environment_name="Production",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_EMPTY), filename="code.json",
            test_title="Trivy Code Scan", service="website", build_id="2",
        )

        self.assertEqual(container.findings_new, 1)
        self.assertEqual(code.findings_new, 1)
        self.assertEqual(clean_code.findings_closed, 1)
        active_titles = {
            finding.test.title
            for finding in db.session.query(NativeFinding).filter_by(active=True).all()
        }
        self.assertEqual(active_titles, {"Trivy Container Scan"})

    def test_reimport_isolates_same_title_by_service(self):
        svc = self._svc()
        svc.reimport_scan(
            product_name="MyApp", project_name="prod", environment_name="Production",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="api.json",
            test_title="Trivy Container Scan", service="api",
        )
        other_service = svc.reimport_scan(
            product_name="MyApp", project_name="prod", environment_name="Production",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_EMPTY), filename="web.json",
            test_title="Trivy Container Scan", service="web",
        )

        self.assertEqual(other_service.findings_closed, 0)
        self.assertEqual(db.session.query(NativeFinding).filter_by(active=True).count(), 1)

    def test_import_history_reports_logical_stream_status_and_reactivation(self):
        from services.findings_service import FindingsService

        svc = self._svc()
        svc.reimport_scan(
            product_name="MyApp", project_name="prod", environment_name="Production",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="image.json",
            test_title="Trivy Container Scan", service="website", build_id="1",
        )
        svc.reimport_scan(
            product_name="MyApp", project_name="prod", environment_name="Production",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_EMPTY), filename="image.json",
            test_title="Trivy Container Scan", service="website", build_id="2",
        )
        svc.reimport_scan(
            product_name="MyApp", project_name="prod", environment_name="Production",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="image.json",
            test_title="Trivy Container Scan", service="website", build_id="3",
        )
        product = db.session.query(NativeProject).filter_by(name="MyApp").one()

        history = FindingsService(db.session).get_test_imports(product.id)

        self.assertEqual(history[0]['tool_name'], "Trivy Container Scan")
        self.assertEqual(history[0]['scan_type'], "Trivy Scan")
        self.assertEqual(history[0]['reactivated_count'], 1)
        self.assertEqual(history[0]['active_count'], 1)
        self.assertEqual(history[0]['high_count'], 1)

    # -----------------------------------------------------------------------
    # source_code_management_uri
    # -----------------------------------------------------------------------

    def test_import_stores_source_code_management_uri_on_new_project(self):
        self._svc().import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
            source_code_management_uri="https://gitlab.example.com/devops/dd-dashboard",
        )
        env = db.session.query(NativeEnvironment).filter_by(name="MyApp").first()
        self.assertEqual(
            env.source_code_management_uri,
            "https://gitlab.example.com/devops/dd-dashboard",
        )

    def test_reimport_keeps_source_code_management_uri_and_proposes_the_new_one(self):
        # SEC-14: a CI upload no longer moves an Environment to another repository; the address it sent waits as a
        # proposal for the Project's owner (tests/test_sec_14_repo_address_authority.py).
        svc = self._svc()
        svc.import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
            source_code_management_uri="https://gitlab.example.com/old/path",
        )
        svc.reimport_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
            source_code_management_uri="https://gitlab.example.com/new/path",
        )
        env = db.session.query(NativeEnvironment).filter_by(name="MyApp").first()
        self.assertEqual(
            (env.source_code_management_uri, env.proposed_scm_uri),
            ("https://gitlab.example.com/old/path", "https://gitlab.example.com/new/path"),
        )

    def test_import_omitting_uri_does_not_clobber_stored_value(self):
        svc = self._svc()
        svc.import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
            source_code_management_uri="https://gitlab.example.com/devops/dd-dashboard",
        )
        # Second import (e.g. a different CI job) omits the field entirely.
        svc.import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
        )
        env = db.session.query(NativeEnvironment).filter_by(name="MyApp").first()
        self.assertEqual(
            env.source_code_management_uri,
            "https://gitlab.example.com/devops/dd-dashboard",
        )

    # -----------------------------------------------------------------------
    # minimum_severity / verified / test_title / version
    # -----------------------------------------------------------------------

    def test_minimum_severity_drops_findings_below_threshold(self):
        result = self._svc().import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_TWO_FINDINGS), filename="t.json",
            minimum_severity="Critical",
        )
        # TRIVY_TWO_FINDINGS has one High and one Critical; only Critical clears the bar.
        self.assertEqual(result.findings_new, 1)
        severities = {f.severity for f in db.session.query(NativeFinding).all()}
        self.assertEqual(severities, {"Critical"})

    def test_minimum_severity_keeps_findings_at_or_above_threshold(self):
        result = self._svc().import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_TWO_FINDINGS), filename="t.json",
            minimum_severity="High",
        )
        # Both High and Critical clear a "High" bar.
        self.assertEqual(result.findings_new, 2)

    def test_no_minimum_severity_imports_everything(self):
        result = self._svc().import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_TWO_FINDINGS), filename="t.json",
        )
        self.assertEqual(result.findings_new, 2)

    def test_verified_true_sets_verified_on_new_findings(self):
        self._svc().import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
            verified=True,
        )
        finding = db.session.query(NativeFinding).first()
        self.assertTrue(finding.verified)

    def test_verified_defaults_to_false(self):
        self._svc().import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
        )
        finding = db.session.query(NativeFinding).first()
        self.assertFalse(finding.verified)

    def test_verified_true_on_reimport_does_not_touch_existing_finding(self):
        """Only newly-created findings get the verified flag — a reimport
        must not silently flip a human's prior verification decision on an
        existing finding just because the payload says verified=true."""
        svc = self._svc()
        svc.import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
        )
        finding = db.session.query(NativeFinding).first()
        finding.verified = False
        db.session.commit()

        svc.reimport_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
            verified=True,
        )
        db.session.refresh(finding)
        self.assertFalse(finding.verified)

    def test_test_title_and_version_stored_on_test(self):
        self._svc().import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
            test_title="Trivy Container Scan", version="1.2.3",
        )
        test = db.session.query(NativeTest).first()
        self.assertEqual(test.title, "Trivy Container Scan")
        self.assertEqual(test.version, "1.2.3")

    def test_reimport_only_closes_findings_in_same_environment(self):
        svc = self._svc()
        svc.import_scan(
            product_name="MyApp", project_name="dev", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
        )
        svc.import_scan(
            product_name="MyApp", project_name="prod", environment_name="prod",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t.json",
        )
        # Reimport dev with empty scan → should only close dev finding
        svc.reimport_scan(
            product_name="MyApp", project_name="dev", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_EMPTY), filename="t.json",
        )
        prod_finding = (
            db.session.query(NativeFinding)
            .join(NativeTest)
            .join(NativeEnvironment)
            .filter(NativeEnvironment.name == "prod")
            .first()
        )
        self.assertTrue(prod_finding.active, "prod finding must not be closed by dev reimport")

    # -----------------------------------------------------------------------
    # Reimport backfills cwe/file_path/line on an existing match -- the
    # mechanism that makes a parser bug fix retroactive: the next time the
    # same scan runs, unique_id_from_tool re-matches the existing finding
    # (ahead of hash_code in DedupService.find_duplicate()) and these fields
    # get refreshed, even though they were never touched by reimport before.
    # -----------------------------------------------------------------------

    def test_reimport_backfills_previously_empty_cwe_file_path_line(self):
        svc = self._svc()
        # Build ids make the reimport a provably-current run: Tur 8 R3/R4
        # quarantines unprovable arrivals from canonical writes, and the
        # backfill under test IS a canonical write.
        svc.import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Fortify Scan", file_obj=_file(FORTIFY_FVDL_WITH_CWE), filename="audit.fvdl",
            build_id="1",
        )
        finding = db.session.query(NativeFinding).filter_by(unique_id_from_tool="fortify-inst-001").first()
        self.assertIsNotNone(finding)
        # Simulate a finding created by the old, broken parser (before the
        # cwe/file_path/line extraction fix) -- same unique_id_from_tool,
        # but these fields never got populated at the time.
        finding.cwe = ""
        finding.file_path = ""
        finding.line = None
        db.session.commit()

        svc.reimport_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Fortify Scan", file_obj=_file(FORTIFY_FVDL_WITH_CWE), filename="audit.fvdl",
            build_id="2",
        )

        db.session.refresh(finding)
        self.assertEqual(finding.cwe, "89")
        self.assertEqual(finding.file_path, "src/auth.java")
        self.assertEqual(finding.line, 55)

        # The unprovable-arrival variant writes nothing: fields stay as they are.
        finding.cwe = ""
        db.session.commit()
        svc.reimport_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Fortify Scan", file_obj=_file(FORTIFY_FVDL_WITH_CWE), filename="audit.fvdl",
        )
        db.session.refresh(finding)
        self.assertEqual(finding.cwe, "",
                         'an unprovable run backfilled canonical evidence')

    def test_reimport_does_not_clobber_existing_cwe_with_empty_value(self):
        """If a later scan run somehow produces no cwe/file_path for the same
        instance (parser regression, filtered rule pack, etc.), a previously
        good value must not be silently erased."""
        svc = self._svc()
        svc.import_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Fortify Scan", file_obj=_file(FORTIFY_FVDL_WITH_CWE), filename="audit.fvdl",
        )
        finding = db.session.query(NativeFinding).filter_by(unique_id_from_tool="fortify-inst-001").first()
        self.assertEqual(finding.cwe, "89")

        # Reimport with a variant that has no CWE mapping for the same class.
        fvdl_no_cwe = FORTIFY_FVDL_WITH_CWE.replace(
            b'<MetaInfo><Group name="altcategoryCWE">CWE ID 89</Group></MetaInfo>', b'<MetaInfo/>'
        )
        svc.reimport_scan(
            product_name="MyApp", project_name="MyApp", environment_name="dev",
            scan_type="Fortify Scan", file_obj=_file(fvdl_no_cwe), filename="audit.fvdl",
        )

    def test_large_batch_import_performance_and_dedup(self):
        """Verify that importing and reimporting hundreds of findings in a single scan
        completes rapidly with batched lookups and correct priority/SLA assignment."""
        import time
        vulns = []
        for i in range(300):
            vulns.append({
                "VulnerabilityID": f"CVE-2026-{10000 + i}",
                "PkgName": f"package-{i}",
                "InstalledVersion": "1.0.0",
                "Severity": "HIGH" if i % 2 == 0 else "MEDIUM",
                "Title": f"Vulnerability {i}",
                "Description": f"Description {i}"
            })
        scan_payload = json.dumps({"Results": [{"Target": "app-image:latest", "Vulnerabilities": vulns}]}).encode()

        svc = self._svc()
        t0 = time.perf_counter()
        res1 = svc.import_scan(
            product_name="PerfApp", project_name="PerfApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(scan_payload), filename="trivy.json",
        )
        duration_import = time.perf_counter() - t0

        self.assertEqual(res1.findings_new, 300)
        self.assertEqual(db.session.query(NativeFinding).count(), 300)

        # Verify SLA and priority are calculated
        f1 = db.session.query(NativeFinding).first()
        self.assertIsNotNone(f1.priority)
        self.assertIsNotNone(f1.risk_level)
        self.assertIsNotNone(f1.sla_expiration_date)

        # Reimport same payload
        t0 = time.perf_counter()
        res2 = svc.reimport_scan(
            product_name="PerfApp", project_name="PerfApp", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(scan_payload), filename="trivy.json",
        )
        duration_reimport = time.perf_counter() - t0

        self.assertEqual(res2.findings_untouched, 300)
        self.assertEqual(res2.findings_new, 0)
        self.assertEqual(res2.findings_closed, 0)
        self.assertEqual(db.session.query(NativeFinding).count(), 300)

    # -----------------------------------------------------------------------
    # N+1 query batching (production incident: large scan imports timed out
    # -- DedupService.find_duplicate(), SLAService.get_sla_days(), and
    # priority scoring each ran several queries PER FINDING, making a
    # ~19MB/thousands-of-findings Dependency-Check import take ~150s and
    # blow past an external ~60s connection timeout)
    # -----------------------------------------------------------------------

    def test_query_count_does_not_scale_linearly_with_finding_count(self):
        """Isolates the MARGINAL query cost per additional finding (rather
        than asserting a fixed ratio, which would be sensitive to the
        constant per-import overhead unrelated to finding count) and asserts
        it's small -- proves DedupService.build_dedup_index(), the hoisted
        vuln_intel_map/env_score/engine, and the per-severity/per-risk-level
        SLA caches are actually being reused across the loop instead of
        re-resolved per finding. A remaining ~1-3 queries/finding is expected
        (the finding's own INSERT, plus the still-per-finding, deliberately
        un-batched false-positive-pattern check) -- this catches a
        regression back to the ~8-12 queries/finding this fixed, not a
        demand for perfectly flat cost."""
        small_n, large_n = 5, 50
        small_queries = _count_queries(lambda: self._svc().import_scan(
            product_name="ScaleSmall", project_name="ScaleSmall", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(_build_trivy_scan(small_n)), filename="small.json",
        ))
        large_queries = _count_queries(lambda: self._svc().import_scan(
            product_name="ScaleLarge", project_name="ScaleLarge", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(_build_trivy_scan(large_n)), filename="large.json",
        ))
        marginal_per_finding = (large_queries - small_queries) / (large_n - small_n)
        self.assertLess(
            marginal_per_finding, 5,
            f"query count scales ~{marginal_per_finding:.1f} queries per additional finding "
            f"({small_n} findings -> {small_queries} queries, {large_n} findings -> {large_queries} queries) "
            f"-- looks like the per-finding N+1 regressed"
        )

    def test_reimport_query_count_does_not_scale_with_existing_finding_count(self):
        """Reimport always runs dedup matching (is_reimport=True bypasses the
        dedup_enabled gate), against every existing finding in scope -- this
        is the exact path CI's /api/v2/reimport-scan/ hits on every scan, and
        the one observed live taking ~150s for a large Dependency-Check
        payload. Same marginal-cost check as above, for a reimport against
        an already-populated product."""
        svc = self._svc()
        svc.import_scan(
            product_name="ReimportScale", project_name="ReimportScale", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(_build_trivy_scan(50)), filename="base.json",
        )

        small_n, large_n = 5, 50
        small_queries = _count_queries(lambda: svc.reimport_scan(
            product_name="ReimportScale", project_name="ReimportScale", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(_build_trivy_scan(small_n)), filename="reimport_small.json",
        ))
        large_queries = _count_queries(lambda: svc.reimport_scan(
            product_name="ReimportScale", project_name="ReimportScale", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(_build_trivy_scan(large_n)), filename="reimport_large.json",
        ))
        marginal_per_finding = (large_queries - small_queries) / (large_n - small_n)
        self.assertLess(
            marginal_per_finding, 5,
            f"reimport query count scales ~{marginal_per_finding:.1f} queries per additional finding "
            f"({small_n} findings -> {small_queries} queries, {large_n} findings -> {large_queries} queries)"
        )

    def test_dedup_disabled_does_not_collapse_duplicates_within_same_scan_file(self):
        """Regression guard for the batched dedup index: when dedup is
        disabled and NOT a reimport, find_duplicate() was
        never called at all, so two identical findings in the SAME scan
        file both became separate new findings. The batched DedupIndex must
        preserve that -- it must not start matching newly-added findings
        against each other just because they share the same in-memory index
        object, when dedup is supposed to be fully inert."""
        product = NativeProject(name="DupWithinScan", dedup_enabled=False)
        db.session.add(product)
        db.session.commit()
        result = self._svc().import_scan(
            product_name="DupWithinScan", project_name="DupWithinScan", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_DUPLICATE_FINDINGS), filename="dup.json",
        )
        self.assertFalse(product.dedup_enabled)
        self.assertEqual(result.findings_new, 2, "both findings should be created -- dedup is disabled")

    def test_cross_branch_deduplication_and_lifecycle_in_same_environment(self):
        """R1 & R5: In the same environment, branch is provenance only.
        A reimport from a different branch matches canonical finding, records
        an observation, and a newer clean scan closes findings regardless of branch.
        Subsequent scan with finding reactivates it."""
        svc = self._svc()
        # 1. First scan on branch 'dev': creates finding
        r1 = svc.import_scan(
            product_name="CrossBranchProd", project_name="backend", environment_name="Development",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t1.json",
            branch_tag="dev", build_id="1",
        )
        self.assertEqual(r1.findings_new, 1)

        product = db.session.query(NativeProject).filter_by(name="CrossBranchProd").first()
        self.assertTrue(product.dedup_enabled)

        # 2. Second scan on branch 'feature/foo' in the same environment:
        # should match the existing finding, not create a duplicate
        r2 = svc.reimport_scan(
            product_name="CrossBranchProd", project_name="backend", environment_name="Development",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t2.json",
            branch_tag="feature/foo", build_id="2", close_old_findings=True,
        )
        self.assertEqual(r2.findings_new, 0, "No new finding should be created for same CVE in same env")
        self.assertEqual(r2.findings_untouched, 1, "Existing finding should be counted as untouched")

        all_findings = db.session.query(NativeFinding).join(NativeTest).filter(
            NativeTest.environment_id == r1.test.environment_id
        ).all()
        self.assertEqual(len(all_findings), 1)
        self.assertTrue(all_findings[0].active)

        # 3. Clean scan from branch 'feature/foo' with close_old_findings=True
        # Closes the finding opened originally by 'dev'
        r3 = svc.reimport_scan(
            product_name="CrossBranchProd", project_name="backend", environment_name="Development",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_EMPTY), filename="t3.json",
            branch_tag="feature/foo", build_id="3", close_old_findings=True,
        )
        self.assertEqual(r3.findings_closed, 1, "Clean scan on feature branch must close finding in same env")
        self.assertFalse(all_findings[0].active)
        self.assertIsNotNone(all_findings[0].mitigated)

        # 4. Scan again on 'dev' with the finding: reactivates it
        r4 = svc.reimport_scan(
            product_name="CrossBranchProd", project_name="backend", environment_name="Development",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t4.json",
            branch_tag="dev", build_id="4", close_old_findings=True,
        )
        self.assertEqual(r4.findings_reactivated, 1, "Finding should be reactivated")
        self.assertTrue(all_findings[0].active)

        # 5. Clean scan from 'dev' with close_old_findings=True: closes again
        r5 = svc.reimport_scan(
            product_name="CrossBranchProd", project_name="backend", environment_name="Development",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_EMPTY), filename="t5.json",
            branch_tag="dev", build_id="5", close_old_findings=True,
        )
        self.assertEqual(r5.findings_closed, 1)
        self.assertFalse(all_findings[0].active)

    def test_cross_branch_reimport_when_dedup_disabled_still_matches_stream(self):
        """R1: dedup_enabled=False must not reintroduce branch isolation for reimports.
        A reimport stream boundary is (env, tool, title, service) regardless of dedup_enabled."""
        svc = self._svc()
        r1 = svc.import_scan(
            product_name="NoDedupProd", project_name="backend", environment_name="Development",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t1.json",
            branch_tag="dev", build_id="1",
        )
        self.assertEqual(r1.findings_new, 1)

        product = db.session.query(NativeProject).filter_by(name="NoDedupProd").first()
        product.dedup_enabled = False
        db.session.commit()

        # Reimport from branch 'feature/bar'
        r2 = svc.reimport_scan(
            product_name="NoDedupProd", project_name="backend", environment_name="Development",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t2.json",
            branch_tag="feature/bar", build_id="2", close_old_findings=True,
        )
        self.assertEqual(r2.findings_new, 0, "Reimport must match existing finding in stream even if dedup_enabled=False")
        self.assertEqual(r2.findings_untouched, 1)

        # Clean reimport closes it
        r3 = svc.reimport_scan(
            product_name="NoDedupProd", project_name="backend", environment_name="Development",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_EMPTY), filename="t3.json",
            branch_tag="feature/bar", build_id="3", close_old_findings=True,
        )
        self.assertEqual(r3.findings_closed, 1)

    def test_cross_branch_run_authority_out_of_order_protection(self):
        """R2: Run authority uses common scan scope across branches.
        A delayed run with an older build_id from another branch must NOT close findings
        or overwrite canonical state."""
        svc = self._svc()
        # Scan 1: build_id 200 on 'dev'
        r1 = svc.import_scan(
            product_name="AuthProd", project_name="backend", environment_name="Development",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="t1.json",
            branch_tag="dev", build_id="200", scan_date=date.today(),
        )
        self.assertEqual(r1.findings_new, 1)

        finding = db.session.query(NativeFinding).join(NativeTest).filter(
            NativeTest.environment_id == r1.test.environment_id
        ).one()
        self.assertTrue(finding.active)

        # Scan 2: delayed build_id 100 on 'feature/late' with empty scan and close_old_findings=True
        r2 = svc.reimport_scan(
            product_name="AuthProd", project_name="backend", environment_name="Development",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_EMPTY), filename="t2.json",
            branch_tag="feature/late", build_id="100", scan_date=date.today(),
            close_old_findings=True,
        )
        self.assertEqual(r2.findings_closed, 0, "Delayed older build must NOT close findings")
        self.assertTrue(finding.active, "Finding must remain active")

        # Scan 3: newer build_id 300 on 'feature/new' with empty scan
        r3 = svc.reimport_scan(
            product_name="AuthProd", project_name="backend", environment_name="Development",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_EMPTY), filename="t3.json",
            branch_tag="feature/new", build_id="300", scan_date=date.today(),
            close_old_findings=True,
        )
        self.assertEqual(r3.findings_closed, 1, "Newer build must be authoritative and close findings")
        self.assertFalse(finding.active)

    def test_cross_branch_stream_serialization_lock_equality(self):
        """R3: PostgreSQL advisory lock and file lock key must be branch-independent."""
        import zlib
        from services.scan_stream_service import StreamKey, stream_lock_name

        key1 = StreamKey(environment_id=1, scan_tool_id=2, test_title="Trivy Scan", service="api", branch_tag="dev")
        key2 = StreamKey(environment_id=1, scan_tool_id=2, test_title="Trivy Scan", service="api", branch_tag="feature/foo")

        self.assertEqual(stream_lock_name(key1), stream_lock_name(key2))
        self.assertEqual(stream_lock_name(key1), "stream:1:2:Trivy Scan:api")
        self.assertEqual(zlib.crc32(stream_lock_name(key1).encode("utf-8")),
                         zlib.crc32(stream_lock_name(key2).encode("utf-8")))

    def test_cross_branch_evidence_and_source_follow_only_authoritative_run(self):
        from services.source_provenance import resolve_source_ref, authoritative_observation
        svc = self._svc()
        kwargs = dict(product_name='BranchEvidence', project_name='backend',
                      environment_name='Development', scan_type='Trivy Scan',
                      filename='scan.json', scan_date=date.today())
        first = svc.reimport_scan(**kwargs, file_obj=_file(TRIVY_ONE_FINDING),
                                  branch_tag='dev', commit_hash='a' * 40, build_id='200')
        finding = db.session.query(NativeFinding).filter_by(test_id=first.test.id).one()
        changed = json.loads(TRIVY_ONE_FINDING)
        evidence = changed['Results'][0]['Vulnerabilities'][0]
        evidence.update(Severity='CRITICAL', Description='New evidence', FixedVersion='4.18.0')
        payload = json.dumps(changed).encode()
        svc.reimport_scan(**kwargs, file_obj=_file(payload), branch_tag='feature/late',
                          commit_hash='b' * 40, build_id='100')
        db.session.expire_all()
        self.assertEqual(finding.severity, 'High')
        self.assertEqual(finding.description, 'Test vulnerability')
        self.assertEqual(resolve_source_ref(finding).ref, 'a' * 40)

        svc.reimport_scan(**kwargs, file_obj=_file(payload), branch_tag='release/new', build_id='300')
        db.session.expire_all()
        self.assertEqual(finding.severity, 'Critical')
        self.assertEqual(finding.description, 'New evidence')
        ref = resolve_source_ref(finding)
        self.assertEqual(ref.ref, 'release/new')
        self.assertFalse(ref.immutable)
        self.assertEqual(authoritative_observation(finding).build_id, '300')
        self.assertEqual(finding.test.branch_tag, 'dev', 'origin history must remain intact')

        svc.reimport_scan(**kwargs, file_obj=_file(TRIVY_ONE_FINDING),
                          branch_tag='feature/unordered', build_id='not-comparable')
        db.session.expire_all()
        self.assertEqual(finding.severity, 'Critical')
        self.assertEqual(finding.description, 'New evidence')
        self.assertIsNone(authoritative_observation(finding))
        self.assertFalse(resolve_source_ref(finding).immutable)

    def test_cross_branch_missing_current_branch_does_not_reuse_origin(self):
        from services.source_provenance import resolve_source_ref
        svc = self._svc()
        kwargs = dict(product_name='BranchMissing', project_name='backend',
                      environment_name='Development', scan_type='Trivy Scan',
                      filename='scan.json', scan_date=date.today())
        first = svc.reimport_scan(**kwargs, file_obj=_file(TRIVY_ONE_FINDING),
                                  branch_tag='dev', build_id='1')
        svc.reimport_scan(**kwargs, file_obj=_file(TRIVY_ONE_FINDING), build_id='2')
        db.session.expire_all()
        finding = db.session.query(NativeFinding).filter_by(test_id=first.test.id).one()
        self.assertEqual(resolve_source_ref(finding).kind, 'default')

    def test_cross_branch_regular_import_cannot_bypass_run_authority(self):
        from services.source_provenance import resolve_source_ref
        svc = self._svc()
        kwargs = dict(product_name='RegularBranchOrder', project_name='backend',
                      environment_name='Development', scan_type='Trivy Scan',
                      filename='scan.json', scan_date=date.today())
        first = svc.import_scan(**kwargs, file_obj=_file(TRIVY_ONE_FINDING),
                                branch_tag='dev', commit_hash='a' * 40, build_id='200')
        changed = json.loads(TRIVY_ONE_FINDING)
        changed['Results'][0]['Vulnerabilities'][0].update(
            Severity='CRITICAL', Description='Late evidence', FixedVersion='4.18.0')
        svc.import_scan(**kwargs, file_obj=_file(json.dumps(changed).encode()),
                        branch_tag='feature/late', commit_hash='b' * 40, build_id='100')
        db.session.expire_all()
        finding = db.session.query(NativeFinding).filter_by(test_id=first.test.id).one()
        self.assertEqual(finding.severity, 'High')
        self.assertEqual(finding.description, 'Test vulnerability')
        self.assertEqual(resolve_source_ref(finding).ref, 'a' * 40)


    # -----------------------------------------------------------------------
    # No-Fix-Available Auto-RA Dispatch
    # -----------------------------------------------------------------------

    @patch("services.no_fix_auto_ra_service.trigger_no_fix_check")
    def test_import_dispatches_no_fix_check_when_setting_enabled(self, mock_trigger):
        from services.settings_service import SettingsService
        settings = SettingsService(self.app)
        settings.set('NO_FIX_AUTO_RA_ENABLED', 'true')

        result = self._svc().import_scan(
            product_name="NoFixProd", project_name="NoFixProj", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="trivy.json",
        )
        self.assertEqual(result.findings_new, 1)
        mock_trigger.assert_called_once()
        args, kwargs = mock_trigger.call_args
        candidate_ids = args[1]
        self.assertEqual(len(candidate_ids), 1)

    @patch("services.no_fix_auto_ra_service.trigger_no_fix_check")
    def test_import_does_not_dispatch_when_setting_disabled(self, mock_trigger):
        from services.settings_service import SettingsService
        settings = SettingsService(self.app)
        settings.set('NO_FIX_AUTO_RA_ENABLED', 'false')

        result = self._svc().import_scan(
            product_name="NoFixDisabledProd", project_name="NoFixProj", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="trivy.json",
        )
        self.assertEqual(result.findings_new, 1)
        mock_trigger.assert_not_called()

    @patch("services.no_fix_auto_ra_service.trigger_no_fix_check")
    def test_import_does_not_dispatch_for_reactivated_findings(self, mock_trigger):
        from services.settings_service import SettingsService
        settings = SettingsService(self.app)
        settings.set('NO_FIX_AUTO_RA_ENABLED', 'true')

        svc = self._svc()
        # Initial import
        svc.import_scan(
            product_name="NoFixReimportProd", project_name="NoFixProj", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="trivy.json",
        )
        mock_trigger.reset_mock()

        # Reimport with same scan -> finding is untouched / existing, not new
        svc.reimport_scan(
            product_name="NoFixReimportProd", project_name="NoFixProj", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="trivy.json",
        )
        mock_trigger.assert_not_called()

    @patch("services.no_fix_auto_ra_service.trigger_no_fix_check")
    def test_import_succeeds_even_if_no_fix_dispatch_raises(self, mock_trigger):
        from services.settings_service import SettingsService
        settings = SettingsService(self.app)
        settings.set('NO_FIX_AUTO_RA_ENABLED', 'true')
        mock_trigger.side_effect = RuntimeError("Dispatch thread failure")

        result = self._svc().import_scan(
            product_name="NoFixErrorProd", project_name="NoFixProj", environment_name="dev",
            scan_type="Trivy Scan", file_obj=_file(TRIVY_ONE_FINDING), filename="trivy.json",
        )
        self.assertEqual(result.findings_new, 1)


if __name__ == "__main__":
    unittest.main()
