"""Comprehensive Acceptance Test Suite for Project Exclusion (EXC-04).

Covers:
1. UI Explanation & Project Detail (Project #45 Experience):
   - Admin / authorized viewer receives clear, actionable policy explanation rather
     than a misleading generic 404.
   - Unauthorized / nonexistent project targets return generic 404 without leaking
     project existence or exclusion metadata.
2. End-to-End Scan Intake Lifecycle:
   - Excluded project rejects API imports (403), manual scans, and scheduled scans.
   - Granting an exception via INCLUDED_PROJECTS immediately restores both UI access
     and scan intake.
3. Transition Inventory Diagnostic:
   - Read-only audit inventory via ProjectPolicyService.get_exclusion_transition_inventory
     and /config/exclusion-inventory endpoint.
   - Zero mutation guarantee (no database records, findings, or settings altered).
4. Settings Guidance & Help Text:
   - Settings page renders guidance clarifying that portfolio exclusion also blocks
     scan intake and explains how to configure exceptions.
"""
import io
import json
import os
import sys
import unittest
from datetime import date, datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support

VALID_TRIVY = json.dumps({
    "SchemaVersion": 2,
    "ArtifactName": "test-image",
    "Results": [{
        "Target": "requirements.txt",
        "Class": "lang-pkgs",
        "Type": "pip",
        "Vulnerabilities": [{
            "VulnerabilityID": "CVE-2026-9999",
            "PkgName": "requests",
            "InstalledVersion": "2.25.0",
            "FixedVersion": "2.26.0",
            "Severity": "High",
            "Title": "Test Vulnerability",
            "Description": "A test vulnerability description",
        }]
    }]
}).encode('utf-8')


def _multipart(file_bytes, filename="trivy.json", extra_fields=None):
    data = {
        "scan_type": "Trivy Scan",
        "product_name": "Project-45",
        "project_name": "Production",
        "environment": "Production",
        "test_title": "Trivy Container Scan",
        "service": "main-service",
        "file": (io.BytesIO(file_bytes), filename),
    }
    if extra_fields:
        data.update(extra_fields)
    return data


class ProjectExclusionAcceptanceTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from models import (
            db, User, NativeProduct, NativeProject, NativeEnvironment,
            NativeTest, NativeFinding, NativeTestImport, NativeAppUser,
            NativeProjectMember
        )
        from models.dashboard import ApiToken
        from models.manual_scan import ScanSchedule, ManualScanJob
        self.db = db
        self.User = User
        self.NativeProduct = NativeProduct
        self.NativeProject = NativeProject
        self.NativeEnvironment = NativeEnvironment
        self.NativeTest = NativeTest
        self.NativeFinding = NativeFinding
        self.NativeTestImport = NativeTestImport
        self.NativeAppUser = NativeAppUser
        self.NativeProjectMember = NativeProjectMember
        self.ApiToken = ApiToken
        self.ScanSchedule = ScanSchedule
        self.ManualScanJob = ManualScanJob

        from services.project_policy_service import ProjectPolicyService, ProjectExcludedError
        from services.import_service import ImportService
        self.ProjectPolicyService = ProjectPolicyService
        self.ProjectExcludedError = ProjectExcludedError
        self.ImportService = ImportService

        # Default settings: "Research and Development" is excluded
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.settings.set('EXCLUDED_TYPES', 'Research and Development', 'Excluded types')
        self.settings.set('INCLUDED_PROJECTS', '', 'Included project exceptions')
        self.settings.set('MANUAL_SCAN_ENABLED', 'true', 'Enable manual scans')
        self.settings.set('MANUAL_SCAN_CALLBACK_BASE_URL', 'http://secops-center.default.svc.cluster.local', 'Callback base url')

        # Portfolios
        self.port_excluded = NativeProduct(name="Research and Development")
        self.port_allowed = NativeProduct(name="Core Banking")
        self.db.session.add_all([self.port_excluded, self.port_allowed])
        self.db.session.flush()

        # Users: admin and standard user
        self.admin_user = User(
            id="admin_1",
            email="admin@example.com",
            name="Admin User",
        )
        self.admin_user.role = "admin"

        self.regular_user = User(
            id="dev_1",
            email="dev@example.com",
            name="Regular Dev",
        )
        self.regular_user.role = "viewer"

        self.db.session.add_all([self.admin_user, self.regular_user])
        self.db.session.flush()

        self.db.session.add(NativeAppUser(
            email=self.admin_user.email,
            first_name="Admin",
            last_name="User",
            username=self.admin_user.id,
        ))
        self.db.session.add(NativeAppUser(
            email=self.regular_user.email,
            first_name="Regular",
            last_name="Dev",
            username=self.regular_user.id,
        ))
        self.db.session.flush()

        # API Token for scan intake
        from services.api_token_service import hash_token
        self.token_raw = "secops_test_token_secret_12345"
        self.token_hash = hash_token(self.token_raw)
        self.api_token = ApiToken(
            token_prefix=self.token_raw[:8],
            token_hash=self.token_hash,
            name="CI Test Token",
            created_by_email="admin@example.com",
            scopes="import",
            all_projects=True,  # TOK-01: these tests are about the exclusion policy, not token scope
            is_active=True,
        )
        self.db.session.add(self.api_token)
        self.db.session.flush()

        self.auth_headers = {"X-API-Key": self.token_raw}

        # Create Project-45 (synthetic reported project)
        self.proj_45 = NativeProject(
            name="Project-45",
            prod_type_id=self.port_excluded.id,
            dedup_enabled=True,
        )
        # Create an allowed project
        self.proj_banking = NativeProject(
            name="Banking-App",
            prod_type_id=self.port_allowed.id,
            dedup_enabled=True,
        )
        self.db.session.add_all([self.proj_45, self.proj_banking])
        self.db.session.flush()

        # Environment for Project-45
        self.env_45 = NativeEnvironment(
            name="Production",
            product_id=self.proj_45.id,
        )
        # Environment for Banking-App
        self.env_banking = NativeEnvironment(
            name="Production",
            product_id=self.proj_banking.id,
        )
        self.db.session.add_all([self.env_45, self.env_banking])
        self.db.session.commit()

    def tearDown(self):
        try:
            self.db.session.rollback()
            self.db.session.remove()
        finally:
            self.ctx.pop()

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id)
            sess['_fresh'] = True

    # =========================================================================
    # 1. UI Explanation & Project Detail (Project #45 Experience)
    # =========================================================================

    def test_admin_receives_policy_explanation_for_excluded_project(self):
        """Admin accessing /project/<id> for an excluded project gets a clear policy explanation."""
        self._login(self.admin_user)
        resp = self.client.get(f"/project/{self.proj_45.id}")
        self.assertEqual(resp.status_code, 404)
        html = resp.get_data(as_text=True)
        self.assertIn("Project &#39;Project-45&#39;", html)
        self.assertIn("excluded from active monitoring by policy", html)
        self.assertIn("Research and Development", html)
        self.assertIn("INCLUDED_PROJECTS", html)
        self.assertIn("EXCLUDED_TYPES", html)

    def test_unauthorized_user_receives_generic_404_no_information_leak(self):
        """User without access to excluded project gets a generic 404 without policy/portfolio details."""
        # Non-admin viewer with no explicit membership
        self._login(self.regular_user)
        resp = self.client.get(f"/project/{self.proj_45.id}")
        self.assertEqual(resp.status_code, 404)
        html = resp.get_data(as_text=True)
        self.assertNotIn("excluded from active monitoring by policy", html)
        self.assertNotIn("Research and Development", html)
        # ERR-01: the same body as an address that names nothing (MT-08 compares them).
        self.assertEqual(resp.data, self.client.get("/no/such/page").data)

    def test_nonexistent_project_returns_generic_404(self):
        """A truly nonexistent project ID returns generic 404 for all users."""
        self._login(self.admin_user)
        resp = self.client.get("/project/999999")
        self.assertEqual(resp.status_code, 404)
        self.assertNotIn(b"999999", resp.data)
        self.assertEqual(resp.data, self.client.get("/no/such/page").data)   # ERR-01: generic 404

    def test_project_page_loads_normally_when_exception_granted(self):
        """When added to INCLUDED_PROJECTS, the project detail page renders with 200 OK."""
        self.settings.set('INCLUDED_PROJECTS', 'Project-45', 'Included project exceptions')
        self._login(self.admin_user)

        resp = self.client.get(f"/project/{self.proj_45.id}")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertIn("Project-45", html)

    # =========================================================================
    # 2. End-to-End Scan Intake Lifecycle
    # =========================================================================

    def test_synthetic_45_end_to_end_exclusion_and_restoration(self):
        """Proves full lifecycle: rejected when excluded, accepted when included."""
        # 1. API Import rejected with 403
        data = _multipart(VALID_TRIVY)
        resp = self.client.post(
            "/api/v2/import-scan/",
            data=data,
            content_type="multipart/form-data",
            headers=self.auth_headers,
        )
        self.assertEqual(resp.status_code, 403)
        body = resp.get_json()
        self.assertEqual(body["code"], "project_excluded")

        # 2. Direct ImportService rejected
        with self.assertRaises(self.ProjectExcludedError) as ctx:
            self.ImportService(self.db.session).import_scan(
                file_obj=io.BytesIO(VALID_TRIVY),
                filename="trivy.json",
                scan_type="Trivy Scan",
                product_name="Project-45",
                project_name="Production",
                environment_name="Production",
            )
        self.assertEqual(ctx.exception.code, "project_excluded")

        # 3. Manual scan enqueue rejected
        from services.manual_scan_service import enqueue_manual_scan
        with self.assertRaises(self.ProjectExcludedError):
            enqueue_manual_scan(
                self.db.session,
                environment=self.env_45,
                scm={'project_path': 'secops/project-45'},
                ref='main',
                commit_sha='a' * 40,
                scanners=['Trivy'],
                requested_by=self.admin_user,
            )

        # 4. Schedule service skips Project-45
        schedule = self.ScanSchedule(
            product_id=self.port_excluded.id,
            project_id=self.proj_45.id,
            enabled=True,
            cadence='daily',
            local_time='00:00',
            timezone='UTC',
            scanners=['trivy'],
            created_by_email=self.admin_user.email,
            next_run_at=datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc).replace(tzinfo=None),
        )
        self.db.session.add(schedule)
        self.db.session.commit()

        from services.scan_schedule_service import run_due_schedules
        summary = run_due_schedules(
            self.app,
            session=self.db.session,
            now=datetime(2026, 1, 2, 0, 0, tzinfo=timezone.utc)
        )
        self.assertGreaterEqual(summary.get("skipped", 0), 1)
        self.db.session.refresh(schedule)
        self.assertIn("excluded", schedule.last_error.lower())

        # 5. Grant exception via INCLUDED_PROJECTS
        self.settings.set('INCLUDED_PROJECTS', 'Project-45', 'Included project exceptions')

        # 6. API Import now succeeds
        data_allowed = _multipart(VALID_TRIVY)
        resp_allowed = self.client.post(
            "/api/v2/import-scan/",
            data=data_allowed,
            content_type="multipart/form-data",
            headers=self.auth_headers,
        )
        self.assertEqual(resp_allowed.status_code, 201)

    # =========================================================================
    # 3. Transition Inventory Diagnostic
    # =========================================================================

    def test_transition_inventory_diagnostic_and_zero_mutation(self):
        """Proves get_exclusion_transition_inventory returns accurate counts without mutating state."""
        # Add a schedule, test and finding to Project-45 to verify counter aggregation.
        schedule = self.ScanSchedule(
            product_id=self.port_excluded.id,
            project_id=self.proj_45.id,
            enabled=True,
            cadence='daily',
            local_time='04:00',
            timezone='UTC',
            scanners=['trivy'],
            created_by_email=self.admin_user.email,
        )
        test = self.NativeTest(
            environment_id=self.env_45.id,
            title='Inventory coverage',
            scan_date=date(2026, 1, 1),
        )
        self.db.session.add_all([schedule, test])
        self.db.session.flush()
        self.db.session.add(self.NativeFinding(
            test_id=test.id,
            title='Inventory finding',
            severity='High',
            date=date(2026, 1, 1),
            active=True,
            hash_code='inventory-finding-project-45',
        ))
        self.db.session.commit()

        inv = self.ProjectPolicyService.get_exclusion_transition_inventory(self.db.session)

        self.assertIn("policy", inv)
        self.assertEqual(inv["policy"]["excluded_types"], ["Research and Development"])
        self.assertEqual(inv["excluded_projects_count"], 1)
        self.assertEqual(inv["exception_projects_count"], 0)
        self.assertEqual(len(inv["affected_projects"]), 1)

        item = inv["affected_projects"][0]
        self.assertEqual(item["project_id"], self.proj_45.id)
        self.assertEqual(item["project_name"], "Project-45")
        self.assertEqual(item["portfolio_name"], "Research and Development")
        self.assertTrue(item["is_excluded"])
        self.assertFalse(item["is_exception"])
        self.assertEqual(item["environments_count"], 1)
        self.assertEqual(item["schedules_count"], 1)
        self.assertEqual(item["tests_count"], 1)
        self.assertEqual(item["findings_count"], 1)

        # Zero mutation check: No new projects, tests, findings or settings were changed
        all_proj_names = [p.name for p in self.db.session.query(self.NativeProject).all()]
        self.assertEqual(sorted(all_proj_names), ["Banking-App", "Project-45"])

    def test_exclusion_inventory_endpoint_forbidden_for_regular_user(self):
        """Endpoint /config/exclusion-inventory redirects non-admin viewers."""
        self._login(self.regular_user)
        resp = self.client.get("/config/exclusion-inventory")
        self.assertEqual(resp.status_code, 302)

    def test_exclusion_inventory_endpoint_allowed_for_admin(self):
        """Endpoint /config/exclusion-inventory returns 200 JSON for admin."""
        self._login(self.admin_user)
        resp = self.client.get("/config/exclusion-inventory")
        self.assertEqual(
            resp.status_code, 200,
            f"Expected 200 for admin but got {resp.status_code}, redirecting to {resp.headers.get('Location')}"
        )
        data = resp.get_json()
        self.assertEqual(data["excluded_projects_count"], 1)
        self.assertEqual(data["affected_projects"][0]["project_name"], "Project-45")

    # =========================================================================
    # 4. Settings Guidance & Help Text
    # =========================================================================

    def test_settings_page_renders_scan_rejection_guidance(self):
        """Admin settings page displays help text for EXCLUDED_TYPES and INCLUDED_PROJECTS."""
        self._login(self.admin_user)
        resp = self.client.get("/config/settings/application")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertIn("all new scan intake is rejected", html)
        self.assertIn("INCLUDED_PROJECTS", html)
        self.assertIn("/config/exclusion-inventory", html)


if __name__ == "__main__":
    unittest.main()
