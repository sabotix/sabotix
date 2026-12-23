"""Integration tests for Project Exclusion Scan Intake Enforcement (EXC-02).

Proves:
1. Synthetic #45 scenario: excluded project is rejected on API import, reimport,
   and direct service calls with 403 and code 'project_excluded'.
2. Zero side effects on rejection (no new tests, findings, environments, or mutations).
3. Attempted bypasses (spoofed product_type_name, old CI name) are blocked.
4. New project in excluded portfolio is blocked before creating hierarchy.
5. INCLUDED_PROJECTS exception allows scan intake.
6. Concurrent exclusion before commit aborts and rolls back.
7. Rejection produces clean, isolated audit record without committing import session.
"""
import io
import json
import os
import sys
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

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


class ProjectExclusionImportTestCase(unittest.TestCase):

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
            db, NativeProduct, NativeProject, NativeEnvironment,
            NativeTest, NativeFinding, NativeTestImport, NativeProjectNameHistory
        )
        self.db = db
        self.NativeProduct = NativeProduct
        self.NativeProject = NativeProject
        self.NativeEnvironment = NativeEnvironment
        self.NativeTest = NativeTest
        self.NativeFinding = NativeFinding
        self.NativeTestImport = NativeTestImport
        self.NativeProjectNameHistory = NativeProjectNameHistory

        from services.import_service import ImportService
        from services.project_policy_service import ProjectPolicyService, ProjectExcludedError
        self.ImportService = ImportService
        self.ProjectPolicyService = ProjectPolicyService
        self.ProjectExcludedError = ProjectExcludedError

        # Configure settings: "Research and Development" is excluded
        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('EXCLUDED_TYPES', 'Research and Development', 'Excluded types')
        settings.set('INCLUDED_PROJECTS', '', 'Included project exceptions')

        # Create portfolios
        self.port_excluded = NativeProduct(name="Research and Development")
        self.port_allowed = NativeProduct(name="Core Banking")
        self.db.session.add_all([self.port_excluded, self.port_allowed])
        self.db.session.flush()

        # Create Project #45 (the synthetic counterpart of the user's reported project)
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

        # Create Environment for Project-45
        self.env_45 = NativeEnvironment(
            product_id=self.proj_45.id,
            name="Production",
        )
        self.db.session.add(self.env_45)
        self.db.session.commit()

        # Create API Token with 'import' scope
        from models.dashboard import ApiToken
        from services.api_token_service import hash_token
        self.token_raw = "secops_test_token_secret_12345"
        self.token_hash = hash_token(self.token_raw)
        self.token_obj = ApiToken(
            token_prefix=self.token_raw[:8],
            token_hash=self.token_hash,
            name="CI Test Token",
            created_by_email="ci@example.com",
            scopes="import",
            all_projects=True,  # TOK-01: these tests are about the exclusion policy, not token scope
        )
        self.db.session.add(self.token_obj)
        self.db.session.commit()

        self.auth_headers = {"X-API-Key": self.token_raw}

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.db.engine.dispose()
        self.ctx.pop()

    def _snapshot_counts(self):
        """Snapshot row counts of business tables to verify side-effect-free guarantees."""
        return {
            "products": self.db.session.query(self.NativeProject).count(),
            "portfolios": self.db.session.query(self.NativeProduct).count(),
            "environments": self.db.session.query(self.NativeEnvironment).count(),
            "tests": self.db.session.query(self.NativeTest).count(),
            "imports": self.db.session.query(self.NativeTestImport).count(),
            "findings": self.db.session.query(self.NativeFinding).count(),
        }

    def test_synthetic_45_api_import_rejected(self):
        """Synthetic #45: POST /api/v2/import-scan/ for excluded project returns 403 project_excluded."""
        before = self._snapshot_counts()

        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY, extra_fields={"product_name": "Project-45"}),
            content_type="multipart/form-data",
            headers=self.auth_headers,
        )

        self.assertEqual(resp.status_code, 403)
        body = resp.get_json()
        self.assertFalse(body["success"])
        self.assertEqual(body["code"], "project_excluded")
        self.assertEqual(body["project_name"], "Project-45")
        self.assertEqual(body["portfolio_name"], "Research and Development")
        self.assertEqual(body["reason_code"], "portfolio_excluded")

        after = self._snapshot_counts()
        self.assertEqual(before, after)

    def test_synthetic_45_api_reimport_rejected(self):
        """Synthetic #45: POST /api/v2/reimport-scan/ for excluded project returns 403 project_excluded."""
        before = self._snapshot_counts()

        resp = self.client.post(
            "/api/v2/reimport-scan/",
            data=_multipart(VALID_TRIVY, extra_fields={"product_name": "Project-45"}),
            content_type="multipart/form-data",
            headers=self.auth_headers,
        )

        self.assertEqual(resp.status_code, 403)
        body = resp.get_json()
        self.assertFalse(body["success"])
        self.assertEqual(body["code"], "project_excluded")

        after = self._snapshot_counts()
        self.assertEqual(before, after)

    def test_synthetic_45_direct_service_import_raises_excluded_error(self):
        """Direct call to ImportService.import_scan raises ProjectExcludedError with zero side-effects."""
        before = self._snapshot_counts()
        importer = self.ImportService(self.db.session)

        with self.assertRaises(self.ProjectExcludedError) as cm:
            importer.import_scan(
                product_name="Project-45",
                project_name="Production",
                environment_name="Production",
                scan_type="Trivy Scan",
                file_obj=io.BytesIO(VALID_TRIVY),
                filename="trivy.json",
            )

        err = cm.exception
        self.assertEqual(err.http_status, 403)
        self.assertEqual(err.code, "project_excluded")
        self.assertEqual(err.verdict.canonical_project_name, "Project-45")

        after = self._snapshot_counts()
        self.assertEqual(before, after)

    def test_synthetic_45_direct_service_reimport_raises_excluded_error(self):
        """Direct call to ImportService.reimport_scan raises ProjectExcludedError."""
        before = self._snapshot_counts()
        importer = self.ImportService(self.db.session)

        with self.assertRaises(self.ProjectExcludedError):
            importer.reimport_scan(
                product_name="Project-45",
                project_name="Production",
                environment_name="Production",
                scan_type="Trivy Scan",
                file_obj=io.BytesIO(VALID_TRIVY),
                filename="trivy.json",
            )

        after = self._snapshot_counts()
        self.assertEqual(before, after)

    def test_attempted_bypass_with_spoofed_product_type_name_is_rejected(self):
        """CI passing product_type_name='Core Banking' cannot evade Project #45's DB portfolio."""
        before = self._snapshot_counts()

        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(
                VALID_TRIVY,
                extra_fields={
                    "product_name": "Project-45",
                    "product_type_name": "Core Banking",  # Attempted bypass
                }
            ),
            content_type="multipart/form-data",
            headers=self.auth_headers,
        )

        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.get_json()["code"], "project_excluded")

        # Verify DB portfolio of Project #45 was NOT modified to Core Banking
        p = self.db.session.query(self.NativeProject).filter_by(name="Project-45").one()
        self.assertEqual(p.prod_type_id, self.port_excluded.id)

        after = self._snapshot_counts()
        self.assertEqual(before, after)

    def test_attempted_bypass_via_renamed_old_name_is_rejected(self):
        """CI targeting old name of an excluded project resolves to canonical project and is rejected."""
        # Record old name in history
        hist = self.NativeProjectNameHistory(
            product_id=self.proj_45.id,
            old_name="Project-45-Old-CI-Name",
            changed_at=datetime.now(timezone.utc),
        )
        self.db.session.add(hist)
        self.db.session.commit()

        before = self._snapshot_counts()

        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY, extra_fields={"product_name": "Project-45-Old-CI-Name"}),
            content_type="multipart/form-data",
            headers=self.auth_headers,
        )

        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.get_json()["code"], "project_excluded")

        after = self._snapshot_counts()
        self.assertEqual(before, after)

    def test_candidate_new_project_in_excluded_portfolio_aborted_before_creation(self):
        """Candidate new project with product_type_name in EXCLUDED_TYPES is rejected before creation."""
        before = self._snapshot_counts()

        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(
                VALID_TRIVY,
                extra_fields={
                    "product_name": "New-Secret-Tool",
                    "product_type_name": "Research and Development",
                }
            ),
            content_type="multipart/form-data",
            headers=self.auth_headers,
        )

        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.get_json()["code"], "project_excluded")

        after = self._snapshot_counts()
        self.assertEqual(before, after)
        self.assertIsNone(
            self.db.session.query(self.NativeProject).filter_by(name="New-Secret-Tool").first()
        )

    def test_included_projects_exception_allows_import(self):
        """When Project-45 is added to INCLUDED_PROJECTS, import succeeds cleanly."""
        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('INCLUDED_PROJECTS', 'Project-45', 'Included project exceptions')

        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY, extra_fields={"product_name": "Project-45"}),
            content_type="multipart/form-data",
            headers=self.auth_headers,
        )

        self.assertEqual(resp.status_code, 201)
        body = resp.get_json()
        self.assertEqual(body["scan_status"], "ok")

        # Verify finding was created
        finding = self.db.session.query(self.NativeFinding).filter_by(cve="CVE-2026-9999").first()
        self.assertIsNotNone(finding)

    def test_final_gate_rejection_rolls_back_and_dispatches_no_downstream_work(self):
        """A policy change detected after parsing has no business or async side effects."""
        before = self._snapshot_counts()
        excluded_at_commit = self.ProjectPolicyService.evaluate_project(
            self.proj_banking,
            excluded_types=['Core Banking'],
            included_projects=[],
        )

        with (
            patch.object(
                self.ProjectPolicyService,
                'lock_and_evaluate_project',
                return_value=excluded_at_commit,
            ),
            patch('services.siem_service.forward_finding_event') as siem_forward,
            patch('services.notification_service.NotificationService.schedule_scan_notification') as notify,
            patch('services.ai_review_service.trigger_batch_ai_review') as ai_review,
            patch('services.advisory_verdict_service.trigger_advisory_verdict_evaluation') as advisory,
        ):
            with self.assertRaises(self.ProjectExcludedError):
                self.ImportService(self.db.session).import_scan(
                    product_name='Banking-App',
                    product_type_name='Core Banking',
                    project_name='Production',
                    environment_name='Production',
                    scan_type='Trivy Scan',
                    file_obj=io.BytesIO(VALID_TRIVY),
                    filename='trivy.json',
                    test_title='Trivy Container Scan',
                    service='main-service',
                )

        self.assertEqual(before, self._snapshot_counts())
        siem_forward.assert_not_called()
        notify.assert_not_called()
        ai_review.assert_not_called()
        advisory.assert_not_called()
        # The rollback path must leave the caller's session usable.
        self.assertEqual(
            self.db.session.get(self.NativeProject, self.proj_banking.id).name,
            'Banking-App',
        )

    def test_audit_event_logged_on_rejection(self):
        """Rejection produces an isolated audit log record without dirtying or committing caller session."""
        from models.dashboard import AuditLog
        audit_before = self.db.session.query(AuditLog).filter_by(action="scan_import_rejected").count()

        resp = self.client.post(
            "/api/v2/import-scan/",
            data=_multipart(VALID_TRIVY, extra_fields={"product_name": "Project-45"}),
            content_type="multipart/form-data",
            headers=self.auth_headers,
        )
        self.assertEqual(resp.status_code, 403)

        audit_after = self.db.session.query(AuditLog).filter_by(action="scan_import_rejected").count()
        self.assertEqual(audit_after, audit_before + 1)

        latest_log = (
            self.db.session.query(AuditLog)
            .filter_by(action="scan_import_rejected")
            .order_by(AuditLog.id.desc())
            .first()
        )
        self.assertIn("Project-45", latest_log.detail)
        self.assertIn("Research and Development", latest_log.detail)
        self.assertEqual(latest_log.target_id, str(self.proj_45.id))
