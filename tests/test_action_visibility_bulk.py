"""Tests for Bulk Navigation & Action Alignment (ACT-03).

Verifies that UI rendering in workbench views (/findings, /triage, /my-queue)
and project details view (/project/<id>) strictly matches backend capability
decisions via ActionCapabilityService:
- Table selectAll and row selection checkboxes rendered only when can_bulk is True.
- Floating bulk action bar and status modal rendered only when user has bulk capabilities.
- "Select all N matching" only offered when scope is strictly permitted.
- Backend bulk_action route strictly enforces ActionCapabilityService.can_bulk_action.
"""

import json
import unittest
from datetime import datetime, timezone
from urllib.parse import urlencode

from models import (
    db, User, NativeProduct, NativeProject, NativeEnvironment,
    NativeTest, NativeFinding, NativeAppUser, NativeProjectMember,
    SystemSetting
)
from services.action_capability_service import ActionCapabilityService
from tests import pg_support


class TestActionVisibilityBulk(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        # System settings
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.settings.set('MANUAL_SCAN_ENABLED', 'true', 'Enable manual scans')
        self.settings.set('MANUAL_SCAN_CALLBACK_BASE_URL', 'http://secops-center.default.svc.cluster.local', 'Callback base url')
        self.settings.set('EXCLUDED_TYPES', 'Research and Development', 'Excluded types')
        self.settings.set('INCLUDED_PROJECTS', '', 'Exceptions')
        self.settings.set('GITLAB_API_TOKEN', 'glpat-dummy-token', 'GitLab token')

        # Portfolios
        self.port_standard = NativeProduct(name="Standard Banking")
        self.port_excluded = NativeProduct(name="Research and Development")
        db.session.add_all([self.port_standard, self.port_excluded])
        db.session.flush()

        # Projects
        self.proj_a = NativeProject(name="project-alpha", prod_type_id=self.port_standard.id)
        self.proj_b = NativeProject(name="project-beta", prod_type_id=self.port_standard.id)
        self.proj_exc = NativeProject(name="rnd-lab", prod_type_id=self.port_excluded.id)
        db.session.add_all([self.proj_a, self.proj_b, self.proj_exc])
        db.session.flush()

        # Environments & Tests
        self.env_a = NativeEnvironment(name="prod", product_id=self.proj_a.id, status="active")
        self.env_b = NativeEnvironment(name="prod", product_id=self.proj_b.id, status="active")
        self.env_exc = NativeEnvironment(name="prod", product_id=self.proj_exc.id, status="active")
        db.session.add_all([self.env_a, self.env_b, self.env_exc])
        db.session.flush()

        self.test_a = NativeTest(environment_id=self.env_a.id, title="Alpha Scan")
        self.test_b = NativeTest(environment_id=self.env_b.id, title="Beta Scan")
        self.test_exc = NativeTest(environment_id=self.env_exc.id, title="Excluded Scan")
        db.session.add_all([self.test_a, self.test_b, self.test_exc])
        db.session.flush()

        # Findings
        self.finding_a1 = NativeFinding(
            test_id=self.test_a.id,
            title="Finding Alpha 1",
            severity="High",
            active=True,
            false_p=False,
            risk_accepted=False,
        )
        self.finding_a2 = NativeFinding(
            test_id=self.test_a.id,
            title="Finding Alpha 2",
            severity="Medium",
            active=True,
            false_p=False,
            risk_accepted=False,
        )
        self.finding_b1 = NativeFinding(
            test_id=self.test_b.id,
            title="Finding Beta 1",
            severity="Critical",
            active=True,
            false_p=False,
            risk_accepted=False,
        )
        self.finding_exc1 = NativeFinding(
            test_id=self.test_exc.id,
            title="Finding Excluded 1",
            severity="High",
            active=True,
            false_p=False,
            risk_accepted=False,
        )
        db.session.add_all([self.finding_a1, self.finding_a2, self.finding_b1, self.finding_exc1])
        db.session.flush()

        # Users
        self.admin = User(id="u_admin", email="admin@example.com", name="Admin User")
        self.admin.role = "admin"
        self.sec_admin = User(id="u_secadmin", email="secadmin@example.com", name="SecAdmin User")
        self.sec_admin.role = "sec_admin"

        self.user_mixed = User(id="u_mixed", email="mixed@example.com", name="Mixed Access User")
        self.user_mixed.role = "user"

        self.viewer_only = User(id="u_viewer", email="viewer@example.com", name="Viewer User")
        self.viewer_only.role = "viewer"

        db.session.add_all([self.admin, self.sec_admin, self.user_mixed, self.viewer_only])
        db.session.flush()

        # NativeAppUsers
        for u in [self.admin, self.sec_admin, self.user_mixed, self.viewer_only]:
            db.session.add(NativeAppUser(
                email=u.email,
                username=u.id,
                first_name=u.name,
            ))
        db.session.flush()

        # Project Member Grants
        # user_mixed: Developer on Project Alpha, Viewer on Project Beta
        db.session.add(NativeProjectMember(product_id=self.proj_a.id, user_id=self.user_mixed.id, access_level="developer"))
        db.session.add(NativeProjectMember(product_id=self.proj_b.id, user_id=self.user_mixed.id, access_level="viewer"))

        # viewer_only: Viewer on Project Alpha
        db.session.add(NativeProjectMember(product_id=self.proj_a.id, user_id=self.viewer_only.id, access_level="viewer"))

        db.session.commit()

    def tearDown(self):
        db.session.rollback()
        db.session.remove()
        self.ctx.pop()

    def _login(self, user):
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id)
            sess['_fresh'] = True

    # =========================================================================
    # Project Detail Page Bulk Visibility
    # =========================================================================

    def test_project_page_viewer_no_bulk_controls(self):
        """Viewer on project sees findings table but no row checkboxes, no selectAll, and no bulk action bar/modal."""
        self._login(self.viewer_only)
        res = self.client.get(f"/project/{self.proj_a.id}")
        self.assertEqual(res.status_code, 200)
        html = res.data.decode("utf-8")

        self.assertNotIn('id="selectAll"', html)
        self.assertNotIn('id="mobileSelectAll"', html)
        self.assertNotIn('class="form-check-input select-item"', html)
        self.assertNotIn('id="bulkActionBar"', html)
        self.assertNotIn('id="bulkStatusModal"', html)
        self.assertNotIn('id="bulkCreateIssueModal"', html)

    def test_project_page_developer_has_bulk_controls(self):
        """Developer on project sees row checkboxes, selectAll, floating bulk action bar, and modals."""
        self._login(self.user_mixed)
        res = self.client.get(f"/project/{self.proj_a.id}")
        self.assertEqual(res.status_code, 200)
        html = res.data.decode("utf-8")

        self.assertIn('id="selectAll"', html)
        self.assertIn('id="mobileSelectAll"', html)
        self.assertIn('class="form-check-input select-item"', html)
        self.assertIn(f'value="{self.finding_a1.id}"', html)
        self.assertIn('id="bulkActionBar"', html)
        self.assertIn('id="bulkStatusModal"', html)
        self.assertIn('id="bulkCreateIssueModal"', html)

    def test_project_page_excluded_project_no_bulk_controls(self):
        """Excluded project suppresses bulk actions and checkboxes even for admin (renders 404)."""
        self._login(self.admin)
        res = self.client.get(f"/project/{self.proj_exc.id}")
        self.assertEqual(res.status_code, 404)
        html = res.data.decode("utf-8")

        self.assertNotIn('id="selectAll"', html)
        self.assertNotIn('id="mobileSelectAll"', html)
        self.assertNotIn('class="form-check-input select-item"', html)
        self.assertNotIn('id="bulkActionBar"', html)
        self.assertNotIn('id="bulkStatusModal"', html)

    # =========================================================================
    # Workbench Views Bulk Visibility (/findings, /triage, /my-queue)
    # =========================================================================

    def test_workbench_viewer_has_no_checkboxes_or_bulk_bar(self):
        """Pure viewer browsing /findings has no select checkboxes or floating bulk bar."""
        self._login(self.viewer_only)
        res = self.client.get("/findings")
        self.assertEqual(res.status_code, 200)
        html = res.data.decode("utf-8")

        self.assertNotIn('id="selectAll"', html)
        self.assertNotIn('id="mobileSelectAll"', html)
        self.assertNotIn('class="form-check-input select-item"', html)
        self.assertNotIn('id="bulkActionBar"', html)
        self.assertNotIn('id="bulkStatusModal"', html)

    def test_workbench_mixed_access_row_checkbox_visibility(self):
        """User developer on Project A but viewer on Project B sees checkboxes ONLY for Project A rows."""
        self._login(self.user_mixed)
        res = self.client.get("/findings")
        self.assertEqual(res.status_code, 200)
        html = res.data.decode("utf-8")

        # Page has some bulk-capable findings, so selectAll and bulkActionBar appear
        self.assertIn('id="selectAll"', html)
        self.assertIn('id="bulkActionBar"', html)

        # Finding A1 (developer access) has checkbox
        self.assertIn(f'class="form-check-input select-item" type="checkbox" value="{self.finding_a1.id}"', html)

        # Finding B1 (viewer access) does NOT have checkbox
        self.assertNotIn(f'class="form-check-input select-item" type="checkbox" value="{self.finding_b1.id}"', html)

        # In unscoped view, can_select_all_matching is False
        self.assertNotIn('data-total-matching', html)

    def test_workbench_scoped_developer_enables_select_all_matching(self):
        """When scoped strictly to a project where user has developer access, select all matching is enabled."""
        self._login(self.user_mixed)
        res = self.client.get(f"/findings?product_id={self.proj_a.id}")
        self.assertEqual(res.status_code, 200)
        html = res.data.decode("utf-8")

        self.assertIn('id="bulkActionBar"', html)
        self.assertIn('data-total-matching', html)

    def test_workbench_triage_and_my_queue_visibility(self):
        """Workbench tabs /triage and /my-queue respect can_bulk capabilities."""
        # Viewer sees no checkboxes on /triage
        self._login(self.viewer_only)
        res = self.client.get("/triage")
        self.assertEqual(res.status_code, 200)
        html = res.data.decode("utf-8")
        self.assertNotIn('id="selectAll"', html)
        self.assertNotIn('id="bulkActionBar"', html)

        # Admin sees checkboxes and bulk bar on /triage
        self._login(self.admin)
        res = self.client.get("/triage")
        self.assertEqual(res.status_code, 200)
        html = res.data.decode("utf-8")
        self.assertIn('id="selectAll"', html)
        self.assertIn('id="bulkActionBar"', html)

        # Viewer sees no checkboxes on /my-queue
        self._login(self.viewer_only)
        res = self.client.get("/my-queue")
        self.assertEqual(res.status_code, 200)
        html = res.data.decode("utf-8")
        self.assertNotIn('id="selectAll"', html)
        self.assertNotIn('id="bulkActionBar"', html)

        # Mixed user (assigned to Project Alpha and Beta) sees checkboxes on /my-queue
        self._login(self.user_mixed)
        res = self.client.get("/my-queue")
        self.assertEqual(res.status_code, 200)
        html = res.data.decode("utf-8")
        self.assertIn('id="selectAll"', html)
        self.assertIn('id="bulkActionBar"', html)
        self.assertIn(f'class="form-check-input select-item" type="checkbox" value="{self.finding_a1.id}"', html)
        self.assertNotIn(f'class="form-check-input select-item" type="checkbox" value="{self.finding_b1.id}"', html)

    # =========================================================================
    # Backend Enforcement via ActionCapabilityService.can_bulk_action
    # =========================================================================

    def test_bulk_action_developer_rejected_for_viewer_finding(self):
        """POST /projects/bulk is rejected when user only has viewer privileges on one of the findings."""
        self._login(self.user_mixed)
        res = self.client.post("/projects/bulk", data={
            'action': 'false_p',
            'note': 'Attempting unauthorized FP',
            'finding_ids': json.dumps([self.finding_b1.id]),
        })
        self.assertEqual(res.status_code, 302)

        # Finding B1 must remain active and false_p=False
        db.session.expire_all()
        f_b1 = db.session.get(NativeFinding, self.finding_b1.id)
        self.assertFalse(f_b1.false_p)

    def test_bulk_action_rejected_for_excluded_project_finding(self):
        """POST /projects/bulk is rejected when targeting findings from an excluded project."""
        self._login(self.admin)
        res = self.client.post("/projects/bulk", data={
            'action': 'false_p',
            'note': 'Attempting FP on excluded finding',
            'finding_ids': json.dumps([self.finding_exc1.id]),
        })
        self.assertEqual(res.status_code, 302)

        # Excluded finding must NOT be changed
        db.session.expire_all()
        f_exc = db.session.get(NativeFinding, self.finding_exc1.id)
        self.assertFalse(f_exc.false_p)

    def test_bulk_action_developer_allowed_on_own_project(self):
        """POST /projects/bulk succeeds when user is developer on target findings and project is active."""
        self._login(self.user_mixed)
        res = self.client.post("/projects/bulk", data={
            'action': 'false_p',
            'note': 'Legitimate false positive justification',
            'finding_ids': json.dumps([self.finding_a1.id, self.finding_a2.id]),
        })
        self.assertEqual(res.status_code, 302)

        db.session.expire_all()
        f_a1 = db.session.get(NativeFinding, self.finding_a1.id)
        f_a2 = db.session.get(NativeFinding, self.finding_a2.id)
        self.assertTrue(f_a1.false_p)
        self.assertTrue(f_a2.false_p)


if __name__ == '__main__':
    unittest.main()
