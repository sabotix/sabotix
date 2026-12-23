"""Tests for Project, Finding, and Note Action Visibility in Details Views (ACT-02).

Verifies that UI rendering in templates/project.html and templates/finding.html
strictly matches backend authorization rules via ActionCapabilityService:
- Project Access / Settings / New Finding button & modal visibility per role and exclusion
- Finding Edit / Issue / False Positive / Risk Acceptance controls & modals per state and role
- Note Edit / Delete dropdown and modal visibility (author/admin vs other users)
- Finding note endpoint cross-finding association verification
- Excluded project finding creation prevention
"""

import unittest
from datetime import datetime, timezone

from models import (
    db, User, NativeProduct, NativeProject, NativeEnvironment,
    NativeTest, NativeFinding, NativeAppUser, NativeProjectMember,
    SystemSetting
)
from models.native import NativeNote
from services.action_capability_service import ActionCapabilityService
from tests import pg_support


class TestActionVisibilityDetail(unittest.TestCase):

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
        self.proj_standard = NativeProject(name="core-banking", prod_type_id=self.port_standard.id)
        self.proj_excluded = NativeProject(name="rnd-lab", prod_type_id=self.port_excluded.id)
        db.session.add_all([self.proj_standard, self.proj_excluded])
        db.session.flush()

        # Environments & Tests
        self.env_std = NativeEnvironment(name="prod", product_id=self.proj_standard.id, status="active")
        self.env_exc = NativeEnvironment(name="prod", product_id=self.proj_excluded.id, status="active")
        db.session.add_all([self.env_std, self.env_exc])
        db.session.flush()

        self.test_std = NativeTest(environment_id=self.env_std.id, title="Standard Scan")
        self.test_exc = NativeTest(environment_id=self.env_exc.id, title="Excluded Scan")
        db.session.add_all([self.test_std, self.test_exc])
        db.session.flush()

        # Findings
        self.finding_active = NativeFinding(
            test_id=self.test_std.id,
            title="Active SQL Injection",
            severity="High",
            active=True,
            false_p=False,
            risk_accepted=False,
        )
        self.finding_fp = NativeFinding(
            test_id=self.test_std.id,
            title="FP XSS Finding",
            severity="Medium",
            active=False,
            false_p=True,
            risk_accepted=False,
        )
        self.finding_ra = NativeFinding(
            test_id=self.test_std.id,
            title="RA Insecure Cookie",
            severity="Low",
            active=False,
            false_p=False,
            risk_accepted=True,
        )
        self.finding_exc = NativeFinding(
            test_id=self.test_exc.id,
            title="Excluded Finding",
            severity="High",
            active=True,
            false_p=False,
            risk_accepted=False,
        )
        db.session.add_all([self.finding_active, self.finding_fp, self.finding_ra, self.finding_exc])
        db.session.flush()

        # Users
        self.admin = User(id="u_admin", email="admin@example.com", name="Admin User")
        self.admin.role = "admin"
        self.sec_admin = User(id="u_secadmin", email="secadmin@example.com", name="SecAdmin User")
        self.sec_admin.role = "sec_admin"
        self.owner = User(id="u_owner", email="owner@example.com", name="Project Owner")
        self.owner.role = "user"
        self.maintainer = User(id="u_maint", email="maint@example.com", name="Project Maintainer")
        self.maintainer.role = "user"
        self.developer = User(id="u_dev", email="dev@example.com", name="Project Developer")
        self.developer.role = "user"
        self.viewer = User(id="u_viewer", email="viewer@example.com", name="Viewer User")
        self.viewer.role = "viewer"
        self.po_nogrant = User(id="u_po", email="po@example.com", name="Product Owner No Grant")
        self.po_nogrant.role = "po"

        db.session.add_all([
            self.admin, self.sec_admin, self.owner, self.maintainer,
            self.developer, self.viewer, self.po_nogrant
        ])
        db.session.flush()

        # NativeAppUsers
        for u in [self.admin, self.sec_admin, self.owner, self.maintainer, self.developer, self.viewer, self.po_nogrant]:
            db.session.add(NativeAppUser(
                email=u.email,
                username=u.id,
                first_name=u.name,
            ))
        db.session.flush()

        # Project Member Grants on proj_standard
        db.session.add(NativeProjectMember(product_id=self.proj_standard.id, user_id=self.owner.id, access_level="owner"))
        db.session.add(NativeProjectMember(product_id=self.proj_standard.id, user_id=self.maintainer.id, access_level="maintainer"))
        db.session.add(NativeProjectMember(product_id=self.proj_standard.id, user_id=self.developer.id, access_level="developer"))

        # Create notes
        self.app_user_dev = db.session.query(NativeAppUser).filter_by(email=self.developer.email).first()
        self.app_user_maint = db.session.query(NativeAppUser).filter_by(email=self.maintainer.email).first()

        self.note_by_dev = NativeNote(
            finding_id=self.finding_active.id,
            author_id=self.app_user_dev.id,
            entry="Developer note entry",
            date=datetime.now(timezone.utc)
        )
        self.note_by_maint = NativeNote(
            finding_id=self.finding_active.id,
            author_id=self.app_user_maint.id,
            entry="Maintainer note entry",
            date=datetime.now(timezone.utc)
        )
        # Note on another finding
        self.note_other_finding = NativeNote(
            finding_id=self.finding_fp.id,
            author_id=self.app_user_dev.id,
            entry="Note on FP finding",
            date=datetime.now(timezone.utc)
        )
        db.session.add_all([self.note_by_dev, self.note_by_maint, self.note_other_finding])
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
    # Project Detail Visibility Tests
    # =========================================================================

    def test_project_page_viewer_cannot_see_mutation_actions(self):
        """Viewer without project grant sees read-only export/guide but no Access, Settings, New Finding."""
        self._login(self.viewer)
        res = self.client.get(f"/project/{self.proj_standard.id}")
        self.assertEqual(res.status_code, 200)
        html = res.data.decode("utf-8")

        # Must not see mutation buttons or modals
        self.assertNotIn('data-bs-target="#projectAccessModal"', html)
        self.assertNotIn('id="projectAccessModal"', html)
        self.assertNotIn('data-bs-target="#productSettingsModal"', html)
        self.assertNotIn('id="productSettingsModal"', html)
        self.assertNotIn('New finding', html)
        self.assertNotIn(f"/product/{self.proj_standard.id}/finding/new", html)

        # Must see allowed read-only actions
        self.assertIn('Export JSON', html)
        self.assertIn('Suppressions XML', html)
        self.assertIn('Developer Guide', html)

    def test_project_page_po_without_grant_cannot_see_settings(self):
        """Global 'po' without project grant must not see Settings button or modal."""
        self._login(self.po_nogrant)
        res = self.client.get(f"/project/{self.proj_standard.id}")
        self.assertEqual(res.status_code, 200)
        html = res.data.decode("utf-8")

        self.assertNotIn('data-bs-target="#productSettingsModal"', html)
        self.assertNotIn('id="productSettingsModal"', html)

    def test_project_page_maintainer_sees_settings_and_new_finding_but_not_access(self):
        """Maintainer sees Settings and New Finding, but not Access management (owner/admin only)."""
        self._login(self.maintainer)
        res = self.client.get(f"/project/{self.proj_standard.id}")
        self.assertEqual(res.status_code, 200)
        html = res.data.decode("utf-8")

        # Settings
        self.assertIn('data-bs-target="#productSettingsModal"', html)
        self.assertIn('id="productSettingsModal"', html)

        # New finding
        self.assertIn('New finding', html)
        self.assertIn(f"/product/{self.proj_standard.id}/finding/new", html)

        # Access (owner/admin only)
        self.assertNotIn('data-bs-target="#projectAccessModal"', html)
        self.assertNotIn('id="projectAccessModal"', html)

    def test_project_page_owner_sees_access_and_settings(self):
        """Project Owner sees Access modal, Settings modal, and New Finding."""
        self._login(self.owner)
        res = self.client.get(f"/project/{self.proj_standard.id}")
        self.assertEqual(res.status_code, 200)
        html = res.data.decode("utf-8")

        self.assertIn('data-bs-target="#projectAccessModal"', html)
        self.assertIn('id="projectAccessModal"', html)
        self.assertIn('data-bs-target="#productSettingsModal"', html)
        self.assertIn('New finding', html)

    def test_project_page_excluded_project_no_new_finding(self):
        """On excluded project, page returns 404 policy explanation and New Finding button is hidden."""
        self._login(self.admin)
        res = self.client.get(f"/project/{self.proj_excluded.id}")
        self.assertEqual(res.status_code, 404)
        html = res.data.decode("utf-8")

        self.assertNotIn("New finding", html)
        self.assertNotIn(f"/product/{self.proj_excluded.id}/finding/new", html)
        self.assertIn("is excluded from active monitoring by policy", html)

    def test_direct_post_new_finding_on_excluded_project_rejected(self):
        """Direct POST to create finding on excluded project is rejected."""
        self._login(self.admin)
        res = self.client.post(f"/product/{self.proj_excluded.id}/finding/new", data={
            'title': 'Test Vulnerability',
            'severity': 'High',
            'description': 'Test description',
            'environment_id': self.env_exc.id
        }, follow_redirects=False)
        self.assertEqual(res.status_code, 302)

        # Follow redirect to verify policy explanation
        res_follow = self.client.get(res.headers["Location"])
        self.assertEqual(res_follow.status_code, 404)
        self.assertIn("is excluded from active monitoring by policy", res_follow.data.decode("utf-8"))

        # Verify finding was NOT created in DB
        created = db.session.query(NativeFinding).filter_by(title='Test Vulnerability').first()
        self.assertIsNone(created)

    # =========================================================================
    # Finding Detail Visibility Tests
    # =========================================================================

    def test_finding_page_viewer_cannot_see_mutation_actions(self):
        """Viewer sees overview and notes, but cannot see Edit, Issue, FP, RA, Classify, or Tag buttons."""
        self._login(self.viewer)
        res = self.client.get(f"/finding/{self.finding_active.id}")
        self.assertEqual(res.status_code, 200)
        html = res.data.decode("utf-8")

        # Edit button
        self.assertNotIn(f"/finding/{self.finding_active.id}/edit", html)

        # Create issue button and modal
        self.assertNotIn('data-bs-target="#createIssueModal"', html)
        self.assertNotIn('id="createIssueModal"', html)

        # False positive modal and button
        self.assertNotIn('data-bs-target="#advancedFalsePositiveModal"', html)
        self.assertNotIn('id="advancedFalsePositiveModal"', html)

        # Risk acceptance modal and button
        self.assertNotIn('data-bs-target="#advancedRiskAcceptanceModal"', html)
        self.assertNotIn('id="advancedRiskAcceptanceModal"', html)

        # Source classification overrides
        self.assertNotIn(f"/finding/{self.finding_active.id}/classify", html)

        # Add tag buttons
        self.assertNotIn('id="add-tag-open"', html)

        # Read-only information remains visible
        self.assertIn("Active SQL Injection", html)
        self.assertIn("Developer note entry", html)

    def test_finding_page_developer_sees_active_finding_actions(self):
        """Developer sees Edit (which carries Classify), Create Issue, Mark FP, Request RA, and Tags on active finding."""
        self._login(self.developer)
        res = self.client.get(f"/finding/{self.finding_active.id}")
        self.assertEqual(res.status_code, 200)
        html = res.data.decode("utf-8")

        self.assertIn(f"/finding/{self.finding_active.id}/edit", html)
        self.assertIn('data-bs-target="#createIssueModal"', html)
        self.assertIn('id="createIssueModal"', html)
        self.assertIn('data-bs-target="#advancedFalsePositiveModal"', html)
        self.assertIn('id="advancedFalsePositiveModal"', html)
        self.assertIn('data-bs-target="#advancedRiskAcceptanceModal"', html)
        self.assertIn('id="advancedRiskAcceptanceModal"', html)
        # Source classification moved from the finding page to the edit page.
        self.assertNotIn(f"/finding/{self.finding_active.id}/classify", html)
        edit_html = self.client.get(f"/finding/{self.finding_active.id}/edit").data.decode("utf-8")
        self.assertIn('name="source_type"', edit_html)
        self.assertIn('id="add-tag-open"', html)

    def test_finding_page_fp_finding_shows_revert_not_mark(self):
        """On already False Positive finding, developer sees Revert False Positive, not Mark FP button/modal."""
        self._login(self.developer)
        res = self.client.get(f"/finding/{self.finding_fp.id}")
        self.assertEqual(res.status_code, 200)
        html = res.data.decode("utf-8")

        self.assertIn("Revert False Positive", html)
        self.assertNotIn('data-bs-target="#advancedFalsePositiveModal"', html)
        self.assertNotIn('id="advancedFalsePositiveModal"', html)

    def test_finding_page_ra_finding_shows_revert_not_request(self):
        """On already Risk Accepted finding, developer sees Revert RA, not Request RA button/modal."""
        self._login(self.developer)
        res = self.client.get(f"/finding/{self.finding_ra.id}")
        self.assertEqual(res.status_code, 200)
        html = res.data.decode("utf-8")

        self.assertIn("Revert Risk Acceptance", html)
        self.assertNotIn('data-bs-target="#advancedRiskAcceptanceModal"', html)
        self.assertNotIn('id="advancedRiskAcceptanceModal"', html)

    # =========================================================================
    # Note Action Visibility & Cross-Finding Association Tests
    # =========================================================================

    def test_note_actions_visible_only_to_author_or_admin(self):
        """Note dropdown is visible only to the note author or an admin; non-authors see no dropdown."""
        # 1. Developer logged in: can edit/delete their own note, but NOT maintainer's note
        self._login(self.developer)
        res = self.client.get(f"/finding/{self.finding_active.id}")
        self.assertEqual(res.status_code, 200)
        html = res.data.decode("utf-8")

        # Dev note has edit & delete
        self.assertIn(f"/finding/{self.finding_active.id}/note/{self.note_by_dev.id}/delete", html)
        self.assertIn(f'data-note-id="{self.note_by_dev.id}"', html)

        # Maint note does NOT have edit or delete for Dev
        self.assertNotIn(f"/finding/{self.finding_active.id}/note/{self.note_by_maint.id}/delete", html)
        self.assertNotIn(f'data-note-id="{self.note_by_maint.id}"', html)

        # 2. Viewer logged in: sees neither dropdown
        self._login(self.viewer)
        res = self.client.get(f"/finding/{self.finding_active.id}")
        html = res.data.decode("utf-8")
        self.assertNotIn(f"/finding/{self.finding_active.id}/note/{self.note_by_dev.id}/delete", html)
        self.assertNotIn(f"/finding/{self.finding_active.id}/note/{self.note_by_maint.id}/delete", html)
        self.assertNotIn('id="editNoteModal"', html)

        # 3. Admin logged in: sees dropdowns for both notes
        self._login(self.admin)
        res = self.client.get(f"/finding/{self.finding_active.id}")
        html = res.data.decode("utf-8")
        self.assertIn(f"/finding/{self.finding_active.id}/note/{self.note_by_dev.id}/delete", html)
        self.assertIn(f"/finding/{self.finding_active.id}/note/{self.note_by_maint.id}/delete", html)

    def test_cross_finding_note_edit_rejected(self):
        """Attempting to edit a note via a finding URL it doesn't belong to is rejected."""
        self._login(self.developer)
        # note_other_finding belongs to finding_fp, attempt to edit it through finding_active
        res = self.client.post(
            f"/finding/{self.finding_active.id}/note/{self.note_other_finding.id}/edit",
            data={'note': 'Tampered note'},
            follow_redirects=True
        )
        html = res.data.decode("utf-8")
        self.assertIn("You do not have permission to edit this note", html)

        # Verify entry was NOT modified
        reloaded = db.session.get(NativeNote, self.note_other_finding.id)
        self.assertEqual(reloaded.entry, "Note on FP finding")

    def test_cross_finding_note_delete_rejected(self):
        """Attempting to delete a note via a finding URL it doesn't belong to is rejected."""
        self._login(self.developer)
        res = self.client.post(
            f"/finding/{self.finding_active.id}/note/{self.note_other_finding.id}/delete",
            follow_redirects=True
        )
        html = res.data.decode("utf-8")
        self.assertIn("You do not have permission to delete this note", html)

        # Verify note still exists
        reloaded = db.session.get(NativeNote, self.note_other_finding.id)
        self.assertIsNotNone(reloaded)


if __name__ == '__main__':
    unittest.main()
