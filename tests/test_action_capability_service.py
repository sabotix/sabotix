"""Tests for ActionCapabilityService (ACT-01).

Verifies centralized capability decisions across:
- Project actions (run scan, schedule, access, settings, new finding, export)
- Finding actions (false positive, risk acceptance, issues, notes, AI actions)
- Note actions (author vs non-author vs admin)
- Bulk actions (all-target permission verification and exclusion checks)
- Role inheritance and exclusion policy interactions
"""

import unittest
from datetime import datetime, timezone

from models import (
    db, User, NativeProduct, NativeProject, NativeEnvironment,
    NativeTest, NativeFinding, NativeAppUser, NativeProjectMember,
    SystemSetting
)
from models.native import NativeNote
from services.action_capability_service import ActionCapabilityService, CapabilityDecision
from tests import pg_support


class TestActionCapabilityService(unittest.TestCase):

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

        # Environments & Tests & Findings
        self.env_std = NativeEnvironment(name="prod", product_id=self.proj_standard.id, status="active")
        self.env_exc = NativeEnvironment(name="prod", product_id=self.proj_excluded.id, status="active")
        db.session.add_all([self.env_std, self.env_exc])
        db.session.flush()

        self.test_std = NativeTest(environment_id=self.env_std.id, title="Standard Scan")
        self.test_exc = NativeTest(environment_id=self.env_exc.id, title="Excluded Scan")
        db.session.add_all([self.test_std, self.test_exc])
        db.session.flush()

        self.finding_active = NativeFinding(
            test_id=self.test_std.id,
            title="Active Standard Finding",
            severity="High",
            active=True,
            false_p=False,
            risk_accepted=False,
        )
        self.finding_fp = NativeFinding(
            test_id=self.test_std.id,
            title="False Positive Finding",
            severity="High",
            active=False,
            false_p=True,
            risk_accepted=False,
        )
        self.finding_ra = NativeFinding(
            test_id=self.test_std.id,
            title="Risk Accepted Finding",
            severity="High",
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
        self.admin = User(id="u_admin", email="admin@example.com", name="Admin")
        self.admin.role = "admin"
        self.sec_admin = User(id="u_secadmin", email="secadmin@example.com", name="SecAdmin")
        self.sec_admin.role = "sec_admin"
        self.owner = User(id="u_owner", email="owner@example.com", name="Project Owner")
        self.owner.role = "user"
        self.maintainer = User(id="u_maint", email="maint@example.com", name="Project Maintainer")
        self.maintainer.role = "user"
        self.developer = User(id="u_dev", email="dev@example.com", name="Project Developer")
        self.developer.role = "user"
        self.viewer = User(id="u_viewer", email="viewer@example.com", name="Viewer Only")
        self.viewer.role = "viewer"

        db.session.add_all([self.admin, self.sec_admin, self.owner, self.maintainer, self.developer, self.viewer])
        db.session.flush()

        # NativeAppUsers
        for u in [self.admin, self.sec_admin, self.owner, self.maintainer, self.developer, self.viewer]:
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
        db.session.commit()

    def tearDown(self):
        db.session.rollback()
        db.session.remove()
        self.ctx.pop()

    # =========================================================================
    # 1. CapabilityDecision Basics
    # =========================================================================

    def test_capability_decision_truthiness_and_dict(self):
        d_allowed = CapabilityDecision(action="test.action", allowed=True, permitted=True, eligible=True, reason_code="ok")
        d_denied = CapabilityDecision(action="test.action", allowed=False, permitted=False, eligible=True, reason_code="denied")

        self.assertTrue(bool(d_allowed))
        self.assertFalse(bool(d_denied))

        as_dict = d_allowed.to_dict()
        self.assertEqual(as_dict['action'], "test.action")
        self.assertEqual(as_dict['allowed'], True)
        self.assertEqual(as_dict['reason_code'], "ok")

    # =========================================================================
    # 2. Project Action Capabilities across Roles & Grants
    # =========================================================================

    def test_project_capabilities_for_viewer(self):
        caps = ActionCapabilityService.get_project_capabilities(db.session, self.viewer, self.proj_standard.id)

        self.assertFalse(caps['run_scan'].allowed)
        self.assertEqual(caps['run_scan'].reason_code, 'insufficient_role')

        self.assertFalse(caps['schedule'].allowed)
        self.assertFalse(caps['manage_access'].allowed)
        self.assertFalse(caps['edit_settings'].allowed)
        self.assertFalse(caps['new_finding'].allowed)
        self.assertTrue(caps['export_suppressions'].allowed)

    def test_project_capabilities_for_developer(self):
        caps = ActionCapabilityService.get_project_capabilities(db.session, self.developer, self.proj_standard.id)

        self.assertTrue(caps['new_finding'].allowed)
        self.assertTrue(caps['run_scan'].allowed)         # MS-RUN-DEV-01: a developer starts a scan
        self.assertFalse(caps['schedule'].allowed)
        self.assertFalse(caps['manage_access'].allowed)
        self.assertFalse(caps['edit_settings'].allowed)

    def test_project_capabilities_for_maintainer(self):
        caps = ActionCapabilityService.get_project_capabilities(db.session, self.maintainer, self.proj_standard.id)

        self.assertTrue(caps['run_scan'].allowed)
        self.assertTrue(caps['schedule'].allowed)
        self.assertTrue(caps['edit_settings'].allowed)
        self.assertTrue(caps['new_finding'].allowed)
        # Maintainer cannot manage access (only owner or admin)
        self.assertFalse(caps['manage_access'].allowed)
        self.assertEqual(caps['manage_access'].reason_code, 'insufficient_role')

    def test_project_capabilities_for_owner(self):
        caps = ActionCapabilityService.get_project_capabilities(db.session, self.owner, self.proj_standard.id)

        self.assertTrue(caps['run_scan'].allowed)
        self.assertTrue(caps['schedule'].allowed)
        self.assertTrue(caps['edit_settings'].allowed)
        self.assertTrue(caps['new_finding'].allowed)
        self.assertTrue(caps['manage_access'].allowed)

    def test_project_capabilities_for_admin_and_secadmin(self):
        caps_admin = ActionCapabilityService.get_project_capabilities(db.session, self.admin, self.proj_standard.id)
        self.assertTrue(caps_admin['manage_access'].allowed)
        self.assertTrue(caps_admin['run_scan'].allowed)
        self.assertTrue(caps_admin['edit_settings'].allowed)

        caps_secadmin = ActionCapabilityService.get_project_capabilities(db.session, self.sec_admin, self.proj_standard.id)
        self.assertTrue(caps_secadmin['manage_access'].allowed)
        self.assertTrue(caps_secadmin['run_scan'].allowed)
        self.assertTrue(caps_secadmin['edit_settings'].allowed)
        self.assertTrue(caps_secadmin['new_finding'].allowed)
        # SecAdmin manages project access as on the Product panel (owner decision 2026-10-18)

    # =========================================================================
    # 3. Project Exclusion Boundary
    # =========================================================================

    def test_project_actions_blocked_when_project_is_excluded(self):
        # Even admin is blocked from scan intake and scheduling on excluded project
        dec_scan = ActionCapabilityService.can_project_run_scan(db.session, self.admin, self.proj_excluded.id)
        self.assertFalse(dec_scan.allowed)
        self.assertEqual(dec_scan.reason_code, 'project_excluded')

        dec_sched = ActionCapabilityService.can_project_schedule(db.session, self.admin, self.proj_excluded.id)
        self.assertFalse(dec_sched.allowed)
        self.assertEqual(dec_sched.reason_code, 'project_excluded')

        dec_new = ActionCapabilityService.can_project_new_finding(db.session, self.admin, self.proj_excluded.id)
        self.assertFalse(dec_new.allowed)
        self.assertEqual(dec_new.reason_code, 'project_excluded')

    # =========================================================================
    # 4. Finding Action Capabilities
    # =========================================================================

    def test_finding_capabilities_on_active_finding(self):
        caps_dev = ActionCapabilityService.get_finding_capabilities(db.session, self.developer, self.finding_active)
        self.assertTrue(caps_dev['mark_false_positive'].allowed)
        self.assertFalse(caps_dev['revert_false_positive'].allowed)
        self.assertTrue(caps_dev['request_risk_acceptance'].allowed)
        self.assertFalse(caps_dev['revert_risk_acceptance'].allowed)
        self.assertTrue(caps_dev['create_issue'].allowed)
        self.assertTrue(caps_dev['add_note'].allowed)

        caps_viewer = ActionCapabilityService.get_finding_capabilities(db.session, self.viewer, self.finding_active)
        self.assertFalse(caps_viewer['mark_false_positive'].allowed)
        self.assertEqual(caps_viewer['mark_false_positive'].reason_code, 'insufficient_role')
        self.assertFalse(caps_viewer['request_risk_acceptance'].allowed)
        self.assertFalse(caps_viewer['create_issue'].allowed)
        self.assertTrue(caps_viewer['add_note'].allowed)

    def test_finding_capabilities_on_false_positive_finding(self):
        caps_dev = ActionCapabilityService.get_finding_capabilities(db.session, self.developer, self.finding_fp)
        # Cannot mark as FP again
        self.assertFalse(caps_dev['mark_false_positive'].allowed)
        self.assertEqual(caps_dev['mark_false_positive'].reason_code, 'already_false_positive')
        # Can revert FP
        self.assertTrue(caps_dev['revert_false_positive'].allowed)

    def test_closed_finding_stays_markable_false_positive(self):
        """A finding fixed by a rescan can still be corrected to FP (066eb7b);
        risk acceptance and issues stay closed to it."""
        closed = NativeFinding(test_id=self.test_std.id, title="Fixed by rescan", severity="High",
                               active=False, mitigated=datetime.now(timezone.utc).replace(tzinfo=None),
                               false_p=False, risk_accepted=False)
        db.session.add(closed)
        db.session.commit()
        caps_dev = ActionCapabilityService.get_finding_capabilities(db.session, self.developer, closed)
        self.assertTrue(caps_dev['mark_false_positive'].allowed)
        self.assertFalse(caps_dev['request_risk_acceptance'].allowed)
        self.assertEqual(caps_dev['request_risk_acceptance'].reason_code, 'already_closed')

    def test_finding_capabilities_on_risk_accepted_finding(self):
        caps_dev = ActionCapabilityService.get_finding_capabilities(db.session, self.developer, self.finding_ra)
        # Cannot request RA again
        self.assertFalse(caps_dev['request_risk_acceptance'].allowed)
        self.assertEqual(caps_dev['request_risk_acceptance'].reason_code, 'already_risk_accepted')
        # Can revert RA
        self.assertTrue(caps_dev['revert_risk_acceptance'].allowed)

    def test_finding_actions_blocked_on_excluded_project(self):
        dec_fp = ActionCapabilityService.can_finding_mark_false_positive(db.session, self.admin, self.finding_exc)
        self.assertFalse(dec_fp.allowed)
        self.assertEqual(dec_fp.reason_code, 'project_excluded')

        dec_ra = ActionCapabilityService.can_finding_request_risk_acceptance(db.session, self.admin, self.finding_exc)
        self.assertFalse(dec_ra.allowed)
        self.assertEqual(dec_ra.reason_code, 'project_excluded')

    # =========================================================================
    # 5. Note Edit and Delete Capabilities
    # =========================================================================

    def test_note_author_and_admin_capabilities(self):
        dev_native = db.session.query(NativeAppUser).filter_by(email=self.developer.email).first()
        viewer_native = db.session.query(NativeAppUser).filter_by(email=self.viewer.email).first()

        note_by_dev = NativeNote(
            finding_id=self.finding_active.id,
            entry="Developer analysis note",
            author_id=dev_native.id,
            date=datetime.now(timezone.utc),
        )
        db.session.add(note_by_dev)
        db.session.commit()

        # Developer (author) can edit and delete
        self.assertTrue(ActionCapabilityService.can_note_edit(db.session, self.developer, note_by_dev).allowed)
        self.assertTrue(ActionCapabilityService.can_note_delete(db.session, self.developer, note_by_dev).allowed)

        # Viewer (non-author) cannot edit or delete
        dec_v_edit = ActionCapabilityService.can_note_edit(db.session, self.viewer, note_by_dev)
        self.assertFalse(dec_v_edit.allowed)
        self.assertEqual(dec_v_edit.reason_code, 'not_note_author')

        dec_v_del = ActionCapabilityService.can_note_delete(db.session, self.viewer, note_by_dev)
        self.assertFalse(dec_v_del.allowed)
        self.assertEqual(dec_v_del.reason_code, 'not_note_author')

        # Admin can edit and delete any note
        self.assertTrue(ActionCapabilityService.can_note_edit(db.session, self.admin, note_by_dev).allowed)
        self.assertTrue(ActionCapabilityService.can_note_delete(db.session, self.admin, note_by_dev).allowed)

    # =========================================================================
    # 6. Bulk Action Capabilities
    # =========================================================================

    def test_bulk_action_capabilities(self):
        # Developer has grant on proj_standard, but not on proj_other
        proj_other = NativeProject(name="other-proj", prod_type_id=self.port_standard.id)
        db.session.add(proj_other)
        db.session.commit()

        # Mixed targets: proj_standard + proj_other -> rejected for developer
        dec_mixed = ActionCapabilityService.can_bulk_action(
            db.session, self.developer, [self.proj_standard.id, proj_other.id], 'false_positive'
        )
        self.assertFalse(dec_mixed.allowed)
        self.assertEqual(dec_mixed.reason_code, 'insufficient_role')

        # Single target proj_standard -> allowed for developer
        dec_single = ActionCapabilityService.can_bulk_action(
            db.session, self.developer, [self.proj_standard.id], 'false_positive'
        )
        self.assertTrue(dec_single.allowed)

        # Excluded target -> rejected even for admin
        dec_exc = ActionCapabilityService.can_bulk_action(
            db.session, self.admin, [self.proj_standard.id, self.proj_excluded.id], 'false_positive'
        )
        self.assertFalse(dec_exc.allowed)
        self.assertEqual(dec_exc.reason_code, 'project_excluded')

        # Create issue without gitlab token -> rejected
        self.settings.set('GITLAB_API_TOKEN', '', 'Clear token')
        dec_no_issue = ActionCapabilityService.can_bulk_action(
            db.session, self.admin, [self.proj_standard.id], 'create_issue'
        )
        self.assertFalse(dec_no_issue.allowed)
        self.assertEqual(dec_no_issue.reason_code, 'missing_gitlab_token')
