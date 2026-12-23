"""
Risk Acceptance approval / dual-control workflow — service-level tests.
Uses per-test temp-file SQLite databases for proper isolation, following the
same pattern as tests/test_batch6_ra.py.
"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")


def _make_hierarchy(db, product_name="Prod A"):
    from models.native import (
        NativeProduct, NativeProject, NativeEngagement,
        NativeEnvironment, NativeScanTool, NativeTest,
    )
    pt = NativeProduct(name=f"Type for {product_name}")
    db.session.add(pt); db.session.flush()
    prod = NativeProject(name=product_name, prod_type_id=pt.id)
    db.session.add(prod); db.session.flush()
    proj = NativeEngagement(name=f"Proj for {product_name}", product_id=prod.id)
    db.session.add(proj); db.session.flush()
    # product_id as production has it (0 of 198 environments without product_id, 2026-10-17)
    env = NativeEnvironment(name="dev", project_id=proj.id, product_id=prod.id)
    db.session.add(env); db.session.flush()
    tool = db.session.query(NativeScanTool).filter_by(name="Trivy Scan").first()
    if not tool:
        tool = NativeScanTool(name="Trivy Scan")
        db.session.add(tool); db.session.flush()
    test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
    db.session.add(test); db.session.flush()
    return prod, test


def _make_finding(db, test_id, title="CVE-Finding", severity="High", risk_level="medium"):
    from models.native import NativeFinding
    # risk_level defaults to a scored, non-urgent value: the shared threat-intel
    # gate refuses to auto-accept an UNSCORED finding, so a fixture leaving it
    # None would block the auto-rule tests for the wrong reason. Pass
    # risk_level=None explicitly to exercise that refusal.
    f = NativeFinding(test_id=test_id, title=title, severity=severity, date=date.today(),
                      risk_level=risk_level)
    db.session.add(f); db.session.flush()
    return f

from tests import pg_support


class RiskApprovalServiceTestCase(unittest.TestCase):

    def setUp(self):

        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db, User
        self.db = _db

        from models.native import NativeAppUser, NativeProjectMember

        # Requester: a plain 'user' with 'developer' access to Prod A.
        self.requester = User(id="requester", name="Requester", email="requester@test.com")
        self.requester.role = "user"
        self.db.session.add(self.requester)

        # Approver: a plain 'user' with 'maintainer' access to Prod A.
        self.approver = User(id="approver", name="Approver", email="approver@test.com")
        self.approver.role = "user"
        self.db.session.add(self.approver)

        # Outsider: a plain 'user' with no access anywhere.
        self.outsider = User(id="outsider", name="Outsider", email="outsider@test.com")
        self.outsider.role = "user"
        self.db.session.add(self.outsider)

        # sec_admin with no explicit membership anywhere.
        self.secadmin = User(id="secadmin", name="SecAdmin", email="secadmin@test.com")
        self.secadmin.role = "sec_admin"
        self.db.session.add(self.secadmin)

        self.db.session.flush()

        for u in (self.requester, self.approver, self.outsider, self.secadmin):
            self.db.session.add(NativeAppUser(email=u.email, first_name=u.name, last_name="", username=u.id))
        self.db.session.commit()

        self.prod_a, self.test_a = _make_hierarchy(self.db, "Prod A")

        self.db.session.add(NativeProjectMember(product_id=self.prod_a.id, user_id=self.requester.id, access_level="developer"))
        self.db.session.add(NativeProjectMember(product_id=self.prod_a.id, user_id=self.approver.id, access_level="maintainer"))
        self.db.session.commit()

        from services.findings_service import FindingsService
        self.dojo_service = FindingsService(self.db.session)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -----------------------------------------------------------------------

    def test_create_pending_request_does_not_flip_finding(self):
        from services.risk_approval_service import create_pending_request
        f = _make_finding(self.db, self.test_a.id)

        ra, skipped = create_pending_request(
            self.db.session, self.requester, self.dojo_service, [f.id],
            name="Test RA", proof="justification",
        )

        self.assertIsNotNone(ra)
        self.assertEqual(skipped, [])
        self.assertEqual(ra.status, "pending")
        self.db.session.refresh(f)
        self.assertFalse(f.risk_accepted)
        self.assertTrue(f.active)

    def test_create_pending_request_skips_findings_without_access(self):
        from services.risk_approval_service import create_pending_request
        f = _make_finding(self.db, self.test_a.id)

        # Outsider has zero access to Prod A.
        ra, skipped = create_pending_request(
            self.db.session, self.outsider, self.dojo_service, [f.id],
            name="Test RA", proof="justification",
        )

        self.assertIsNone(ra)
        self.assertEqual(skipped, [f.id])

    def test_sec_admin_without_membership_can_still_request(self):
        """Regression: create_pending_request did its own inline
        get_product_access_level() check with no admin/sec_admin bypass —
        unlike is_eligible_approver (which sec_admin always passes), a
        sec_admin with no direct/team membership on the finding's product
        fell back to 'viewer' and got silently skipped, so requesting risk
        acceptance failed with a generic "no access" error even though that
        same sec_admin is always eligible to approve/reject it."""
        from services.risk_approval_service import create_pending_request
        f = _make_finding(self.db, self.test_a.id)

        ra, skipped = create_pending_request(
            self.db.session, self.secadmin, self.dojo_service, [f.id],
            name="Test RA", proof="justification",
        )

        self.assertIsNotNone(ra)
        self.assertEqual(skipped, [])

    def test_approve_request_flips_finding_and_sets_status(self):
        from services.risk_approval_service import create_pending_request, approve_request
        f = _make_finding(self.db, self.test_a.id)
        ra, _ = create_pending_request(self.db.session, self.requester, self.dojo_service, [f.id], name="RA", proof="j")

        ok, reason = approve_request(self.db.session, ra.id, self.approver, self.dojo_service, app=None)

        self.assertTrue(ok, reason)
        self.db.session.refresh(f)
        self.assertTrue(f.risk_accepted)
        self.assertFalse(f.active)
        self.db.session.refresh(ra)
        self.assertEqual(ra.status, "approved")
        self.assertIsNotNone(ra.approved_at)

    def test_approve_request_comments_and_sets_due_date_on_linked_issue(self):
        """A risk acceptance is a time-bound deferral, not a resolution -- the
        linked tracker issue (if any) stays open (see
        services.issue_sync_service.sync_single_finding's "Risk Accepted"
        branch) but gets a comment with the acceptance's justification and
        its due date pushed to the RA's own expiration date, replacing the
        now-irrelevant original SLA due date."""
        from datetime import date, timedelta
        from unittest.mock import MagicMock, patch
        from services.risk_approval_service import create_pending_request, approve_request
        from models import IssueLink

        f = _make_finding(self.db, self.test_a.id)
        expiry = date.today() + timedelta(days=30)
        ra, _ = create_pending_request(
            self.db.session, self.requester, self.dojo_service, [f.id],
            name="RA", proof="accepted for now", expiration_date=expiry,
        )
        self.db.session.add(IssueLink(
            finding_id=f.id, tracker_type='gitlab', issue_number='7',
            tracker_project_ref='group/proj', status='opened',
        ))
        self.db.session.commit()

        mock_tracker = MagicMock()
        mock_tracker.add_comment.return_value = (True, '')
        mock_tracker.update_issue_due_date.return_value = (True, '')

        with patch('services.issue_tracker.registry.get_tracker', return_value=mock_tracker):
            ok, reason = approve_request(self.db.session, ra.id, self.approver, self.dojo_service, app=None)
            self.assertTrue(ok, reason)
            # INTG-02 part B (R3): the approval waits for no tracker; the comment and the due date are
            # obligations the delivery job posts. One run of it, then the same assertions as before.
            mock_tracker.add_comment.assert_not_called()
            from services.issue_delivery_service import Pacer, deliver_issue_obligations
            clock = [1000.0]

            def sleep(seconds):
                clock[0] += seconds
            deliver_issue_obligations(self.app, owner='ra-test', clock=lambda: clock[0],
                                      pacer=Pacer(clock=lambda: clock[0], sleep=sleep), recover=False)

        mock_tracker.add_comment.assert_called_once()
        comment_text = mock_tracker.add_comment.call_args[0][2]
        self.assertIn("Risk Accepted", comment_text)
        self.assertIn(expiry.isoformat(), comment_text)
        mock_tracker.update_issue_due_date.assert_called_once_with('group/proj', '7', expiry.isoformat())

        # And the issue itself was never closed.
        link = self.db.session.query(IssueLink).filter_by(finding_id=f.id).first()
        self.assertEqual(link.status, 'opened')
        mock_tracker.close_issue.assert_not_called()

    def test_approve_request_permanent_skips_issue_comment(self):
        """A permanent (no expiration_date) acceptance has no future re-review
        coming, so approve_request() must NOT post the "stays open" comment --
        trigger_finding_sync() (called separately, always) is what closes the
        linked issue for a permanent acceptance, via
        _is_permanently_risk_accepted() in sync_single_finding()."""
        from unittest.mock import MagicMock, patch
        from services.risk_approval_service import create_pending_request, approve_request
        from models import IssueLink

        f = _make_finding(self.db, self.test_a.id)
        ra, _ = create_pending_request(
            self.db.session, self.requester, self.dojo_service, [f.id],
            name="RA", proof="accepted forever", expiration_date=None,
        )
        self.db.session.add(IssueLink(
            finding_id=f.id, tracker_type='gitlab', issue_number='9',
            tracker_project_ref='group/proj', status='opened',
        ))
        self.db.session.commit()

        with patch('services.issue_sync_service.sync_risk_acceptance_issue_comment') as mock_sync_comment:
            ok, reason = approve_request(self.db.session, ra.id, self.approver, self.dojo_service, app=None)

        self.assertTrue(ok, reason)
        mock_sync_comment.assert_not_called()

    def test_self_approval_is_always_blocked(self):
        """The requester can never approve their own request — not even as sec_admin/admin."""
        from services.risk_approval_service import create_pending_request, approve_request
        from models import User
        f = _make_finding(self.db, self.test_a.id)
        ra, _ = create_pending_request(self.db.session, self.requester, self.dojo_service, [f.id], name="RA", proof="j")

        # Same person, even if they were sec_admin, must not be able to approve their own request.
        self.requester.role = "sec_admin"
        ok, reason = approve_request(self.db.session, ra.id, self.requester, self.dojo_service, app=None)

        self.assertFalse(ok)
        self.assertIn("own", reason.lower())
        self.db.session.refresh(f)
        self.assertFalse(f.risk_accepted)
        self.assertTrue(f.active)

    def test_reject_request_does_not_touch_finding(self):
        from services.risk_approval_service import create_pending_request, reject_request
        f = _make_finding(self.db, self.test_a.id)
        ra, _ = create_pending_request(self.db.session, self.requester, self.dojo_service, [f.id], name="RA", proof="j")

        ok, msg = reject_request(self.db.session, ra.id, self.approver, "Not a real risk", dojo_service=self.dojo_service)

        self.assertTrue(ok, msg)
        self.db.session.refresh(ra)
        self.assertEqual(ra.status, "rejected")
        self.assertEqual(ra.rejection_reason, "Not a real risk")
        self.db.session.refresh(f)
        self.assertFalse(f.risk_accepted)
        self.assertTrue(f.active)

    def test_outsider_cannot_approve_or_reject(self):
        from services.risk_approval_service import create_pending_request, approve_request, reject_request
        f = _make_finding(self.db, self.test_a.id)
        ra, _ = create_pending_request(self.db.session, self.requester, self.dojo_service, [f.id], name="RA", proof="j")

        ok, _ = approve_request(self.db.session, ra.id, self.outsider, self.dojo_service, app=None)
        self.assertFalse(ok)

        ok, _ = reject_request(self.db.session, ra.id, self.outsider, "no", dojo_service=self.dojo_service)
        self.assertFalse(ok)

    def test_sec_admin_without_membership_can_still_approve(self):
        """sec_admin is a global escape hatch, independent of product membership."""
        from services.risk_approval_service import create_pending_request, approve_request
        f = _make_finding(self.db, self.test_a.id)
        ra, _ = create_pending_request(self.db.session, self.requester, self.dojo_service, [f.id], name="RA", proof="j")

        ok, reason = approve_request(self.db.session, ra.id, self.secadmin, self.dojo_service, app=None)

        self.assertTrue(ok, reason)

    def test_double_approve_is_rejected(self):
        from services.risk_approval_service import create_pending_request, approve_request
        f = _make_finding(self.db, self.test_a.id)
        ra, _ = create_pending_request(self.db.session, self.requester, self.dojo_service, [f.id], name="RA", proof="j")

        ok1, _ = approve_request(self.db.session, ra.id, self.approver, self.dojo_service, app=None)
        self.assertTrue(ok1)
        ok2, reason2 = approve_request(self.db.session, ra.id, self.approver, self.dojo_service, app=None)
        self.assertFalse(ok2)
        self.assertIn("already", reason2.lower())

    def test_sec_admin_only_config_blocks_maintainer(self):
        from services.risk_approval_service import create_pending_request, approve_request
        from models.native import NativeRiskApprovalConfig
        self.db.session.add(NativeRiskApprovalConfig(product_id=self.prod_a.id, min_approver_level='sec_admin_only'))
        self.db.session.commit()

        f = _make_finding(self.db, self.test_a.id)
        ra, _ = create_pending_request(self.db.session, self.requester, self.dojo_service, [f.id], name="RA", proof="j")

        # Approver is a maintainer on Prod A, but the product now requires sec_admin_only.
        ok, reason = approve_request(self.db.session, ra.id, self.approver, self.dojo_service, app=None)
        self.assertFalse(ok)

        # sec_admin still qualifies.
        ok2, reason2 = approve_request(self.db.session, ra.id, self.secadmin, self.dojo_service, app=None)
        self.assertTrue(ok2, reason2)

    def test_cross_product_bundle_requires_access_on_every_product(self):
        from services.risk_approval_service import create_pending_request, approve_request
        from models.native import NativeProjectMember
        prod_b, test_b = _make_hierarchy(self.db, "Prod B")
        # Approver only has access to Prod A, not Prod B.
        f_a = _make_finding(self.db, self.test_a.id, title="A")
        f_b = _make_finding(self.db, test_b.id, title="B")

        # Give requester developer access to both so the request can be created.
        self.db.session.add(NativeProjectMember(product_id=prod_b.id, user_id=self.requester.id, access_level="developer"))
        self.db.session.commit()

        ra, skipped = create_pending_request(self.db.session, self.requester, self.dojo_service, [f_a.id, f_b.id], name="Cross RA", proof="j")
        self.assertIsNotNone(ra)
        self.assertEqual(skipped, [])

        ok, reason = approve_request(self.db.session, ra.id, self.approver, self.dojo_service, app=None)
        self.assertFalse(ok, "approver lacks access on Prod B, should fail closed")

        # Give the approver maintainer access on Prod B too — now it should succeed.
        self.db.session.add(NativeProjectMember(product_id=prod_b.id, user_id=self.approver.id, access_level="maintainer"))
        self.db.session.commit()
        ok2, reason2 = approve_request(self.db.session, ra.id, self.approver, self.dojo_service, app=None)
        self.assertTrue(ok2, reason2)

    def test_create_pre_approved_for_auto_rule(self):
        from services.risk_approval_service import create_pre_approved
        from models.dashboard import AutoRiskAcceptanceRule
        f = _make_finding(self.db, self.test_a.id)
        f.component_name = "libssl"
        # ARG-7: a rule names a CVE or a component.
        rule = AutoRiskAcceptanceRule(
            rule_name="Low severity auto-accept", target_type="global", component_name="libssl", is_active=True,
            created_by_id=self.approver.id, created_by_name=self.approver.name, created_by_email=self.approver.email,
        )
        self.db.session.add(rule); self.db.session.commit()

        ra = create_pre_approved(self.db.session, rule, [f.id], self.dojo_service)

        self.assertIsNotNone(ra)
        self.assertEqual(ra.status, "approved")
        self.db.session.refresh(f)
        self.assertTrue(f.risk_accepted)
        self.assertFalse(f.active)

    def test_create_pending_request_skips_closed_findings(self):
        """A finding a rescan already closed carries no live risk to accept."""
        from services.risk_approval_service import create_pending_request
        from datetime import datetime
        f = _make_finding(self.db, self.test_a.id)
        f.active = False
        f.mitigated = datetime.now()
        self.db.session.commit()

        ra, skipped = create_pending_request(
            self.db.session, self.requester, self.dojo_service, [f.id],
            name="Test RA", proof="justification",
        )

        self.assertIsNone(ra)
        self.assertEqual(skipped, [f.id])

    def test_create_pending_request_keeps_open_findings_in_a_mixed_bulk(self):
        """One closed finding in a bulk selection drops itself, not the batch."""
        from services.risk_approval_service import create_pending_request
        open_f = _make_finding(self.db, self.test_a.id, title="Still open")
        closed_f = _make_finding(self.db, self.test_a.id, title="Already fixed")
        closed_f.active = False
        self.db.session.commit()

        ra, skipped = create_pending_request(
            self.db.session, self.requester, self.dojo_service, [open_f.id, closed_f.id],
            name="Test RA", proof="justification",
        )

        self.assertIsNotNone(ra)
        self.assertEqual(skipped, [closed_f.id])
        self.assertEqual([f.id for f in ra.findings], [open_f.id])


if __name__ == "__main__":
    unittest.main()
