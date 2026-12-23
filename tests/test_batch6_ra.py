"""
Phase 6c — Risk Acceptance tests.
Uses per-test temp-file SQLite databases for proper isolation.
Tests both service-level logic and route-level behaviour via Flask test client.
"""
import io
import json
import os
import sys
import unittest
from datetime import date, timedelta
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")


def _make_hierarchy(db):
    """Create minimal product→project→environment→scan_tool→test hierarchy."""
    from models.native import (
        NativeProduct, NativeProject, NativeEngagement,
        NativeEnvironment, NativeScanTool, NativeTest,
    )
    pt = NativeProduct(name="Type A")
    db.session.add(pt); db.session.flush()
    prod = NativeProject(name="Prod A", prod_type_id=pt.id)
    db.session.add(prod); db.session.flush()
    proj = NativeEngagement(name="Proj A", product_id=prod.id)
    db.session.add(proj); db.session.flush()
    env = NativeEnvironment(name="dev", project_id=proj.id, product_id=prod.id)
    db.session.add(env); db.session.flush()
    tool = NativeScanTool(name="Trivy Scan")
    db.session.add(tool); db.session.flush()
    test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
    db.session.add(test); db.session.flush()
    return test


def _make_finding(db, test_id, title="CVE-Finding", severity="High"):
    from models.native import NativeFinding
    f = NativeFinding(test_id=test_id, title=title, severity=severity, date=date.today())
    db.session.add(f); db.session.flush()
    return f


def _make_ra(db, finding, expiration_date=None, reactivate=True, restart_sla=False):
    """Builds an already-approved Risk Acceptance (status='approved') with the
    finding's fields already flipped — simulating a request that already went
    through the approval workflow, for tests that exercise expire/delete/
    remove-finding behavior on a live acceptance rather than the request/
    approval flow itself."""
    from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding
    ra = NativeRiskAcceptance(
        name="Test RA",
        proof="test justification",
        expiration_date=expiration_date,
        reactivate_expired=reactivate,
        restart_sla_expired=restart_sla,
        status='approved',
    )
    db.session.add(ra); db.session.flush()
    db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=finding.id))
    finding.risk_accepted = True
    finding.active = False
    db.session.commit()
    return ra

from tests import pg_support


class RiskAcceptanceTestCase(unittest.TestCase):

    def setUp(self):

        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db
        self.db = _db

        # Create a native app user so login works
        from models.native import NativeAppUser
        from models import User
        self.user = User(id="testuser", name="Test User", email="test@test.com")
        self.user.role = "admin"
        self.db.session.add(self.user)
        self.db.session.flush()
        native_user = NativeAppUser(email="test@test.com", first_name="Test", last_name="User",
                                    username="testuser")
        self.db.session.add(native_user)
        self.db.session.commit()
        self.native_user = native_user

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.user.id)
            sess["_fresh"] = True

    # -----------------------------------------------------------------------
    # Model / service level
    # -----------------------------------------------------------------------

    def test_ra_is_expired_property_false_when_no_date(self):
        from models.native import NativeRiskAcceptance
        ra = NativeRiskAcceptance(name="no-expiry", proof="x")
        self.assertFalse(ra.is_expired)

    def test_ra_is_expired_property_true_when_past(self):
        from models.native import NativeRiskAcceptance
        ra = NativeRiskAcceptance(name="expired", proof="x",
                                   expiration_date=date.today() - timedelta(days=1))
        self.assertTrue(ra.is_expired)

    def test_ra_is_expired_property_false_when_future(self):
        from models.native import NativeRiskAcceptance
        ra = NativeRiskAcceptance(name="future", proof="x",
                                   expiration_date=date.today() + timedelta(days=7))
        self.assertFalse(ra.is_expired)

    def test_creating_ra_sets_finding_risk_accepted_and_inactive(self):
        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        _make_ra(self.db, f)
        self.assertTrue(f.risk_accepted)
        self.assertFalse(f.active)

    def test_lazy_expiry_reactivates_finding_when_reactivate_flag_true(self):
        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        ra = _make_ra(self.db, f, expiration_date=date.today() - timedelta(days=1), reactivate=True)

        # Simulate the lazy check that runs at list page load
        from models.native import NativeRiskAcceptance
        expired_ras = self.db.session.query(NativeRiskAcceptance).filter(
            NativeRiskAcceptance.expiration_date < date.today()
        ).all()
        for era in expired_ras:
            if era.reactivate_expired:
                for finding in era.findings:
                    finding.risk_accepted = False
                    finding.active = True
        self.db.session.commit()

        self.db.session.refresh(f)
        self.assertFalse(f.risk_accepted)
        self.assertTrue(f.active)

    def test_lazy_expiry_does_not_reactivate_when_flag_false(self):
        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        _make_ra(self.db, f, expiration_date=date.today() - timedelta(days=1), reactivate=False)

        from models.native import NativeRiskAcceptance
        expired_ras = self.db.session.query(NativeRiskAcceptance).filter(
            NativeRiskAcceptance.expiration_date < date.today()
        ).all()
        for era in expired_ras:
            if era.reactivate_expired:
                for finding in era.findings:
                    finding.risk_accepted = False
                    finding.active = True
        self.db.session.commit()

        self.db.session.refresh(f)
        # Should stay risk_accepted because flag was False
        self.assertTrue(f.risk_accepted)
        self.assertFalse(f.active)

    def test_delete_ra_reverts_finding_to_active(self):
        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        ra = _make_ra(self.db, f)

        for finding in ra.findings:
            finding.risk_accepted = False
            finding.active = True
        self.db.session.delete(ra)
        self.db.session.commit()

        self.db.session.refresh(f)
        self.assertFalse(f.risk_accepted)
        self.assertTrue(f.active)

    def test_remove_finding_from_ra_reverts_finding(self):
        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        ra = _make_ra(self.db, f)

        from models.native import NativeRiskAcceptanceFinding
        self.db.session.query(NativeRiskAcceptanceFinding).filter_by(
            risk_acceptance_id=ra.id, finding_id=f.id
        ).delete()
        f.risk_accepted = False
        f.active = True
        self.db.session.commit()

        self.db.session.refresh(f)
        self.assertFalse(f.risk_accepted)
        self.assertTrue(f.active)

    def test_ra_bundle_links_multiple_findings(self):
        test = _make_hierarchy(self.db)
        f1 = _make_finding(self.db, test.id, title="F1")
        f2 = _make_finding(self.db, test.id, title="F2")
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding
        ra = NativeRiskAcceptance(name="Multi RA", proof="p")
        self.db.session.add(ra); self.db.session.flush()
        for f in [f1, f2]:
            self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=f.id))
            f.risk_accepted = True; f.active = False
        self.db.session.commit()

        self.db.session.refresh(ra)
        self.assertEqual(len(ra.findings), 2)

    # -----------------------------------------------------------------------
    # Route level — per-finding RA modal
    # -----------------------------------------------------------------------

    def test_per_finding_ra_route_creates_ra_object(self):
        self._login()
        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)

        resp = self.client.post(f"/finding/{f.id}/risk-acceptance", data={
            "justification": "low risk, no public exploit",
            "security_recommendation": "Monitor CVE",
            "expiration_date": (date.today() + timedelta(days=30)).isoformat(),
            "reactivate_expired": "1",
        }, follow_redirects=True)

        self.assertEqual(resp.status_code, 200)
        from models.native import NativeRiskAcceptance
        ra = self.db.session.query(NativeRiskAcceptance).first()
        self.assertIsNotNone(ra)
        self.assertIn(str(f.id), ra.name)
        self.assertEqual(ra.proof, "low risk, no public exploit")
        self.assertTrue(ra.reactivate_expired)

    def test_per_finding_ra_route_creates_pending_request_without_flipping_finding(self):
        self._login()
        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)

        self.client.post(f"/finding/{f.id}/risk-acceptance", data={
            "justification": "accepted",
        }, follow_redirects=True)

        self.db.session.refresh(f)
        # Requesting risk acceptance must NOT flip the finding — it stays
        # fully active/counted until an eligible approver approves it.
        self.assertFalse(f.risk_accepted)
        self.assertTrue(f.active)

        from models.native import NativeRiskAcceptance
        ra = self.db.session.query(NativeRiskAcceptance).first()
        self.assertIsNotNone(ra)
        self.assertEqual(ra.status, 'pending')

    def test_pending_request_dispatches_advisory_ai_precheck_after_commit(self):
        test = _make_hierarchy(self.db)
        finding = _make_finding(self.db, test.id)
        dojo_service = self.app.config['DOJO_SERVICE']

        with patch('services.ai_review_service.should_trigger_ai_review', return_value=True), \
             patch('services.ai_review_service.trigger_ai_review', return_value=42) as trigger:
            from services.risk_approval_service import create_pending_request
            ra, skipped = create_pending_request(
                self.db.session, self.user, dojo_service, [finding.id],
                name='Advisory precheck', proof='Compensating control limits exposure.',
            )

        self.assertEqual(skipped, [])
        self.assertEqual(ra.status, 'pending')
        self.db.session.refresh(finding)
        self.assertTrue(finding.active)
        self.assertFalse(finding.risk_accepted)
        args, kwargs = trigger.call_args
        self.assertEqual(args[1], finding.id)
        self.assertEqual(args[2], 'risk_accepted_precheck')
        self.assertEqual(kwargs['user_note'], 'Compensating control limits exposure.')
        self.assertTrue(kwargs['decision_ref'].startswith('ra_precheck:'))
        self.assertTrue(kwargs['deduplicate'])
        self.assertIs(kwargs['dispatch'], False)

    def test_pending_request_respects_ai_review_gate(self):
        test = _make_hierarchy(self.db)
        finding = _make_finding(self.db, test.id)
        dojo_service = self.app.config['DOJO_SERVICE']

        with patch('services.ai_review_service.should_trigger_ai_review', return_value=False), \
             patch('services.ai_review_service.trigger_ai_review') as trigger:
            from services.risk_approval_service import create_pending_request
            create_pending_request(
                self.db.session, self.user, dojo_service, [finding.id],
                name='No AI scope', proof='Human approval still applies.',
            )

        trigger.assert_not_called()

    def test_ra_precheck_job_is_idempotent_and_does_not_change_finding_state(self):
        test = _make_hierarchy(self.db)
        finding = _make_finding(self.db, test.id)
        from models.dashboard import AIReview, AIReviewJob
        from services.ai_review_service import trigger_ai_review

        with patch('services.ai_review_service._dispatch_job') as dispatch:
            first = trigger_ai_review(
                self.app, finding.id, 'risk_accepted_precheck',
                self.user.email, self.user.name, user_note='bounded exposure',
                decision_ref='ra_precheck:77', deduplicate=True,
            )
            second = trigger_ai_review(
                self.app, finding.id, 'risk_accepted_precheck',
                self.user.email, self.user.name, user_note='bounded exposure',
                decision_ref='ra_precheck:77', deduplicate=True,
            )

        self.assertEqual(first, second)
        self.assertEqual(self.db.session.query(AIReview).filter_by(
            status_type='risk_accepted_precheck').count(), 1)
        self.assertEqual(self.db.session.query(AIReviewJob).filter_by(
            flow='risk_accepted_precheck').count(), 1)
        dispatch.assert_called_once_with(self.app, first)
        self.db.session.refresh(finding)
        self.assertTrue(finding.active)
        self.assertFalse(finding.risk_accepted)

    def test_ra_precheck_verdict_handler_is_advisory_only(self):
        test = _make_hierarchy(self.db)
        finding = _make_finding(self.db, test.id)
        from services.ai_review_service import _handle_verdict

        dojo_service = MagicMock()
        result = _handle_verdict(
            self.app, dojo_service, finding.id, finding,
            'risk_accepted_precheck', 'flagged', 'The control is incomplete.',
            self.user.email, self.user.name, 'Prod A', False,
        )

        self.assertEqual(result, (False, False))
        self.db.session.refresh(finding)
        self.assertTrue(finding.active)
        self.assertFalse(finding.risk_accepted)
        dojo_service.add_finding_note.assert_not_called()

    def test_ra_precheck_prompt_is_pre_decision_and_justification_focused(self):
        test = _make_hierarchy(self.db)
        finding = _make_finding(self.db, test.id)
        finding.file_path = 'app.py'
        finding.line = 12
        finding.description = 'Potential unsafe redirect.'
        from services.ai_review_service import _build_prompt

        prompt = _build_prompt(
            finding, 'return redirect(target)', 'risk_accepted_precheck',
            self.user.name, 'Only internal users can reach this endpoint.',
        )

        self.assertIn('before approval', prompt)
        self.assertIn('do not approve or reject', prompt.lower())
        self.assertIn('support_risk_acceptance', prompt)
        self.assertIn('question_risk_acceptance', prompt)

    def test_pending_ra_page_shows_precheck_before_human_decision(self):
        self._login()
        test = _make_hierarchy(self.db)
        finding = _make_finding(self.db, test.id)
        dojo_service = self.app.config['DOJO_SERVICE']
        with patch('services.ai_review_service.should_trigger_ai_review', return_value=False):
            from services.risk_approval_service import create_pending_request, latest_pending_revision
            ra, _ = create_pending_request(
                self.db.session, self.user, dojo_service, [finding.id],
                name='Review first', proof='Traffic is restricted.',
            )
        revision = latest_pending_revision(self.db.session, ra.id)
        from models.dashboard import AIReview
        self.db.session.add(AIReview(
            finding_id=finding.id,
            status_type='risk_accepted_precheck',
            user_email=self.user.email,
            user_name=self.user.name,
            verdict='confirmed',
            assessment='support_risk_acceptance',
            reasoning='The supplied network control supports the justification.',
            decision_ref=f'ra_precheck:{revision.id}',
        ))
        from models import User
        from models.native import NativeAppUser
        reviewer = User(id='reviewer', name='Review Admin', email='reviewer@test.com')
        reviewer.role = 'admin'
        self.db.session.add(reviewer)
        self.db.session.add(NativeAppUser(
            email=reviewer.email, first_name='Review', last_name='Admin',
            username='reviewer',
        ))
        self.db.session.commit()

        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(reviewer.id)
            sess['_fresh'] = True

        response = self.client.get('/risk-acceptances/?status=pending')
        html = response.data.decode()
        self.assertEqual(response.status_code, 200)
        self.assertIn('AI pre-check · advisory only', html)
        self.assertIn('Justification supported', html)
        self.assertIn('The supplied network control supports the justification.', html)
        self.assertLess(html.index('AI pre-check · advisory only'),
                        html.index('Approve this Risk Acceptance?'))

    def test_per_finding_ra_requires_justification(self):
        self._login()
        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)

        resp = self.client.post(f"/finding/{f.id}/risk-acceptance", data={
            "justification": "",
        }, follow_redirects=True)

        self.assertEqual(resp.status_code, 200)
        from models.native import NativeRiskAcceptance
        self.assertEqual(self.db.session.query(NativeRiskAcceptance).count(), 0)

    # -----------------------------------------------------------------------
    # Route level — bulk action
    # -----------------------------------------------------------------------

    def test_bulk_ra_creates_one_bundle_for_all_findings(self):
        self._login()
        test = _make_hierarchy(self.db)
        f1 = _make_finding(self.db, test.id, title="F1")
        f2 = _make_finding(self.db, test.id, title="F2")

        resp = self.client.post("/projects/bulk", data={
            "action": "risk_accepted",
            "finding_ids": json.dumps([f1.id, f2.id]),
            "note": "bulk accepted",
            "ra_name": "Sprint 42 RA",
            "ra_expiry": (date.today() + timedelta(days=90)).isoformat(),
            "ra_reactivate_expired": "1",
        }, follow_redirects=True)

        print("STATUS:", resp.status_code)
        print("DATA:", resp.data.decode('utf-8')[:1000])

        self.assertEqual(resp.status_code, 200)
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding
        self.assertEqual(self.db.session.query(NativeRiskAcceptance).count(), 1)
        ra = self.db.session.query(NativeRiskAcceptance).first()
        self.assertEqual(ra.name, "Sprint 42 RA")
        self.assertEqual(self.db.session.query(NativeRiskAcceptanceFinding).count(), 2)

    def test_bulk_ra_creates_pending_request_without_flipping_finding(self):
        self._login()
        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)

        self.client.post("/projects/bulk", data={
            "action": "risk_accepted",
            "finding_ids": json.dumps([f.id]),
            "note": "accepted",
        }, follow_redirects=True)

        self.db.session.refresh(f)
        self.assertFalse(f.risk_accepted)
        self.assertTrue(f.active)

        from models.native import NativeRiskAcceptance
        ra = self.db.session.query(NativeRiskAcceptance).first()
        self.assertIsNotNone(ra)
        self.assertEqual(ra.status, 'pending')

    def test_bulk_ra_requires_note(self):
        self._login()
        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)

        self.client.post("/projects/bulk", data={
            "action": "risk_accepted",
            "finding_ids": json.dumps([f.id]),
            "note": "",
        }, follow_redirects=True)

        # No RA should be created, finding should be unchanged
        from models.native import NativeRiskAcceptance
        self.assertEqual(self.db.session.query(NativeRiskAcceptance).count(), 0)
        self.db.session.refresh(f)
        self.assertFalse(f.risk_accepted)

    def test_bulk_ra_uses_default_name_when_none_given(self):
        self._login()
        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)

        self.client.post("/projects/bulk", data={
            "action": "risk_accepted",
            "finding_ids": json.dumps([f.id]),
            "note": "accepted",
        }, follow_redirects=True)

        from models.native import NativeRiskAcceptance
        ra = self.db.session.query(NativeRiskAcceptance).first()
        self.assertIsNotNone(ra)
        self.assertIn(str(date.today().year), ra.name)

    def test_false_p_action_does_not_create_ra(self):
        """Regression: false_p must not create a NativeRiskAcceptance."""
        self._login()
        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)

        self.client.post("/projects/bulk", data={
            "action": "false_p",
            "finding_ids": json.dumps([f.id]),
            "note": "not a real issue",
        }, follow_redirects=True)

        from models.native import NativeRiskAcceptance
        self.assertEqual(self.db.session.query(NativeRiskAcceptance).count(), 0)

    # -----------------------------------------------------------------------
    # Route level — RA management (expire / delete / remove-finding)
    # -----------------------------------------------------------------------

    def test_manual_expire_route_reverts_finding(self):
        self._login()
        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        ra = _make_ra(self.db, f, reactivate=True)

        resp = self.client.post(f"/risk-acceptances/{ra.id}/expire",
                                follow_redirects=True)
        self.assertEqual(resp.status_code, 200)

        self.db.session.refresh(f)
        self.assertFalse(f.risk_accepted)
        self.assertTrue(f.active)

    def test_manual_expire_restarts_sla_and_updates_linked_issue(self):
        """restart_sla_expired was only ever honored by the lazy-expiry check
        on the Risk Acceptances list page -- manual_expire_ra had no such
        handling at all. Also verifies the new due-date sync: a risk
        acceptance's linked issue stays open (never closed), and expiring it
        pushes the finding's newly-restarted SLA date onto the issue."""
        self._login()
        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id, severity="Critical")
        ra = _make_ra(self.db, f, reactivate=True, restart_sla=True)

        from models import IssueLink
        self.db.session.add(IssueLink(
            finding_id=f.id, tracker_type='gitlab', issue_number='9',
            tracker_project_ref='group/proj', status='opened',
        ))
        self.db.session.commit()

        mock_tracker = MagicMock()
        mock_tracker.add_comment.return_value = (True, '')
        mock_tracker.update_issue_due_date.return_value = (True, '')

        with patch('services.issue_tracker.registry.get_tracker', return_value=mock_tracker):
            resp = self.client.post(f"/risk-acceptances/{ra.id}/expire", follow_redirects=True)
            self.assertEqual(resp.status_code, 200)
            # INTG-02 part B (R3): the expiry waits for no tracker; the comment and the due date are obligations
            # the delivery job writes. One run of it, then the same assertions as before.
            mock_tracker.update_issue_due_date.assert_not_called()
            from services.issue_delivery_service import Pacer, deliver_issue_obligations
            clock = [1000.0]

            def sleep(seconds):
                clock[0] += seconds
            deliver_issue_obligations(self.app, owner='ra-test', clock=lambda: clock[0],
                                      pacer=Pacer(clock=lambda: clock[0], sleep=sleep), recover=False)

        self.db.session.refresh(f)
        self.assertFalse(f.risk_accepted)
        self.assertTrue(f.active)

        mock_tracker.close_issue.assert_not_called()
        self.assertIsNotNone(f.sla_expiration_date)
        mock_tracker.update_issue_due_date.assert_called_once_with(
            'group/proj', '9', f.sla_expiration_date.isoformat()
        )

    def test_delete_ra_route_reverts_finding(self):
        self._login()
        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        ra = _make_ra(self.db, f)

        resp = self.client.post(f"/risk-acceptances/{ra.id}/delete",
                                follow_redirects=True)
        self.assertEqual(resp.status_code, 200)

        self.db.session.refresh(f)
        self.assertFalse(f.risk_accepted)
        self.assertTrue(f.active)

    def test_remove_finding_route_reverts_single_finding(self):
        self._login()
        test = _make_hierarchy(self.db)
        f1 = _make_finding(self.db, test.id, title="F1")
        f2 = _make_finding(self.db, test.id, title="F2")
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding
        ra = NativeRiskAcceptance(name="RA", proof="p", status='approved')
        self.db.session.add(ra); self.db.session.flush()
        for f in [f1, f2]:
            self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=f.id))
            f.risk_accepted = True; f.active = False
        self.db.session.commit()

        resp = self.client.post(f"/risk-acceptances/{ra.id}/remove-finding/{f1.id}",
                                follow_redirects=True)
        self.assertEqual(resp.status_code, 200)

        self.db.session.refresh(f1)
        self.db.session.refresh(f2)
        # f1 should be reactivated, f2 should still be risk_accepted
        self.assertFalse(f1.risk_accepted)
        self.assertTrue(f1.active)
        self.assertTrue(f2.risk_accepted)
        self.assertFalse(f2.active)

    def test_ra_list_route_accessible(self):
        self._login()
        resp = self.client.get("/risk-acceptances/")
        self.assertEqual(resp.status_code, 200)

    def test_ra_list_details_modal_shows_justification_and_linked_findings(self):
        """Regression: the pending-approval table used to show nothing but a
        bundle name, requester, and a bare "N findings" count -- an approver
        had no way to see the actual justification or which findings were
        involved without leaving the page. Each row now has a "Details"
        modal surfacing the justification/proof, security recommendations,
        and a linked-findings table with severity + title."""
        self._login()
        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id, title="Vulnerable jline dependency", severity="High")
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding
        ra = NativeRiskAcceptance(
            name="RA for jline",
            proof="Accepted pending a scheduled dependency bump next sprint.",
            security_recommendation="Upgrade to jline 2.14.7+ when available.",
            status='pending',
        )
        self.db.session.add(ra); self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=f.id))
        self.db.session.commit()

        resp = self.client.get("/risk-acceptances/")

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Accepted pending a scheduled dependency bump next sprint.", resp.data)
        self.assertIn(b"Upgrade to jline 2.14.7+ when available.", resp.data)
        self.assertIn(b"Vulnerable jline dependency", resp.data)
        self.assertIn(f"/finding/{f.id}".encode(), resp.data)

    def test_ra_list_details_modal_handles_missing_optional_fields(self):
        """A minimal RA (no security_recommendation/notes set) must not
        crash the details modal -- those sections should just be omitted."""
        self._login()
        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        ra = _make_ra(self.db, f)

        resp = self.client.get("/risk-acceptances/", query_string={"status": "approved"})

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"test justification", resp.data)

    # -----------------------------------------------------------------------
    # Regression: reopening a finding outside toggle_finding_status (expire /
    # delete / remove-finding / lazy-expiry / AI-review-revert) used to flip
    # risk_accepted/active directly without ever calling trigger_finding_sync,
    # so the finding reopened locally but its linked GitLab issue stayed
    # closed. Confirmed live on finding #156604: RA approved (issue closed
    # correctly via approve_request, which does call trigger_finding_sync),
    # then the lazy-expiry check on the RA list page reopened it with no
    # sync call at all.
    # -----------------------------------------------------------------------

    def test_manual_expire_route_triggers_gitlab_sync(self):
        self._login()
        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        ra = _make_ra(self.db, f, reactivate=True)

        with patch('utils.async_sync.trigger_finding_sync') as mock_sync:
            self.client.post(f"/risk-acceptances/{ra.id}/expire", follow_redirects=True)
            mock_sync.assert_called_once_with(f.id)

    def test_delete_ra_route_triggers_gitlab_sync(self):
        self._login()
        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        ra = _make_ra(self.db, f)

        with patch('utils.async_sync.trigger_finding_sync') as mock_sync:
            self.client.post(f"/risk-acceptances/{ra.id}/delete", follow_redirects=True)
            mock_sync.assert_called_once_with(f.id)

    def test_remove_finding_route_triggers_gitlab_sync(self):
        self._login()
        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        ra = _make_ra(self.db, f)

        with patch('utils.async_sync.trigger_finding_sync') as mock_sync:
            self.client.post(f"/risk-acceptances/{ra.id}/remove-finding/{f.id}", follow_redirects=True)
            mock_sync.assert_called_once_with(f.id)

    def test_list_route_is_read_only_and_leaves_expiry_to_scheduler(self):
        self._login()
        test = _make_hierarchy(self.db)
        f = _make_finding(self.db, test.id)
        _make_ra(self.db, f, expiration_date=date.today() - timedelta(days=1), reactivate=True)

        with patch('utils.async_sync.trigger_finding_sync') as mock_sync:
            self.client.get("/risk-acceptances/")
            mock_sync.assert_not_called()
            self.db.session.refresh(f)
            self.assertTrue(f.risk_accepted)
            self.assertFalse(f.active)


if __name__ == "__main__":
    unittest.main()
