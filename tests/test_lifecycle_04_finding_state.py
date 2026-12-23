"""
Unit and integration tests for Lifecycle 04:
Canonical Finding State Transitions, Conflict Invariants, and Immutable Lifecycle Event Trail.
"""
import os
import sys
import unittest
from datetime import date, datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")



def _test_actor():
    """AUDIT-08: a status change always names its principal; these tests act as a job."""
    from utils.audit import system_actor
    return system_actor("test")

def _make_hierarchy(db, product_name="Lifecycle Prod"):
    from models.native import (
        NativeProduct, NativeProject, NativeEnvironment,
        NativeScanTool, NativeTest,
    )
    pt = db.session.query(NativeProduct).filter_by(name=f"Portfolio {product_name}").first()
    if not pt:
        pt = NativeProduct(name=f"Portfolio {product_name}")
        db.session.add(pt)
        db.session.flush()

    prod = NativeProject(name=product_name, prod_type_id=pt.id)
    db.session.add(prod)
    db.session.flush()

    env = NativeEnvironment(name="production", product_id=prod.id)
    db.session.add(env)
    db.session.flush()

    tool = db.session.query(NativeScanTool).filter_by(name="Semgrep").first()
    if not tool:
        tool = NativeScanTool(name="Semgrep")
        db.session.add(tool)
        db.session.flush()

    test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
    db.session.add(test)
    db.session.flush()
    return pt, prod, test


def _make_finding(db, test_id, title="Test Vuln", active=True, verified=False,
                  false_p=False, risk_accepted=False, mitigated=None,
                  duplicate=False, out_of_scope=False, description="Test description"):
    from models.native import NativeFinding
    f = NativeFinding(
        test_id=test_id,
        title=title,
        severity="High",
        description=description,
        active=active,
        verified=verified,
        false_p=false_p,
        risk_accepted=risk_accepted,
        mitigated=mitigated,
        duplicate=duplicate,
        out_of_scope=out_of_scope,
        risk_level="high",
        date=date.today(),
    )
    db.session.add(f)
    db.session.flush()
    return f

from tests import pg_support


class Lifecycle04FindingStateTransitionTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"
        os.environ["VALKEY_URL"] = ""
        os.environ["REDIS_URL"] = ""

        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        cls.ctx = cls.app.app_context()
        cls.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(cls.app)

        from models import db as _db, User
        cls.db = _db

        # Create admin user
        u = User.query.filter_by(id="admin").first()
        if not u:
            u = User(id="admin", name="Admin", email="admin@secops.local")
            u.role = "sec_admin"
            cls.db.session.add(u)
            cls.db.session.commit()
        cls.admin_user = u

    @classmethod
    def tearDownClass(cls):
        cls.ctx.pop()

    def setUp(self):
        self.db.session.rollback()

    def test_ra_removal_waits_for_the_callers_commit(self):
        from unittest.mock import patch
        from sqlalchemy.orm import Session
        from models import AuditLog
        from models.native import (NativeFinding, NativeFindingLifecycleEvent,
                                   NativeRiskAcceptance, NativeRiskAcceptanceFinding)
        from services import finding_state_service as state

        _, _, test = _make_hierarchy(self.db, "RA-removal-transaction")
        finding = _make_finding(self.db, test.id, active=False, risk_accepted=True)
        ra = NativeRiskAcceptance(name="RA removal transaction", status="approved")
        self.db.session.add(ra)
        self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(
            risk_acceptance_id=ra.id, finding_id=finding.id))
        self.db.session.commit()
        ra_id, finding_id = ra.id, finding.id

        def assert_stored(removed):
            # A separate session sees only committed decisions and audit rows.
            with Session(self.db.engine) as observer:
                self.assertEqual(observer.query(NativeRiskAcceptanceFinding).filter_by(
                    risk_acceptance_id=ra_id, finding_id=finding_id).count(), 0 if removed else 1)
                stored = observer.get(NativeFinding, finding_id)
                self.assertEqual((stored.active, stored.risk_accepted), (removed, not removed))
                self.assertEqual(observer.query(AuditLog).filter_by(
                    action="remove_finding_from_ra", target_id=str(ra_id)).count(), int(removed))
                self.assertEqual(observer.query(NativeFindingLifecycleEvent).filter_by(
                    finding_id=finding_id).count(), int(removed))

        for finish, removed in ((self.db.session.rollback, False), (self.db.session.commit, True)):
            with patch.object(state, '_resolve_user_id', wraps=state._resolve_user_id) as resolve, \
                    patch.object(self.db.session, 'commit', wraps=self.db.session.commit) as commit:
                ok, message = state.remove_finding_from_risk_acceptance(
                    self.db.session, ra_id, finding_id, actor_email="ra-removal@example.invalid",
                    actor_name="Removal actor", actor=_test_actor(), commit=False)
                self.assertTrue(ok, message)
                resolve.assert_called_once_with(self.db.session, "ra-removal@example.invalid",
                                                "Removal actor", commit=False)
                commit.assert_not_called()
                self.db.session.flush()
                assert_stored(False)
            finish()
            assert_stored(removed)

    def test_01_active_to_false_positive_transition(self):
        """Marking finding as false_p=True enforces active=False, verified=False, records lifecycle event."""
        from services.finding_state_service import transition_finding_status
        from models.native import NativeFindingLifecycleEvent

        _, _, test = _make_hierarchy(self.db, "Prod-FP-Test")
        f = _make_finding(self.db, test.id, title="SQLi False Positive", active=True, verified=True)
        self.db.session.commit()

        success, err = transition_finding_status(
            self.db.session, f.id, "false_p", True,
            actor_email="analyst@example.com", actor_name="Analyst",
            reason="Confirmed false positive in test mock",
            commit=True, actor=_test_actor()
        )
        self.assertTrue(success, f"Transition failed: {err}")

        # Check invariant
        self.db.session.refresh(f)
        self.assertTrue(f.false_p)
        self.assertFalse(f.active)
        self.assertFalse(f.verified)

        # Check event trail
        events = self.db.session.query(NativeFindingLifecycleEvent).filter_by(finding_id=f.id).all()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, "false_positive")
        self.assertEqual(events[0].old_state, "active")
        self.assertEqual(events[0].new_state, "false_positive")
        self.assertEqual(events[0].actor_email, "analyst@example.com")
        self.assertEqual(events[0].reason, "Confirmed false positive in test mock")

    def test_02_false_positive_reopened_to_active(self):
        """Reversing false positive (false_p=False) returns finding to active."""
        from services.finding_state_service import transition_finding_status
        from models.native import NativeFindingLifecycleEvent

        _, _, test = _make_hierarchy(self.db, "Prod-FP-Reopen")
        f = _make_finding(self.db, test.id, title="Reopened FP", active=False, false_p=True)
        self.db.session.commit()

        success, err = transition_finding_status(
            self.db.session, f.id, "false_p", False,
            actor_email="admin@secops.local", reason="Re-evaluating vulnerability",
            commit=True, actor=_test_actor()
        )
        self.assertTrue(success)

        self.db.session.refresh(f)
        self.assertFalse(f.false_p)
        self.assertTrue(f.active)

        events = self.db.session.query(NativeFindingLifecycleEvent).filter_by(finding_id=f.id).order_by(NativeFindingLifecycleEvent.id.asc()).all()
        self.assertEqual(events[-1].event_type, "reopened")
        self.assertEqual(events[-1].old_state, "false_positive")
        self.assertEqual(events[-1].new_state, "active")

    def test_03_active_to_mitigated_transition(self):
        """Setting active=False transitions finding to mitigated with timestamp."""
        from services.finding_state_service import transition_finding_status
        from models.native import NativeFindingLifecycleEvent

        _, _, test = _make_hierarchy(self.db, "Prod-Mitigate")
        f = _make_finding(self.db, test.id, title="Fixed XSS", active=True)
        self.db.session.commit()

        success, err = transition_finding_status(
            self.db.session, f.id, "active", False,
            actor_email="developer@example.com", reason="Patched in commit abc1234",
            commit=True, actor=_test_actor()
        )
        self.assertTrue(success)

        self.db.session.refresh(f)
        self.assertFalse(f.active)
        self.assertIsNotNone(f.mitigated)

        events = self.db.session.query(NativeFindingLifecycleEvent).filter_by(finding_id=f.id).all()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, "mitigated")
        self.assertEqual(events[0].old_state, "active")
        self.assertEqual(events[0].new_state, "mitigated")

    def test_04_mitigated_reopened_to_active(self):
        """Setting active=True on a mitigated finding clears mitigated timestamp and sets active=True."""
        from services.finding_state_service import transition_finding_status
        from models.native import NativeFindingLifecycleEvent

        _, _, test = _make_hierarchy(self.db, "Prod-Reopen-Mit")
        f = _make_finding(self.db, test.id, title="Regressed Vuln", active=False, mitigated=datetime.now(timezone.utc))
        self.db.session.commit()

        success, err = transition_finding_status(
            self.db.session, f.id, "active", True,
            actor_email="scanner@ci", reason="Regression detected in build",
            commit=True, actor=_test_actor()
        )
        self.assertTrue(success)

        self.db.session.refresh(f)
        self.assertTrue(f.active)
        self.assertIsNone(f.mitigated)

        events = self.db.session.query(NativeFindingLifecycleEvent).filter_by(finding_id=f.id).all()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, "reopened")
        self.assertEqual(events[0].old_state, "mitigated")
        self.assertEqual(events[0].new_state, "active")

    def test_05_risk_accepted_transition_invariants(self):
        """Risk acceptance status transition ensures active=False, and reversing ensures active=True."""
        from services.finding_state_service import transition_finding_status
        from models.native import NativeFindingLifecycleEvent

        _, _, test = _make_hierarchy(self.db, "Prod-RA-Trans")
        f = _make_finding(self.db, test.id, title="Compensating Control Vuln", active=True, risk_accepted=False)
        self.db.session.commit()

        success, err = transition_finding_status(
            self.db.session, f.id, "risk_accepted", True,
            actor_email="manager@example.com", decision_ref="RA-101",
            commit=True, actor=_test_actor()
        )
        self.assertTrue(success)

        self.db.session.refresh(f)
        self.assertTrue(f.risk_accepted)
        self.assertFalse(f.active)

        # Reverse RA
        success, err = transition_finding_status(
            self.db.session, f.id, "risk_accepted", False,
            actor_email="manager@example.com", decision_ref="RA-101-EXPIRED",
            commit=True, actor=_test_actor()
        )
        self.assertTrue(success)

        self.db.session.refresh(f)
        self.assertFalse(f.risk_accepted)
        self.assertTrue(f.active)

        events = self.db.session.query(NativeFindingLifecycleEvent).filter_by(finding_id=f.id).order_by(NativeFindingLifecycleEvent.id.asc()).all()
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0].event_type, "risk_accepted")
        self.assertEqual(events[1].event_type, "reopened")

    def test_06_inconsistent_flags_detection(self):
        """Read-only diagnostics identify findings with conflicting flags."""
        from services.finding_state_service import find_inconsistent_finding_flags

        _, _, test = _make_hierarchy(self.db, "Prod-Inconsistent")
        # Contradiction: active=True but false_p=True
        f1 = _make_finding(self.db, test.id, title="Corrupt Active FP", active=True, false_p=True)
        # Contradiction: active=True but risk_accepted=True
        f2 = _make_finding(self.db, test.id, title="Corrupt Active RA", active=True, risk_accepted=True)
        # Contradiction: active=True but mitigated is set
        f3 = _make_finding(self.db, test.id, title="Corrupt Active Mitigated", active=True, mitigated=datetime.now(timezone.utc))
        # Consistent finding
        f4 = _make_finding(self.db, test.id, title="Clean Active", active=True, false_p=False, risk_accepted=False, mitigated=None)
        self.db.session.commit()

        inconsistent = find_inconsistent_finding_flags(self.db.session)
        inconsistent_ids = [item["id"] for item in inconsistent]

        self.assertIn(f1.id, inconsistent_ids)
        self.assertIn(f2.id, inconsistent_ids)
        self.assertIn(f3.id, inconsistent_ids)
        self.assertNotIn(f4.id, inconsistent_ids)

    def test_07_api_inconsistent_flags_and_lifecycle_events(self):
        """API endpoints return proper diagnostics and lifecycle history."""
        from services.finding_state_service import transition_finding_status

        _, _, test = _make_hierarchy(self.db, "Prod-API-Events")
        f = _make_finding(self.db, test.id, title="API Event Vuln", active=True)
        self.db.session.commit()

        transition_finding_status(
            self.db.session, f.id, "false_p", True,
            actor_email="qa@example.com", reason="Test reason",
            commit=True, actor=_test_actor()
        )

        # Generate an API Token for testing
        from services.api_token_service import generate_api_token
        token_obj, raw_token = generate_api_token("test-l04-token", scopes="read", all_projects=True)
        self.db.session.commit()

        client = self.app.test_client()
        headers = {"X-API-Key": raw_token}

        resp = client.get(f"/api/v1/findings/{f.id}/lifecycle-events", headers=headers)
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["finding_id"], f.id)
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["events"][0]["event_type"], "false_positive")
        self.assertEqual(data["events"][0]["actor_email"], "qa@example.com")

        diag_resp = client.get("/api/v1/findings/inconsistent-flags", headers=headers)
        self.assertEqual(diag_resp.status_code, 200)
        diag_data = diag_resp.get_json()
        self.assertIn("inconsistent_findings", diag_data)

    def test_08_risk_acceptances_list_get_is_strictly_read_only(self):
        """GET /projects/risk-acceptances/ must NOT perform any database mutations."""
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding, NativeFinding
        from datetime import timedelta

        _, _, test = _make_hierarchy(self.db, "Prod-RO-GET")
        f = _make_finding(self.db, test.id, title="Expired RA Finding", active=False, risk_accepted=True)
        # Create an expired approved RA
        ra = NativeRiskAcceptance(
            name="Expired RA for GET",
            status="approved",
            expiration_date=date.today() - timedelta(days=2),
            reactivate_expired=True,
        )
        self.db.session.add(ra)
        self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=f.id))
        # Also create an empty RA bundle
        empty_ra = NativeRiskAcceptance(
            name="Empty RA Bundle",
            status="draft",
            expiration_date=date.today() + timedelta(days=10),
        )
        self.db.session.add(empty_ra)
        self.db.session.commit()

        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess["_user_id"] = "admin"
            sess["_fresh"] = True

        from unittest.mock import patch
        with patch.object(self.db.session, 'commit', wraps=self.db.session.commit) as commit_mock, \
             patch.object(self.db.session, 'delete', wraps=self.db.session.delete) as delete_mock:
            resp = client.get("/risk-acceptances/")
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(commit_mock.call_count, 0, "GET route must not call db.session.commit()")
            self.assertEqual(delete_mock.call_count, 0, "GET route must not delete empty bundles")

        # Invariant check: finding remains risk_accepted until background/scheduled expiry runs
        self.db.session.refresh(f)
        self.assertTrue(f.risk_accepted)
        self.assertFalse(f.active)
        # Empty RA still exists
        self.assertIsNotNone(self.db.session.get(NativeRiskAcceptance, empty_ra.id))

        # Clean up test-specific RAs so they don't affect subsequent tests
        ra.findings = []
        self.db.session.delete(ra)
        self.db.session.delete(empty_ra)
        self.db.session.commit()

    def test_09_multiple_ras_one_expired_keeps_finding_closed(self):
        """When multiple approved RAs cover a finding, expiring one does NOT reopen the finding."""
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding, NativeRiskAcceptanceRevision
        from services.finding_state_service import expire_risk_acceptances
        from datetime import timedelta

        _, _, test = _make_hierarchy(self.db, "Prod-Multi-RA")
        f = _make_finding(self.db, test.id, title="Multi-RA Finding", active=False, risk_accepted=True)

        ra_exp = NativeRiskAcceptance(
            name="RA Expired",
            status="approved",
            expiration_date=date.today() - timedelta(days=1),
            reactivate_expired=True,
        )
        ra_valid = NativeRiskAcceptance(
            name="RA Still Valid",
            status="approved",
            expiration_date=date.today() + timedelta(days=30),
            reactivate_expired=True,
        )
        self.db.session.add_all([ra_exp, ra_valid])
        self.db.session.flush()

        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra_exp.id, finding_id=f.id))
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra_valid.id, finding_id=f.id))
        self.db.session.commit()

        stats = expire_risk_acceptances(self.db.session, actor=_test_actor())
        self.assertEqual(stats["findings_reopened"], 0)
        self.assertEqual(stats["findings_kept_closed"], 1)

        self.db.session.refresh(f)
        self.assertTrue(f.risk_accepted, "Finding must remain risk accepted by the second valid RA")
        self.assertFalse(f.active, "Finding must remain closed")

    def test_10_optimistic_concurrency_check(self):
        """Passing expected_active detects concurrent status changes and fails safely."""
        from services.finding_state_service import transition_finding_status

        _, _, test = _make_hierarchy(self.db, "Prod-Concurrency")
        f = _make_finding(self.db, test.id, title="Concurrent Finding", active=False, false_p=True)
        self.db.session.commit()

        # Caller believes finding is active=True, but it is active=False
        ok, err = transition_finding_status(
            self.db.session, f.id, "active", False,
            expected_active=True,
            commit=True, actor=_test_actor()
        )
        self.assertFalse(ok)
        self.assertIn("Concurrent state modification detected", err)

    def test_11_evidence_edit_clears_verification_and_emits_stale_event(self):
        """Editing evidence fields (file_path, line, cve, etc.) on verified finding invalidates verification."""
        from models.native import NativeFinding, NativeFindingLifecycleEvent, NativeReviewCase
        from services.verification_service import record_verification, SOURCE_HUMAN
        from services.review_case_service import TYPE_STALE_VERIFICATION

        _, prod, test = _make_hierarchy(self.db, "Prod-Evidence-Edit")
        f = _make_finding(self.db, test.id, title="Verified SQLi", active=True, verified=True)
        record_verification(self.db.session, f, source=SOURCE_HUMAN)
        self.db.session.commit()

        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess["_user_id"] = "admin"
            sess["_fresh"] = True

        # Edit file_path and line
        resp = client.post(f"/finding/{f.id}/edit", data={
            "title": f.title,
            "severity": f.severity,
            "description": f.description,
            "file_path": "new/path/to/vulnerable_file.py",
            "line": "142",
            "verified": "on",
        }, follow_redirects=False)
        self.assertIn(resp.status_code, (200, 302))

        self.db.session.refresh(f)
        self.assertEqual(f.file_path, "new/path/to/vulnerable_file.py")
        self.assertEqual(f.line, 142)

        # Check stale event and case
        events = self.db.session.query(NativeFindingLifecycleEvent).filter_by(
            finding_id=f.id, event_type="verification_stale"
        ).all()
        self.assertEqual(len(events), 1)

        case = self.db.session.query(NativeReviewCase).filter_by(
            finding_id=f.id, case_type=TYPE_STALE_VERIFICATION
        ).first()
        self.assertIsNotNone(case)

    def test_12_fp_review_date_opens_due_case(self):
        """Marking FP with review_date registers a review due case in review_case_service."""
        from services.false_positive_service import mark_false_positive
        from models.native import NativeReviewCase
        from services.review_case_service import TYPE_FP_REVIEW_DUE
        from datetime import timedelta

        _, _, test = _make_hierarchy(self.db, "Prod-FP-Review-Due")
        f = _make_finding(self.db, test.id, title="FP with Due Date", active=True)
        self.db.session.commit()

        target_date = date.today() + timedelta(days=14)
        fp = mark_false_positive(
            f.id,
            actor_email="lead@secops.local",
            actor_name="Security Lead",
            justification="Temporary false positive pending upstream library fix",
            review_date=target_date, actor=_test_actor()
        )
        self.assertIsNotNone(fp)

        case = self.db.session.query(NativeReviewCase).filter_by(
            finding_id=f.id, case_type=TYPE_FP_REVIEW_DUE
        ).first()
        self.assertIsNotNone(case)
        self.assertEqual(case.due_date, target_date)

    def test_13_manual_expire_already_expired_or_pending_is_noop(self):
        """manual_expire_risk_acceptance is no-op on already-expired, pending or rejected bundles."""
        from services.finding_state_service import manual_expire_risk_acceptance
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding, NativeFindingLifecycleEvent
        from datetime import date, timedelta

        _, _, test = _make_hierarchy(self.db, "Prod-RA-Manual-Expire")
        f = _make_finding(self.db, test.id, title="Finding in RA", active=False, risk_accepted=True)
        self.db.session.commit()

        # 1. Pending bundle: manual expire returns False
        pending_ra = NativeRiskAcceptance(name="Pending Bundle", status="pending")
        self.db.session.add(pending_ra)
        self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=pending_ra.id, finding_id=f.id))
        self.db.session.commit()

        ok, msg, reopened = manual_expire_risk_acceptance(self.db.session, pending_ra.id, actor=_test_actor())
        self.assertFalse(ok)
        self.assertEqual(len(reopened), 0)

        # 2. Approved bundle: first call succeeds and reopens finding
        approved_ra = NativeRiskAcceptance(
            name="Approved Bundle",
            status="approved",
            expiration_date=date.today() + timedelta(days=10),
            reactivate_expired=True,
        )
        self.db.session.add(approved_ra)
        self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=approved_ra.id, finding_id=f.id))
        self.db.session.commit()

        ok, msg, reopened = manual_expire_risk_acceptance(self.db.session, approved_ra.id, actor=_test_actor())
        self.assertTrue(ok)
        self.assertIn(f.id, reopened)
        self.db.session.refresh(approved_ra)
        self.assertEqual(approved_ra.status, "expired")

        # 3. Repeated call on now-expired bundle is a no-op
        event_count_before = self.db.session.query(NativeFindingLifecycleEvent).count()
        ok2, msg2, reopened2 = manual_expire_risk_acceptance(self.db.session, approved_ra.id, actor=_test_actor())
        self.assertFalse(ok2)
        self.assertEqual(len(reopened2), 0)
        event_count_after = self.db.session.query(NativeFindingLifecycleEvent).count()
        self.assertEqual(event_count_before, event_count_after)

    def test_14_delete_ra_bundle_revokes_and_preserves_history(self):
        """delete_risk_acceptance_bundle sets status='revoked', preserves RA row and reopens finding."""
        from services.finding_state_service import delete_risk_acceptance_bundle
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding, NativeFindingLifecycleEvent
        from datetime import date, timedelta

        _, _, test = _make_hierarchy(self.db, "Prod-RA-Revoke-History")
        f = _make_finding(self.db, test.id, title="Finding for RA Revoke", active=False, risk_accepted=True)
        self.db.session.commit()

        ra = NativeRiskAcceptance(
            name="Bundle to Revoke",
            status="approved",
            expiration_date=date.today() + timedelta(days=30),
            reactivate_expired=True,
        )
        self.db.session.add(ra)
        self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=f.id))
        self.db.session.commit()
        ra_id = ra.id

        ok, msg = delete_risk_acceptance_bundle(self.db.session, ra_id, actor_email="admin@example.com", actor=_test_actor())
        self.assertTrue(ok)

        # RA row is preserved, status is revoked
        refreshed_ra = self.db.session.get(NativeRiskAcceptance, ra_id)
        self.assertIsNotNone(refreshed_ra)
        self.assertEqual(refreshed_ra.status, "revoked")

        # Finding is reopened
        self.db.session.refresh(f)
        self.assertTrue(f.active)
        self.assertFalse(f.risk_accepted)

        # Lifecycle event recorded
        events = self.db.session.query(NativeFindingLifecycleEvent).filter_by(
            finding_id=f.id, event_type="reopened"
        ).all()
        self.assertTrue(any(e.decision_ref == f"ra:{ra_id}" for e in events))


class ManualExpiryImmutabilityTestCase(unittest.TestCase):
    """Tur 5 (R2): a manual expiry is its own decision. The approved revision's
    terms — its expiration date, scope and actor snapshot — are history and are
    never rewritten to express the later decision that ends the acceptance."""

    @classmethod
    def setUpClass(cls):
        # Restores the per-class database this class used to build for itself.
        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"
        os.environ["VALKEY_URL"] = ""
        os.environ["REDIS_URL"] = ""
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        from models import db as _db
        cls.db = _db

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()
    def setUp(self):
        self.db.session.rollback()
        from models.native import (NativeFindingLifecycleEvent, NativeNote,
                                   NativeRiskAcceptance,
                                   NativeRiskAcceptanceFinding,
                                   NativeRiskAcceptanceRevision)
        self.db.session.query(NativeFindingLifecycleEvent).delete()
        self.db.session.query(NativeNote).delete()
        self.db.session.query(NativeRiskAcceptanceRevision).delete()
        self.db.session.query(NativeRiskAcceptanceFinding).delete()
        self.db.session.query(NativeRiskAcceptance).delete()
        self.db.session.commit()

    _seq = 0

    def _seed(self):
        from datetime import timedelta as _timedelta
        from models.native import (NativeFinding, NativeRiskAcceptance,
                                   NativeRiskAcceptanceFinding,
                                   NativeRiskAcceptanceRevision)
        ManualExpiryImmutabilityTestCase._seq += 1
        _, _, test = _make_hierarchy(
            self.db, f"Prod-RA-Manual-Expiry-Immutability-{self._seq}")
        f = _make_finding(self.db, test.id, title="Long-lived acceptance",
                          active=False, risk_accepted=True)
        original_expiry = date.today() + _timedelta(days=30)
        ra = NativeRiskAcceptance(
            name="Approved Bundle",
            status="approved",
            expiration_date=original_expiry,
            reactivate_expired=True,
        )
        self.db.session.add(ra)
        self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(
            risk_acceptance_id=ra.id, finding_id=f.id))
        revision = NativeRiskAcceptanceRevision(
            risk_acceptance_id=ra.id, revision_no=1, status="approved",
            name="original approval", expiration_date=original_expiry,
            decision_reason="approved after review",
        )
        self.db.session.add(revision)
        self.db.session.commit()
        return f, ra, revision, original_expiry

    # __NEXT__

    def test_manual_expiry_appends_its_own_revision_and_keeps_the_approval(self):
        from unittest.mock import patch
        from services.finding_state_service import manual_expire_risk_acceptance
        from services.risk_approval_service import effective_revision
        from models.native import NativeRiskAcceptanceRevision

        f, ra, revision, original_expiry = self._seed()

        with patch('services.issue_sync_service.sync_risk_acceptance_issue_comment'), \
             patch('utils.async_sync.trigger_finding_sync'):
            ok, msg, reopened = manual_expire_risk_acceptance(
                self.db.session, ra.id, actor_email="lead@secops.local",
                actor_name="Security Lead", actor=_test_actor())
        self.assertTrue(ok)
        self.assertIn(f.id, reopened)

        # 1. The approved revision is EXACTLY as it was approved.
        self.db.session.refresh(revision)
        self.assertEqual(revision.status, "approved")
        self.assertEqual(revision.expiration_date, original_expiry,
                         'the approved terms were rewritten by the manual expiry')
        self.assertEqual(revision.decision_reason, "approved after review")

        # 2. The expiry is its own appended revision.
        expired_rev = self.db.session.query(NativeRiskAcceptanceRevision).filter_by(
            risk_acceptance_id=ra.id, status="expired").one()
        self.assertEqual(expired_rev.revision_no, revision.revision_no + 1)
        self.assertEqual(expired_rev.name, "original approval",
                         'the expiry record snapshots the terms it ended')
        self.assertEqual(expired_rev.expiration_date, date.today())

        # 3. The container and the effective state are expired...
        self.db.session.refresh(ra)
        self.assertEqual(ra.status, "expired")
        self.assertIsNone(effective_revision(self.db.session, ra.id))
        self.db.session.refresh(f)
        self.assertTrue(f.active)
        self.assertFalse(f.risk_accepted)

        # 4. ...and expiry is idempotent: retry appends nothing.
        with patch('services.issue_sync_service.sync_risk_acceptance_issue_comment'), \
             patch('utils.async_sync.trigger_finding_sync'):
            ok2, _, _ = manual_expire_risk_acceptance(self.db.session, ra.id, actor=_test_actor())
        self.assertFalse(ok2)
        self.assertEqual(
            self.db.session.query(NativeRiskAcceptanceRevision)
            .filter_by(risk_acceptance_id=ra.id, status="expired").count(), 1)

    def test_the_scheduled_expire_loop_never_rewrites_the_approved_revision(self):
        from unittest.mock import patch
        from datetime import timedelta as _timedelta
        from services.finding_state_service import expire_risk_acceptances

        _, ra, revision, original_expiry = self._seed()
        # Make it due in the scheduled loop's eyes.
        ra.expiration_date = date.today() - _timedelta(days=1)
        self.db.session.commit()

        with patch('utils.async_sync.trigger_finding_sync'), \
             patch('services.issue_sync_service.sync_risk_acceptance_issue_comment'):
            stats = expire_risk_acceptances(self.db.session, actor=_test_actor())

        self.assertEqual(stats["expired_ras_found"], 1)
        self.db.session.refresh(ra)
        self.assertEqual(ra.status, "expired")
        self.db.session.refresh(revision)
        self.assertEqual(revision.status, "approved")
        self.assertEqual(revision.expiration_date, original_expiry,
                         'the scheduled loop rewrote the approved historical terms')



class Round4DecisionResolutionTestCase(unittest.TestCase):
    """Review round 3, R3: resolve the decisions that REMAIN."""

    @classmethod
    def setUpClass(cls):
        # This class used to create its own SQLite database here, so it only
        # ever saw its own rows. Without an explicit reset it now inherits
        # whatever the earlier classes in this file left behind -- which shows
        # up as counts of "live" bundles that include other classes' fixtures.
        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(cls.app)
        from models import db as _db
        cls.db = _db

    @classmethod
    def tearDownClass(cls):
        cls.ctx.pop()

    def setUp(self):
        self.db.session.rollback()

    def _finding(self, title, **kw):
        _, _, test = _make_hierarchy(self.db, f"Prod-{title}")
        kw.setdefault('active', False)
        f = _make_finding(self.db, test.id, title=title, **kw)
        self.db.session.commit()
        return f

    def _bundle(self, finding, name, justification='because'):
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding
        fp = NativeFalsePositive(name=name, justification=justification)
        self.db.session.add(fp)
        self.db.session.flush()
        self.db.session.add(NativeFalsePositiveFinding(false_positive_id=fp.id,
                                                       finding_id=finding.id))
        finding.false_p = True
        finding.active = False
        self.db.session.commit()
        return fp

    # -- R3: one decision withdrawn must not withdraw another ---------------

    def test_withdrawing_one_bundle_leaves_an_independent_one_in_force(self):
        """Round15 repro. The caller wrote `false_p = False` and then asked
        compute_effective_finding_state — which reads that same flag. So "is this
        still a false positive?" was answered with the answer the caller had just
        written, and a finding covered by a second, untouched decision reopened."""
        from services.finding_state_service import delete_false_positive_bundle
        f = self._finding('two-bundles', false_p=True)
        first = self._bundle(f, 'first')
        self._bundle(f, 'second')

        ok, _msg = delete_false_positive_bundle(self.db.session, first.id, actor=_test_actor())
        self.assertTrue(ok)
        self.db.session.refresh(f)
        self.assertTrue(f.false_p, 'the surviving false positive was invalidated')
        self.assertFalse(f.active)

    def test_withdrawing_the_only_bundle_does_reopen(self):
        """The fix must not make withdrawal a no-op."""
        from services.finding_state_service import delete_false_positive_bundle
        f = self._finding('one-bundle', false_p=True)
        only = self._bundle(f, 'only')

        delete_false_positive_bundle(self.db.session, only.id, actor=_test_actor())
        self.db.session.refresh(f)
        self.assertFalse(f.false_p)
        self.assertTrue(f.active)

    def test_a_withdrawn_decision_is_retired_not_erased(self):
        """The container and its links ARE the record of who called this a false
        positive and why. An audit line saying a bundle was deleted does not say
        what the bundle said."""
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding
        from services.finding_state_service import delete_false_positive_bundle
        f = self._finding('retire-me', false_p=True)
        fp = self._bundle(f, 'retire-me', justification='the scanner mis-parsed the header')
        fp_id = fp.id

        delete_false_positive_bundle(self.db.session, fp_id, reason='re-triaged', actor=_test_actor())
        self.db.session.expire_all()
        stored = self.db.session.get(NativeFalsePositive, fp_id)
        self.assertIsNotNone(stored, 'the decision record was hard deleted')
        self.assertIsNotNone(stored.retired_at)
        self.assertEqual(stored.retired_reason, 're-triaged')
        self.assertEqual(stored.justification, 'the scanner mis-parsed the header')
        self.assertEqual(
            self.db.session.query(NativeFalsePositiveFinding)
            .filter_by(false_positive_id=fp_id).count(), 1,
            'the link showing this finding carried the decision was destroyed')

    def test_a_retired_bundle_no_longer_holds_a_finding_closed(self):
        from services.finding_state_service import (delete_false_positive_bundle,
                                                    compute_effective_finding_state)
        f = self._finding('retired-not-live', false_p=True)
        fp = self._bundle(f, 'gone')
        delete_false_positive_bundle(self.db.session, fp.id, actor=_test_actor())
        self.db.session.refresh(f)
        self.assertTrue(compute_effective_finding_state(f, session=self.db.session)['active'])

    def test_withdrawing_twice_is_refused_rather_than_repeated(self):
        from services.finding_state_service import delete_false_positive_bundle
        f = self._finding('twice', false_p=True)
        fp = self._bundle(f, 'twice')
        self.assertTrue(delete_false_positive_bundle(self.db.session, fp.id, actor=_test_actor())[0])
        ok, msg = delete_false_positive_bundle(self.db.session, fp.id, actor=_test_actor())
        self.assertFalse(ok)
        self.assertIn('already withdrawn', msg)

    def test_unlinking_uses_the_same_matrix(self):
        """The unlink path had the identical bug."""
        from services.finding_state_service import remove_finding_from_false_positive
        f = self._finding('unlink', false_p=True)
        first = self._bundle(f, 'first')
        self._bundle(f, 'second')

        ok, _ = remove_finding_from_false_positive(self.db.session, first.id, f.id, actor=_test_actor())
        self.assertTrue(ok)
        self.db.session.refresh(f)
        self.assertTrue(f.false_p, 'unlinking one bundle invalidated an independent one')
        self.assertFalse(f.active)

    def test_unlinking_the_last_bundle_reopens(self):
        from services.finding_state_service import remove_finding_from_false_positive
        f = self._finding('unlink-last', false_p=True)
        only = self._bundle(f, 'only')
        remove_finding_from_false_positive(self.db.session, only.id, f.id, actor=_test_actor())
        self.db.session.refresh(f)
        self.assertFalse(f.false_p)
        self.assertTrue(f.active)

    def test_toggling_off_withdraws_the_covering_bundles(self):
        """Clearing the flag while leaving live bundles in place left the two
        disagreeing, and the next resolver run would close the finding again on
        the strength of a decision a person had just said was wrong."""
        from models.native import NativeFalsePositive
        from services.finding_state_service import transition_finding_status
        f = self._finding('toggle-off', false_p=True)
        fp = self._bundle(f, 'toggle-off')

        ok, err = transition_finding_status(self.db.session, f.id, 'false_p', False,
                                            reason='not a false positive after all', actor=_test_actor())
        self.assertTrue(ok, err)
        self.db.session.expire_all()
        self.assertIsNotNone(self.db.session.get(NativeFalsePositive, fp.id).retired_at)
        self.db.session.refresh(f)
        self.assertFalse(f.false_p)
        self.assertTrue(f.active)

    def test_marking_a_false_positive_does_not_reuse_a_retired_bundle(self):
        from models.native import NativeFalsePositive
        from services.finding_state_service import transition_finding_status
        f = self._finding('no-reuse', false_p=True)
        fp = self._bundle(f, 'withdrawn')
        transition_finding_status(self.db.session, f.id, 'false_p', False, reason='withdrawn', actor=_test_actor())
        transition_finding_status(self.db.session, f.id, 'false_p', True, reason='actually yes', actor=_test_actor())
        self.db.session.expire_all()
        self.assertIsNotNone(self.db.session.get(NativeFalsePositive, fp.id).retired_at,
                             'the withdrawn decision was resurrected')
        live = (self.db.session.query(NativeFalsePositive)
                .filter(NativeFalsePositive.retired_at.is_(None)).count())
        self.assertEqual(live, 1)

    def test_a_flag_only_false_positive_is_not_cleared_by_absence_of_a_bundle(self):
        """A false positive set by the plain toggle has no bundle at all, so "no
        bundle" means "no record of one", not "no decision"."""
        from services.finding_state_service import resolve_false_positive_flag
        f = self._finding('flag-only', false_p=True)
        self.assertTrue(resolve_false_positive_flag(self.db.session, f))

    def test_an_ra_still_holds_a_finding_closed_after_the_fp_is_withdrawn(self):
        from datetime import date, timedelta
        from models.native import NativeRiskAcceptance
        from services.finding_state_service import delete_false_positive_bundle
        f = self._finding('fp-and-ra', false_p=True, risk_accepted=True)
        fp = self._bundle(f, 'fp')
        ra = NativeRiskAcceptance(name='accepted', status='approved',
                                  expiration_date=date.today() + timedelta(days=30))
        self.db.session.add(ra)
        self.db.session.flush()
        ra.findings.append(f)
        self.db.session.commit()

        delete_false_positive_bundle(self.db.session, fp.id, actor=_test_actor())
        self.db.session.refresh(f)
        self.assertFalse(f.active, 'an approved risk acceptance stopped holding it closed')
        self.assertTrue(f.risk_accepted)

    def test_a_mitigation_still_holds_a_finding_closed_after_the_fp_is_withdrawn(self):
        from datetime import datetime, timezone
        from services.finding_state_service import delete_false_positive_bundle
        f = self._finding('fp-and-mitigation', false_p=True)
        fp = self._bundle(f, 'fp')
        f.mitigated = datetime.now(timezone.utc)
        self.db.session.commit()

        delete_false_positive_bundle(self.db.session, fp.id, actor=_test_actor())
        self.db.session.refresh(f)
        self.assertFalse(f.active)

    def test_duplicate_and_out_of_scope_still_hold_it_closed(self):
        from services.finding_state_service import delete_false_positive_bundle
        for flag in ('duplicate', 'out_of_scope'):
            with self.subTest(flag=flag):
                f = self._finding(f'fp-and-{flag}', false_p=True)
                fp = self._bundle(f, f'fp-{flag}')
                setattr(f, flag, True)
                self.db.session.commit()
                delete_false_positive_bundle(self.db.session, fp.id, actor=_test_actor())
                self.db.session.refresh(f)
                self.assertFalse(f.active)


class Round5RevocationHistoryTestCase(unittest.TestCase):
    """Review round 4, R2: a revocation must not rewrite the approval it ends.

    The bundle row and its revision history are two readers of the same
    decision, and the code made them agree by overwriting the older one — the
    record that somebody approved these terms, on that date, over that scope,
    was flipped to 'revoked'/'rejected' to express a later, different decision.
    """

    @classmethod
    def setUpClass(cls):
        # Restores the per-class database this class used to build for itself.
        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(cls.app)
        from models import db as _db
        cls.db = _db

    @classmethod
    def tearDownClass(cls):
        cls.ctx.pop()

    def setUp(self):
        self.db.session.rollback()

    def _accepted(self, name, *, revision_status='approved', ra_status='approved'):
        """One RA bundle over one finding, with a decided revision on record."""
        from models.native import (NativeRiskAcceptance, NativeRiskAcceptanceRevision,
                                   NativeRiskAcceptanceFinding)
        from datetime import date, timedelta
        _, _, test = _make_hierarchy(self.db, f"Prod-{name}")
        finding = _make_finding(self.db, test.id, title=name, active=False, risk_accepted=True)
        self.db.session.commit()
        ra = NativeRiskAcceptance(name=name, status=ra_status,
                                  expiration_date=date.today() + timedelta(days=30),
                                  proof='the original justification')
        self.db.session.add(ra)
        self.db.session.flush()
        rev = NativeRiskAcceptanceRevision(
            risk_acceptance_id=ra.id, revision_no=1, status=revision_status,
            name=f'{name} as approved', proof='the original justification',
            expiration_date=date.today() + timedelta(days=30),
            decided_at=datetime.now(), decision_reason='approved by the owner')
        rev.set_finding_ids([finding.id])
        self.db.session.add(rev)
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id,
                                                        finding_id=finding.id))
        self.db.session.commit()
        return ra, rev, finding

    def _revisions(self, ra_id):
        from models.native import NativeRiskAcceptanceRevision
        return (self.db.session.query(NativeRiskAcceptanceRevision)
                .filter_by(risk_acceptance_id=ra_id)
                .order_by(NativeRiskAcceptanceRevision.revision_no).all())

    def test_revoking_preserves_the_approval_exactly(self):
        """Round16 repro. The approval happened; revoking the bundle does not
        make it un-happen, and the actor, date, terms and scope that were
        approved are the only record of what was in force."""
        from services.finding_state_service import delete_risk_acceptance_bundle
        ra, rev, finding = self._accepted('preserve-approval')
        rev_id, terms, scope = rev.id, rev.proof, list(rev.finding_ids)
        decided_at = rev.decided_at

        ok, _msg = delete_risk_acceptance_bundle(self.db.session, ra.id,
                                                 actor_email='admin@example.com', actor=_test_actor())
        self.assertTrue(ok)
        self.db.session.expire_all()
        approval = self.db.session.get(type(rev), rev_id)
        self.assertEqual(approval.status, 'approved',
                         'the revocation rewrote the historical approval')
        self.assertEqual(approval.proof, terms)
        self.assertEqual(approval.finding_ids, scope)
        self.assertEqual(approval.decided_at, decided_at)

    def test_the_revoked_bundle_no_longer_binds(self):
        """Preserving the approval must not leave it in force. What binds is
        resolved from the newest record, not by editing the oldest."""
        from services.finding_state_service import delete_risk_acceptance_bundle
        from services.risk_approval_service import effective_revision
        ra, _rev, finding = self._accepted('no-longer-binds')
        self.assertIsNotNone(effective_revision(self.db.session, ra.id))

        delete_risk_acceptance_bundle(self.db.session, ra.id, actor_email='admin@example.com', actor=_test_actor())
        self.db.session.expire_all()
        self.assertIsNone(effective_revision(self.db.session, ra.id),
                          'a revoked bundle still reported terms in force')
        self.assertEqual(self.db.session.get(type(ra), ra.id).status, 'revoked')
        self.db.session.refresh(finding)
        self.assertTrue(finding.active)
        self.assertFalse(finding.risk_accepted)

    def test_the_revocation_is_recorded_as_its_own_revision(self):
        """Not rewriting history only works if the revocation is written down
        somewhere: who ended it, when, and over which scope."""
        from services.finding_state_service import delete_risk_acceptance_bundle
        ra, rev, finding = self._accepted('revocation-recorded')
        delete_risk_acceptance_bundle(self.db.session, ra.id, actor_email='admin@example.com', actor=_test_actor())
        self.db.session.expire_all()
        revisions = self._revisions(ra.id)
        self.assertEqual([r.status for r in revisions], ['approved', 'revoked'])
        revocation = revisions[-1]
        self.assertEqual(revocation.revision_no, 2)
        self.assertIsNotNone(revocation.decided_at)
        self.assertIn('revoked', (revocation.decision_reason or '').lower())
        self.assertEqual(revocation.finding_ids, [finding.id],
                         'the revocation does not say what it revoked')

    def test_revoking_twice_appends_nothing_further(self):
        """Idempotent. A second revocation is not a second event."""
        from services.finding_state_service import delete_risk_acceptance_bundle
        ra, _rev, _f = self._accepted('revoke-twice')
        delete_risk_acceptance_bundle(self.db.session, ra.id, actor_email='admin@example.com', actor=_test_actor())
        self.db.session.expire_all()
        after_first = [(r.revision_no, r.status) for r in self._revisions(ra.id)]
        delete_risk_acceptance_bundle(self.db.session, ra.id, actor_email='admin@example.com', actor=_test_actor())
        self.db.session.expire_all()
        self.assertEqual([(r.revision_no, r.status) for r in self._revisions(ra.id)],
                         after_first)

    def test_a_rejected_revision_is_left_alone_too(self):
        """A rejection is a decision somebody made. Same rule."""
        from services.finding_state_service import delete_risk_acceptance_bundle
        ra, rev, _f = self._accepted('rejected-history', revision_status='rejected',
                                     ra_status='rejected')
        rev_id = rev.id
        delete_risk_acceptance_bundle(self.db.session, ra.id, actor_email='admin@example.com', actor=_test_actor())
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(type(rev), rev_id).status, 'rejected')

    def test_an_open_request_is_withdrawn_not_rejected(self):
        """A pending revision is a request, not a decision, so it may be closed
        — but calling it 'rejected' attributes a decision nobody made."""
        from models.native import NativeRiskAcceptanceRevision
        from services.finding_state_service import delete_risk_acceptance_bundle
        from services.risk_approval_service import latest_pending_revision
        ra, _rev, finding = self._accepted('open-request')
        pending = NativeRiskAcceptanceRevision(risk_acceptance_id=ra.id, revision_no=2,
                                               status='pending', name='wider scope')
        pending.set_finding_ids([finding.id])
        self.db.session.add(pending)
        self.db.session.commit()
        pending_id = pending.id

        delete_risk_acceptance_bundle(self.db.session, ra.id, actor_email='admin@example.com', actor=_test_actor())
        self.db.session.expire_all()
        closed = self.db.session.get(NativeRiskAcceptanceRevision, pending_id)
        self.assertEqual(closed.status, 'withdrawn')
        self.assertIsNone(latest_pending_revision(self.db.session, ra.id),
                          'a revoked bundle still had a request awaiting approval')

    def test_a_later_approval_outranks_an_earlier_revocation(self):
        """The resolver compares records rather than trusting a status word: a
        bundle revoked and then approved again is in force under the newer
        decision, and the revocation stays on file."""
        from models.native import NativeRiskAcceptanceRevision
        from services.finding_state_service import delete_risk_acceptance_bundle
        from services.risk_approval_service import effective_revision
        ra, _rev, finding = self._accepted('re-approved')
        delete_risk_acceptance_bundle(self.db.session, ra.id, actor_email='admin@example.com', actor=_test_actor())
        self.db.session.expire_all()
        self.assertIsNone(effective_revision(self.db.session, ra.id))

        again = NativeRiskAcceptanceRevision(risk_acceptance_id=ra.id, revision_no=3,
                                             status='approved', name='approved again')
        again.set_finding_ids([finding.id])
        self.db.session.add(again)
        self.db.session.commit()
        current = effective_revision(self.db.session, ra.id)
        self.assertIsNotNone(current)
        self.assertEqual(current.revision_no, 3)
        self.assertEqual([r.status for r in self._revisions(ra.id)],
                         ['approved', 'revoked', 'approved'])

    def test_the_expiry_sweep_records_a_revocation_instead_of_rewriting(self):
        """threat_intel_service had the identical in-place rewrite on the
        automatic revocation path — same bug, different caller."""
        from services.threat_intel_service import _reject_open_revisions
        ra, rev, _f = self._accepted('sweep-revocation')
        rev_id = rev.id
        _reject_open_revisions(self.db.session, [ra.id], 'intel says the risk changed')
        self.db.session.commit()
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(type(rev), rev_id).status, 'approved')
        statuses = [r.status for r in self._revisions(ra.id)]
        self.assertEqual(statuses, ['approved', 'revoked'])


class Round4ConcurrencyContractTestCase(unittest.TestCase):
    """Review round 3, R4: centralising is not a concurrency guarantee."""

    @classmethod
    def setUpClass(cls):
        # Restores the per-class database this class used to build for itself.
        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(cls.app)
        from models import db as _db
        cls.db = _db

    @classmethod
    def tearDownClass(cls):
        cls.ctx.pop()

    def setUp(self):
        self.db.session.rollback()

    def _finding(self, title):
        _, _, test = _make_hierarchy(self.db, f"Prod-{title}")
        f = _make_finding(self.db, test.id, title=title, active=True)
        self.db.session.commit()
        return f

    def _bump_from_another_session(self, finding_id):
        """Another worker's transition, in its own session and transaction."""
        from sqlalchemy.orm import Session as _Session
        from models.native import NativeFinding
        bind = self.db.session.get_bind(mapper=NativeFinding)
        other = _Session(bind=bind)
        try:
            other.execute(self.db.update(NativeFinding)
                          .where(NativeFinding.id == finding_id)
                          .values(state_version=NativeFinding.state_version + 1))
            other.commit()
        finally:
            other.close()

    def test_a_transition_bumps_the_state_version(self):
        from models.native import NativeFinding
        from services.finding_state_service import transition_finding_status
        f = self._finding('version-bump')
        before = int(f.state_version or 0)
        ok, err = transition_finding_status(self.db.session, f.id, 'false_p', True,
                                            reason='fp', actor=_test_actor())
        self.assertTrue(ok, err)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeFinding, f.id).state_version, before + 1)

    def test_a_decision_made_against_a_stale_state_is_refused(self):
        """The version guard refuses a commit whose `seen_version` has moved on.

        This tests the guard directly rather than through a simulated
        interleaving, because on PostgreSQL that interleaving is unreachable:
        `transition_finding_status` takes `SELECT ... FOR UPDATE` *before* it
        reads `state_version`, so no other session can change the row until the
        transition commits. The older version of this test bumped the version
        from a second session inside a callback that runs while we already hold
        that lock -- under SQLite there was no lock and it worked, on PostgreSQL
        the second session simply blocks on us until it times out.

        The lock is the stronger guarantee; the version guard remains as defence
        in depth for any path that reaches the commit without it, and this is
        what proves it still refuses a stale version.
        """
        from services import finding_state_service as svc
        f = self._finding('stale-write')
        finding_id = f.id
        stale_version = int(f.state_version or 0)

        # A real second transaction moves the row on, with no lock held here.
        self._bump_from_another_session(finding_id)

        self.assertFalse(
            svc._commit_state_version(self.db.session, finding_id, stale_version),
            'the guard accepted a version that another session had already moved')
        self.db.session.rollback()

    def test_a_refused_transition_changes_nothing(self):
        from unittest.mock import patch
        from models.native import NativeFinding, NativeFindingLifecycleEvent
        from services import finding_state_service as svc
        f = self._finding('rollback')
        finding_id = f.id
        events_before = (self.db.session.query(NativeFindingLifecycleEvent)
                         .filter_by(finding_id=finding_id).count())

        # The refusal is forced at the guard rather than raced for, for the
        # reason given in the test above; what this test is about is what the
        # transition leaves behind *after* the guard has said no.
        with patch.object(svc, '_commit_state_version', return_value=False):
            ok, err = svc.transition_finding_status(self.db.session, finding_id,
                                                    'false_p', True, reason='fp', actor=_test_actor())
        self.assertFalse(ok)
        self.assertIn('Concurrent state modification', err)
        self.db.session.expire_all()
        reloaded = self.db.session.get(NativeFinding, finding_id)
        self.assertTrue(reloaded.active, 'the refused transition still wrote the flag')
        self.assertFalse(reloaded.false_p)
        self.assertEqual(
            self.db.session.query(NativeFindingLifecycleEvent)
            .filter_by(finding_id=finding_id).count(), events_before,
            'the refused transition still recorded a lifecycle event')

    def test_two_sequential_transitions_both_succeed(self):
        """The guard must not refuse work that is merely consecutive."""
        from services.finding_state_service import transition_finding_status
        f = self._finding('sequential')
        ok1, err1 = transition_finding_status(self.db.session, f.id, 'false_p', True,
                                              reason='fp', actor=_test_actor())
        self.assertTrue(ok1, err1)
        ok2, err2 = transition_finding_status(self.db.session, f.id, 'false_p', False,
                                              reason='not fp', actor=_test_actor())
        self.assertTrue(ok2, err2)

    def test_expected_active_is_still_honoured_when_given(self):
        from services.finding_state_service import transition_finding_status
        f = self._finding('expected-active')
        ok, err = transition_finding_status(self.db.session, f.id, 'false_p', True,
                                            reason='fp', expected_active=False, actor=_test_actor())
        self.assertFalse(ok)
        self.assertIn('Concurrent state modification', err)

    def test_the_locking_read_is_always_requested(self):
        """The locking read is unconditional -- there is no dialect to check.

        This test used to assert the opposite, that `FOR UPDATE` was requested
        *only* on PostgreSQL, because SQLite could not honour it. DB-01 removed
        that branch along with SQLite support, so a finding is now always read
        under a row lock. The assertion is kept, inverted, because a dialect
        test creeping back would silently return the suite to proving a contract
        instead of proving the locking.
        """
        from unittest.mock import MagicMock
        from services import finding_state_service as svc
        session = MagicMock()
        svc._lock_finding(session, 1)
        session.query.return_value.filter.return_value.with_for_update.assert_called_once()
        session.get_bind.assert_not_called()

    def test_audit_log_user_id_resolution_with_integer_and_email(self):
        """AuditLog.user_id must resolve to dashboard_user.id (or None), never NativeAppUser integer ID."""
        from services.finding_state_service import _resolve_dashboard_user_id, transition_finding_status
        from models.dashboard import User, AuditLog
        from utils.audit import human_actor

        dash_user = self.db.session.query(User).filter_by(email="secops_tester@example.com").first()
        if not dash_user:
            dash_user = User(id="uuid-secops-tester-1234", name="SecOps Tester", email="secops_tester@example.com")
            self.db.session.add(dash_user)
            self.db.session.commit()

        # 1. Direct test of _resolve_dashboard_user_id
        self.assertEqual(
            _resolve_dashboard_user_id(self.db.session, email="secops_tester@example.com"),
            "uuid-secops-tester-1234"
        )
        self.assertIsNone(
            _resolve_dashboard_user_id(self.db.session, email=None, actor_id=12345)
        )
        self.assertEqual(
            _resolve_dashboard_user_id(self.db.session, email="secops_tester@example.com", actor_id=12345),
            "uuid-secops-tester-1234"
        )
        self.assertEqual(
            _resolve_dashboard_user_id(self.db.session, email=None, actor_id="uuid-secops-tester-1234"),
            "uuid-secops-tester-1234"
        )

        # 2. Test transition_finding_status creates AuditLog with valid user_id
        f = self._finding("audit-fk-test")
        ok, err = transition_finding_status(
            self.db.session,
            f.id,
            "false_p",
            True,
            reason="FP verification",
            actor=human_actor(dash_user),
            actor_email="secops_tester@example.com",
            actor_name="SecOps Tester",
        )
        self.assertTrue(ok, err)
        audit_entry = (
            self.db.session.query(AuditLog)
            .filter_by(target_id=str(f.id), target_type="finding", action="status_change")
            .order_by(AuditLog.id.desc())
            .first()
        )
        self.assertIsNotNone(audit_entry)
        self.assertEqual(audit_entry.user_id, "uuid-secops-tester-1234")

