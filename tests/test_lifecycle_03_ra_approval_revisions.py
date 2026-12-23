"""
Lifecycle 03 — RA onayı, revizyonu ve dual-control bütünlüğü testleri.

Test Senaryoları:
1. Onaylanmış RA'nın karar şartları immutable: edit yeni pending revizyon üretir,
   eski onay kendi kapsam/süresiyle sürer (süresiz yapma / yeni finding'i onaysız
   kabul ettirme engellenir).
2. Yeni kapsamın HER projesinde yetki kontrolü; fast-track yok, self-approval
   (admin dahil) engelli, approval level matrisi.
3. Approve/reject atomik: yarış / double-click tek terminal karar üretir; midway
   failure'da hiçbir finding değişmez.
4. Talep sonrası mitigate/FP sessizce kabul edilmez ve raporlanır; süresi geçmiş
   talep reddedilir; pending revizyon reddinde eski geçerli karar korunur.
5. Aynı finding kümesi için yinelenen pending istek idempotenttir.
6. AI dispatch yalnızca commit sonrası ve onaylanan revizyon kimliğine bağlanır.
7. Merge sonrası (engagement'sız) environment'ta proje çözümü doğru çalışır.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")


def _make_project(db, product_name):
    """Modern hierarchy: NativeEnvironment.product_id points straight at the
    Project, with no NativeEngagement row at all — the shape every environment
    created after the engagement/environment merge has."""
    from models.native import (NativeProduct, NativeProject, NativeEnvironment,
                               NativeScanTool, NativeTest)
    portfolio = NativeProduct(name=f"Portfolio for {product_name}")
    db.session.add(portfolio); db.session.flush()
    project = NativeProject(name=product_name, prod_type_id=portfolio.id)
    db.session.add(project); db.session.flush()
    env = NativeEnvironment(name="dev", product_id=project.id)
    db.session.add(env); db.session.flush()
    tool = db.session.query(NativeScanTool).filter_by(name="Trivy Scan").first()
    if not tool:
        tool = NativeScanTool(name="Trivy Scan")
        db.session.add(tool); db.session.flush()
    test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
    db.session.add(test); db.session.flush()
    return project, test


def _make_finding(db, test_id, title="CVE-Finding", severity="High"):
    from models.native import NativeFinding
    f = NativeFinding(test_id=test_id, title=title, severity=severity, date=date.today(), active=True)
    db.session.add(f); db.session.flush()
    return f

from tests import pg_support


class Lifecycle03RiskAcceptanceRevisionTestCase(unittest.TestCase):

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

        from models import db as _db, User
        from models.native import NativeAppUser, NativeProjectMember
        self.db = _db

        self.requester = User(id="requester", name="Requester", email="requester@test.com")
        self.requester.role = "user"
        self.approver = User(id="approver", name="Approver", email="approver@test.com")
        self.approver.role = "user"
        self.approver2 = User(id="approver2", name="Approver Two", email="approver2@test.com")
        self.approver2.role = "user"
        self.outsider = User(id="outsider", name="Outsider", email="outsider@test.com")
        self.outsider.role = "user"
        self.admin = User(id="admin", name="Admin", email="admin@test.com")
        self.admin.role = "admin"
        for u in (self.requester, self.approver, self.approver2, self.outsider, self.admin):
            self.db.session.add(u)
        self.db.session.flush()
        for u in (self.requester, self.approver, self.approver2, self.outsider, self.admin):
            self.db.session.add(NativeAppUser(email=u.email, first_name=u.name, last_name="", username=u.id))
        self.db.session.commit()

        self.proj_a, self.test_a = _make_project(self.db, "Proj A")
        self.proj_b, self.test_b = _make_project(self.db, "Proj B")

        # Access on Proj A only — Proj B is deliberately foreign to everyone
        # except the admin, so scope widening has something to fail against.
        for user_id, level in (("requester", "developer"), ("approver", "maintainer"),
                               ("approver2", "maintainer")):
            self.db.session.add(NativeProjectMember(
                product_id=self.proj_a.id, user_id=user_id, access_level=level))
        self.db.session.commit()

        from services.findings_service import FindingsService
        self.dojo_service = FindingsService(self.db.session)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = user.id
            sess["_fresh"] = True

    def _approved_bundle(self, findings=None, expiration_date=None):
        """Create + approve a bundle, returning (ra, findings)."""
        from services.risk_approval_service import create_pending_request, approve_request
        findings = findings or [_make_finding(self.db, self.test_a.id)]
        self.db.session.commit()
        ra, skipped = create_pending_request(
            self.db.session, self.requester, self.dojo_service,
            [f.id for f in findings], name="Bundle", proof="justified",
            expiration_date=expiration_date or (date.today() + timedelta(days=30)),
        )
        self.assertIsNotNone(ra)
        self.assertEqual(skipped, [])
        ok, msg = approve_request(self.db.session, ra.id, self.approver, self.dojo_service, app=None)
        self.assertTrue(ok, msg)
        return ra, findings

    # -----------------------------------------------------------------------
    # 1. Approved decision terms are immutable — edits become revisions
    # -----------------------------------------------------------------------

    def test_editing_approved_bundle_does_not_change_it_and_opens_a_revision(self):
        from services.risk_approval_service import latest_pending_revision, effective_revision
        ra, findings = self._approved_bundle()
        original_expiry = ra.expiration_date
        self.assertIsNotNone(original_expiry)

        self._login(self.requester)
        resp = self.client.post(f"/risk-acceptances/{ra.id}/edit", data={
            "name": "Bundle", "proof": "justified",
            "security_recommendation": "",
            "expiration_date": "",            # "Permanent" — the dangerous edit
        }, follow_redirects=False)
        self.assertEqual(resp.status_code, 302)

        self.db.session.expire_all()
        # The decision in force is untouched: still time-bound, still approved.
        self.assertEqual(ra.expiration_date, original_expiry,
                         "an approved acceptance must not become permanent without a new approval")
        self.assertEqual(ra.status, "approved")

        rev = latest_pending_revision(self.db.session, ra.id)
        self.assertIsNotNone(rev, "the edit should have opened a pending revision")
        self.assertEqual(rev.revision_no, 2)
        self.assertIsNone(rev.expiration_date)
        self.assertEqual(effective_revision(self.db.session, ra.id).expiration_date, original_expiry)

    def test_adding_finding_to_approved_bundle_is_not_accepted_until_approved(self):
        from services.risk_approval_service import latest_pending_revision, approve_request
        ra, findings = self._approved_bundle()
        extra = _make_finding(self.db, self.test_a.id, title="Newly added")
        self.db.session.commit()

        self._login(self.requester)
        self.client.post(f"/risk-acceptances/{ra.id}/edit", data={
            "name": ra.name, "proof": ra.proof, "security_recommendation": "",
            "expiration_date": ra.expiration_date.strftime("%Y-%m-%d"),
            "finding_ids_csv": str(extra.id),
        })

        self.db.session.expire_all()
        self.assertFalse(extra.risk_accepted, "a newly added finding must not be accepted without approval")
        self.assertTrue(extra.active)

        rev = latest_pending_revision(self.db.session, ra.id)
        self.assertIn(extra.id, rev.finding_ids)

        # Approval by an eligible approver is what actually accepts it.
        ok, msg = approve_request(self.db.session, ra.id, self.approver, self.dojo_service, app=None)
        self.assertTrue(ok, msg)
        self.db.session.expire_all()
        self.assertTrue(extra.risk_accepted)

    # -----------------------------------------------------------------------
    # 2. Scope authorization / self-approval / approver matrix
    # -----------------------------------------------------------------------

    def test_widened_scope_is_checked_against_the_new_project_not_the_old_bundle(self):
        from services.risk_approval_service import propose_revision, approve_request
        ra, findings = self._approved_bundle()
        foreign = _make_finding(self.db, self.test_b.id, title="Foreign project finding")
        self.db.session.commit()

        # The admin may widen the bundle into Proj B...
        rev, skipped, msg = propose_revision(
            self.db.session, ra, self.admin, self.dojo_service,
            terms={}, add_finding_ids=[foreign.id])
        self.assertIsNotNone(rev, msg)
        self.assertIn(foreign.id, rev.finding_ids)

        # ...but the Proj-A maintainer, who could approve the old bundle, has no
        # authority over Proj B and must not be able to wave the wider scope through.
        ok, reason = approve_request(self.db.session, ra.id, self.approver, self.dojo_service, app=None)
        self.assertFalse(ok, "approver has no access on Proj B; the wider scope must fail closed")
        self.db.session.expire_all()
        self.assertFalse(foreign.risk_accepted)

    def test_requester_cannot_add_findings_from_a_project_they_cannot_see(self):
        from services.risk_approval_service import propose_revision
        ra, findings = self._approved_bundle()
        foreign = _make_finding(self.db, self.test_b.id)
        self.db.session.commit()

        rev, skipped, msg = propose_revision(
            self.db.session, ra, self.requester, self.dojo_service,
            terms={}, add_finding_ids=[foreign.id])
        self.assertEqual([fid for fid, _ in skipped], [foreign.id])
        self.assertIsNone(rev, "nothing changed and the foreign finding was dropped")

    def test_revision_author_cannot_approve_their_own_revision_even_as_admin(self):
        from services.risk_approval_service import propose_revision, approve_request
        ra, findings = self._approved_bundle()
        extra = _make_finding(self.db, self.test_a.id)
        self.db.session.commit()

        rev, skipped, msg = propose_revision(
            self.db.session, ra, self.admin, self.dojo_service,
            terms={"proof": "revised justification"}, add_finding_ids=[extra.id])
        self.assertIsNotNone(rev, msg)

        ok, reason = approve_request(self.db.session, ra.id, self.admin, self.dojo_service, app=None)
        self.assertFalse(ok, "the admin who authored this revision must not approve it")
        self.assertIn("your own", reason.lower())

        # A different eligible approver can.
        ok2, msg2 = approve_request(self.db.session, ra.id, self.approver, self.dojo_service, app=None)
        self.assertTrue(ok2, msg2)

    def test_developer_level_cannot_approve(self):
        from services.risk_approval_service import create_pending_request, approve_request
        f = _make_finding(self.db, self.test_a.id)
        self.db.session.commit()
        ra, _ = create_pending_request(self.db.session, self.admin, self.dojo_service, [f.id],
                                       name="B", proof="p")
        ok, reason = approve_request(self.db.session, ra.id, self.requester, self.dojo_service, app=None)
        self.assertFalse(ok, "developer access is below the 'maintainer' approval level")
        self.db.session.expire_all()
        self.assertFalse(f.risk_accepted)

    # -----------------------------------------------------------------------
    # 3. Atomicity: races, double-click, midway failure
    # -----------------------------------------------------------------------

    def test_double_approve_produces_one_decision(self):
        from services.risk_approval_service import create_pending_request, approve_request
        from models.native import NativeRiskAcceptanceRevision
        f = _make_finding(self.db, self.test_a.id)
        self.db.session.commit()
        ra, _ = create_pending_request(self.db.session, self.requester, self.dojo_service, [f.id],
                                       name="B", proof="p")

        ok1, _ = approve_request(self.db.session, ra.id, self.approver, self.dojo_service, app=None)
        ok2, reason2 = approve_request(self.db.session, ra.id, self.approver2, self.dojo_service, app=None)
        self.assertTrue(ok1)
        self.assertFalse(ok2, "a second approval must not be recorded")

        approved = self.db.session.query(NativeRiskAcceptanceRevision).filter_by(
            risk_acceptance_id=ra.id, status='approved').all()
        self.assertEqual(len(approved), 1, "exactly one terminal decision may exist")

        from models.native import NativeAppUser
        first_approver = self.db.session.query(NativeAppUser).filter_by(
            email=self.approver.email).one()
        self.assertEqual(approved[0].decided_by_id, first_approver.id,
                         "the decision belongs to whoever won the race, not the loser")

        self.assertIn("already approved", reason2)

    def test_approve_and_reject_cannot_both_land(self):
        from services.risk_approval_service import create_pending_request, approve_request, reject_request
        f = _make_finding(self.db, self.test_a.id)
        self.db.session.commit()
        ra, _ = create_pending_request(self.db.session, self.requester, self.dojo_service, [f.id],
                                       name="B", proof="p")

        ok_a, _ = approve_request(self.db.session, ra.id, self.approver, self.dojo_service, app=None)
        ok_r, reason = reject_request(self.db.session, ra.id, self.approver2, "changed my mind",
                                      dojo_service=self.dojo_service)
        self.assertTrue(ok_a)
        self.assertFalse(ok_r, "the bundle was already decided; reject must not also land")
        self.db.session.expire_all()
        self.assertEqual(ra.status, "approved")

    def test_concurrent_claim_loses_when_revision_already_decided(self):
        """Simulates the second worker in an approve race: its conditional
        UPDATE matches zero rows, so it changes nothing."""
        from services.risk_approval_service import create_pending_request, approve_request
        f = _make_finding(self.db, self.test_a.id)
        self.db.session.commit()
        ra, _ = create_pending_request(self.db.session, self.requester, self.dojo_service, [f.id],
                                       name="B", proof="p")

        from models.native import NativeRiskAcceptanceRevision
        rev = self.db.session.query(NativeRiskAcceptanceRevision).filter_by(
            risk_acceptance_id=ra.id).one()
        # Another worker got there first.
        rev.status = 'approved'
        self.db.session.commit()

        ok, reason = approve_request(self.db.session, ra.id, self.approver, self.dojo_service, app=None)
        self.assertFalse(ok)
        self.db.session.expire_all()
        self.assertFalse(f.risk_accepted, "the losing approver must not flip anything")

    def test_midway_failure_rolls_back_every_finding(self):
        from services import risk_approval_service
        from services.risk_approval_service import create_pending_request, approve_request
        f1 = _make_finding(self.db, self.test_a.id, title="one")
        f2 = _make_finding(self.db, self.test_a.id, title="two")
        self.db.session.commit()
        ra, _ = create_pending_request(self.db.session, self.requester, self.dojo_service,
                                       [f1.id, f2.id], name="B", proof="p")

        # Fail after the revision has been claimed and the first finding flipped.
        real_blocker = risk_approval_service._acceptance_blocker
        calls = {'n': 0}

        def exploding_blocker(finding, already_accepted_ids=()):
            calls['n'] += 1
            if calls['n'] > 1:
                raise RuntimeError("boom")
            return real_blocker(finding, already_accepted_ids)

        with patch.object(risk_approval_service, '_acceptance_blocker', exploding_blocker):
            ok, reason = approve_request(self.db.session, ra.id, self.approver, self.dojo_service, app=None)
        self.assertFalse(ok)
        self.assertGreater(calls['n'], 1, "the failure must happen mid-loop, not before it")

        self.db.session.expire_all()
        self.assertFalse(f1.risk_accepted)
        self.assertFalse(f2.risk_accepted)
        self.assertTrue(f1.active)
        self.assertTrue(f2.active)
        self.assertEqual(ra.status, "pending", "a failed approval leaves the request undecided")

        from models.native import NativeRiskAcceptanceRevision
        rev = self.db.session.query(NativeRiskAcceptanceRevision).filter_by(
            risk_acceptance_id=ra.id).one()
        self.assertEqual(rev.status, 'pending',
                         "the revision claim must roll back with the rest of the transaction")

        # And the request is still approvable afterwards.
        ok2, msg2 = approve_request(self.db.session, ra.id, self.approver, self.dojo_service, app=None)
        self.assertTrue(ok2, msg2)

    # -----------------------------------------------------------------------
    # 4. State drift between request and decision
    # -----------------------------------------------------------------------

    def test_findings_closed_since_the_request_are_reported_not_accepted(self):
        from services.risk_approval_service import create_pending_request, approve_request
        from datetime import datetime
        f_open = _make_finding(self.db, self.test_a.id, title="still open")
        f_fp = _make_finding(self.db, self.test_a.id, title="false positived")
        f_mit = _make_finding(self.db, self.test_a.id, title="mitigated")
        self.db.session.commit()
        ra, _ = create_pending_request(self.db.session, self.requester, self.dojo_service,
                                       [f_open.id, f_fp.id, f_mit.id], name="B", proof="p")

        f_fp.false_p = True
        f_mit.mitigated = datetime.now()
        f_mit.active = False
        self.db.session.commit()

        ok, message = approve_request(self.db.session, ra.id, self.approver, self.dojo_service, app=None)
        self.assertTrue(ok)
        self.assertIn(str(f_fp.id), message)
        self.assertIn(str(f_mit.id), message)

        self.db.session.expire_all()
        self.assertTrue(f_open.risk_accepted)
        self.assertFalse(f_fp.risk_accepted, "a false positive must not be silently risk-accepted")
        self.assertFalse(f_mit.risk_accepted, "a mitigated finding must not be silently risk-accepted")

    def test_all_findings_closed_means_nothing_to_approve(self):
        from services.risk_approval_service import create_pending_request, approve_request
        f = _make_finding(self.db, self.test_a.id)
        self.db.session.commit()
        ra, _ = create_pending_request(self.db.session, self.requester, self.dojo_service, [f.id],
                                       name="B", proof="p")
        f.false_p = True
        f.active = False
        self.db.session.commit()

        ok, reason = approve_request(self.db.session, ra.id, self.approver, self.dojo_service, app=None)
        self.assertFalse(ok)
        self.db.session.expire_all()
        self.assertFalse(f.risk_accepted)
        self.assertEqual(ra.status, "pending")

    def test_request_whose_expiration_already_passed_is_refused(self):
        from services.risk_approval_service import create_pending_request, approve_request
        f = _make_finding(self.db, self.test_a.id)
        self.db.session.commit()
        ra, _ = create_pending_request(self.db.session, self.requester, self.dojo_service, [f.id],
                                       name="B", proof="p",
                                       expiration_date=date.today() - timedelta(days=1))
        ok, reason = approve_request(self.db.session, ra.id, self.approver, self.dojo_service, app=None)
        self.assertFalse(ok)
        self.assertIn("expiration", reason.lower())
        self.db.session.expire_all()
        self.assertFalse(f.risk_accepted)

    def test_rejecting_a_revision_keeps_the_previous_approved_decision(self):
        from services.risk_approval_service import propose_revision, reject_request, effective_revision
        ra, findings = self._approved_bundle()
        original_expiry = ra.expiration_date

        rev, skipped, msg = propose_revision(
            self.db.session, ra, self.requester, self.dojo_service,
            terms={"expiration_date": None})
        self.assertIsNotNone(rev, msg)

        ok, message = reject_request(self.db.session, ra.id, self.approver, "no",
                                     dojo_service=self.dojo_service)
        self.assertTrue(ok, message)

        self.db.session.expire_all()
        self.assertEqual(ra.status, "approved", "rejecting a revision must not un-approve the bundle")
        self.assertEqual(ra.expiration_date, original_expiry)
        self.assertTrue(findings[0].risk_accepted)
        self.assertEqual(effective_revision(self.db.session, ra.id).revision_no, 1)

    def test_rejecting_the_initial_request_closes_the_bundle(self):
        from services.risk_approval_service import create_pending_request, reject_request
        f = _make_finding(self.db, self.test_a.id)
        self.db.session.commit()
        ra, _ = create_pending_request(self.db.session, self.requester, self.dojo_service, [f.id],
                                       name="B", proof="p")
        ok, _ = reject_request(self.db.session, ra.id, self.approver, "not acceptable",
                               dojo_service=self.dojo_service)
        self.assertTrue(ok)
        self.db.session.expire_all()
        self.assertEqual(ra.status, "rejected")
        self.assertFalse(f.risk_accepted)

    def test_only_one_revision_can_be_open_at_a_time(self):
        from services.risk_approval_service import propose_revision
        ra, findings = self._approved_bundle()
        rev1, _, _ = propose_revision(self.db.session, ra, self.requester, self.dojo_service,
                                      terms={"proof": "first change"})
        self.assertIsNotNone(rev1)
        rev2, _, msg = propose_revision(self.db.session, ra, self.requester, self.dojo_service,
                                        terms={"proof": "second change"})
        self.assertIsNone(rev2)
        self.assertIn("awaiting a decision", msg)

    # -----------------------------------------------------------------------
    # 5. Idempotency
    # -----------------------------------------------------------------------

    def test_duplicate_pending_request_is_idempotent(self):
        from services.risk_approval_service import create_pending_request
        from models.native import NativeRiskAcceptance
        f = _make_finding(self.db, self.test_a.id)
        self.db.session.commit()
        ra1, _ = create_pending_request(self.db.session, self.requester, self.dojo_service, [f.id],
                                        name="B", proof="p")
        ra2, _ = create_pending_request(self.db.session, self.requester, self.dojo_service, [f.id],
                                        name="B", proof="p")
        self.assertEqual(ra1.id, ra2.id)
        self.assertEqual(self.db.session.query(NativeRiskAcceptance).count(), 1)

    # -----------------------------------------------------------------------
    # 6. AI dispatch is bound to the approved revision, after commit
    # -----------------------------------------------------------------------

    def test_ai_review_is_dispatched_with_the_approved_revision_ref(self):
        from services.risk_approval_service import create_pending_request, approve_request
        from models.native import NativeRiskAcceptanceRevision
        f = _make_finding(self.db, self.test_a.id)
        self.db.session.commit()
        ra, _ = create_pending_request(self.db.session, self.requester, self.dojo_service, [f.id],
                                       name="B", proof="p")
        rev = self.db.session.query(NativeRiskAcceptanceRevision).filter_by(
            risk_acceptance_id=ra.id).one()

        with patch('services.ai_review_service.should_trigger_ai_review', return_value=True), \
             patch('services.ai_review_service.trigger_ai_review') as mock_trigger:
            ok, msg = approve_request(self.db.session, ra.id, self.approver, self.dojo_service,
                                      app=self.app)
        self.assertTrue(ok, msg)
        mock_trigger.assert_called_once()
        self.assertEqual(mock_trigger.call_args.kwargs.get('decision_ref'), f"ra_revision:{rev.id}")

        self.db.session.expire_all()
        self.assertEqual(rev.status, 'approved')

    # -----------------------------------------------------------------------
    # 8. Rework R1 — the audit row is part of the decision
    # -----------------------------------------------------------------------

    def test_request_rolls_back_when_the_audit_row_cannot_be_written(self):
        from models.native import NativeRiskAcceptance
        from services.risk_approval_service import create_pending_request

        f = _make_finding(self.db, self.test_a.id)
        self.db.session.commit()
        before = self.db.session.query(NativeRiskAcceptance).count()

        with patch('utils.audit.log_action', side_effect=RuntimeError('audit unavailable')):
            with self.assertRaisesRegex(RuntimeError, 'audit unavailable'):
                create_pending_request(
                    self.db.session, self.requester, self.dojo_service,
                    [f.id], name='Atomic request', proof='justified')

        self.assertEqual(self.db.session.query(NativeRiskAcceptance).count(), before)

    def test_approval_rolls_back_when_the_audit_row_cannot_be_written(self):
        """R1: the decision committed first and log_action ran afterwards with
        its own commit and its own swallowed exception, so an approval could
        stand with nobody recorded as having made it."""
        from services.risk_approval_service import create_pending_request, approve_request
        f = _make_finding(self.db, self.test_a.id)
        self.db.session.commit()
        ra, _ = create_pending_request(self.db.session, self.requester, self.dojo_service,
                                       [f.id], name="Bundle", proof="justified")

        with patch('utils.audit.log_action', side_effect=RuntimeError('audit unavailable')):
            try:
                approve_request(self.db.session, ra.id, self.approver, self.dojo_service)
            except RuntimeError:
                self.fail("the failure should be contained and reported, not raised at the caller")

        self.db.session.expire_all()
        self.assertEqual(ra.status, 'pending')
        self.assertFalse(f.risk_accepted)
        self.assertTrue(f.active)

    def test_rejection_rolls_back_when_the_audit_row_cannot_be_written(self):
        from services.risk_approval_service import create_pending_request, reject_request
        f = _make_finding(self.db, self.test_a.id)
        self.db.session.commit()
        ra, _ = create_pending_request(self.db.session, self.requester, self.dojo_service,
                                       [f.id], name="Bundle", proof="justified")

        with patch('utils.audit.log_action', side_effect=RuntimeError('audit unavailable')):
            ok, _msg = reject_request(self.db.session, ra.id, self.approver, "not acceptable",
                                      self.dojo_service)
        self.assertFalse(ok)
        self.db.session.expire_all()
        self.assertEqual(ra.status, 'pending')

    def test_successful_approval_writes_exactly_one_audit_row(self):
        from models.dashboard import AuditLog
        from services.risk_approval_service import create_pending_request, approve_request
        f = _make_finding(self.db, self.test_a.id)
        self.db.session.commit()
        ra, _ = create_pending_request(self.db.session, self.requester, self.dojo_service,
                                       [f.id], name="Bundle", proof="justified")
        before = self.db.session.query(AuditLog).filter_by(action='risk_acceptance_approved').count()

        ok, msg = approve_request(self.db.session, ra.id, self.approver, self.dojo_service)
        self.assertTrue(ok, msg)

        rows = (self.db.session.query(AuditLog)
                .filter_by(action='risk_acceptance_approved', target_id=str(ra.id)).all())
        self.assertEqual(len(rows), before + 1)
        # Written from a service call with no request context, so the approver
        # has to come from the caller rather than from current_user.
        self.assertEqual(rows[-1].user_email, self.approver.email)

    # -----------------------------------------------------------------------
    # 9. Rework R2 — a narrowed revision releases what it drops
    # -----------------------------------------------------------------------

    def test_approving_a_narrowed_revision_releases_the_removed_finding(self):
        """R2: only added junctions were written, so an approved {a,b} revised
        to {a} left b linked, risk_accepted and closed — covered by no approved
        revision at all."""
        from models.native import NativeRiskAcceptanceFinding
        from services.risk_approval_service import propose_revision, approve_request
        a = _make_finding(self.db, self.test_a.id, title='a')
        b = _make_finding(self.db, self.test_a.id, title='b')
        ra, _ = self._approved_bundle([a, b])

        rev, _skipped, msg = propose_revision(self.db.session, ra, self.requester,
                                              self.dojo_service, remove_finding_ids=[b.id])
        self.assertIsNotNone(rev, msg)
        ok, msg = approve_request(self.db.session, ra.id, self.approver, self.dojo_service)
        self.assertTrue(ok, msg)

        self.db.session.expire_all()
        self.assertNotIn(b.id, rev.finding_ids)
        self.assertFalse(b.risk_accepted)
        self.assertTrue(b.active)
        self.assertEqual(
            self.db.session.query(NativeRiskAcceptanceFinding)
            .filter_by(risk_acceptance_id=ra.id, finding_id=b.id).count(), 0)
        # The finding that stayed in scope is untouched.
        self.assertTrue(a.risk_accepted)
        self.assertFalse(a.active)

    def test_released_finding_stays_closed_when_another_decision_covers_it(self):
        """Releasing from THIS bundle is not authority to reopen: a false
        positive, a mitigation or a second approved acceptance is someone
        else's decision."""
        from services.risk_approval_service import propose_revision, approve_request
        for setup, label in (
            (lambda f: setattr(f, 'false_p', True), 'false positive'),
            (lambda f: setattr(f, 'mitigated', datetime(2026, 1, 1)), 'mitigated'),
            (lambda f: setattr(f, 'out_of_scope', True), 'out of scope'),
        ):
            with self.subTest(other_decision=label):
                a = _make_finding(self.db, self.test_a.id, title=f'a-{label}')
                b = _make_finding(self.db, self.test_a.id, title=f'b-{label}')
                ra, _ = self._approved_bundle([a, b])

                setup(b)
                self.db.session.commit()

                rev, _skipped, msg = propose_revision(self.db.session, ra, self.requester,
                                                      self.dojo_service, remove_finding_ids=[b.id])
                self.assertIsNotNone(rev, msg)
                ok, msg = approve_request(self.db.session, ra.id, self.approver, self.dojo_service)
                self.assertTrue(ok, msg)

                self.db.session.expire_all()
                self.assertFalse(b.active, f"{label} decision was overturned by an unrelated approval")

    def test_a_released_finding_that_is_also_a_false_positive_loses_the_ra_flag(self):
        """Tur 2 R2: `risk_accepted` says an acceptance covers this finding.
        A false positive is a different decision and must not keep that flag
        alive — the first fix returned early whenever anything else held the
        finding closed, leaving risk_accepted=True with no acceptance behind
        it, ready to look accepted again the moment the FP was withdrawn."""
        from services.risk_approval_service import propose_revision, approve_request
        a = _make_finding(self.db, self.test_a.id, title='a')
        b = _make_finding(self.db, self.test_a.id, title='b')
        ra, _ = self._approved_bundle([a, b])
        b.false_p = True
        self.db.session.commit()

        rev, _skipped, msg = propose_revision(self.db.session, ra, self.requester,
                                              self.dojo_service, remove_finding_ids=[b.id])
        self.assertIsNotNone(rev, msg)
        ok, msg = approve_request(self.db.session, ra.id, self.approver, self.dojo_service)
        self.assertTrue(ok, msg)

        self.db.session.expire_all()
        self.assertTrue(b.false_p, "the false positive is somebody else's decision and survives")
        self.assertFalse(b.active, "and it still holds the finding closed")
        self.assertFalse(b.risk_accepted, "but no acceptance covers this finding any more")

    def test_withdrawing_the_false_positive_then_leaves_the_finding_open(self):
        """The consequence of the flag being right: once the only decision that
        held it closed is withdrawn, the finding is open — not silently
        accepted by a bundle that dropped it."""
        from services.risk_approval_service import propose_revision, approve_request
        a = _make_finding(self.db, self.test_a.id, title='a')
        b = _make_finding(self.db, self.test_a.id, title='b')
        ra, _ = self._approved_bundle([a, b])
        b.false_p = True
        self.db.session.commit()
        rev, _s, msg = propose_revision(self.db.session, ra, self.requester,
                                        self.dojo_service, remove_finding_ids=[b.id])
        self.assertIsNotNone(rev, msg)
        self.assertTrue(*approve_request(self.db.session, ra.id, self.approver, self.dojo_service))

        self.db.session.expire_all()
        b.false_p = False
        b.active = not (b.risk_accepted or b.mitigated is not None
                        or b.duplicate or b.out_of_scope)
        self.db.session.commit()
        self.assertTrue(b.active, "nothing accepts this risk any more, so it is open")

    def test_a_member_skipped_by_the_new_revision_is_also_unlinked(self):
        """Tur 2 R2: a member that gets skipped is not in the approved scope
        either, so leaving its junction behind links it to a bundle whose
        effective revision does not list it."""
        from models.native import NativeRiskAcceptanceFinding
        from services.risk_approval_service import propose_revision, approve_request
        a = _make_finding(self.db, self.test_a.id, title='a')
        b = _make_finding(self.db, self.test_a.id, title='b')
        ra, _ = self._approved_bundle([a, b])

        # While a terms-only revision waits for approval, an analyst converts b
        # into a false positive — withdrawing the acceptance as they do it. The
        # approval then skips b, so it is not in the newly approved scope.
        rev, _s, msg = propose_revision(self.db.session, ra, self.requester,
                                        self.dojo_service,
                                        terms={'proof': 'renegotiated justification'})
        self.assertIsNotNone(rev, msg)
        b.risk_accepted = False
        b.false_p = True
        b.active = False
        self.db.session.commit()

        ok, msg = approve_request(self.db.session, ra.id, self.approver, self.dojo_service)
        self.assertTrue(ok, msg)

        self.db.session.expire_all()
        self.assertNotIn(b.id, rev.finding_ids)
        self.assertEqual(
            self.db.session.query(NativeRiskAcceptanceFinding)
            .filter_by(risk_acceptance_id=ra.id, finding_id=b.id).count(), 0,
            "a skipped member is not in the approved scope and must not stay linked")
        self.assertFalse(b.risk_accepted)
        self.assertFalse(b.active, "the false positive still holds it closed")
        # History is preserved: the earlier approved revision still names it.
        prior = [r for r in ra.revisions if r.id != rev.id and r.status == 'superseded']
        self.assertTrue(any(b.id in r.finding_ids for r in prior),
                        "the revision history still records that it was once accepted")

    def test_released_finding_stays_accepted_under_a_second_approved_bundle(self):
        from services.risk_approval_service import propose_revision, approve_request
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding
        a = _make_finding(self.db, self.test_a.id, title='a')
        b = _make_finding(self.db, self.test_a.id, title='b')
        ra1, _ = self._approved_bundle([a, b])

        # A second approved acceptance also covering b. Built directly, because
        # the request flow refuses to open one over an already-accepted finding
        # — but the row shape exists in real data (a bundle approved before the
        # overlap, or a legacy import), and it is exactly the case where
        # releasing from ra1 must not reopen the finding.
        ra2 = NativeRiskAcceptance(name='Other bundle', status='approved',
                                   expiration_date=date.today() + timedelta(days=60))
        self.db.session.add(ra2); self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra2.id, finding_id=b.id))
        self.db.session.commit()

        rev, _skipped, msg = propose_revision(self.db.session, ra1, self.requester,
                                              self.dojo_service, remove_finding_ids=[b.id])
        self.assertIsNotNone(rev, msg)
        ok, msg = approve_request(self.db.session, ra1.id, self.approver, self.dojo_service)
        self.assertTrue(ok, msg)

        self.db.session.expire_all()
        self.assertTrue(b.risk_accepted, "the other bundle's approval still covers this finding")
        self.assertFalse(b.active)

    def test_rejecting_a_narrowed_revision_leaves_the_old_scope_intact(self):
        from services.risk_approval_service import propose_revision, reject_request
        a = _make_finding(self.db, self.test_a.id, title='a')
        b = _make_finding(self.db, self.test_a.id, title='b')
        ra, _ = self._approved_bundle([a, b])

        rev, _skipped, msg = propose_revision(self.db.session, ra, self.requester,
                                              self.dojo_service, remove_finding_ids=[b.id])
        self.assertIsNotNone(rev, msg)
        ok, _msg = reject_request(self.db.session, ra.id, self.approver, "keep both",
                                  self.dojo_service)
        self.assertTrue(ok)

        self.db.session.expire_all()
        self.assertTrue(b.risk_accepted, "a rejected narrowing must not release anything")
        self.assertFalse(b.active)

    # -----------------------------------------------------------------------
    # 7. Post-merge project resolution
    # -----------------------------------------------------------------------

    def test_project_resolves_without_a_legacy_engagement_row(self):
        """Every finding in this file lives on an environment with no
        NativeEngagement parent. If project resolution went through the
        engagement chain it would return None and fail every access check."""
        from services.risk_approval_service import _product_id_for_finding
        f = _make_finding(self.db, self.test_a.id)
        self.db.session.commit()
        self.assertEqual(_product_id_for_finding(f, session=self.db.session), self.proj_a.id)


if __name__ == '__main__':
    unittest.main()
