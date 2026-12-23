"""LOGIN-07-F2 and LOGIN-07-F3 (cloud security review of 0.8.5's sign-in changes).

F2: with two `dashboard_user` rows whose e-mails differ only by case, the row with the lowest id used to win, so a
deactivated account could sign in through its active twin and relink it. Now the exact e-mail wins; when one of the
rows is deactivated, the sign-in is refused like a deactivated account and the Keycloak sync leaves the rows alone; a
trusted-role count needs every twin to hold the role; migration 219 adds a unique index on `lower(email)` and skips it,
with an ERROR, while a duplicate group exists.

F3: `resolve_native_user_id` answered 1 on any error and `get_user_id_by_email` answered 1 for "not found", so a risk
acceptance request could be recorded as user 1's and its real requester could approve it. Now there is no fallback id:
the request is refused with a fixed sentence and a log reference, and the self-approval block also compares e-mails.
"""
import os
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import text

from tests.test_login_06_identity_relink import _Relink
from tests.test_login_shapes import _token

INDEX = "uq_dashboard_user_email_lower"
MIGRATION = "219_dashboard_user_email_lower_unique"


class _CaseTwins(_Relink):
    """A database from before migration 219, where two rows may differ only by the case of their e-mail."""

    def without_index(self):
        from models import db
        db.session.rollback()
        with db.engine.begin() as conn:
            conn.execute(text(f"DROP INDEX IF EXISTS {INDEX}"))

    def probe_rows(self):
        """The review's probe: the deactivated row has the higher id and the e-mail exactly as Keycloak sends it."""
        self.without_index()
        self.user(uid="zzzz-sub", email="Alice@example.com", role="deactivated")
        self.user(uid="aaaa-old", email="alice@example.com", role="user")

    def audits(self, action):
        from models import db
        from models.dashboard import AuditLog
        db.session.expire_all()
        return db.session.query(AuditLog).filter_by(action=action).order_by(AuditLog.id).all()

    def roles(self):
        from models import db
        return db.session.execute(text("SELECT id, role FROM dashboard_user ORDER BY id")).fetchall()

    def sync(self, accounts, groups=()):
        from models import db
        from services.keycloak_service import KeycloakService
        kc = KeycloakService(MagicMock())
        kc.get_all_users = MagicMock(return_value=accounts)
        kc.get_user_groups = MagicMock(return_value=[{"path": g} for g in groups])
        kc.sync_local_users(db.session)


class MatchEmailTestCase(_CaseTwins):

    def test_a_single_row_still_matches_ignoring_case(self):
        from models import db
        from services import user_identity
        self.user(uid="sub-1", email="a.b@example.com")
        match = user_identity.match_email(db.session, "A.B@Example.com")
        self.assertEqual((match.user.id, match.count, match.refused), ("sub-1", 1, False))
        self.assertEqual(user_identity.find_by_email(db.session, " A.B@Example.com ").id, "sub-1")

    def test_the_exact_e_mail_wins_over_the_lowest_id(self):
        from models import db
        from services import user_identity
        self.without_index()
        self.user(uid="aaaa-old", email="alice@example.com")
        self.user(uid="zzzz-sub", email="Alice@example.com")
        with self.assertLogs("services.user_identity", level="WARNING"):
            self.assertEqual(user_identity.find_by_email(db.session, "Alice@example.com").id, "zzzz-sub")
            self.assertEqual(user_identity.find_by_email(db.session, "alice@example.com").id, "aaaa-old")
            # Neither exact: the lowest id, as before.
            self.assertEqual(user_identity.find_by_email(db.session, "ALICE@example.com").id, "aaaa-old")
            self.assertFalse(user_identity.match_email(db.session, "Alice@example.com").refused)

    def test_a_deactivated_twin_refuses_whichever_row_is_picked(self):
        from models import db
        from services import user_identity
        self.probe_rows()
        with self.assertLogs("services.user_identity", level="WARNING") as logs:
            for sent in ("Alice@example.com", "alice@example.com", "ALICE@EXAMPLE.COM"):
                match = user_identity.match_email(db.session, sent)
                self.assertTrue(match.refused, sent)
                self.assertEqual(match.count, 2)
        self.assertNotIn("alice@example.com", " ".join(logs.output).lower())

    def test_an_empty_e_mail_matches_nothing(self):
        from models import db
        from services import user_identity
        self.assertEqual(tuple(user_identity.match_email(db.session, "  ")), (None, 0, False))


class CallbackCaseTwinsTestCase(_CaseTwins):

    def test_the_probe_is_refused_like_a_deactivated_account(self):
        self.probe_rows()
        location = self.callback(_token("Alice@example.com", sub="zzzz-sub", groups=["/admin"]))
        self.assert_end_session(location)
        self.assertIsNone(self.signed_in_user_id())
        self.assertEqual(self.notice(), {"state": "deactivated"})
        self.assertEqual(self.users(), [("aaaa-old", "alice@example.com", None), ("zzzz-sub", "Alice@example.com", None)],
                         "no row is relinked or rewritten")
        self.assertEqual(self.roles(), [("aaaa-old", "user"), ("zzzz-sub", "deactivated")])
        self.assertEqual(self.subject_rows(), [])
        (blocked,) = self.audits("login_blocked")
        self.assertIn("differ only by the case", blocked.detail)
        self.assertNotIn("alice@example.com", blocked.detail.lower())
        self.assertEqual(self.audits("login"), [])

    def test_the_active_twins_e_mail_with_a_new_subject_is_refused_too(self):
        self.probe_rows()
        location = self.callback(_token("alice@example.com", sub="brand-new-sub", email_verified=True))
        self.assert_end_session(location)
        self.assertIsNone(self.signed_in_user_id())
        self.assertEqual(self.users(), [("aaaa-old", "alice@example.com", None), ("zzzz-sub", "Alice@example.com", None)])

    def test_two_active_twins_sign_in_to_the_exact_row(self):
        self.without_index()
        self.user(uid="aaaa-old", email="alice@example.com")
        self.user(uid="zzzz-sub", email="Alice@example.com")
        self.callback(_token("Alice@example.com", sub="zzzz-sub", email_verified=True))
        self.assertEqual(self.signed_in_user_id(), "zzzz-sub")
        self.assertEqual(self.users(), [("aaaa-old", "alice@example.com", None), ("zzzz-sub", "Alice@example.com", None)])

    def test_the_refused_twin_is_observed_when_the_e_mail_is_not_verified(self):
        self.probe_rows()
        self.callback(_token("Alice@example.com", sub="zzzz-sub", email_verified=False))
        (row,) = self.audits("login_email_unverified_match")
        self.assertIn("Refused sign-in", row.detail)
        self.assertNotIn("alice@example.com", row.detail.lower())


class SyncCaseTwinsTestCase(_CaseTwins):

    def test_the_sync_neither_relinks_nor_promotes_nor_adds(self):
        self.probe_rows()
        with self.assertLogs("services.keycloak_service", level="WARNING") as logs:
            self.sync([{"id": "zzzz-sub", "email": "Alice@example.com", "firstName": "A"},
                       {"id": "other-sub", "email": "alice@example.com", "firstName": "A"}], groups=["/admin"])
        self.assertEqual(self.users(), [("aaaa-old", "alice@example.com", None), ("zzzz-sub", "Alice@example.com", None)])
        self.assertEqual(self.roles(), [("aaaa-old", "user"), ("zzzz-sub", "deactivated")])
        self.assertEqual(self.subject_rows(), [])
        self.assertTrue(any("differ only by case" in line for line in logs.output))
        self.assertNotIn("alice@example.com", " ".join(logs.output).lower())

    def test_two_active_twins_sync_the_exact_row(self):
        self.without_index()
        self.user(uid="aaaa-old", email="alice@example.com")
        self.user(uid="zzzz-sub", email="Alice@example.com")
        self.sync([{"id": "zzzz-sub", "email": "Alice@example.com", "firstName": "A", "emailVerified": True}],
                  groups=["/admin"])
        self.assertEqual(self.roles(), [("aaaa-old", "user"), ("zzzz-sub", "admin")])
        self.assertEqual(self.subject_rows(), [])


class TrustedRoleTwinsTestCase(_CaseTwins):
    COHORT = {'prompt_version': 'p1', 'reason_code': 'r1', 'model_used': 'm1', 'evidence_quality': 'high'}

    def review(self, assessed_by):
        from models import db
        from models.dashboard import AIReview
        db.session.add(AIReview(
            finding_id=1, status_type='AUTO_TRIAGE', user_email='ai-bot@secops.local', verdict='flagged',
            assessment='false_positive', human_assessment='correct', assessed_by_email=assessed_by,
            prompt_version='p1', reason_code='r1', model_used='m1', evidence_quality='high'))
        db.session.commit()

    def sample_count(self):
        from models import db
        from services.ai_review_service import _auto_fp_cohort_verdict
        return _auto_fp_cohort_verdict(db.session, self.COHORT, 0, 0)['sample_count']

    def test_a_deactivated_twin_withholds_the_admin_role(self):
        self.without_index()
        self.user(uid="aaaa-old", email="a.b@example.com", role="admin")
        self.user(uid="zzzz-sub", email="A.B@Example.com", role="deactivated")
        self.review("a.b@example.com")
        self.assertEqual(self.sample_count(), 0)

    def test_a_single_admin_still_counts(self):
        self.user(uid="aaaa-old", email="a.b@example.com", role="admin")
        self.review("A.B@Example.com")
        self.assertEqual(self.sample_count(), 1)


class Migration219TestCase(_CaseTwins):

    def index_present(self):
        from models import db
        with db.engine.connect() as conn:
            return conn.execute(text("SELECT to_regclass(:n)"), {"n": INDEX}).scalar() is not None

    def history(self):
        from models import db
        with db.engine.connect() as conn:
            return {r[0] for r in conn.execute(text("SELECT name FROM migration_history")).fetchall()}

    def forget(self):
        from models import db
        db.session.rollback()
        with db.engine.begin() as conn:
            conn.execute(text("DELETE FROM migration_history WHERE name = :n"), {"n": MIGRATION})

    def test_registered_after_218_and_applied_at_boot(self):
        from services.migration_service import _migration_list
        names = [name for name, _fn in _migration_list()]
        self.assertGreater(names.index(MIGRATION), names.index("218_scan_report_portfolio_scope"))
        self.assertIn(MIGRATION, self.history())
        self.assertTrue(self.index_present())

    def test_the_index_refuses_a_case_only_twin(self):
        from models import db
        from sqlalchemy.exc import IntegrityError
        self.user(uid="sub-1", email="a.b@example.com")
        with self.assertRaises(IntegrityError):
            self.user(uid="sub-2", email="A.B@Example.com")
        db.session.rollback()

    def test_it_builds_the_index_and_runs_again_without_change(self):
        from services.migration_service import _migrate_219_dashboard_user_email_lower_unique, run_migrations
        self.without_index()
        self.forget()
        run_migrations(self.app)
        self.assertTrue(self.index_present())
        self.assertIn(MIGRATION, self.history())
        with self.assertLogs("services.migration_service", level="INFO") as logs:
            _migrate_219_dashboard_user_email_lower_unique(self.app)
        self.assertIn("already exists", " ".join(logs.output))
        self.assertTrue(self.index_present())

    def test_with_a_duplicate_group_it_skips_the_index_without_failing(self):
        from services.migration_service import _migrate_219_dashboard_user_email_lower_unique, run_migrations
        self.probe_rows()
        self.user(uid="sub-3", email="b@example.com")
        self.user(uid="sub-4", email="B@example.com")
        self.forget()
        with self.assertLogs("services.migration_service", level="ERROR") as logs:
            run_migrations(self.app)
        errors = [line for line in logs.output if "219" in line and line.startswith("ERROR")]
        self.assertEqual(len(errors), 1, logs.output)
        self.assertIn(" 2 e-mail address(es)", errors[0])
        self.assertNotIn("alice@example.com", errors[0].lower())
        self.assertNotIn("b@example.com", errors[0].lower())
        self.assertFalse(self.index_present())
        self.assertIn(MIGRATION, self.history(), "recorded: the boot goes on")
        # Run again directly: the same answer, still no exception and no index.
        with self.assertLogs("services.migration_service", level="ERROR"):
            _migrate_219_dashboard_user_email_lower_unique(self.app)
        self.assertFalse(self.index_present())
        self.assertEqual(len(self.users()), 4, "no row is touched")


class NativeUserLookupTestCase(_Relink):

    def service(self):
        from models import db
        from services.findings_service import FindingsService
        return FindingsService(db.session)

    def test_not_found_is_none_not_user_one(self):
        self.assertIsNone(self.service().get_user_id_by_email("nobody@example.com"))

    def test_a_failed_resolve_is_none_and_logged_under_a_reference(self):
        with patch("services.findings_service.find_native_user_by_email", side_effect=RuntimeError("boom")):
            with self.assertLogs("utils.errors", level="ERROR") as logs:
                self.assertIsNone(self.service().resolve_native_user_id("a@example.com"))
        self.assertIn("NATIVE_USER_RESOLVE", logs.output[0])
        self.assertIn("correlation_id=", logs.output[0])

    def test_no_e_mail_creates_nothing(self):
        from models import db
        from models.native import NativeAppUser
        before = db.session.query(NativeAppUser).count()
        self.assertIsNone(self.service().resolve_native_user_id(None))
        self.assertIsNone(self.service().resolve_native_user_id("  "))
        self.assertEqual(db.session.query(NativeAppUser).count(), before)

    def test_a_missing_row_is_still_created(self):
        from models import db
        from models.native import NativeAppUser
        native_id = self.service().resolve_native_user_id("new@example.com", display_name="New Person")
        self.assertEqual(db.session.get(NativeAppUser, native_id).email, "new@example.com")


class RiskRequesterTestCase(_Relink):

    def setUp(self):
        super().setUp()
        from models import db
        from models.native import NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeTest
        product = NativeProduct(name="F3 portfolio")
        db.session.add(product)
        db.session.flush()
        project = NativeProject(name="f3-service", prod_type_id=product.id)
        db.session.add(project)
        db.session.flush()
        env = NativeEnvironment(name="prod", product_id=project.id, status="active")
        db.session.add(env)
        db.session.flush()
        test = NativeTest(environment_id=env.id, title="scan")
        db.session.add(test)
        db.session.flush()
        finding = NativeFinding(test_id=test.id, title="F3 finding", severity="High", active=True)
        db.session.add(finding)
        db.session.commit()
        self.finding_id = finding.id
        self.requester = self.user(uid="req-sub", email="req@example.com", role="sec_admin", name="Req")

    def ra_count(self):
        from models import db
        from models.native import NativeRiskAcceptance
        db.session.expire_all()
        return db.session.query(NativeRiskAcceptance).count()

    def test_a_failed_lookup_refuses_the_request_with_a_reference(self):
        from models import db
        from services.risk_approval_service import RequesterUnresolved, create_pending_request
        dojo = MagicMock()
        dojo.resolve_native_user_id.return_value = None
        with self.assertLogs("services.risk_approval_service", level="ERROR") as logs:
            with self.assertRaises(RequesterUnresolved) as ctx:
                create_pending_request(db.session, self.requester, dojo, [self.finding_id], name="RA", proof="p")
        reference = ctx.exception.params["reference"]
        self.assertIn(reference, ctx.exception.user_message())
        self.assertIn(reference, logs.output[0])
        self.assertEqual(self.ra_count(), 0)

    def test_a_revision_is_refused_the_same_way(self):
        from models import db
        from services.risk_approval_service import propose_revision
        dojo = MagicMock()
        dojo.resolve_native_user_id.return_value = None
        ra = SimpleNamespace(id=999, name="RA")
        with self.assertLogs("services.risk_approval_service", level="ERROR"):
            rev, skipped, message = propose_revision(db.session, ra, self.requester, dojo, terms={"name": "x"})
        self.assertIsNone(rev)
        self.assertEqual(skipped, [])
        self.assertIn("could not be identified", message)

    def test_the_new_bundle_form_shows_the_sentence(self):
        from flask import g
        with self.client.session_transaction() as sess:
            sess['_user_id'] = "req-sub"
            sess['_fresh'] = True
        with patch("services.findings_service.FindingsService.resolve_native_user_id", return_value=None):
            res = self.client.post("/risk-acceptances/new",
                                   data={"name": "RA", "proof": "p", "finding_ids": str(self.finding_id)})
        self.assertEqual(res.status_code, 200)
        self.assertIn("could not be identified", res.get_data(as_text=True))
        self.assertEqual(self.ra_count(), 0)

    def test_self_approval_is_blocked_by_e_mail_across_native_rows(self):
        """The request is recorded under another n_app_user row of the same person (a case twin, an old fallback id):
        the ids differ, the e-mails are the same person, so it is still their own."""
        from models import db
        from models.native import NativeAppUser
        from services.risk_approval_service import _resolve_user_native_id, is_eligible_approver
        first = NativeAppUser(username="first", email="req@example.com")
        db.session.add(first)
        db.session.commit()
        twin = NativeAppUser(username="twin", email="REQ@example.com")
        db.session.add(twin)
        db.session.commit()
        self.assertEqual(_resolve_user_native_id(self.requester, session=db.session), first.id)
        eligible, reason = is_eligible_approver(self.requester, SimpleNamespace(created_by_id=twin.id),
                                                session=db.session, product_ids=[1])
        self.assertFalse(eligible)
        self.assertTrue(reason)

    def test_another_person_may_still_approve(self):
        from models import db
        from models.native import NativeAppUser
        from services.risk_approval_service import is_eligible_approver
        author = NativeAppUser(username="author", email="author@example.com")
        db.session.add(author)
        db.session.commit()
        eligible, _reason = is_eligible_approver(self.requester, SimpleNamespace(created_by_id=author.id),
                                                 session=db.session, product_ids=[1])
        self.assertTrue(eligible)
