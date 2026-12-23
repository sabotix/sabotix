"""LOGIN-08 step 1: an e-mail match without a verified e-mail is recorded, and nothing else changes.

The sign-in callback and the Keycloak sync match a person by e-mail (KC-02) without reading Keycloak's
`email_verified`. Step 1 only observes: when the row was found by its e-mail and the claim is false or absent, a
`login_email_unverified_match` audit row (SIEM 1018) and one WARNING say so. Who signs in as whom does not change. A
verified e-mail, a match by subject and a new account write nothing; the detail never holds the e-mail, the subject or
the token. Step 2 (LOGIN-08-F1) refuses the one case with another subject; its tests are in
tests/test_login_08_f1_unverified_relink.py.
"""
import os
import sys
from unittest.mock import MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.test_login_06_identity_relink import EMAIL, _Relink
from tests.test_login_shapes import _token

ACTION = "login_email_unverified_match"


class _Observe(_Relink):

    def observed(self):
        from models import db
        from models.dashboard import AuditLog
        db.session.expire_all()
        return db.session.query(AuditLog).filter_by(action=ACTION).order_by(AuditLog.id).all()

    def assert_clean_detail(self, row, *secrets):
        for secret in (EMAIL, "fake-id-token", *secrets):
            self.assertNotIn(secret, row.detail)


class CallbackObserveTestCase(_Observe):

    def test_verified_email_writes_nothing(self):
        self.user()
        location = self.callback(_token(EMAIL, sub="old-sub", email_verified=True))
        self.assertFalse(location.startswith("https://sign-in.example"), location)
        self.assertEqual(self.signed_in_user_id(), "old-sub")
        self.assertEqual(self.observed(), [])

    def test_unverified_email_match_is_recorded_and_the_sign_in_is_unchanged(self):
        self.user()
        with self.assertLogs("services.user_identity", level="WARNING") as logs:
            location = self.callback(_token(EMAIL, sub="old-sub", email_verified=False))
        self.assertFalse(location.startswith("https://sign-in.example"), location)
        self.assertEqual(self.signed_in_user_id(), "old-sub")
        self.assertEqual(self.users(), [("old-sub", EMAIL, None)])
        rows = self.observed()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row.target_type, row.target_id, row.user_id, row.actor_type),
                         ("user", "old-sub", "old-sub", "human"))
        self.assertIn("Sign-in", row.detail)
        self.assertIn("email_verified was false", row.detail)
        self.assertIn("subject is the same", row.detail)
        self.assert_clean_detail(row, "old-sub")
        self.assertEqual(len(logs.output), 1)
        self.assertNotIn(EMAIL, logs.output[0])
        self.assertIn("email_verified was false", logs.output[0])
        # The sign-in's own audit row is still written.
        from models import db
        from models.dashboard import AuditLog
        self.assertEqual(db.session.query(AuditLog).filter_by(action="login").count(), 1)

    def test_absent_claim_is_recorded_as_absent(self):
        self.user()
        self.callback(_token(EMAIL, sub="old-sub"))
        self.assertEqual(self.signed_in_user_id(), "old-sub")
        rows = self.observed()
        self.assertEqual(len(rows), 1)
        self.assertIn("email_verified was absent", rows[0].detail)

    def test_string_and_null_claims(self):
        self.user()
        self.callback(_token(EMAIL, sub="old-sub", email_verified="true"))
        self.assertEqual(self.observed(), [])
        self.client.post("/auth/logout")
        self.callback(_token(EMAIL, sub="old-sub", email_verified=None))
        self.assertIn("email_verified was absent", self.observed()[0].detail)
        self.client.post("/auth/logout")
        self.callback(_token(EMAIL, sub="old-sub", email_verified="false"))
        self.assertIn("email_verified was false", self.observed()[1].detail)

    def test_unverified_match_with_a_new_subject_is_refused_since_step_2(self):
        """LOGIN-08 step 2 (tests/test_login_08_f1_unverified_relink.py): no relink, and the observation says so."""
        self.user()
        self.assert_end_session(self.callback(_token(EMAIL, sub="new-sub", email_verified=False)))
        self.assertIsNone(self.signed_in_user_id())
        self.assertEqual(self.users(), [("old-sub", EMAIL, None)])
        self.assertEqual(self.subject_rows(), [])
        rows = self.observed()
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0].detail.startswith("Refused sign-in matched"), rows[0].detail)
        self.assertIn("subject differs", rows[0].detail)
        self.assertIn("not linked to the new subject", rows[0].detail)
        self.assert_clean_detail(rows[0], "new-sub", "old-sub")

    def test_match_by_subject_keeps_an_unverified_new_email(self):
        """The e-mail changed in Keycloak: no row has the new e-mail, the subject finds the row. Review 086 A1: the
        unverified address is not written; the stored one is kept and the observation recorded."""
        self.user(uid="sub-1", email="before@example.com")
        self.callback(_token(EMAIL, sub="sub-1", email_verified=False))
        self.assertEqual(self.signed_in_user_id(), "sub-1")
        self.assertEqual(self.users(), [("sub-1", "before@example.com", None)])
        self.assertEqual(len(self.observed()), 1)

    def test_match_by_subject_takes_a_verified_new_email(self):
        self.user(uid="sub-1", email="before@example.com")
        self.callback(_token(EMAIL, sub="sub-1", email_verified=True))
        self.assertEqual(self.users(), [("sub-1", EMAIL, None)])
        self.assertEqual(self.observed(), [])

    def test_new_person_writes_nothing(self):
        self.callback(_token(EMAIL, sub="sub-9", email_verified=False))
        self.assertEqual(self.signed_in_user_id(), "sub-9")
        self.assertEqual(self.observed(), [])

    def test_deactivated_person_is_refused_as_before_and_observed(self):
        """LOGIN-07-F3: the refused sign-in matched by e-mail is counted too, under its own source."""
        self.user(role="deactivated")
        location = self.callback(_token(EMAIL, sub="old-sub", email_verified=False))
        self.assert_end_session(location)
        self.assertIsNone(self.signed_in_user_id())
        (row,) = self.observed()
        self.assertTrue(row.detail.startswith("Refused sign-in matched"), row.detail)
        self.assertIn("email_verified was false", row.detail)
        self.assertIn("subject is the same", row.detail)
        self.assert_clean_detail(row, "old-sub")
        self.assertEqual(row.target_id, "old-sub")

    def test_deactivated_person_with_a_verified_e_mail_writes_nothing(self):
        self.user(role="deactivated")
        self.assert_end_session(self.callback(_token(EMAIL, sub="old-sub", email_verified=True)))
        self.assertEqual(self.observed(), [])

    def test_an_audit_failure_never_breaks_the_sign_in(self):
        from unittest.mock import patch
        self.user()
        with patch("utils.audit.build_audit_entry", side_effect=RuntimeError("boom")):
            location = self.callback(_token(EMAIL, sub="old-sub", email_verified=False))
        self.assertFalse(location.startswith("https://sign-in.example"), location)
        self.assertEqual(self.signed_in_user_id(), "old-sub")


class SyncObserveTestCase(_Observe):

    def service(self, accounts):
        from services.keycloak_service import KeycloakService
        kc = KeycloakService(MagicMock())
        kc.get_all_users = MagicMock(return_value=accounts)
        kc.get_user_groups = MagicMock(return_value=[])
        return kc

    def test_verified_account_writes_nothing(self):
        from models import db
        self.user()
        self.service([{"id": "old-sub", "email": EMAIL, "emailVerified": True}]).sync_local_users(db.session)
        self.assertEqual(self.observed(), [])

    def test_unverified_match_is_recorded_once_per_day(self):
        from models import db
        self.user()
        kc = self.service([{"id": "old-sub", "email": EMAIL, "emailVerified": False}])
        with self.assertLogs("services.user_identity", level="WARNING") as logs:
            kc.sync_local_users(db.session)
        self.assertNotIn(EMAIL, logs.output[0])
        rows = self.observed()
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0].target_id, rows[0].actor_type, rows[0].user_name),
                         ("old-sub", "system", "keycloak_sync_job"))
        self.assertIn("Keycloak sync", rows[0].detail)
        self.assertIn("email_verified was false", rows[0].detail)
        self.assertIn("subject is the same", rows[0].detail)
        self.assert_clean_detail(rows[0], "old-sub")
        self.assertEqual(self.users(), [("old-sub", EMAIL, None)])

        kc.sync_local_users(db.session)
        self.assertEqual(len(self.observed()), 1, "the next run within a day writes nothing")

    def test_absent_flag_is_recorded_as_absent(self):
        from models import db
        self.user()
        self.service([{"id": "old-sub", "email": EMAIL}]).sync_local_users(db.session)
        rows = self.observed()
        self.assertEqual(len(rows), 1)
        self.assertIn("email_verified was absent", rows[0].detail)

    def test_match_by_subject_and_new_accounts_write_nothing(self):
        from models import db
        self.user(uid="sub-1", email="before@example.com")
        self.service([{"id": "sub-1", "email": EMAIL, "emailVerified": False},
                      {"id": "sub-9", "email": "new@example.com", "emailVerified": False}]).sync_local_users(db.session)
        self.assertEqual(self.observed(), [])


class HelperAndEventTestCase(_Observe):

    def test_email_verified_state(self):
        from services.user_identity import email_verified_state
        self.assertIsNone(email_verified_state({"email_verified": True}))
        self.assertIsNone(email_verified_state({"email_verified": "TRUE"}))
        self.assertEqual(email_verified_state({"email_verified": False}), "false")
        self.assertEqual(email_verified_state({"email_verified": "no"}), "false")
        self.assertEqual(email_verified_state({}), "absent")
        self.assertEqual(email_verified_state({"email_verified": None}), "absent")
        self.assertEqual(email_verified_state(None), "absent")
        self.assertIsNone(email_verified_state({"emailVerified": True}, "emailVerified"))

    def test_siem_event_id_and_audit_icon(self):
        from pathlib import Path
        from services.siem_service import AUDIT_EVENT_IDS
        from services.user_identity import UNVERIFIED_MATCH_ACTION
        self.assertEqual(UNVERIFIED_MATCH_ACTION, ACTION)
        self.assertEqual(AUDIT_EVENT_IDS[ACTION], "1018")
        self.assertEqual(len(set(AUDIT_EVENT_IDS.values())), len(AUDIT_EVENT_IDS), "event ids are unique")
        root = Path(__file__).resolve().parent.parent
        self.assertIn(f"'{ACTION}': 'shield-alert'", (root / "templates" / "audit.html").read_text())
        self.assertIn('id="shield-alert"', (root / "static" / "icons" / "lucide.svg").read_text())
