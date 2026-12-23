"""LOGIN-08 step 2 (LOGIN-08-F1, user decision 2026-10-09): an unverified e-mail does not move an account to another
Keycloak subject.

The sign-in and the Keycloak sync match a person by e-mail (KC-02). When the e-mail matched an account, Keycloak has
not marked the address as verified (`email_verified` false or absent) and the incoming subject is not the account's
own, the link is refused: that is the account-takeover path (a Keycloak account with somebody else's address). The
sign-in is refused like a deactivated account (Keycloak's session ended with this sign-in's id_token, a one-time
notice, a `login_blocked` row, nothing written to `dashboard_user`); the sync leaves the row alone and logs a WARNING.
Both record step 1's observation row, marked as refused. A verified e-mail keeps LOGIN-06's relink; the account's own
subject keeps step 1's behaviour (signed in, observed). The shape matrix has one row per deployment shape
(tests/test_login_shapes.py).
"""
import os
import sys
from unittest.mock import MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import text

from tests.test_login_06_identity_relink import EMAIL, _Relink
from tests.test_login_shapes import _token

OBSERVED = "login_email_unverified_match"


class _Step2(_Relink):

    def audits(self, action):
        from models import db
        from models.dashboard import AuditLog
        db.session.expire_all()
        return db.session.query(AuditLog).filter_by(action=action).order_by(AuditLog.id).all()

    def user_row(self, uid="old-sub"):
        """Every column of the row, to show that a refusal wrote nothing to it."""
        from models import db
        return tuple(db.session.execute(text("SELECT * FROM dashboard_user WHERE id = :id"), {"id": uid}).fetchone())

    def assert_clean(self, text_, *extra):
        self.assertNotIn(EMAIL, text_)
        self.assertNotIn("fake-id-token", text_)
        for value in extra:
            self.assertNotIn(value, text_)


class CallbackMatrixTestCase(_Step2):
    """The four (verified, subject) combinations of an e-mail match at sign-in."""

    def test_verified_same_subject_signs_in_and_writes_nothing_new(self):
        self.user()
        location = self.callback(_token(EMAIL, sub="old-sub", email_verified=True))
        self.assertFalse(location.startswith("https://sign-in.example"), location)
        self.assertEqual(self.signed_in_user_id(), "old-sub")
        self.assertEqual(self.users(), [("old-sub", EMAIL, None)])
        self.assertEqual((self.audits(OBSERVED), self.audits("login_blocked")), ([], []))

    def test_verified_new_subject_is_linked_as_login_06_does(self):
        self.user()
        self.callback(_token(EMAIL, sub="new-sub", email_verified=True))
        self.assertEqual(self.signed_in_user_id(), "old-sub")
        self.assertEqual(self.users(), [("old-sub", EMAIL, "new-sub")])
        self.assertEqual(len(self.subject_rows()), 1)
        self.assertEqual((self.audits(OBSERVED), self.audits("login_blocked")), ([], []))

    def test_unverified_same_subject_signs_in_and_is_observed_as_in_step_1(self):
        self.user()
        location = self.callback(_token(EMAIL, sub="old-sub", email_verified=False))
        self.assertFalse(location.startswith("https://sign-in.example"), location)
        self.assertEqual(self.signed_in_user_id(), "old-sub")
        (row,) = self.audits(OBSERVED)
        self.assertTrue(row.detail.startswith("Sign-in matched"), row.detail)
        self.assertIn("subject is the same", row.detail)
        self.assertNotIn("not linked", row.detail)
        self.assertEqual(self.audits("login_blocked"), [])

    def test_unverified_new_subject_is_refused_and_nothing_is_written(self):
        self.user(role="po")
        before = self.user_row()
        with self.assertLogs("services.user_identity", level="WARNING") as logs:
            location = self.callback(_token(EMAIL, sub="new-sub", email_verified=False, groups=["/admin"]))
        self.assert_end_session(location)
        self.assertIsNone(self.signed_in_user_id())
        self.assertEqual(self.notice(), {"state": "unverified_email"})
        self.assertEqual(self.user_row(), before, "no column of the row changed (subject, role, name, last_login)")
        self.assertEqual(self.users(), [("old-sub", EMAIL, None)], "no row was added")
        self.assertEqual(self.subject_rows(), [])
        self.assertEqual(self.audits("login"), [])

        (blocked,) = self.audits("login_blocked")
        self.assertEqual((blocked.target_type, blocked.target_id, blocked.actor_type),
                         ("user", "old-sub", "anonymous"))
        self.assertIn("Keycloak has not verified the address (email_verified was false)", blocked.detail)
        self.assertIn("linked to Keycloak subject old-sub", blocked.detail)
        self.assertIn("arrived with subject new-sub", blocked.detail)
        self.assert_clean(blocked.detail)

        (observed,) = self.audits(OBSERVED)
        self.assertTrue(observed.detail.startswith("Refused sign-in matched"), observed.detail)
        self.assertIn("subject differs", observed.detail)
        self.assertIn("not linked to the new subject (LOGIN-08 step 2)", observed.detail)
        self.assertEqual(observed.actor_type, "anonymous")
        self.assert_clean(observed.detail, "new-sub", "old-sub")

        self.assertTrue(any("not linked (LOGIN-08 step 2)" in line for line in logs.output), logs.output)
        self.assert_clean(" ".join(logs.output))

    def test_absent_claim_with_a_new_subject_is_refused_too(self):
        self.user()
        self.assert_end_session(self.callback(_token(EMAIL, sub="new-sub")))
        self.assertEqual(self.notice(), {"state": "unverified_email"})
        self.assertIn("email_verified was absent", self.audits("login_blocked")[0].detail)
        self.assertEqual(self.users(), [("old-sub", EMAIL, None)])

    def test_a_row_already_linked_elsewhere_is_judged_by_its_link(self):
        """The account was relinked once (verified); an unverified sign-in with its old id is a different subject."""
        from models import db
        u = self.user()
        u.keycloak_subject = "linked-sub"
        db.session.commit()
        self.callback(_token(EMAIL, sub="linked-sub", email_verified=False))
        self.assertEqual(self.signed_in_user_id(), "old-sub", "the linked subject is the account's own")
        self.client.post("/auth/logout")
        self.assert_end_session(self.callback(_token(EMAIL, sub="old-sub", email_verified=False)))
        self.assertEqual(self.notice(), {"state": "unverified_email"})
        self.assertEqual(self.users(), [("old-sub", EMAIL, "linked-sub")])

    def test_a_subject_match_keeps_the_stored_e_mail_when_the_new_one_is_unverified(self):
        # Review 086 A1: no row holds the new address, so the subject finds the row; an unverified address is not
        # written to it, and the observation is recorded without the address.
        self.user(uid="own-sub", email="attacker@example.com")
        for verified in (False, None):
            claims = {} if verified is None else {"email_verified": verified}
            self.callback(_token("victim@example.com", sub="own-sub", **claims))
            self.assertEqual(self.signed_in_user_id(), "own-sub")
            self.assertEqual(self.users(), [("own-sub", "attacker@example.com", None)])
        rows = self.audits(OBSERVED)
        self.assertEqual(len(rows), 2)
        self.assertIn("the stored e-mail was kept", rows[0].detail)
        self.assert_clean(" ".join(r.detail for r in rows), "victim@example.com", "attacker@example.com")

    def test_a_subject_match_takes_a_verified_new_e_mail(self):
        self.user(uid="own-sub", email="old@example.com")
        self.callback(_token("new@example.com", sub="own-sub", email_verified=True))
        self.assertEqual(self.users(), [("own-sub", "new@example.com", None)])
        self.assertEqual(self.audits(OBSERVED), [])

    def test_without_the_end_session_endpoint_the_page_says_keycloak_was_not_told(self):
        self.user()
        self.oauth.keycloak.load_server_metadata.return_value = {}
        location = self.callback(_token(EMAIL, sub="new-sub", email_verified=False))
        self.assertTrue(location.endswith("/auth/login"), location)
        self.assertEqual(self.notice(), {"state": "unverified_email", "local": True})
        html = self.page()
        self.assertIn("E-mail address not verified", html)
        self.assertIn("could not be told that you left", html)

    def test_the_notice_is_shown_once_and_names_no_product(self):
        self.user()
        self.callback(_token(EMAIL, sub="new-sub", email_verified=False))
        html = self.page()
        self.assertIn("This sign-in could not be linked", html)
        self.assertIn("verify the address in the sign-in service", html)
        self.assertIn("has been told that you left", html)
        self.assertIn('name="switch" value="1"', html)
        for word in ("Keycloak", "GitLab", EMAIL, 'name="email"', 'type="password"'):
            self.assertNotIn(word, html)
        self.assertNotIn("E-mail address not verified", self.page(), "a one-time notice")

    def test_the_notice_in_turkish(self):
        from unittest.mock import patch
        self.user()
        self.callback(_token(EMAIL, sub="new-sub", email_verified=False))
        with patch("services.locale_service.default_locale", return_value="tr"):
            html = self.page()
        self.assertIn("E-posta adresi doğrulanmamış", html)
        self.assertIn("Bu giriş bir hesaba bağlanamadı", html)
        self.assertNotIn("E-mail address not verified", html)


class SyncMatrixTestCase(_Step2):
    """The same four combinations in the Keycloak sync."""

    def service(self, accounts, groups=None):
        from services.keycloak_service import KeycloakService
        kc = KeycloakService(MagicMock())
        kc.get_all_users = MagicMock(return_value=accounts)
        kc.get_user_groups = MagicMock(side_effect=lambda kc_id: (groups or {}).get(kc_id, []))
        return kc

    def test_verified_same_subject_updates_the_role_and_writes_nothing(self):
        from models import db, User
        self.user()
        self.service([{"id": "old-sub", "email": EMAIL, "emailVerified": True}],
                     {"old-sub": [{"name": "admin", "path": "/admin"}]}).sync_local_users(db.session)
        self.assertEqual(db.session.get(User, "old-sub").role, "admin")
        self.assertEqual(self.audits(OBSERVED), [])

    def test_verified_new_subject_is_linked(self):
        from models import db
        self.user()
        self.service([{"id": "new-sub", "email": EMAIL, "emailVerified": True}]).sync_local_users(db.session)
        self.assertEqual(self.users(), [("old-sub", EMAIL, "new-sub")])
        self.assertEqual(len(self.subject_rows()), 1)
        self.assertEqual(self.audits(OBSERVED), [])

    def test_unverified_same_subject_is_synced_and_observed(self):
        from models import db, User
        self.user()
        self.service([{"id": "old-sub", "email": EMAIL, "emailVerified": False}],
                     {"old-sub": [{"name": "admin", "path": "/admin"}]}).sync_local_users(db.session)
        self.assertEqual(db.session.get(User, "old-sub").role, "admin")
        (row,) = self.audits(OBSERVED)
        self.assertIn("subject is the same", row.detail)
        self.assertNotIn("not linked", row.detail)

    def test_unverified_new_subject_changes_nothing_and_is_observed_once_a_day(self):
        from models import db
        self.user(role="po")
        before = self.user_row()
        kc = self.service([{"id": "new-sub", "email": EMAIL, "emailVerified": False},
                           {"id": "kc-other", "email": "other@example.com", "emailVerified": False}],
                          {"new-sub": [{"name": "admin", "path": "/admin"}]})
        with self.assertLogs("services.user_identity", level="WARNING") as logs:
            kc.sync_local_users(db.session)
        self.assertEqual(self.user_row(), before, "no relink and no role from the other account's groups")
        self.assertEqual(self.users(), [("kc-other", "other@example.com", None), ("old-sub", EMAIL, None)],
                         "the rest of the run is kept")
        self.assertEqual(self.subject_rows(), [])
        (row,) = self.audits(OBSERVED)
        self.assertEqual((row.target_id, row.actor_type, row.user_name), ("old-sub", "system", "keycloak_sync_job"))
        self.assertTrue(row.detail.startswith("Keycloak sync matched"), row.detail)
        self.assertIn("subject differs", row.detail)
        self.assertIn("not linked to the new subject (LOGIN-08 step 2)", row.detail)
        self.assert_clean(row.detail, "new-sub", "old-sub")
        warning = next(line for line in logs.output if "Keycloak sync refused" in line)
        self.assertIn("old-sub", warning)
        self.assertIn("new-sub", warning)
        self.assert_clean(" ".join(logs.output))

        kc.sync_local_users(db.session)
        # (kc-other, now a known account with an unverified e-mail, gets step 1's same-subject row on this run.)
        self.assertEqual([r.target_id for r in self.audits(OBSERVED) if r.target_id == "old-sub"], ["old-sub"],
                         "the next run within a day writes no second row for the refused account")
        self.assertEqual(self.user_row(), before)

    def test_once_the_e_mail_is_verified_the_next_run_links_the_account(self):
        from models import db
        self.user()
        self.service([{"id": "new-sub", "email": EMAIL}]).sync_local_users(db.session)
        self.assertEqual(self.users(), [("old-sub", EMAIL, None)])
        self.service([{"id": "new-sub", "email": EMAIL, "emailVerified": True}]).sync_local_users(db.session)
        self.assertEqual(self.users(), [("old-sub", EMAIL, "new-sub")])


class HelperTestCase(_Step2):

    def test_unverified_link_refused(self):
        from models import User
        from services.user_identity import unverified_link_refused
        row = User("old-sub", "R", EMAIL)
        self.assertFalse(unverified_link_refused(row, "old-sub", "false"))
        self.assertFalse(unverified_link_refused(row, "new-sub", None))
        self.assertTrue(unverified_link_refused(row, "new-sub", "false"))
        self.assertTrue(unverified_link_refused(row, "new-sub", "absent"))
        row.keycloak_subject = "new-sub"
        self.assertFalse(unverified_link_refused(row, "new-sub", "false"))
        self.assertTrue(unverified_link_refused(row, "old-sub", "false"))
