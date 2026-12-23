"""LOGIN-02 part 2: the page's states, the deactivated account and the logout landing.

Plan: internal plan LOGIN-02 §3.4-3.5, §5 part 2. Every failure lands on /auth/login through a
one-time `login_notice` in the session (PRG); nothing forwards by itself. Most tests replace the Keycloak client as a
whole (`routes.auth.oauth`, the test_login_redirect_by_role.py pattern); `RealAuthlibTestCase` registers a real
authlib client over made-up metadata, because the `?error=` and missing-state paths are authlib's own behaviour.
"""
import os
import re
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlencode, urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support

AUTHORIZE = "https://sign-in.example/realms/test/protocol/openid-connect/auth"
END_SESSION = "https://sign-in.example/realms/test/protocol/openid-connect/logout"
STATE_TITLES = {
    "unreachable": "Sign-in is unavailable right now",
    "access_denied": "Sign-in was not completed",
    "expired": "Your sign-in attempt expired",
    "deactivated": "Signed in, but not allowed in",
    "no_email": "No e-mail address on your account",
    "signed_out": "You are signed out of",
}


def _token(email, groups=()):
    return {
        "id_token": "fake-id-token",
        "userinfo": {"sub": f"keycloak-{email}", "preferred_username": email.split("@")[0], "email": email,
                     "name": "State Tester", "groups": list(groups)},
    }


class _Base(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.app.config.pop("KEYCLOAK_LOGOUT_URL", None)
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        run_migrations(self.app)

    def tearDown(self):
        from models import db
        db.session.remove()
        self.ctx.pop()

    def _notice(self):
        with self.client.session_transaction() as sess:
            return sess.get("login_notice")

    def _page(self):
        res = self.client.get("/auth/login")
        self.assertEqual(res.status_code, 200, "a state page never forwards by itself")
        self.assertNotIn('http-equiv="refresh"', res.get_data(as_text=True).lower())
        return res.get_data(as_text=True)

    def _assert_state_once(self, state):
        html = self._page()
        self.assertIn(STATE_TITLES[state], html)
        for other, title in STATE_TITLES.items():
            if other != state:
                self.assertNotIn(title, html)
        again = self._page()
        for title in STATE_TITLES.values():
            self.assertNotIn(title, again, "the state is shown once")
        return html


class LoginStatesTestCase(_Base):

    def setUp(self):
        super().setUp()
        from flask import redirect as flask_redirect
        self.oauth = MagicMock()
        self.oauth.keycloak.authorize_redirect.side_effect = (
            lambda uri, **kw: flask_redirect(AUTHORIZE + ("?" + urlencode(kw) if kw else "")))
        self.oauth.keycloak.load_server_metadata.return_value = {"end_session_endpoint": END_SESSION}
        self.patcher = patch("routes.auth.oauth", self.oauth)
        self.patcher.start()

    def tearDown(self):
        self.patcher.stop()
        super().tearDown()

    def _callback_raising(self, exc):
        self.oauth.keycloak.authorize_access_token.side_effect = exc
        res = self.client.get("/auth/callback")
        self.assertEqual(res.status_code, 302)
        self.assertEqual(res.headers["Location"], "/auth/login")
        return res

    # --- callback failures ---------------------------------------------------------------------------------------

    def test_access_denied_shows_the_fixed_text_never_the_description(self):
        from authlib.integrations.base_client.errors import OAuthError
        self._callback_raising(OAuthError("access_denied", "INJECT<script>alert(1)</script>"))
        self.assertEqual(self._notice(), {"state": "access_denied"})
        html = self._assert_state_once("access_denied")
        self.assertNotIn("INJECT", html)

    def test_state_mismatch_is_expired(self):
        from authlib.integrations.base_client.errors import MismatchingStateError
        self._callback_raising(MismatchingStateError())
        self._assert_state_once("expired")

    def test_authentication_expired_and_a_used_code_are_expired(self):
        from authlib.integrations.base_client.errors import OAuthError
        for code in ("temporarily_unavailable", "invalid_grant"):
            with self.subTest(code=code):
                self._callback_raising(OAuthError(code, "authentication_expired"))
                self._assert_state_once("expired")

    def test_token_endpoint_unreachable_shows_a_logged_reference(self):
        import requests
        with self.assertLogs(level="ERROR") as logs:
            self._callback_raising(requests.ConnectionError("connection refused"))
        html = self._assert_state_once("unreachable")
        match = re.search(r"LOGIN-([0-9a-f]{12})", html)
        self.assertIsNotNone(match, "the page quotes a LOGIN- reference")
        self.assertTrue(any(match.group(1) in line for line in logs.output), "the reference is in the log")
        self.assertIn("Try again", html)

    def test_other_oauth_errors_are_unreachable_and_log_no_raw_description(self):
        # LOGIN-05: server_error, login_required and interaction_required are logged at WARNING
        # (tests/test_login_05_signals.py); any other code stays an ERROR.
        from authlib.integrations.base_client.errors import OAuthError
        with self.assertLogs(level="ERROR") as logs:
            self._callback_raising(OAuthError("unauthorized_client", "x" * 500 + "\nforged log line"))
        html = self._assert_state_once("unreachable")
        self.assertRegex(html, r"LOGIN-[0-9a-f]{12}")
        joined = "\n".join(logs.output)
        self.assertNotIn("\nforged log line", joined)
        self.assertNotIn("x" * 201, joined)

    def test_unexpected_exception_is_unreachable_without_a_loop(self):
        self._callback_raising(RuntimeError("boom"))
        self._assert_state_once("unreachable")

    def test_authorize_redirect_failure_is_unreachable(self):
        self.oauth.keycloak.authorize_redirect.side_effect = RuntimeError("discovery failed")
        res = self.client.post("/auth/login", data={})
        self.assertEqual(res.status_code, 302)
        self.assertEqual(res.headers["Location"], "/auth/login")
        html = self._assert_state_once("unreachable")
        self.assertRegex(html, r"LOGIN-[0-9a-f]{12}")

    def test_a_forged_notice_in_the_session_draws_the_default_page(self):
        for notice in ({"state": "nope"}, "unreachable", {"state": "unreachable", "ref": "<b>x</b>"}):
            with self.subTest(notice=notice):
                with self.client.session_transaction() as sess:
                    sess["login_notice"] = notice
                html = self._page()
                self.assertNotIn("<b>x</b>", html)
                if notice == {"state": "unreachable", "ref": "<b>x</b>"}:
                    self.assertNotIn("LOGIN-", html)

    # --- deactivated account -------------------------------------------------------------------------------------

    def _deactivated_user(self):
        from models import db, User
        user = User("keycloak-off@example.com", "Off User", "off@example.com")
        user.role = "deactivated"
        db.session.add(user)
        db.session.commit()
        return user

    def test_deactivated_account_is_not_signed_in_and_leaves_the_sign_in_service(self):
        # LOGIN-04 D3a: the callback ends Keycloak's session with the id_token of this very sign-in, then the page.
        from models import db
        from models.dashboard import AuditLog
        self._deactivated_user()
        self.oauth.keycloak.authorize_access_token.return_value = _token("off@example.com", ["/admin"])
        res = self.client.get("/auth/callback")
        self.assertEqual(res.status_code, 302)
        location = urlsplit(res.headers["Location"])
        self.assertEqual(f"{location.scheme}://{location.netloc}{location.path}", END_SESSION)
        params = parse_qs(location.query)
        self.assertEqual(params["post_logout_redirect_uri"], ["http://localhost/auth/login"])
        self.assertEqual(params["id_token_hint"], ["fake-id-token"])
        with self.client.session_transaction() as sess:
            self.assertNotIn("id_token", sess)
            self.assertNotIn("_user_id", sess)
            self.assertEqual(sess.get("login_notice"), {"state": "deactivated"})
        rows = db.session.query(AuditLog).filter_by(action="login_blocked").all()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].user_email, "off@example.com")
        self.assertEqual(db.session.query(AuditLog).filter_by(action="login").count(), 0)
        from models import User
        db.session.expire_all()
        self.assertEqual(db.session.get(User, "keycloak-off@example.com").role, "deactivated")

        html = self._assert_state_once("deactivated")
        self.assertIn("Your account is deactivated", html)
        self.assertIn('name="switch" value="1"', html)
        self.assertNotIn('name="email"', html)
        self.assertIn("Sign in with a different account", html)
        self.assertIn("has been told that you left", html)
        self.assertIn("it may still remember you", html)
        self.assertNotIn("could not be told", html)
        # The page did not sign anyone in.
        res = self.client.get("/findings")
        self.assertEqual(res.status_code, 302)
        self.assertIn("/auth/login", res.headers["Location"])

    def test_deactivated_without_an_end_session_endpoint_lands_here_and_says_so(self):
        self.oauth.keycloak.load_server_metadata.return_value = {}
        self._deactivated_user()
        self.oauth.keycloak.authorize_access_token.return_value = _token("off@example.com")
        res = self.client.get("/auth/callback")
        self.assertEqual(res.headers["Location"], "/auth/login")
        self.assertEqual(self._notice(), {"state": "deactivated", "local": True})
        html = self._assert_state_once("deactivated")
        self.assertIn("could not be told that you left", html)
        self.assertNotIn("has been told that you left", html)

    def test_switch_sends_the_empty_hint_and_no_prompt(self):
        # LOGIN-04 D1a/D3a: the page of the sign-in service, even past a Redirector default; no prompt=login.
        res = self.client.post("/auth/login", data={"switch": "1"})
        params = parse_qs(urlsplit(res.headers["Location"]).query, keep_blank_values=True)
        self.assertEqual(params.get("kc_idp_hint"), [""])
        self.assertNotIn("prompt", params)
        res = self.client.post("/auth/login", data={})
        params = parse_qs(urlsplit(res.headers["Location"]).query, keep_blank_values=True)
        self.assertNotIn("prompt", params)
        self.assertNotIn("kc_idp_hint", params, "no alias configured: Continue sends no hint at all")

    # --- no e-mail address (LOGIN-04 P2-1) --------------------------------------------------------------------------

    def test_an_identity_without_an_email_is_refused_and_signed_out(self):
        from models import db, User
        from models.dashboard import AuditLog
        # A row with a NULL e-mail must not be what filter_by(email=None) finds.
        ghost = User("keycloak-ghost", "Ghost", None)
        db.session.add(ghost)
        db.session.commit()
        token = _token("nobody@example.com")
        token["userinfo"]["email"] = None
        token["userinfo"]["sub"] = "keycloak-no-mail"
        for email in (None, ""):
            with self.subTest(email=email):
                token["userinfo"]["email"] = email
                self.oauth.keycloak.authorize_access_token.return_value = token
                res = self.client.get("/auth/callback")
                self.assertEqual(res.status_code, 302)
                self.assertTrue(res.headers["Location"].startswith(END_SESSION + "?"), res.headers["Location"])
                self.assertIn("id_token_hint=fake-id-token", res.headers["Location"])
                self.assertEqual(self._notice(), {"state": "no_email"})
                with self.client.session_transaction() as sess:
                    self.assertNotIn("_user_id", sess)
                    self.assertNotIn("id_token", sess)
                html = self._assert_state_once("no_email")
                self.assertIn("No e-mail address on your account", html)
                self.assertIn("Continue", html)
        db.session.expire_all()
        self.assertEqual(db.session.get(User, "keycloak-ghost").email, None, "the ghost row was not taken over")
        self.assertIsNone(db.session.get(User, "keycloak-no-mail"))
        rows = db.session.query(AuditLog).filter_by(action="login_blocked").all()
        self.assertEqual(len(rows), 2)
        self.assertEqual({row.target_id for row in rows}, {"keycloak-no-mail"})
        self.assertEqual(db.session.query(AuditLog).filter_by(action="login").count(), 0)

    def test_no_email_without_an_end_session_endpoint_says_so(self):
        self.oauth.keycloak.load_server_metadata.return_value = {}
        token = _token("nobody@example.com")
        del token["userinfo"]["email"]
        self.oauth.keycloak.authorize_access_token.return_value = token
        res = self.client.get("/auth/callback")
        self.assertEqual(res.headers["Location"], "/auth/login")
        self.assertEqual(self._notice(), {"state": "no_email", "local": True})
        self.assertIn("could not be told that you left", self._assert_state_once("no_email"))

    # --- logout --------------------------------------------------------------------------------------------------

    def _signed_in(self):
        self.oauth.keycloak.authorize_access_token.return_value = _token("out.user@example.com")
        res = self.client.get("/auth/callback")
        self.assertEqual(res.status_code, 302)
        with self.client.session_transaction() as sess:
            self.assertEqual(sess.get("id_token"), "fake-id-token")
            sess["next_url"] = "/left-over"
            sess["whats_new_shown_for"] = "0.8.2"

    def test_a_callback_replayed_while_signed_in_leaves_no_notice(self):
        from authlib.integrations.base_client.errors import MismatchingStateError
        self._signed_in()
        self._callback_raising(MismatchingStateError())
        res = self.client.get("/auth/login")
        self.assertEqual(res.status_code, 302)
        self.assertTrue(res.headers["Location"].endswith("/home"), res.headers["Location"])
        self.assertIsNone(self._notice())

    def test_logout_tells_the_sign_in_service_and_lands_signed_out(self):
        self._signed_in()
        res = self.client.post("/auth/logout")
        self.assertEqual(res.status_code, 302)
        location = urlsplit(res.headers["Location"])
        self.assertEqual(f"{location.scheme}://{location.netloc}{location.path}", END_SESSION)
        params = parse_qs(location.query)
        self.assertEqual(params["post_logout_redirect_uri"], ["http://localhost/auth/login"])
        self.assertEqual(params["id_token_hint"], ["fake-id-token"])
        with self.client.session_transaction() as sess:
            self.assertEqual(dict(sess), {"login_notice": {"state": "signed_out"}})
        html = self._assert_state_once("signed_out")
        self.assertIn("and of the sign-in service", html)
        # LOGIN-04 P2-7: a brokered sign-out does not reach the organisation's own provider; the page says so,
        # without naming one.
        self.assertIn("it may still remember you", html)
        self.assertNotIn("GitLab", html)

    def test_logout_reads_the_endpoint_at_call_time_not_the_boot_snapshot(self):
        self.app.config["KEYCLOAK_LOGOUT_URL"] = "https://stale.example/logout"
        self._signed_in()
        res = self.client.post("/auth/logout")
        self.assertTrue(res.headers["Location"].startswith(END_SESSION + "?"))

    def test_logout_falls_back_to_the_boot_snapshot(self):
        self.oauth.keycloak.load_server_metadata.side_effect = RuntimeError("down")
        self.app.config["KEYCLOAK_LOGOUT_URL"] = "https://boot.example/logout"
        self._signed_in()
        res = self.client.post("/auth/logout")
        self.assertTrue(res.headers["Location"].startswith("https://boot.example/logout?"))

    def test_logout_without_an_end_session_endpoint_is_local(self):
        self.oauth.keycloak.load_server_metadata.return_value = {}
        self._signed_in()
        res = self.client.post("/auth/logout")
        self.assertEqual(res.status_code, 302)
        self.assertEqual(res.headers["Location"], "/auth/login")
        with self.client.session_transaction() as sess:
            self.assertEqual(dict(sess), {"login_notice": {"state": "signed_out_local"}})
        html = self._assert_state_once("signed_out")
        self.assertIn("could not be told", html)

    def test_logout_without_an_id_token_is_local(self):
        self._signed_in()
        with self.client.session_transaction() as sess:
            sess.pop("id_token")
        res = self.client.post("/auth/logout")
        self.assertEqual(res.headers["Location"], "/auth/login")
        self.assertIn("could not be told", self._page())


class MissingClientTestCase(_Base):
    """KEYCLOAK_CLIENT_ID empty: `oauth.keycloak` does not exist."""

    def test_start_and_callback_are_unreachable(self):
        with patch("routes.auth.oauth", SimpleNamespace()):
            res = self.client.post("/auth/login", data={})
            self.assertEqual(res.headers["Location"], "/auth/login")
            self.assertRegex(self._assert_state_once("unreachable"), r"LOGIN-[0-9a-f]{12}")
            res = self.client.get("/auth/callback")
            self.assertEqual(res.headers["Location"], "/auth/login")
            self._assert_state_once("unreachable")


class RealAuthlibTestCase(_Base):
    """authlib's own callback behaviour: `?error=` raises before the state check, and a callback without our state
    is a MismatchingStateError."""

    def setUp(self):
        super().setUp()
        from authlib.integrations.flask_client import OAuth
        self.real = OAuth(self.app)
        self.real.register(
            name="keycloak", client_id="test-client", client_secret="test-secret",
            # authlib keeps unknown register() keywords as the server metadata (no server_metadata_url: no fetch).
            issuer="https://sign-in.example/realms/test",
            authorization_endpoint=AUTHORIZE,
            token_endpoint="https://sign-in.example/realms/test/protocol/openid-connect/token",
            end_session_endpoint=END_SESSION,
            client_kwargs={"scope": "openid profile email"},
        )
        self.patcher = patch("routes.auth.oauth", self.real)
        self.patcher.start()

    def tearDown(self):
        self.patcher.stop()
        super().tearDown()

    def test_error_parameter_without_a_session_is_access_denied_and_not_reflected(self):
        res = self.client.get("/auth/callback", query_string={
            "error": "access_denied", "error_description": "INJECT<script>alert(1)</script>"})
        self.assertEqual(res.headers["Location"], "/auth/login")
        self.assertNotIn("INJECT", self._assert_state_once("access_denied"))

    def test_replayed_callback_is_expired(self):
        res = self.client.get("/auth/callback", query_string={"code": "used", "state": "not-ours"})
        self.assertEqual(res.headers["Location"], "/auth/login")
        self._assert_state_once("expired")

    def test_switch_sends_the_empty_hint_and_no_login_hint_and_no_next(self):
        res = self.client.post("/auth/login", data={"email": "someone@example.com", "switch": "1",
                                                    "next": "/findings"})
        self.assertEqual(res.status_code, 302)
        location = urlsplit(res.headers["Location"])
        self.assertEqual(f"{location.scheme}://{location.netloc}{location.path}", AUTHORIZE)
        params = parse_qs(location.query, keep_blank_values=True)
        self.assertNotIn("login_hint", params)       # the e-mail field is ignored since 0.8.3
        self.assertNotIn("prompt", params)           # LOGIN-04 D3a: no prompt=login any more
        self.assertEqual(params["kc_idp_hint"], [""])    # LOGIN-04 D1a: the empty hint, kept by authlib as `=`
        self.assertIn("kc_idp_hint=&", res.headers["Location"] + "&")
        self.assertEqual(params["redirect_uri"], ["http://localhost/auth/callback"])
        self.assertNotIn("/findings", res.headers["Location"])
        self.assertNotIn("ui_locales", params)


if __name__ == "__main__":
    unittest.main()


class LoginBlockedEventTest(unittest.TestCase):
    """`login_blocked` has its own SIEM event id (not the generic 1000) and an icon on the audit page."""

    def test_it_has_its_own_siem_event_id(self):
        from services.siem_service import AUDIT_EVENT_IDS
        self.assertEqual(AUDIT_EVENT_IDS['login_blocked'], '1016')
        self.assertEqual(len(set(AUDIT_EVENT_IDS.values())), len(AUDIT_EVENT_IDS), 'event ids are unique')

    def test_the_audit_page_has_an_icon_for_it(self):
        from pathlib import Path
        text = (Path(__file__).resolve().parent.parent / 'templates' / 'audit.html').read_text(encoding='utf-8')
        self.assertIn("'login_blocked': 'user-x'", text)

