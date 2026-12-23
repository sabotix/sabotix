"""LOGIN-02 part 1: /auth/login is a page, and "Continue" (POST auth.start) starts the sign-in.

Plan: internal plan LOGIN-02 §3.1-3.3, §5 part 1. The Keycloak client is replaced as a whole
(`routes.auth.oauth`), as in test_login_open_redirect.py, so nothing here needs KEYCLOAK_CLIENT_ID; the fake
`authorize_redirect` puts the extra authorization parameters on its URL so the tests can read what would be sent.
"""
import os
import sys
import unittest
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlencode, urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support
from tests.test_login_open_redirect import SAFE, UNSAFE

AUTHORIZE = "https://sign-in.example/auth"


class LoginPageTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        run_migrations(self.app)

        from flask import redirect as flask_redirect
        self.oauth = MagicMock()
        self.oauth.keycloak.authorize_redirect.side_effect = (
            lambda uri, **kw: flask_redirect(AUTHORIZE + ("?" + urlencode(kw) if kw else "")))
        self.patcher = patch("routes.auth.oauth", self.oauth)
        self.patcher.start()

    def tearDown(self):
        self.patcher.stop()
        from models import db
        db.session.remove()
        self.ctx.pop()

    # --- helpers -------------------------------------------------------------------------------------------------

    def _page(self, **query):
        res = self.client.get("/auth/login", query_string=query)
        self.assertEqual(res.status_code, 200)
        return res, res.get_data(as_text=True)

    def _start(self, **form):
        return self.client.post("/auth/login", data=form)

    def _authorize_params(self, res):
        self.assertEqual(res.status_code, 302)
        location = res.headers["Location"]
        self.assertTrue(location.startswith(AUTHORIZE), location)
        return parse_qs(urlsplit(location).query, keep_blank_values=True)

    def _sign_in(self, role="user"):
        from models import db, User
        user = User("login02-user", "Login Two", "login.two@example.com")
        user.role = role
        db.session.add(user)
        db.session.commit()
        with self.client.session_transaction() as sess:
            sess["_user_id"] = user.id
            sess["_fresh"] = True

    # --- GET: the page -------------------------------------------------------------------------------------------

    def test_get_draws_the_page_with_the_branding_and_no_idp_name(self):
        from services.branding_service import BrandingService
        from services.settings_service import SettingsService
        SettingsService().set("SITE_NAME", "Acme Guard")
        BrandingService.invalidate_cache()
        res, html = self._page()
        self.assertIn("Acme Guard", html)
        self.assertNotIn("keycloak", html.lower())
        self.assertIn('name="csrf_token"', html)
        self.assertIn('action="/auth/login"', html)
        self.assertNotIn('name="email"', html)     # removed in 0.8.3 (tests/test_login_02_hotfix_idp_hint.py)
        self.assertEqual(res.headers.get("Cache-Control"), "no-store")
        self.oauth.keycloak.authorize_redirect.assert_not_called()

    def test_page_has_no_inline_script_or_style(self):
        _res, html = self._page()
        self.assertNotIn("<style", html)
        self.assertNotIn("<script>", html)
        self.assertNotIn(" style=", html)
        self.assertIn("/static/js/theme-boot.js?v=", html)
        self.assertIn("/static/css/login.css?v=", html)

    def test_get_does_not_put_an_unsafe_next_in_the_form(self):
        for value in UNSAFE:
            if not value:
                continue
            with self.subTest(value=value):
                _res, html = self._page(next=value)
                self.assertNotIn('name="next"', html)
                self.assertNotIn("evil.com", html)

    def test_get_puts_a_safe_next_in_the_form_escaped(self):
        from markupsafe import escape
        for value in SAFE:
            with self.subTest(value=value):
                _res, html = self._page(next=value)
                self.assertIn(f'name="next" value="{escape(value)}"', html)

    def test_get_writes_no_next_into_the_session(self):
        self._page(next="/findings")
        with self.client.session_transaction() as sess:
            self.assertNotIn("next_url", sess)

    # --- POST: CSRF ----------------------------------------------------------------------------------------------

    def test_post_without_a_csrf_token_is_refused(self):
        self.app.config["WTF_CSRF_ENABLED"] = True
        try:
            res = self._start(email="someone@example.com")
        finally:
            self.app.config["WTF_CSRF_ENABLED"] = False
        self.assertEqual(res.status_code, 400)
        self.oauth.keycloak.authorize_redirect.assert_not_called()

    def test_post_with_the_page_csrf_token_starts_the_sign_in(self):
        import re
        self.app.config["WTF_CSRF_ENABLED"] = True
        try:
            _res, html = self._page()
            token = re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)
            res = self._start(csrf_token=token)
        finally:
            self.app.config["WTF_CSRF_ENABLED"] = False
        self._authorize_params(res)

    # --- POST: the e-mail field is gone (0.8.3) ------------------------------------------------------------------

    def test_a_posted_email_is_not_sent_as_login_hint(self):
        # A page loaded before 0.8.3 still posts the field; it is ignored (more in test_login_02_hotfix_idp_hint.py).
        for value in ("someone@example.com", "a@b", ""):
            with self.subTest(value=value):
                res = self._start(email=value)
                params = self._authorize_params(res)
                self.assertNotIn("login_hint", params)
                self.assertEqual(res.headers.get("Cache-Control"), "no-store")

    # --- POST: next ----------------------------------------------------------------------------------------------

    def test_post_stores_a_safe_next_and_never_sends_it(self):
        for value in SAFE:
            with self.subTest(value=value):
                params = self._authorize_params(self._start(next=value))
                self.assertNotIn("next", params)
                with self.client.session_transaction() as sess:
                    self.assertEqual(sess.get("next_url"), value)

    def test_post_does_not_store_an_unsafe_next(self):
        for value in UNSAFE:
            if not value:
                continue
            with self.subTest(value=value):
                with self.client.session_transaction() as sess:
                    sess["next_url"] = "/left-over"
                self._authorize_params(self._start(next=value))
                with self.client.session_transaction() as sess:
                    self.assertNotIn("next_url", sess)

    # --- a signed-in visitor -------------------------------------------------------------------------------------

    def test_signed_in_user_is_sent_to_the_role_home(self):
        self._sign_in("user")
        res = self.client.get("/auth/login")
        self.assertEqual(res.status_code, 302)
        self.assertTrue(res.headers["Location"].endswith("/home"), res.headers["Location"])

    def test_signed_in_admin_is_sent_to_the_products_dashboard(self):
        self._sign_in("admin")
        res = self.client.get("/auth/login")
        self.assertEqual(res.status_code, 302)
        self.assertNotIn("/home", res.headers["Location"])
        self.assertNotIn("/auth/login", res.headers["Location"])

    def test_signed_in_user_follows_a_safe_next_only(self):
        self._sign_in("user")
        res = self.client.get("/auth/login", query_string={"next": "/finding/42"})
        self.assertEqual(res.status_code, 302)
        self.assertEqual(res.headers["Location"], "/finding/42")
        for value in ("//evil.com", "/\\evil.com", "https://evil.com"):
            with self.subTest(value=value):
                res = self.client.get("/auth/login", query_string={"next": value})
                self.assertEqual(res.status_code, 302)
                self.assertNotIn("evil.com", res.headers["Location"])


if __name__ == "__main__":
    unittest.main()
