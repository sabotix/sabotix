"""The login `next` parameter may only send the user to a path on this site.

`/auth/login?next=/\\evil.com` used to pass: urlparse() finds no scheme and no
netloc in it, but browsers read the backslash as a slash and follow the
Location header to `//evil.com`, another host, right after the user logged in.

The Keycloak client is replaced as a whole (`routes.auth.oauth`) rather than
patched attribute by attribute, so these tests run without KEYCLOAK_CLIENT_ID
(test_login_redirect_by_role.py skipped without it until TEST-ENV).
"""
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from utils.safe_redirect import safe_local_path

from tests import pg_support

UNSAFE = [
    "//evil.com",
    "//evil.com/path",
    "/\\evil.com",
    "/\\/evil.com",
    "\\\\evil.com",
    "/\t/evil.com",
    "/\n/evil.com",
    "/\r\n/evil.com",
    "https://evil.com",
    "http://evil.com/finding/1",
    "javascript:alert(1)",
    "evil.com",
    "",
    None,
]
SAFE = [
    "/",
    "/findings",
    "/findings?severity=Critical,High&page=2",
    "/finding/42#threat",
    "/%2F%2Fevil.com",   # percent-encoded: a path on this host, not a host
]


class SafeLocalPathTestCase(unittest.TestCase):

    def test_unsafe_values_are_refused(self):
        for value in UNSAFE:
            with self.subTest(value=value):
                self.assertIsNone(safe_local_path(value))

    def test_same_site_paths_pass_unchanged(self):
        for value in SAFE:
            with self.subTest(value=value):
                self.assertEqual(safe_local_path(value), value)


def _fake_token(email):
    return {
        'id_token': 'fake-id-token',
        'userinfo': {'sub': f'keycloak-{email}', 'preferred_username': email.split('@')[0],
                     'email': email, 'groups': []},
    }


class LoginNextRedirectTestCase(unittest.TestCase):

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
        self.oauth.keycloak.authorize_redirect.side_effect = lambda uri: flask_redirect("https://keycloak.example/auth")
        self.oauth.keycloak.authorize_access_token.return_value = _fake_token("next.user@test.com")
        self.patcher = patch("routes.auth.oauth", self.oauth)
        self.patcher.start()

    def tearDown(self):
        self.patcher.stop()
        from models import db
        db.session.remove()
        self.ctx.pop()

    def _captured_next(self, value):
        # LOGIN-02: the page (GET) only carries `next` in a hidden field; "Continue" (POST) stores it in the session.
        self.client.post("/auth/login", data={"next": value})
        with self.client.session_transaction() as sess:
            return sess.get("next_url")

    def test_login_does_not_store_an_unsafe_next(self):
        for value in UNSAFE:
            if not value:
                continue
            with self.subTest(value=value):
                with self.client.session_transaction() as sess:
                    sess.pop("next_url", None)
                self.assertIsNone(self._captured_next(value))

    def test_login_stores_a_same_site_next(self):
        self.assertEqual(self._captured_next("/findings?severity=High"), "/findings?severity=High")

    def test_callback_follows_a_stored_same_site_next(self):
        self._captured_next("/finding/42")
        resp = self.client.get("/auth/callback")
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.headers["Location"], "/finding/42")

    def test_callback_ignores_an_unsafe_next_left_in_an_older_session(self):
        # A session captured before the login check was tightened.
        for value in ("/\\evil.com", "//evil.com", "https://evil.com"):
            with self.subTest(value=value):
                with self.client.session_transaction() as sess:
                    sess["next_url"] = value
                resp = self.client.get("/auth/callback")
                self.assertEqual(resp.status_code, 302)
                location = resp.headers["Location"]
                self.assertNotIn("evil.com", location)
                self.assertTrue(location.startswith("/"), location)
                self.client.get("/auth/logout")


class AccessReturnUrlTestCase(unittest.TestCase):
    """routes.config._access_return_url (the access panel's `return_url`) shares the same-site rule."""

    def setUp(self):
        from flask import Flask
        self.app = Flask(__name__)

        @self.app.route("/fallback/<int:id>", endpoint="config.product_access")
        def _fallback(id):
            return ""

    def _target(self, value):
        from routes.config import _access_return_url
        with self.app.test_request_context("/", method="POST", data={"return_url": value}):
            return _access_return_url("config.product_access", id=7)

    def test_unsafe_values_fall_back_to_the_panel(self):
        for value in UNSAFE + ["/\x7f/evil.com"]:
            with self.subTest(value=value):
                self.assertEqual(self._target(value or ""), "/fallback/7")

    def test_a_project_page_with_its_query_is_followed(self):
        self.assertEqual(self._target("/project/9?env=3"), "/project/9?env=3")


if __name__ == "__main__":
    unittest.main()
