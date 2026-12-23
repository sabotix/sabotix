"""SEC-01: redirect targets and one response header Fortify flagged in our own code.

- `/projects/bulk` checked `return_url` with startswith('/') and not '//', so
  `/\\evil.com` passed and the browser followed it to another host: the bypass
  the login `next` fix closed. It now uses `safe_local_path`.
- "Back to the page you came from" redirects used `request.referrer` as is.
  `safe_referrer()` accepts only a Referer on this host, and only its path.
- `X-XSS-Protection: 1; mode=block` is deprecated and itself an XS-leak in
  the browsers that still honour it; OWASP Secure Headers says send `0`.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support

HOST = "localhost"
EVIL = ["https://evil.com/x", "http://evil.com/", "https://localhost@evil.com/findings",
        "https://evil.com/?next=https://localhost/", "https://localhost.evil.com/findings",
        "https://localhost/\\evil.com", "https://localhost//evil.com", "javascript:alert(1)",
        "//evil.com/x", "/findings", ""]


class SafeReferrerTest(unittest.TestCase):
    """The helper on its own, in a request context."""

    @classmethod
    def setUpClass(cls):
        from flask import Flask
        cls.app = Flask(__name__)

    def _referrer(self, value, host=HOST):
        from utils.safe_redirect import safe_referrer
        headers = {"Referer": value} if value is not None else {}
        with self.app.test_request_context("/x", headers=headers, base_url=f"http://{host}"):
            return safe_referrer()

    def test_foreign_or_malformed_referers_are_refused(self):
        for value in EVIL + [None]:
            with self.subTest(referer=value):
                self.assertIsNone(self._referrer(value))

    def test_same_host_referer_returns_its_path_and_query(self):
        self.assertEqual(self._referrer("https://localhost/findings?severity=High&page=2"),
                         "/findings?severity=High&page=2")
        self.assertEqual(self._referrer("http://localhost/review-queue"), "/review-queue")
        # Only the host decides, in any case; the scheme may differ (no ProxyFix).
        self.assertEqual(self._referrer("https://LOCALHOST/review-queue"), "/review-queue")

    def test_port_is_part_of_the_host(self):
        self.assertEqual(self._referrer("http://localhost:5001/a", host="localhost:5001"), "/a")
        self.assertIsNone(self._referrer("http://localhost:6666/a", host="localhost:5001"))

    def test_outside_a_request_it_is_none(self):
        from utils.safe_redirect import safe_referrer
        self.assertIsNone(safe_referrer())


class RedirectRoutesTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        cls.client = cls.app.test_client()
        with cls.app.app_context():
            from models import db, User
            from models.native import NativeProduct
            db.create_all()
            admin = User(id="admin_sec01", name="Admin SEC01", email="admin_sec01@test.com")
            admin.role = "admin"
            db.session.add(admin)
            pt = NativeProduct(name="Type SEC01")
            db.session.add(pt)
            db.session.commit()
            cls.product_type_id = pt.id
            db.session.remove()

    def setUp(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = "admin_sec01"
            sess["_fresh"] = True

    def _location(self, res):
        self.assertEqual(res.status_code, 302)
        return res.headers["Location"]

    # --- return_url -----------------------------------------------------------

    def test_bulk_return_url_backslash_bypass_is_refused(self):
        for attack in ("/\\evil.com", "/\\/evil.com", "/\t/evil.com", "//evil.com", "https://evil.com"):
            with self.subTest(return_url=attack):
                location = self._location(self.client.post("/projects/bulk", data={"return_url": attack}))
                self.assertNotIn("evil.com", location)
                self.assertTrue(location.endswith("/"), location)  # dashboard.index

    def test_bulk_return_url_same_site_path_is_kept(self):
        location = self._location(self.client.post("/projects/bulk", data={"return_url": "/findings?severity=High"}))
        self.assertTrue(location.endswith("/findings?severity=High"), location)

    # --- Referer ------------------------------------------------------------------

    def _sla(self, referer=None):
        headers = {"Referer": referer} if referer else {}
        return self._location(self.client.post(
            "/config/sla/product-type",
            data={"product_type_id": str(self.product_type_id), "severity": "High", "days": "30"},
            headers=headers))

    def test_external_referer_falls_back(self):
        for referer in ("https://evil.com/x", "https://localhost/\\evil.com", "https://localhost@evil.com/"):
            with self.subTest(referer=referer):
                location = self._sla(referer)
                self.assertNotIn("evil.com", location)
                self.assertTrue(location.endswith("/config/sla"), location)

    def test_same_site_referer_returns_to_its_page(self):
        self.assertTrue(self._sla("http://localhost/config/sla?tab=types").endswith("/config/sla?tab=types"))

    # --- header -------------------------------------------------------------------

    def test_x_xss_protection_is_zero(self):
        res = self.client.get("/auth/login")
        self.assertEqual(res.headers.get("X-XSS-Protection"), "0")


if __name__ == "__main__":
    unittest.main()
