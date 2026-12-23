"""DOCS-INFRA-01: the user guide behind sign-in (routes/userdocs.py) and the Help entry in the top bar.

The site is a stand-in written to a temporary directory and named by `USERDOCS_SITE_DIR`; the build itself is
tests/test_userdocs_build.py. Pinned here: /docs/ needs a login and sends the reader to their language; a file of the
site comes back byte for byte (no What's new placeholder, even on a page that carries the shell marker); `..` and an
unknown language are a 404; a path without an extension is redirected to the page; the zip downloads; every file has
a Content-Security-Policy that allows nothing from another host and the page's own inline scripts by hash; a checkout
without a built site gets a page that says so (and no What's new window); the top bar links to /docs/.
"""
import base64
import hashlib
import io
import os
import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support

WHATS_NEW_PLACEHOLDER = 'data-whats-new-src="/whats-new/window"'
INLINE_A = 'var palette=__md_get("__palette");'
INLINE_B = '__md_scope=new URL("..",location)'

PAGE = f"""<!doctype html>
<html><head><script>{INLINE_A}</script>
<script id="__config" type="application/json">{{"base": "."}}</script>
<script src="assets/bundle.js"></script></head>
<body data-app-shell><h1>Guide</h1><script>{INLINE_A}</script></body></html>
"""
SUBPAGE = f"<!doctype html><html><head><script>{INLINE_B}</script></head><body><p>sub</p></body></html>"


def sha256_source(text):
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode() + "'"


def write_site(root):
    for lang in ("en", "tr"):
        base = root / lang
        (base / "findings").mkdir(parents=True)
        (base / "section").mkdir()
        (base / "assets").mkdir()
        (base / "index.html").write_text(PAGE.replace("Guide", f"Guide {lang}"), encoding="utf-8")
        (base / "findings.html").write_text(SUBPAGE, encoding="utf-8")
        (base / "section" / "index.html").write_text(SUBPAGE, encoding="utf-8")
        (base / "assets" / "bundle.js").write_text("console.log(1);\n", encoding="utf-8")
    with zipfile.ZipFile(root / "offline.zip", "w") as archive:
        archive.writestr("user-guide/index.html", "<p>pick</p>")


class UserdocsServingTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        cls.app.config["CACHE"] = None
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        from models import db, User
        cls.db = db
        db.create_all()  # this module must not depend on another worker's migrations
        for uid, role, locale in (("ud-en", "user", "en"), ("ud-tr", "user", "tr")):
            user = User(id=uid, name=uid, email=f"{uid}@example.com")
            user.role, user.locale = role, locale
            db.session.add(user)
        db.session.commit()
        cls.tmp = Path(tempfile.mkdtemp(prefix="userdocs-site-"))
        cls.site = cls.tmp / "site"
        write_site(cls.site)
        cls.app.config["USERDOCS_SITE_DIR"] = str(cls.site)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)
        cls.db.session.remove()
        cls.ctx.pop()

    def setUp(self):
        self.client = self.app.test_client()
        self.app.config["USERDOCS_SITE_DIR"] = str(self.site)

    def tearDown(self):
        self.app.config["USERDOCS_SITE_DIR"] = str(self.site)
        self.db.session.rollback()

    def _login(self, uid):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = uid
            sess["_fresh"] = True

    def _get(self, path, **kw):
        from flask_babel import refresh
        refresh()
        return self.client.get(path, **kw)

    # -- sign-in and language ---------------------------------------------------------------------------------

    def test_every_address_needs_a_login(self):
        for path in ("/docs/", "/docs/en/", "/docs/tr/index.html", "/docs/en/assets/bundle.js", "/docs/offline.zip"):
            with self.subTest(path=path):
                response = self._get(path)
                self.assertEqual(response.status_code, 302)
                self.assertIn("/auth/login", response.headers["Location"])

    def test_docs_root_sends_the_reader_to_their_language(self):
        self._login("ud-tr")
        response = self._get("/docs/")
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].endswith("/docs/tr/"), response.headers["Location"])
        self._login("ud-en")
        response = self._get("/docs/")
        self.assertTrue(response.headers["Location"].endswith("/docs/en/"), response.headers["Location"])

    # -- files ------------------------------------------------------------------------------------------------

    def test_a_page_comes_back_byte_for_byte_with_its_headers(self):
        self._login("ud-en")
        response = self._get("/docs/en/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "text/html")
        body = response.get_data()
        # The stand-in carries the shell marker and </body>: the What's new window and page hints would be added
        # to a rendered page with them, never to a file of the guide.
        self.assertEqual(body, (self.site / "en" / "index.html").read_bytes())
        self.assertNotIn(WHATS_NEW_PLACEHOLDER, body.decode())
        self.assertNotIn("data-hint-src", body.decode())
        self.assertEqual(response.headers["Cache-Control"], "private, max-age=300")
        self.assertTrue(response.headers.get("ETag"))
        self.assertEqual(self._get("/docs/tr/index.html").get_data(), (self.site / "tr" / "index.html").read_bytes())

    def test_a_pages_inline_scripts_are_allowed_by_hash_and_nothing_from_another_host(self):
        self._login("ud-en")
        csp = self._get("/docs/en/index.html").headers["Content-Security-Policy"]
        directives = dict(part.strip().split(" ", 1) for part in csp.split(";"))
        self.assertEqual(directives["default-src"], "'self'")
        self.assertEqual(directives["script-src"], f"'self' {sha256_source(INLINE_A)}")  # once, JSON block skipped
        self.assertNotIn("unsafe-inline", directives["script-src"])
        self.assertNotIn("unsafe-eval", csp)
        self.assertEqual(directives["object-src"], "'none'")
        self.assertEqual(directives["frame-ancestors"], "'self'")
        for directive, sources in directives.items():
            with self.subTest(directive=directive):
                self.assertNotIn("http", sources)
                self.assertNotIn("*", sources)
        # Another page, other scripts: the policy is read from the file being served.
        sub = self._get("/docs/en/findings.html").headers["Content-Security-Policy"]
        self.assertIn(sha256_source(INLINE_B), sub)
        self.assertNotIn(sha256_source(INLINE_A), sub)
        js = self._get("/docs/en/assets/bundle.js")
        self.assertEqual(js.status_code, 200)
        self.assertIn("script-src 'self'", js.headers["Content-Security-Policy"])
        self.assertNotIn("sha256", js.headers["Content-Security-Policy"])

    def test_inline_script_hashes(self):
        from routes.userdocs import inline_script_hashes
        html = (b'<script>a()</script><SCRIPT type="text/javascript">b()</SCRIPT><script type="module">c()</script>'
                b'<script src="x.js"></script><script type="application/json">{}</script><script>a()</script>')
        self.assertEqual(inline_script_hashes(html), [sha256_source("a()"), sha256_source("b()"), sha256_source("c()")])

    def test_a_directory_serves_its_index_and_a_bare_name_is_sent_to_the_page(self):
        self._login("ud-en")
        response = self._get("/docs/en/section/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_data(), (self.site / "en" / "section" / "index.html").read_bytes())
        response = self._get("/docs/en/findings")
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].endswith("/docs/en/findings.html"))
        response = self._get("/docs/en/section")
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].endswith("/docs/en/section/index.html"))
        # Without the slash Werkzeug sends /docs/en to /docs/en/, where the relative links resolve.
        self.assertIn(self._get("/docs/en").status_code, (301, 308))

    def test_paths_outside_the_site_and_unknown_languages_are_404(self):
        self._login("ud-en")
        for path in ("/docs/en/../../app.py", "/docs/en/%2e%2e/%2e%2e/app.py", "/docs/en/..%2f..%2fapp.py",
                     "/docs/en/..%5c..%5capp.py", "/docs/en/missing.html",
                     "/docs/en/missing", "/docs/en/missing/", "/docs/xx/", "/docs/xx/index.html",
                     "/docs/EN/", "/docs/en/assets/../../../tr/index.html"):
            with self.subTest(path=path):
                self.assertEqual(self._get(path).status_code, 404)

    def test_the_offline_zip_downloads(self):
        self._login("ud-en")
        response = self._get("/docs/offline.zip")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "application/zip")
        disposition = response.headers["Content-Disposition"]
        self.assertIn("attachment", disposition)
        self.assertRegex(disposition, r'filename=user-guide-[0-9][0-9.]*\.zip')
        self.assertEqual(response.headers["Cache-Control"], "private, max-age=300")
        with zipfile.ZipFile(io.BytesIO(response.get_data())) as archive:
            self.assertEqual(archive.namelist(), ["user-guide/index.html"])

    # -- no built site ----------------------------------------------------------------------------------------

    def test_without_a_built_site_the_reader_gets_a_page_that_says_so(self):
        self.app.config["USERDOCS_SITE_DIR"] = str(self.tmp / "not-built")
        self._login("ud-en")
        for path in ("/docs/", "/docs/en/", "/docs/en/findings.html"):
            with self.subTest(path=path):
                response = self._get(path)
                self.assertEqual(response.status_code, 200)
                html = response.get_data(as_text=True)
                self.assertIn("The user guide is not built in this installation", html)
                # A full page (base.html) that the What's new window would otherwise cover.
                self.assertIn("data-app-shell", html)
                self.assertNotIn(WHATS_NEW_PLACEHOLDER, html)
        self.assertEqual(self._get("/docs/offline.zip").status_code, 404)
        self._login("ud-tr")
        html = self._get("/docs/").get_data(as_text=True)
        self.assertIn("Kullanıcı rehberi bu kurulumda derlenmemiş", html)

    # -- the top bar ------------------------------------------------------------------------------------------

    def test_the_top_bar_links_to_the_guide(self):
        self.app.config["USERDOCS_SITE_DIR"] = str(self.tmp / "not-built")
        self._login("ud-en")
        html = self._get("/docs/").get_data(as_text=True)
        self.assertRegex(html, r'href="/docs/en/"\s+title="Help for this page"\s+aria-label="Help for this page"')
        self.assertIn('id="circle-help"', (Path(self.app.root_path) / "static/icons/lucide.svg").read_text())
        self._login("ud-tr")
        html = self._get("/docs/").get_data(as_text=True)
        self.assertRegex(html, r'href="/docs/tr/"\s+title="Bu sayfanın yardımı"\s+aria-label="Bu sayfanın yardımı"')


if __name__ == "__main__":
    unittest.main()
