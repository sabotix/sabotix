"""AIR-02: the UI loads nothing from another host.

The shell used to pull Bootstrap, Chart.js, animate.css and the IBM Plex fonts
from public CDNs, so an air-gapped install opened unstyled and without JS.
They are now served from ``static/vendor/`` and these tests keep it that way.
"""
import hashlib
import os
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from app import create_app
from models import db, User
from services.migration_service import run_migrations

from tests import pg_support

ROOT = Path(__file__).resolve().parent.parent
TEMPLATES = ROOT / "templates"
STATIC = ROOT / "static"
VENDOR = STATIC / "vendor"

# Rendered by the recipient's mail client or by xhtml2pdf, never by the
# browser from this server — outside the design system and outside this rule.
NOT_SERVED = ("email", "reports")

EXTERNAL_TAG = re.compile(
    r"<(?:script|link|img|iframe|source)\b[^>]*\b(?:src|href)\s*=\s*[\"'](?:https?:)?//", re.I)
EXTERNAL_CSS = re.compile(r"(?:@import\s+(?:url\()?|url\()\s*[\"']?(?:https?:)?//", re.I)
CDN_HOSTS = ("cdn.jsdelivr.net", "cdnjs.cloudflare.com", "fonts.googleapis.com",
             "fonts.gstatic.com", "unpkg.com", "bootstrapcdn.com")


def served_templates():
    for path in sorted(TEMPLATES.rglob("*.html")):
        if path.relative_to(TEMPLATES).parts[0] in NOT_SERVED:
            continue
        yield path


class LocalAssetSourceTestCase(unittest.TestCase):
    """Source-level checks: no database needed."""

    def test_no_served_template_loads_an_asset_from_another_host(self):
        offenders = []
        for path in served_templates():
            for n, line in enumerate(path.read_text().splitlines(), 1):
                if EXTERNAL_TAG.search(line) or EXTERNAL_CSS.search(line):
                    offenders.append(f"{path.relative_to(ROOT)}:{n}: {line.strip()[:120]}")
        self.assertEqual(offenders, [])

    def test_no_stylesheet_or_script_pulls_from_another_host(self):
        offenders = []
        for path in sorted(list((STATIC / "css").rglob("*.css")) + list((STATIC / "js").rglob("*.js"))
                           + list(VENDOR.rglob("*.css"))):
            text = path.read_text(errors="replace")
            if EXTERNAL_CSS.search(text) or any(h in text for h in CDN_HOSTS):
                offenders.append(str(path.relative_to(ROOT)))
        self.assertEqual(offenders, [])

    def test_every_asset_url_a_template_names_exists(self):
        missing = []
        for path in sorted(TEMPLATES.rglob("*.html")):
            for name in re.findall(r"asset_url\(\s*['\"]([^'\"]+)['\"]\s*\)", path.read_text()):
                if not (STATIC / name).is_file():
                    missing.append(f"{path.relative_to(ROOT)}: {name}")
        self.assertEqual(missing, [])

    def test_the_font_css_names_only_bundled_woff2_files(self):
        css = (VENDOR / "ibm-plex" / "ibm-plex.css").read_text()
        urls = re.findall(r"url\(([^)]+)\)", css)
        self.assertTrue(urls)
        for url in urls:
            self.assertTrue(url.endswith(".woff2"), url)
            self.assertTrue((VENDOR / "ibm-plex" / url).is_file(), url)

    def test_every_weight_the_old_font_request_asked_for_can_draw_turkish(self):
        # The replaced Google Fonts request: Mono 400/500/600, Sans 400/500/600/700.
        # Each of those weights must cover ı (latin) and ğ ş İ (latin-ext).
        css = (VENDOR / "ibm-plex" / "ibm-plex.css").read_text()
        faces = re.findall(r"@font-face\s*\{(.*?)\}", css, re.S)
        coverage = {}
        for face in faces:
            family = re.search(r"font-family:\s*'([^']+)'", face).group(1)
            weight = int(re.search(r"font-weight:\s*(\d+)", face).group(1))
            ranges = re.search(r"unicode-range:\s*([^;]+);", face).group(1)
            points = coverage.setdefault((family, weight), set())
            for part in ranges.split(","):
                lo, _, hi = part.strip()[2:].partition("-")
                points.update(range(int(lo, 16), int(hi or lo, 16) + 1))
        expected = {("IBM Plex Mono", w) for w in (400, 500, 600)} | \
                   {("IBM Plex Sans", w) for w in (400, 500, 600, 700)}
        self.assertEqual(set(coverage), expected)
        for key, points in coverage.items():
            for ch in "ığşİçöüĞŞÇÖÜ":
                self.assertIn(ord(ch), points, f"{key} cannot draw {ch!r}")

    def test_the_font_family_names_match_what_the_tokens_ask_for(self):
        tokens = (STATIC / "css" / "tokens.css").read_text()
        self.assertIn("IBM Plex Sans", tokens)
        self.assertIn("IBM Plex Mono", tokens)

    def test_vendored_files_match_their_recorded_checksums(self):
        # static/vendor/checksums.sha256 is `shasum -a 256` output for every
        # vendored file; an edited or unrecorded file fails here.
        recorded = {}
        for line in (VENDOR / "checksums.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            recorded[name.lstrip("*")] = digest
        on_disk = {str(p.relative_to(VENDOR)) for p in VENDOR.rglob("*")
                   if p.is_file() and p.name not in ("checksums.sha256", "README.md")}
        self.assertEqual(set(recorded), on_disk)
        for name, digest in recorded.items():
            self.assertEqual(hashlib.sha256((VENDOR / name).read_bytes()).hexdigest(), digest, name)


class LocalAssetRenderTestCase(unittest.TestCase):
    """Rendered pages reference only this server, and it serves the files."""

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        run_migrations(self.app)
        self.admin = User(id="air02-admin", name="Admin User", email="admin@example.com")
        self.admin.role = "admin"
        db.session.add(self.admin)
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        self.ctx.pop()

    def _login(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = self.admin.id
            sess["_fresh"] = True

    def _assert_local_only(self, html, bootstrap=True):
        for host in CDN_HOSTS:
            self.assertNotIn(host, html)
        if bootstrap:
            self.assertIn("/static/vendor/bootstrap-5.3.0/bootstrap.min.css?v=", html)
        self.assertIn("/static/vendor/ibm-plex/ibm-plex.css?v=", html)

    def test_login_page(self):
        # LOGIN-02: /auth/login is the application's own sign-in page, the first
        # page an air-gapped install shows.
        res = self.client.get("/auth/login")
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)
        self._assert_local_only(html)
        self.assertIn("/static/css/login.css?v=", html)
        self.assertIn("/static/js/theme-boot.js?v=", html)

    def test_404_page(self):
        self._login()
        res = self.client.get("/finding/999999999")
        self.assertEqual(res.status_code, 404)
        # ERR-01's error pages stand alone on tokens.css and their own stylesheet, without Bootstrap.
        html = res.get_data(as_text=True)
        self._assert_local_only(html, bootstrap=False)
        self.assertIn("/static/css/error-pages.css?v=", html)

    def test_shell_page_loads_the_local_bootstrap_bundle(self):
        self._login()
        res = self.client.get("/findings")
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)
        self._assert_local_only(html)
        self.assertIn("/static/vendor/bootstrap-5.3.0/bootstrap.bundle.min.js?v=", html)

    def test_the_server_serves_every_vendored_file(self):
        for path in sorted(VENDOR.rglob("*")):
            if path.is_file() and path.suffix in (".css", ".js", ".woff2"):
                rel = path.relative_to(STATIC).as_posix()
                res = self.client.get(f"/static/{rel}")
                self.assertEqual(res.status_code, 200, rel)
                self.assertEqual(res.get_data(), path.read_bytes(), rel)
                res.close()


if __name__ == "__main__":
    unittest.main()
