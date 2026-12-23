"""DOCS-INFRA-07: the public user guide builds, passes its own checks, and the checks catch what they are for.

Builds (marker `docs_build`; they need the poetry `docs` group and say so when it is missing) run in a copy of the
tree, with fixture pages added: a public page that links into the dashboard and a `public: false` page. The real build
script `userdocs/tools/build_public.py` does the work, so what is tested is what CI runs.

- The site: both languages strict-clean, the chooser, `404.html`, `robots.txt`, `_headers` and `_redirects` at the root,
  a sitemap per language whose addresses start with `DOCS_PUBLIC_URL`, an `hreflang` pair (absolute, same page) on every
  content page, the version badge and `docs-version` meta, the `public: false` page left out of the pages, the sitemap
  and the search index, the `app:` link turned into text.
- `tools/check_public.py` catches a loopback address, an unresolved `app:` link, a link into the dashboard, an internal
  host pattern, the offline zip, an outside link that is not allowed, a `public: false` page that is built, a sitemap
  address on another host, a missing `robots.txt`, a missing `hreflang`, a version that is not the release, a page
  verified against a newer version and a missing `doc-verified` line.
- The build stops when `DOCS_PUBLIC_URL` is missing or the release tag does not name the CHANGELOG's version.
- The CI file: the upload job exists on a release tag only, fails (does not skip) without its token, and no value of a
  credential is written anywhere in the repository.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

pytestmark = pytest.mark.docs_build

ROOT = Path(__file__).resolve().parent.parent
USERDOCS = ROOT / "userdocs"
TOOLS = USERDOCS / "tools"
LANGUAGES = ("en", "tr")
BASE = "https://docs.example.com/"
HAVE_DOCS_GROUP = all(__import__("importlib").util.find_spec(name) for name in ("mkdocs", "material", "pymdownx"))
NO_DOCS_GROUP = ("the poetry `docs` dependency group (mkdocs, mkdocs-material, pymdown-extensions) is not installed "
                 "here: `poetry install --with docs`; the site cannot be built")

sys.path.insert(0, str(TOOLS))
import check_public  # noqa: E402
import public_common  # noqa: E402

PROBE = {
    "en": ("---\ntitle: Probe\ntype: concept\naudience: [everyone]\nverified: 0.8.7\nupdated: 2026-10-10\nendpoints: []\n"
           "settings: []\nenabled_by:\n---\n\n# Probe\n\nRead the [Import API](app:/help/api/v3) first.\n"),
    "tr": ("---\ntitle: Deneme\ntype: concept\naudience: [everyone]\nverified: 0.8.7\nupdated: 2026-10-10\nendpoints: []\n"
           "settings: []\nenabled_by:\n---\n\n# Deneme {#probe}\n\nÖnce [Import API](app:/help/api/v3) sayfasını okuyun.\n"),
}
SECRET = {
    "en": ("---\ntitle: Internal\ntype: concept\naudience: [admin]\nverified: 0.8.7\nupdated: 2026-10-10\nendpoints: []\n"
           "settings: []\nenabled_by:\npublic: false\n---\n\n# Internal\n\nOnly in the dashboard.\n"),
    "tr": ("---\ntitle: İç\ntype: concept\naudience: [admin]\nverified: 0.8.7\nupdated: 2026-10-10\nendpoints: []\n"
           "settings: []\nenabled_by:\npublic: false\n---\n\n# İç {#internal}\n\nYalnız panelde.\n"),
}
VERIFIED_LINE = '<p class="doc-verified">Verified against {version} · updated 2026-10-10</p>'


def run_build(tree, *args, env=None):
    environment = {k: v for k, v in os.environ.items() if k not in ("MKDOCS_PROFILE", "DOCS_PUBLIC_URL", "DOCS_VERSION")}
    environment["NO_MKDOCS_2_WARNING"] = "true"
    environment.update(env or {})
    return subprocess.run([sys.executable, str(tree / "userdocs" / "tools" / "build_public.py"), *args],
                          env=environment, capture_output=True, text=True, timeout=600)


def copy_repo(target):
    """The parts of the repository the public build reads: userdocs/, CHANGELOG.md, the product-name source and what
    DOCS-INFRA-05's `gen_reference.py` (run by the build) reads: What's new, the glossary and the Turkish catalogue."""
    shutil.copytree(USERDOCS, target / "userdocs", ignore=shutil.ignore_patterns("site", "site-public", "__pycache__"))
    shutil.copyfile(ROOT / "CHANGELOG.md", target / "CHANGELOG.md")
    (target / "services").mkdir()
    for name in ("branding_service.py", "whats_new.py"):
        shutil.copyfile(ROOT / "services" / name, target / "services" / name)
    (target / "docs").mkdir()
    shutil.copyfile(ROOT / "docs" / "i18n-glossary.md", target / "docs" / "i18n-glossary.md")
    catalogue = target / "translations" / "tr" / "LC_MESSAGES"
    catalogue.mkdir(parents=True)
    shutil.copyfile(ROOT / "translations" / "tr" / "LC_MESSAGES" / "messages.po", catalogue / "messages.po")
    return target


def add_fixture_pages(tree):
    for lang in LANGUAGES:
        content = tree / "userdocs" / "content" / lang
        (content / "start").mkdir(exist_ok=True)
        (content / "internal").mkdir(exist_ok=True)
        (content / "start" / "probe.md").write_text(PROBE[lang], encoding="utf-8")
        (content / "internal" / "secret.md").write_text(SECRET[lang], encoding="utf-8")
        config = tree / "userdocs" / f"mkdocs.{lang}.yml"
        text = config.read_text(encoding="utf-8")
        marker = "  - Welcome: index.md\n" if lang == "en" else next(
            line for line in text.splitlines(True) if line.startswith("  - ") and "index.md" in line)
        text = text.replace(marker, marker + "  - Probe: start/probe.md\n  - Internal: internal/secret.md\n", 1)
        config.write_text(text, encoding="utf-8")


def set_verified_line(site, version):
    """Replace the `doc-verified` paragraph of every content page (None removes it): DOCS-INFRA-05's hook prints it."""
    for html in site.rglob("*.html"):
        text = html.read_text(encoding="utf-8")
        if "<article" not in text:
            continue
        text = re.sub(r'<p class="doc-verified">.*?</p>', "", text, flags=re.S)
        if version:
            text = text.replace("</article>", VERIFIED_LINE.format(version=version) + "</article>", 1)
        html.write_text(text, encoding="utf-8")


def append_to_article(html, snippet):
    text = html.read_text(encoding="utf-8")
    html.write_text(text.replace("</article>", snippet + "</article>", 1), encoding="utf-8")


@unittest.skipUnless(HAVE_DOCS_GROUP, NO_DOCS_GROUP)
class PublicSiteTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="userdocs-public-"))
        cls.tree = copy_repo(cls.tmp / "tree")
        add_fixture_pages(cls.tree)
        cls.version = public_common.running_version(ROOT / "CHANGELOG.md")
        cls.build = run_build(cls.tree, "--verified-line", "if-present", env={"DOCS_PUBLIC_URL": BASE})
        cls.site = cls.tree / "userdocs" / "site-public"
        cls.content = cls.tree / "userdocs" / "content"
        cls.changelog = cls.tree / "CHANGELOG.md"

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def copy_site(self):
        target = Path(tempfile.mkdtemp(prefix="site-", dir=self.tmp)) / "site-public"
        shutil.copytree(self.site, target)
        return target

    def problems(self, site, verified_line="if-present", tag_version=None):
        return check_public.check(site, BASE, content=self.content, changelog=self.changelog,
                                  tag_version=tag_version, verified_line=verified_line)

    # --- the build ------------------------------------------------------------------------------------------------

    def test_build_and_checks_are_clean(self):
        self.assertEqual(self.build.returncode, 0, self.build.stdout + self.build.stderr)
        self.assertIn("check_public: 0 problem(s)", self.build.stderr)
        self.assertEqual(self.problems(self.site), [])

    def test_root_files(self):
        self.assertEqual(sorted(p.name for p in self.site.iterdir()),
                         ["404.html", "_headers", "_redirects", "en", "index.html", "llms.txt", "robots.txt", "tr"])
        chooser = (self.site / "index.html").read_text(encoding="utf-8")
        self.assertIn('href="en/"', chooser)
        self.assertIn('href="tr/"', chooser)
        self.assertIn('<link rel="alternate" hreflang="x-default" href="https://docs.example.com/">', chooser)
        self.assertNotIn("<script", chooser)
        self.assertNotIn("@DOCS_", chooser)
        robots = (self.site / "robots.txt").read_text(encoding="utf-8").splitlines()
        self.assertIn("User-agent: *", robots)
        self.assertIn("Allow: /", robots)
        self.assertIn("Sitemap: https://docs.example.com/en/sitemap.xml", robots)
        self.assertIn("Sitemap: https://docs.example.com/tr/sitemap.xml", robots)
        headers = (self.site / "_headers").read_text(encoding="utf-8")
        self.assertIn("X-Content-Type-Options: nosniff", headers)
        self.assertIn("Referrer-Policy: strict-origin-when-cross-origin", headers)
        self.assertIn("Permissions-Policy:", headers)
        policy = re.search(r"(?m)^\s*Content-Security-Policy: (.*)$", headers).group(1)
        self.assertTrue(policy.startswith("default-src 'self'"))
        self.assertNotIn("unsafe-eval", policy)
        self.assertIn("/docs/* /:splat 301", (self.site / "_redirects").read_text(encoding="utf-8"))
        # A project without a top-level 404.html is treated as a single-page app: every unknown address would answer 200.
        self.assertIn("noindex", (self.site / "404.html").read_text(encoding="utf-8"))

    def test_sitemaps_start_with_the_public_address(self):
        for lang in LANGUAGES:
            with self.subTest(lang=lang):
                locations = re.findall(r"<loc>([^<]+)</loc>", (self.site / lang / "sitemap.xml").read_text(encoding="utf-8"))
                self.assertIn(f"{BASE}{lang}/start/probe/", locations)
                self.assertTrue(all(loc.startswith(f"{BASE}{lang}/") for loc in locations), locations)

    def test_every_page_names_the_version_and_its_twin(self):
        for lang in LANGUAGES:
            html = (self.site / lang / "start" / "probe" / "index.html").read_text(encoding="utf-8")
            with self.subTest(lang=lang):
                self.assertIn(f'<meta name="docs-version" content="{self.version}">', html)
                self.assertRegex(html, rf'<span class="docs-version"[^>]*>v{re.escape(self.version)}</span>')
                for code, expected in (("en", f"{BASE}en/start/probe/"), ("tr", f"{BASE}tr/start/probe/"),
                                       ("x-default", BASE)):
                    self.assertIn(f'<link rel="alternate" hreflang="{code}" href="{expected}">', html)
                self.assertEqual(html.count('rel="alternate"'), 3)
                other = "tr" if lang == "en" else "en"
                self.assertRegex(html, rf'href="(?:\.\./)+{other}/start/probe/" hreflang="{other}"')   # the language menu
                self.assertRegex(html, r"<title>[^<]*Sabotix</title>")

    def test_app_links_become_text_and_left_out_pages_stay_out(self):
        en = (self.site / "en" / "start" / "probe" / "index.html").read_text(encoding="utf-8")
        self.assertIn("Import API (in the dashboard)", en)
        self.assertNotIn("/help/api/v3", en)
        tr = (self.site / "tr" / "start" / "probe" / "index.html").read_text(encoding="utf-8")
        self.assertIn("Import API (panelde)", tr)
        for lang in LANGUAGES:
            with self.subTest(lang=lang):
                self.assertFalse((self.site / lang / "internal" / "secret").exists())
                self.assertNotIn("internal/secret", (self.site / lang / "sitemap.xml").read_text(encoding="utf-8"))
                self.assertNotIn("internal/secret", (self.site / lang / "search" / "search_index.json").read_text(encoding="utf-8"))

    def test_the_verified_line_is_required_on_demand(self):
        site = self.copy_site()
        set_verified_line(site, None)
        self.assertEqual(self.problems(site, "if-present"), [])
        self.assertTrue(any('no "doc-verified" line' in p for p in self.problems(site, "require")))
        set_verified_line(site, self.version)
        self.assertEqual(self.problems(site, "require"), [])
        set_verified_line(site, "9.9.9")
        self.assertTrue(any("newer than the release" in p for p in self.problems(site, "if-present")))

    # --- what the checks catch ------------------------------------------------------------------------------------

    def test_a_planted_string_is_caught(self):
        page = Path("en") / "start" / "probe" / "index.html"
        cases = {
            "loopback address": ('<p>http://127.0.0.1:5000/x</p>', "127.0.0.1"),
            "unresolved app: link": ("<p>app:/help/api/v3</p>", "app:"),
            "link into the dashboard": ('<a href="/help/api/v3">x</a>', 'href="/help/'),
            "internal host pattern": ("<p>192.168.10.5</p>", "192.168.10.5"),
            "container command": ("<p>docker run image</p>", "docker"),
            "offline zip": ("<p>offline.zip</p>", "offline.zip"),
            "outside link": ('<a href="https://evil.example.org/">x</a>', "evil.example.org"),
            "mail link": ('<a href="mailto:someone@example.com">x</a>', "mailto"),
        }
        for name, (snippet, expected) in cases.items():
            with self.subTest(case=name):
                site = self.copy_site()
                append_to_article(site / page, snippet)
                found = self.problems(site)
                self.assertTrue(any(expected in p for p in found), found)

    def test_an_allowed_outside_link_passes(self):
        site = self.copy_site()
        append_to_article(site / "en" / "start" / "probe" / "index.html",
                          '<a href="https://owasp.org/Top10/">a</a> <a href="https://docs.gitlab.com/x">b</a>')
        self.assertEqual(self.problems(site), [])

    def test_a_left_out_page_that_is_built_is_caught(self):
        site = self.copy_site()
        built = site / "en" / "internal" / "secret"
        built.mkdir(parents=True)
        shutil.copyfile(site / "en" / "start" / "probe" / "index.html", built / "index.html")
        self.assertTrue(any("public: false" in p for p in self.problems(site)))

    def test_discovery_files_are_checked(self):
        cases = {
            "sitemap on another host": (lambda s: (s / "en" / "sitemap.xml").write_text(
                (s / "en" / "sitemap.xml").read_text(encoding="utf-8").replace("docs.example.com", "other.example.net"),
                encoding="utf-8"), "does not start with"),
            "no robots.txt": (lambda s: (s / "robots.txt").unlink(), "robots.txt: is missing"),
            "robots.txt on another host": (lambda s: (s / "robots.txt").write_text(
                "User-agent: *\nAllow: /\nSitemap: https://other.example.net/en/sitemap.xml\n", encoding="utf-8"),
                "Sitemap"),
            "no hreflang": (lambda s: (s / "tr" / "start" / "probe" / "index.html").write_text(
                re.sub(r'<link rel="alternate"[^>]*>\n?', "", (s / "tr" / "start" / "probe" / "index.html").read_text(
                    encoding="utf-8")), encoding="utf-8"), "hreflang"),
            "stray top-level entry": (lambda s: (s / "site").mkdir(), "is not part of the public site"),
            "a zip": (lambda s: (s / "en" / "x.zip").write_bytes(b"PK"), "zip file must not ship"),
        }
        for name, (mutate, expected) in cases.items():
            with self.subTest(case=name):
                site = self.copy_site()
                mutate(site)
                found = self.problems(site)
                self.assertTrue(any(expected in p for p in found), found)
        site = self.copy_site()
        page = site / "en" / "index.html"
        page.write_text(page.read_text(encoding="utf-8").replace("<head>", '<head><meta name="robots" content="noindex">', 1),
                        encoding="utf-8")
        self.assertTrue(any("noindex" in p for p in self.problems(site)))

    def test_versions_must_agree(self):
        site = self.copy_site()
        self.assertTrue(any("release tag" in p for p in self.problems(site, tag_version="0.0.1")))
        self.assertEqual(self.problems(site, tag_version=self.version), [])
        page = site / "en" / "index.html"
        page.write_text(page.read_text(encoding="utf-8").replace(
            f'name="docs-version" content="{self.version}"', 'name="docs-version" content="0.0.1"'), encoding="utf-8")
        self.assertTrue(any("docs-version" in p for p in self.problems(site)))
        # A page verified against a version newer than the release.
        source = self.content / "en" / "start" / "probe.md"
        original = source.read_text(encoding="utf-8")
        try:
            source.write_text(original.replace("verified: 0.8.7", "verified: 9.9.9"), encoding="utf-8")
            self.assertTrue(any("verified is 9.9.9" in p for p in self.problems(self.site)))
        finally:
            source.write_text(original, encoding="utf-8")

    def test_the_check_script_reports_through_its_exit_code(self):
        environment = {k: v for k, v in os.environ.items() if k not in ("DOCS_PUBLIC_URL", "DOCS_VERSION")}
        command = [sys.executable, str(self.tree / "userdocs" / "tools" / "check_public.py"), str(self.site),
                   "--url", BASE, "--verified-line", "if-present"]
        self.assertEqual(subprocess.run(command, env=environment, capture_output=True, text=True).returncode, 0)
        broken = self.copy_site()
        (broken / "robots.txt").unlink()
        result = subprocess.run([*command[:2], str(broken), *command[3:]], env=environment, capture_output=True, text=True)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        missing = subprocess.run([*command[:2], str(self.tmp / "nowhere"), *command[3:]], env=environment,
                                 capture_output=True, text=True)
        self.assertEqual(missing.returncode, 2)

    # --- the build refuses ----------------------------------------------------------------------------------------

    def test_build_stops_without_an_address(self):
        result = run_build(self.tree)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("DOCS_PUBLIC_URL", result.stderr)
        for bad in ("http://docs.example.com", "https://docs.example.com/path", "docs.example.com"):
            with self.subTest(address=bad):
                self.assertEqual(run_build(self.tree, env={"DOCS_PUBLIC_URL": bad}).returncode, 2)

    def test_build_stops_when_the_tag_is_not_the_released_version(self):
        stale = run_build(self.tree, "--tag", "fortify-0.0.1", env={"DOCS_PUBLIC_URL": BASE})
        self.assertEqual(stale.returncode, 2, stale.stdout + stale.stderr)
        self.assertIn("first released heading of CHANGELOG.md", stale.stderr)
        stray = run_build(self.tree, "--tag", "v1.0", env={"DOCS_PUBLIC_URL": BASE})
        self.assertEqual(stray.returncode, 2)
        self.assertIn("not a release tag", stray.stderr)
        # The same guard inside MkDocs, for a build that does not go through the script.
        direct = subprocess.run(
            [sys.executable, "-m", "mkdocs", "build", "--strict", "-q", "-f", str(self.tree / "userdocs" / "mkdocs.public.en.yml"),
             "-d", str(self.tmp / "direct")],
            env={**os.environ, "MKDOCS_PROFILE": "public", "DOCS_PUBLIC_URL": BASE, "DOCS_VERSION": "0.0.1",
                 "NO_MKDOCS_2_WARNING": "true"}, capture_output=True, text=True)
        self.assertNotEqual(direct.returncode, 0)

    def test_a_release_build_for_the_current_tag_passes_the_version_guard(self):
        tree = copy_repo(self.tmp / "release")
        add_fixture_pages(tree)
        result = run_build(tree, "--tag", f"fortify-{self.version}", "--verified-line", "if-present", env={"DOCS_PUBLIC_URL": BASE})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class RepositoryFilesTestCase(unittest.TestCase):
    """Static checks: the lists, the ignore rule and the CI file. No build."""

    def test_the_pattern_lists_load(self):
        import docs_lint
        patterns = docs_lint.load_patterns(TOOLS / "forbidden-public.txt")
        reasons = " ".join(reason for _pattern, reason in patterns)
        for needle in ("loopback", "offline copy", "app: link", "development sign-in"):
            self.assertIn(needle, reasons)
        allowed = docs_lint.load_allow_list(TOOLS / "public-link-allow.txt")
        self.assertIn("docs.gitlab.com", allowed)
        self.assertTrue(all(not entry.startswith("http") for entry in allowed))

    def test_the_public_output_is_not_tracked(self):
        self.assertIn("userdocs/site-public/", (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines())


if __name__ == "__main__":
    unittest.main()
