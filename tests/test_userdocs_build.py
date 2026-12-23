"""DOCS-INFRA-01: the user guide builds, in both languages and both profiles, and loads nothing from another host.

Builds (marker `docs_build`; they need the poetry `docs` group, and say so when it is missing): `mkdocs build --strict`
for in-app EN/TR and public EN/TR, and the offline zip. The built HTML is scanned for any asset (script, stylesheet,
image, frame, font, CSS `url()`) from another host, with an empty exception list (the scan is
`remote_assets()` of userdocs/tools/check_site.py, DOCS-INFRA-02). A copy of the tree with a few
fixture pages pins the profile rules of userdocs/tools/hooks.py: `app:` links become dashboard paths in-app and plain
text plus "(in the dashboard)" on the public site; `<!-- in-app-only -->` blocks and `public: false` pages stay
in-app; a bad `app:` target, a profile mismatch and a public build without `DOCS_PUBLIC_URL` stop the build; a
Mermaid block is drawn by the local copy, never by Material's CDN loader.

Source checks (no build): vendored files match their checksums, the page templates carry the style guide's front
matter and one heading tree in both languages, every content page has its twin, `nav` names the same paths in both
languages, and the image builds the guide in its own stage.
"""
import hashlib
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

pytestmark = pytest.mark.docs_build

ROOT = Path(__file__).resolve().parent.parent
USERDOCS = ROOT / "userdocs"
LANGUAGES = ("en", "tr")
PUBLIC_URL = "https://docs.example.com"
HAVE_DOCS_GROUP = all(importlib.util.find_spec(name) for name in ("mkdocs", "material", "pymdownx"))
NO_DOCS_GROUP = ("the poetry `docs` dependency group (mkdocs, mkdocs-material, pymdown-extensions) is not installed "
                 "here: `poetry install --with docs`; the site cannot be built")
REQUIRED_FRONT_MATTER = ("title", "type", "audience", "verified", "updated", "endpoints", "settings", "enabled_by")
PAGE_TYPES = ("tutorial", "how-to", "reference", "concept")

# The scan for loads from another host is userdocs/tools/check_site.py's (DOCS-INFRA-02), shared with CI.
sys.path.insert(0, str(USERDOCS / "tools"))
from check_site import REMOTE, remote_assets  # noqa: E402

FRONT_MATTER = re.compile(r"\A---\s*\n(.*?\n)---\s*\n", re.S)
HEADING = re.compile(r"^(#{1,6}) (.*?)(?:\s*\{#([^}\s]+)\})?\s*$")


def front_matter(path):
    match = FRONT_MATTER.match(path.read_text(encoding="utf-8"))
    return yaml.safe_load(match.group(1)) if match else None


def headings(path):
    text = FRONT_MATTER.sub("", path.read_text(encoding="utf-8"), count=1)
    found, fenced = [], False
    for line in text.split("\n"):
        if line.lstrip().startswith("```"):
            fenced = not fenced
            continue
        match = None if fenced else HEADING.match(line)
        if match:
            found.append((len(match.group(1)), match.group(2).strip(), match.group(3)))
    return found


def slug(text):
    from markdown.extensions.toc import slugify
    return slugify(text, "-")


def nav_paths(items):
    paths = []
    for item in items or []:
        if isinstance(item, str):
            paths.append(item)
        elif isinstance(item, dict):
            for value in item.values():
                paths.extend(nav_paths(value) if isinstance(value, list) else [value])
    return paths


def generate_reference():
    """The generated reference parts the pages include (`content/<lang>/_generated/`, ignored by git). CI and the image
    run gen_reference.py before every build, so a test that builds does too (DOCS-02 is the first page to include one)."""
    result = subprocess.run([sys.executable, str(USERDOCS / "tools" / "gen_reference.py")], capture_output=True,
                            text=True, timeout=300)
    if result.returncode:
        raise RuntimeError(result.stdout + result.stderr)


def mkdocs_build(config, site_dir, env=None, source=USERDOCS):
    environment = {k: v for k, v in os.environ.items() if k not in ("MKDOCS_PROFILE", "DOCS_PUBLIC_URL")}
    environment["NO_MKDOCS_2_WARNING"] = "true"
    environment.update(env or {})
    return subprocess.run(
        [sys.executable, "-m", "mkdocs", "build", "--strict", "-q", "-f", str(source / config), "-d", str(site_dir)],
        env=environment, capture_output=True, text=True, timeout=600)


def copy_tree(target):
    shutil.copytree(USERDOCS, target, ignore=shutil.ignore_patterns("site", "site-public", "__pycache__"))
    # The public profile reads the release version and the product name from beside userdocs/ (tools/hooks_public.py).
    shutil.copyfile(ROOT / "CHANGELOG.md", target.parent / "CHANGELOG.md")
    (target.parent / "services").mkdir(exist_ok=True)
    shutil.copyfile(ROOT / "services" / "branding_service.py", target.parent / "services" / "branding_service.py")
    # The label hook reads the Turkish catalogue from <repository>/translations, as in the image (a page that names a
    # dashboard label fails the Turkish build without it).
    catalogue = target.parent / "translations" / "tr" / "LC_MESSAGES"
    catalogue.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT / "translations" / "tr" / "LC_MESSAGES" / "messages.po", catalogue / "messages.po")
    return target


@unittest.skipUnless(HAVE_DOCS_GROUP, NO_DOCS_GROUP)
class SiteBuildTestCase(unittest.TestCase):
    """The real tree, the four builds the image and DOCS-INFRA-07 run, and the zip."""

    @classmethod
    def setUpClass(cls):
        generate_reference()
        cls.tmp = Path(tempfile.mkdtemp(prefix="userdocs-build-"))
        cls.results = {}
        for lang in LANGUAGES:
            cls.results[("in-app", lang)] = mkdocs_build(f"mkdocs.{lang}.yml", cls.tmp / "site" / lang)
            cls.results[("public", lang)] = mkdocs_build(f"mkdocs.public.{lang}.yml", cls.tmp / "public" / lang,
                                                         env={"MKDOCS_PROFILE": "public", "DOCS_PUBLIC_URL": PUBLIC_URL})
        cls.pack = subprocess.run([sys.executable, str(USERDOCS / "tools" / "pack_offline.py"), "--site",
                                   str(cls.tmp / "site")], capture_output=True, text=True, timeout=300)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_every_build_is_strict_clean(self):
        for key, result in self.results.items():
            with self.subTest(build=key):
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.pack.returncode, 0, self.pack.stdout + self.pack.stderr)

    def test_nothing_loads_from_another_host(self):
        for site in [self.tmp / "site" / lang for lang in LANGUAGES] + [self.tmp / "public" / lang for lang in LANGUAGES]:
            with self.subTest(site=site.relative_to(self.tmp).as_posix()):
                self.assertTrue((site / "index.html").is_file())
                self.assertEqual(remote_assets(site), [])

    def test_the_scan_finds_a_remote_asset(self):
        page = self.tmp / "probe" / "index.html"
        page.parent.mkdir(exist_ok=True)
        page.write_text('<html><head><script src="https://cdn.example.org/x.js"></script>'
                        '<link rel="stylesheet" href="//fonts.example.org/f.css"></head>'
                        '<body><div style="background:url(https://x.example.org/i.png)"></div></body></html>')
        self.assertEqual(len(remote_assets(page.parent)), 3)

    def test_in_app_site_works_offline_with_both_languages(self):
        for lang in LANGUAGES:
            with self.subTest(lang=lang):
                site = self.tmp / "site" / lang
                self.assertTrue((site / "search" / "search_index.js").is_file())   # offline search
                html = (site / "index.html").read_text(encoding="utf-8")
                self.assertIn(f'<html lang="{lang}"', html)
                self.assertIn('<link rel="alternate" href="../en/index.html" hreflang="en">', html)
                self.assertIn('<link rel="alternate" href="../tr/index.html" hreflang="tr">', html)
                self.assertIn('href="/docs/offline.zip"', html)        # app:/docs/offline.zip, in-app
                self.assertIn('src="assets/vendor/iframe-worker-1.0.4/shim.js"', html)
                self.assertIn('src="assets/vendor/mermaid-11.17.2/mermaid.min.js"', html)
                self.assertIn('href="assets/extra.css"', html)
                self.assertFalse((site / "_snippets").exists())
                self.assertNotIn("app:", html)

    def test_the_offline_zip_holds_both_languages_and_a_chooser(self):
        with zipfile.ZipFile(self.tmp / "site" / "offline.zip") as archive:
            names = archive.namelist()
            chooser = archive.read("user-guide/index.html").decode()
        self.assertIn("user-guide/en/index.html", names)
        self.assertIn("user-guide/tr/index.html", names)
        self.assertIn("user-guide/en/search/search_index.js", names)
        self.assertFalse([n for n in names if not n.startswith("user-guide/") or n.endswith(".map")])
        self.assertIn('href="en/index.html"', chooser)
        self.assertIn('href="tr/index.html"', chooser)
        self.assertNotIn("<script", chooser)
        self.assertFalse(REMOTE.search(chooser))

    def test_public_profile_has_no_in_app_material(self):
        for lang in LANGUAGES:
            site = self.tmp / "public" / lang
            for path in site.rglob("*.html"):
                html = path.read_text(encoding="utf-8")
                with self.subTest(page=path.relative_to(self.tmp).as_posix()):
                    self.assertNotIn("offline.zip", html)
                    self.assertNotIn("app:", html)
                    self.assertNotIn('href="/help/', html)
                    self.assertNotIn("iframe-worker", html)
            self.assertFalse((site / "search" / "search_index.js").exists())
            index = (site / "index.html").read_text(encoding="utf-8")
            self.assertIn(f'<link rel="canonical" href="{PUBLIC_URL}/{lang}/">', index)
            locations = re.findall(r"<loc>([^<]+)</loc>", (site / "sitemap.xml").read_text(encoding="utf-8"))
            self.assertTrue(locations)
            self.assertTrue(all(loc.startswith(f"{PUBLIC_URL}/{lang}/") for loc in locations), locations)


@unittest.skipUnless(HAVE_DOCS_GROUP, NO_DOCS_GROUP)
class ProfileRulesTestCase(unittest.TestCase):
    """A copy of the tree with fixture pages, for what the real pages do not exercise yet."""

    @classmethod
    def setUpClass(cls):
        generate_reference()
        cls.tmp = Path(tempfile.mkdtemp(prefix="userdocs-profile-"))
        cls.src = copy_tree(cls.tmp / "userdocs")
        pages = {
            "en": ("[Import API](app:/help/api/v3) and [scanners](app:/integration/scanners \"Scanners\").",
                   "Internal"),
            "tr": ("[Import API](app:/help/api/v3) ve [tarayıcılar](app:/integration/scanners).", "İç"),
        }
        for lang, (links, internal) in pages.items():
            content = cls.src / "content" / lang / "fixtures"
            content.mkdir()
            (content / "links.md").write_text(
                "---\ntitle: Links\n---\n\n# Links\n\n" + links + "\n\n<!-- in-app-only -->\nIN-APP-ONLY-TEXT\n"
                "<!-- /in-app-only -->\n\n```mermaid\ngraph LR\n  A --> B\n```\n", encoding="utf-8")
            (content / "internal.md").write_text(
                f"---\ntitle: {internal}\npublic: false\n---\n\n# {internal}\n\nINTERNAL-ONLY-TEXT\n", encoding="utf-8")
            config = cls.src / f"mkdocs.{lang}.yml"
            text = config.read_text(encoding="utf-8")
            config.write_text(text.replace("index.md\n", "index.md\n  - Fixtures:\n      - fixtures/links.md\n"
                                                         "      - fixtures/internal.md\n", 1), encoding="utf-8")
        public_env = {"DOCS_PUBLIC_URL": PUBLIC_URL}
        cls.in_app = mkdocs_build("mkdocs.en.yml", cls.tmp / "out" / "en", source=cls.src)
        cls.public = {lang: mkdocs_build(f"mkdocs.public.{lang}.yml", cls.tmp / "public" / lang, env=public_env,
                                         source=cls.src) for lang in LANGUAGES}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_in_app_keeps_everything_and_points_app_links_at_the_dashboard(self):
        self.assertEqual(self.in_app.returncode, 0, self.in_app.stdout + self.in_app.stderr)
        html = (self.tmp / "out" / "en" / "fixtures" / "links.html").read_text(encoding="utf-8")
        self.assertIn('<a href="/help/api/v3">Import API</a>', html)
        self.assertIn('<a href="/integration/scanners" title="Scanners">scanners</a>', html)
        self.assertNotIn("app:", html)
        self.assertIn("IN-APP-ONLY-TEXT", html)
        self.assertTrue((self.tmp / "out" / "en" / "fixtures" / "internal.html").is_file())

    def test_public_drops_app_links_in_app_blocks_and_private_pages(self):
        suffix = {"en": "(in the dashboard)", "tr": "(panelde)"}
        for lang, result in self.public.items():
            with self.subTest(lang=lang):
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                site = self.tmp / "public" / lang
                html = (site / "fixtures" / "links" / "index.html").read_text(encoding="utf-8")
                self.assertIn(f"Import API {suffix[lang]}", html)
                self.assertNotIn("app:", html)
                self.assertNotIn('href="/help/', html)
                self.assertNotIn('href="/integration/', html)
                self.assertNotIn("IN-APP-ONLY-TEXT", html)
                self.assertFalse((site / "fixtures" / "internal").exists())
                for path in site.rglob("*"):
                    if path.is_file() and path.suffix in (".html", ".json", ".xml"):
                        self.assertNotIn("INTERNAL-ONLY-TEXT", path.read_text(encoding="utf-8"), path)
                        self.assertNotIn("fixtures/internal", path.read_text(encoding="utf-8"), path)

    def test_a_mermaid_block_is_drawn_by_the_local_copy(self):
        html = (self.tmp / "out" / "en" / "fixtures" / "links.html").read_text(encoding="utf-8")
        self.assertIn('<pre class="diagram-source"><code>graph LR', html)
        # Material's own loader watches pre.mermaid and fetches Mermaid from a CDN when it is not loaded.
        self.assertNotIn('class="mermaid"', html)
        self.assertIn('src="../assets/vendor/mermaid-11.17.2/mermaid.min.js"', html)
        self.assertIn('src="../assets/mermaid-init.js"', html)

    def test_the_build_stops_on_a_bad_app_target(self):
        source = copy_tree(self.tmp / "bad-target")
        page = source / "content" / "en" / "index.md"
        page.write_text(page.read_text(encoding="utf-8") + "\n[out](app://evil.example.org/x)\n", encoding="utf-8")
        result = mkdocs_build("mkdocs.en.yml", self.tmp / "bad-target-out", source=source)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("must be an absolute dashboard path", result.stdout + result.stderr)

    def test_the_build_stops_when_the_profile_is_wrong_or_the_public_address_missing(self):
        cases = (
            ("mkdocs.en.yml", {"MKDOCS_PROFILE": "public"}, "MKDOCS_PROFILE"),
            ("mkdocs.public.en.yml", {"MKDOCS_PROFILE": "in-app", "DOCS_PUBLIC_URL": PUBLIC_URL}, "MKDOCS_PROFILE"),
            ("mkdocs.public.en.yml", {}, "DOCS_PUBLIC_URL"),
            ("mkdocs.public.en.yml", {"DOCS_PUBLIC_URL": "http://docs.example.com"}, "DOCS_PUBLIC_URL"),
            ("mkdocs.public.en.yml", {"DOCS_PUBLIC_URL": "https://docs.example.com/x?y=1"}, "DOCS_PUBLIC_URL"),
        )
        for n, (config, env, needle) in enumerate(cases):
            with self.subTest(config=config, env=env):
                result = mkdocs_build(config, self.tmp / f"refused-{n}", env=env, source=self.src)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(needle, result.stdout + result.stderr)


class SourceTestCase(unittest.TestCase):
    """What the tree must hold, without building it."""

    def test_vendored_files_match_their_checksums(self):
        vendor = USERDOCS / "assets" / "vendor"
        recorded = {}
        for line in (vendor / "checksums.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            recorded[name.strip()] = digest
        present = {p.relative_to(vendor).as_posix() for p in vendor.rglob("*")
                   if p.is_file() and p.name not in ("checksums.sha256", "README.md")}
        self.assertEqual(set(recorded), present)
        for name, digest in recorded.items():
            with self.subTest(file=name):
                self.assertEqual(hashlib.sha256((vendor / name).read_bytes()).hexdigest(), digest)

    def test_page_templates_follow_the_style_guide_in_both_languages(self):
        for kind in PAGE_TYPES:
            en, tr = USERDOCS / "templates" / f"{kind}.en.md", USERDOCS / "templates" / f"{kind}.tr.md"
            with self.subTest(template=kind):
                for path in (en, tr):
                    meta = front_matter(path)
                    self.assertIsNotNone(meta, path)
                    self.assertEqual([k for k in REQUIRED_FRONT_MATTER if k not in meta], [], path)
                    self.assertEqual(meta["type"], kind)
                en_heads, tr_heads = headings(en), headings(tr)
                self.assertEqual([h[0] for h in en_heads], [h[0] for h in tr_heads])
                self.assertEqual([1], [h[0] for h in en_heads if h[0] == 1])
                self.assertEqual([h[2] or slug(h[1]) for h in en_heads], [h[2] for h in tr_heads])
                self.assertEqual(en_heads[-1][1], "See also")

    def test_every_content_page_has_its_twin_and_full_front_matter(self):
        # `_snippets/` and the generated `_generated/` (DOCS-INFRA-05, not committed) hold no pages
        pages = {lang: {p.relative_to(USERDOCS / "content" / lang).as_posix()
                        for p in (USERDOCS / "content" / lang).rglob("*.md")
                        if not {"_snippets", "_generated"} & set(p.parts)}
                 for lang in LANGUAGES}
        self.assertEqual(pages["en"], pages["tr"])
        self.assertIn("index.md", pages["en"])
        for lang in LANGUAGES:
            for rel in sorted(pages[lang]):
                with self.subTest(page=f"{lang}/{rel}"):
                    meta = front_matter(USERDOCS / "content" / lang / rel)
                    self.assertIsNotNone(meta)
                    self.assertEqual([k for k in REQUIRED_FRONT_MATTER if k not in meta], [])
                    self.assertIn(meta["type"], PAGE_TYPES)
        for name in ("enabled-by.md", "verified.md"):
            for lang in LANGUAGES:
                self.assertTrue((USERDOCS / "content" / lang / "_snippets" / name).is_file())

    def test_nav_names_the_same_pages_in_both_languages(self):
        navs = {lang: nav_paths(yaml.safe_load((USERDOCS / f"mkdocs.{lang}.yml").read_text(encoding="utf-8"))["nav"])
                for lang in LANGUAGES}
        self.assertEqual(navs["en"], navs["tr"])
        for path in navs["en"]:
            for lang in LANGUAGES:
                self.assertTrue((USERDOCS / "content" / lang / path).is_file(), f"{lang}/{path}")

    def test_the_image_builds_the_guide_in_its_own_stage(self):
        dockerfile = (ROOT / ".docker" / "Dockerfile").read_text()
        stages = re.split(r"^FROM ", dockerfile, flags=re.M)[1:]
        docs_stage = next(s for s in stages if s.split("\n", 1)[0].rstrip().endswith(" as userdocs"))
        final = stages[-1]
        self.assertIn("poetry install --only docs", docs_stage)
        for lang in LANGUAGES:
            self.assertIn(f"mkdocs build --strict -f userdocs/mkdocs.{lang}.yml", docs_stage)
        self.assertIn("userdocs/tools/pack_offline.py", docs_stage)
        self.assertIn("COPY --from=userdocs /app/userdocs/site /app/userdocs/site", final)
        # The application's packages come from the builder, which installs the main group only.
        self.assertIn("poetry install --only main ", dockerfile)
        self.assertNotIn("docs", final.replace("userdocs", ""))

    def test_the_docs_group_is_pinned(self):
        import tomllib
        project = tomllib.loads((ROOT / "pyproject.toml").read_text())
        docs = project["dependency-groups"]["docs"]
        self.assertIn("mkdocs (==1.6.1)", docs)
        self.assertIn("mkdocs-material (==9.7.7)", docs)
        self.assertTrue(all("==" in requirement for requirement in docs), docs)
        main = " ".join(project["project"]["dependencies"])
        self.assertNotIn("mkdocs", main)


if __name__ == "__main__":
    unittest.main()
