"""DOCS-INFRA-02: the user guide's gate, as CI's `docs-check` job runs it (marker `docs_build`).

The lint with `--warnings-as-errors` exits 0 on the real tree; both languages build with `mkdocs build --strict`; and
userdocs/tools/check_site.py finds nothing in the built site: no load from another host, offline search present. The
checker is also shown to fail: a copy of the built site with a CDN script added, a routes.yml naming a page or an
anchor the site does not have, and (with `--require-verified-line`, which DOCS-INFRA-05 turns on) a page without the
"verified" line. Needs the poetry `docs` group, like tests/test_userdocs_build.py, and says so when it is missing.
"""
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import pytest

pytestmark = pytest.mark.docs_build

ROOT = Path(__file__).resolve().parent.parent
USERDOCS = ROOT / "userdocs"
TOOLS = USERDOCS / "tools"
LANGUAGES = ("en", "tr")
HAVE_DOCS_GROUP = all(importlib.util.find_spec(name) for name in ("mkdocs", "material", "pymdownx"))
NO_DOCS_GROUP = ("the poetry `docs` dependency group (mkdocs, mkdocs-material, pymdown-extensions) is not installed "
                 "here: `poetry install --with docs`; the site cannot be built")


def run(*command, **kwargs):
    environment = {k: v for k, v in os.environ.items() if k not in ("MKDOCS_PROFILE", "DOCS_PUBLIC_URL")}
    environment["NO_MKDOCS_2_WARNING"] = "true"
    return subprocess.run([sys.executable, *map(str, command)], env=environment, capture_output=True, text=True,
                          timeout=600, cwd=ROOT, **kwargs)


class LintGateTestCase(unittest.TestCase):

    def test_the_lint_passes_with_warnings_as_errors(self):
        result = run(TOOLS / "docs_lint.py", "--warnings-as-errors")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


@unittest.skipUnless(HAVE_DOCS_GROUP, NO_DOCS_GROUP)
class SiteGateTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        # The pages include generated parts; CI and the image write them before every build (gen_reference.py).
        generated = run(TOOLS / "gen_reference.py")
        assert generated.returncode == 0, generated.stdout + generated.stderr
        cls.tmp = Path(tempfile.mkdtemp(prefix="userdocs-gate-"))
        cls.site = cls.tmp / "site"
        cls.builds = {lang: run("-m", "mkdocs", "build", "--strict", "-q", "-f", USERDOCS / f"mkdocs.{lang}.yml",
                                "-d", cls.site / lang) for lang in LANGUAGES}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def check(self, *args):
        return run(TOOLS / "check_site.py", *args)

    def test_both_languages_build_strict_and_the_site_is_clean(self):
        for lang, result in self.builds.items():
            with self.subTest(lang=lang):
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        result = self.check(self.site)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("0 problem(s) in 2 site(s)", result.stderr)

    def test_a_cdn_script_fails_the_check(self):
        copy = self.tmp / "cdn"
        shutil.copytree(self.site, copy)
        page = copy / "en" / "index.html"
        html = page.read_text(encoding="utf-8")
        page.write_text(html.replace("</head>", '<script src="https://cdn.jsdelivr.net/npm/x@1/x.js"></script></head>',
                                     1), encoding="utf-8")
        result = self.check(copy)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("index.html: script https://cdn.jsdelivr.net/npm/x@1/x.js", result.stdout)
        self.assertNotIn("/tr/", result.stdout)

    def test_missing_offline_search_fails_the_check(self):
        copy = self.tmp / "nosearch"
        shutil.copytree(self.site / "tr", copy / "tr")
        (copy / "tr" / "search" / "search_index.js").unlink()
        result = self.check(copy)
        self.assertEqual(result.returncode, 1)
        self.assertIn("search/search_index.js is missing", result.stdout)

    def test_routes_yml_targets_must_exist(self):
        good = self.tmp / "routes-good.yml"
        good.write_text("dashboard.index: index#finding-your-way\n"
                        "config.settings: {path: index, by_arg: {category: {mail: index}}}\n", encoding="utf-8")
        self.assertEqual(self.check(self.site, "--routes", good).returncode, 0)
        bad = self.tmp / "routes-bad.yml"
        bad.write_text("dashboard.all_findings: findings/no-such-page\ndashboard.index: index#no-such-anchor\n",
                       encoding="utf-8")
        result = self.check(self.site, "--routes", bad)
        self.assertEqual(result.returncode, 1)
        self.assertIn("routes.yml names findings/no-such-page, which is not a page of the site", result.stdout)
        self.assertIn("routes.yml names #no-such-anchor", result.stdout)

    def test_the_verified_line_is_required_when_asked(self):
        copy = self.tmp / "unverified"
        shutil.copytree(self.site, copy)
        page = copy / "en" / "index.html"
        page.write_text(page.read_text(encoding="utf-8").replace("doc-verified", "doc-other"), encoding="utf-8")
        result = self.check(copy, "--require-verified-line")
        self.assertEqual(result.returncode, 1)
        self.assertIn('en/index.html: no "doc-verified" line', result.stdout)


if __name__ == "__main__":
    unittest.main()
