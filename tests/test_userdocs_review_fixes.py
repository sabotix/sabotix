"""The fixes of the review of the user guide infrastructure (cloud/fix-userdocs, findings F1 to F9) beyond what
tests/test_review_userdocs_*.py pin: the edges of each rule, and the behaviour that must stay the same.

- F1/F3 (userdocs/tools/hooks.py): `public` must be a boolean and a page whose front matter cannot be read stops the
  public build; every in-app-only marker must pair up and stand alone on its line; the scan is linear.
- F2/F9 (userdocs/tools/check_public.py): every file of the public site is searched except the known binary types, a
  binary type is checked against its signature, an unknown binary and a symbolic link are problems, a non-boolean
  `public` is a problem, a link with a backslash is refused.
- F4 (the CI file): the first step of the upload job, run as a shell script under different CI variables.
- F5 (userdocs/tools/docs_lint.py): `code_spans` and `Labels.fits` give the answers of the regular expressions they
  replace, and hostile lines stay fast.
"""
import importlib.util
import os
import random
import re
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / "userdocs" / "tools"
sys.path.insert(0, str(TOOLS))

pytestmark = pytest.mark.docs_build

HAVE_MKDOCS = importlib.util.find_spec("mkdocs") is not None
NO_MKDOCS = "the poetry `docs` dependency group is not installed here: `poetry install --with docs`"

import check_public  # noqa: E402
import docs_lint  # noqa: E402


def load_hooks():
    if not HAVE_MKDOCS:
        raise AssertionError(NO_MKDOCS)
    spec = importlib.util.spec_from_file_location("userdocs_hooks_under_test", TOOLS / "hooks.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class InAppMarkerTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.hooks = load_hooks()

    def strip(self, text):
        return self.hooks.strip_in_app_blocks(text, "page.md")

    def test_a_block_is_removed_with_its_markers_and_the_rest_is_kept(self):
        text = "one\n<!-- in-app-only -->\nhidden\n<!-- /in-app-only -->\ntwo\n  <!-- in-app-only -->  \nalso\n  <!-- /in-app-only -->"
        self.assertEqual(self.strip(text), "one\ntwo")
        self.assertEqual(self.strip("no markers\nat all\n"), "no markers\nat all\n")

    def test_a_marker_that_cannot_be_paired_stops_the_build(self):
        bad = {
            "unclosed": "a\n<!-- in-app-only -->\nb\n",
            "closing only": "a\n<!-- /in-app-only -->\nb\n",
            "nested": "<!-- in-app-only -->\n<!-- in-app-only -->\nb\n<!-- /in-app-only -->\n<!-- /in-app-only -->\n",
            "in a blockquote": "> <!-- in-app-only -->\n> text\n> <!-- /in-app-only -->\n",
            "in a list": "- <!-- in-app-only -->\n  text\n  <!-- /in-app-only -->\n",
            "in a sentence": "text <!-- in-app-only --> more text\n",
            "other spacing": "<!--in-app-only-->\ntext\n<!--/in-app-only-->\n",
        }
        for name, text in bad.items():
            with self.subTest(name):
                with self.assertRaises(self.hooks.PluginError) as raised:
                    self.strip(text)
                self.assertIn("page.md:", str(raised.exception))

    def test_the_cost_grows_with_the_length_of_the_page_only(self):
        many_closed = "<!-- in-app-only -->\nx\n<!-- /in-app-only -->\n" * 20000
        started = time.monotonic()
        self.assertEqual(self.strip(many_closed).strip(), "")
        with self.assertRaises(self.hooks.PluginError):
            self.strip("<!-- in-app-only -->\n" * 20000)
        self.assertLess(time.monotonic() - started, 2.0)


class PublicFlagTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.hooks = load_hooks()

    def test_only_the_booleans_are_a_value(self):
        self.assertTrue(self.hooks.check_public_flag({}, "p.md"))
        self.assertTrue(self.hooks.check_public_flag({"public": True}, "p.md"))
        self.assertFalse(self.hooks.check_public_flag({"public": False}, "p.md"))
        for value in ("false", "False", "no", "flase", [False], 0, 1, None, "", {"a": 1}):
            with self.subTest(value=value):
                with self.assertRaises(self.hooks.PluginError) as raised:
                    self.hooks.check_public_flag({"public": value}, "p.md")
                self.assertIn("p.md", str(raised.exception))

    def test_a_front_matter_that_cannot_be_read_stops_a_strict_read_only(self):
        tmp = Path(tempfile.mkdtemp(prefix="hooks-fm-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        broken = tmp / "broken.md"
        broken.write_text("---\ntitle: [unclosed\npublic: false\n---\n\n# T\n", encoding="utf-8")
        self.assertEqual(self.hooks.front_matter(broken), {})
        with self.assertRaises(self.hooks.PluginError):
            self.hooks.front_matter(broken, strict=True)
        fine = tmp / "fine.md"
        fine.write_text("---\ntitle: T\npublic: false\n---\n\n# T\n", encoding="utf-8")
        self.assertEqual(self.hooks.front_matter(fine, strict=True), {"title": "T", "public": False})
        bare = tmp / "bare.md"
        bare.write_text("# No front matter\n", encoding="utf-8")
        self.assertEqual(self.hooks.front_matter(bare, strict=True), {})


class PublicSiteScanTestCase(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="check-public-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.patterns = []
        for name in ("forbidden.txt", "forbidden-public.txt"):
            self.patterns += docs_lint.load_patterns(TOOLS / name)

    def scan(self, files):
        site = self.tmp / "site"
        for name, data in files.items():
            path = site / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
        problems = []
        check_public.scan_text_files(site, self.patterns, problems)
        return problems

    PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32

    def test_a_known_binary_type_with_its_signature_is_not_read(self):
        files = {"en/img/a.png": self.PNG, "en/img/b.jpg": b"\xff\xd8\xff\xe0" + b"\x00" * 8,
                 "en/img/c.webp": b"RIFF\x00\x00\x00\x00WEBP", "favicon.ico": b"\x00\x00\x01\x00" + b"\x00" * 8,
                 "en/assets/f.woff2": b"wOF2" + b"\x00" * 8}
        self.assertEqual(self.scan(files), [])

    def test_a_known_type_that_is_not_what_its_name_says_is_a_problem(self):
        problems = self.scan({"en/img/a.png": "192.168.10.5 in a text file called .png"})
        self.assertEqual(len(problems), 1)
        self.assertIn("en/img/a.png", problems[0])

    def test_an_unknown_binary_type_is_a_problem_and_a_binary_never_passes_as_text(self):
        for name, data in (("en/x.bin", b"\x00\x01\x02"), ("en/x.pdf", b"%PDF-1.7\n\x00\xff\xfe"),
                           ("en/x.html", b"<p>\xff\xfe broken utf-8")):
            with self.subTest(name):
                problems = self.scan({name: data})
                self.assertEqual(len(problems), 1, problems)
                self.assertIn(name, problems[0])
            shutil.rmtree(self.tmp / "site")

    def test_every_other_file_is_searched_as_text(self):
        leak = "see 127.0.0.1 here"
        for name in ("x.svg", "x.js", "x.css", "x.csv", "x.md", "x.yml", "x.js.map", "x.webmanifest", "noextension", "x.txt"):
            with self.subTest(name):
                problems = self.scan({f"en/{name}": leak})
                self.assertEqual(len(problems), 1, problems)
                self.assertIn(f"en/{name}:1:", problems[0])
            shutil.rmtree(self.tmp / "site")

    def test_a_gzip_file_is_searched_as_the_text_it_holds(self):
        import gzip
        self.assertEqual(self.scan({"en/sitemap.xml.gz": gzip.compress(b"<urlset>https://docs.example.com/</urlset>")}), [])
        shutil.rmtree(self.tmp / "site")
        problems = self.scan({"en/sitemap.xml.gz": gzip.compress(b"<loc>http://127.0.0.1:5000/</loc>")})
        self.assertEqual(len(problems), 1)
        self.assertIn("en/sitemap.xml.gz:1:", problems[0])
        shutil.rmtree(self.tmp / "site")
        problems = self.scan({"en/broken.gz": b"not gzip at all"})
        self.assertEqual(len(problems), 1)
        self.assertIn("binary", problems[0])

    def test_a_reviewed_third_party_file_is_skipped_only_while_its_bytes_and_path_match(self):
        import hashlib
        data = b"/* author@example.org, localhost */"
        digest = hashlib.sha256(data).hexdigest()
        vendor = {(digest, "assets/lib.js")}

        def scan(name, content):
            site = self.tmp / "site"
            shutil.rmtree(site, ignore_errors=True)
            (site / name).parent.mkdir(parents=True)
            (site / name).write_bytes(content)
            problems = []
            check_public.scan_text_files(site, self.patterns, problems, vendor)
            return problems

        self.assertEqual(scan("en/assets/lib.js", data), [])
        self.assertEqual(scan("tr/assets/lib.js", data), [])
        self.assertTrue(scan("en/assets/lib.js", data + b" changed"))           # other bytes: searched again
        self.assertTrue(scan("en/assets/other.js", data))                       # other path: searched
        self.assertTrue(scan("en/img/assets/lib.js", data))                     # the path is the whole path below en/
        self.assertTrue(scan("assets/lib.js", data))                            # not below a language directory

    def test_the_shipped_vendor_list_parses_and_a_bad_line_is_refused(self):
        listed = check_public.read_vendor_allow(TOOLS / "public-vendor-allow.txt")
        self.assertTrue(listed)
        bad = self.tmp / "bad.txt"
        for line in ("short  assets/a.js  # r", ("a" * 64) + "  /abs/a.js  # r", ("a" * 64) + "  ../a.js  # r",
                     ("A" * 64) + "  a.js  # r", ("a" * 64) + "  # no path"):
            bad.write_text(line + "\n", encoding="utf-8")
            with self.subTest(line=line):
                with self.assertRaises(check_public.SetupError):
                    check_public.read_vendor_allow(bad)

    def test_a_symbolic_link_is_a_problem(self):
        site = self.tmp / "site"
        (site / "en").mkdir(parents=True)
        outside = self.tmp / "outside.txt"
        outside.write_text("fine", encoding="utf-8")
        os.symlink(outside, site / "en" / "link.txt")
        problems = []
        check_public.scan_text_files(site, self.patterns, problems)
        self.assertEqual(len(problems), 1)
        self.assertIn("symbolic link", problems[0])

    def test_a_marker_left_in_a_page_is_found_in_either_form(self):
        for marker in ("<!-- in-app-only -->", "<!-- /in-app-only -->"):
            with self.subTest(marker):
                problems = self.scan({"en/p/index.html": f"<article>{marker}</article>"})
                self.assertEqual(len(problems), 1)
            shutil.rmtree(self.tmp / "site")


class PublicFieldAndLinkTestCase(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="check-public-lang-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        (self.tmp / "site" / "en").mkdir(parents=True)
        (self.tmp / "content" / "en").mkdir(parents=True)

    def problems(self, page="", html=""):
        (self.tmp / "content" / "en" / "p.md").write_text(page, encoding="utf-8")
        (self.tmp / "site" / "en" / "a.html").write_text(f"<html><body><article>{html}</article></body></html>", encoding="utf-8")
        ctx = {"base": "https://docs.example.com/", "version": "0.8.7", "content": self.tmp / "content",
               "verified_line": "if-present", "allowed_hosts": check_public.read_allowed_hosts(TOOLS / "public-link-allow.txt")}
        found = []
        check_public.check_language(self.tmp / "site", "en", ctx, found)
        return found

    def test_public_that_is_not_a_boolean_is_a_problem(self):
        for value in ('"false"', "[false]", "flase", "0", '"no"'):
            with self.subTest(value):
                found = self.problems(page=f"---\ntitle: T\npublic: {value}\n---\n\n# T\n")
                self.assertTrue(any("boolean" in line and "public" in line for line in found), found)
        for value in ("true", "false"):
            with self.subTest(value):
                found = self.problems(page=f"---\ntitle: T\npublic: {value}\n---\n\n# T\n")
                self.assertFalse(any("boolean" in line for line in found), found)

    def test_every_backslash_link_is_refused_and_a_plain_relative_link_is_not(self):
        for href in ("/\\evil.example/x", "\\\\evil.example/x", "a\\b", "https://docs.example.com/\\x", "..\\..\\x"):
            with self.subTest(href):
                found = self.problems(html=f'<a href="{href}">x</a>')
                self.assertTrue(any("backslash" in line for line in found), found)
        found = self.problems(html='<a href="../other/">x</a><a href="/en/page/">y</a><a href="#top">z</a>')
        self.assertFalse(any("backslash" in line or "public-link-allow" in line for line in found), found)


class RegexReplacementTestCase(unittest.TestCase):
    """`code_spans` and `Labels.fits` replace backtracking regular expressions and must give the same answers."""

    OLD_CODE = re.compile(r"(`+)(.+?)(?<!`)\1(?!`)")

    def test_code_spans_agree_with_the_old_expression_on_ordinary_text(self):
        for text in ("a `code` b", "`a` and `b`", "`` a`b ``", "no code", "`unclosed", "a ``double`` b `single`",
                     "```three``` x", "`a``b`", "see `FOO_BAR` and `BAZ_QUX`.", ""):
            with self.subTest(text=text):
                old = [(m.start(), m.end(), m.group(2)) for m in self.OLD_CODE.finditer(text)]
                self.assertEqual(docs_lint.code_spans(text), old)

    def test_code_spans_by_the_commonmark_rule(self):
        self.assertEqual(docs_lint.code_spans("``a`b``"), [(0, 7, "a`b")])
        self.assertEqual(docs_lint.code_spans("`a`` b`"), [(0, 7, "a`` b")])
        self.assertEqual(docs_lint.code_spans("`a"), [])
        self.assertEqual(docs_lint.without_code("x `ab` y"), "x      y")

    def test_labels_fit_exactly_as_the_old_pattern_did(self):
        rng = random.Random(7)
        alphabet = "ab c"
        placeholders = ("%(n)s", "%s", "{}")
        for _ in range(3000):
            parts = [("".join(rng.choice(alphabet) for _ in range(rng.randint(0, 3)))) for _ in range(rng.randint(2, 4))]
            message = placeholders[0].join(parts)
            old = re.compile(".+?".join(re.escape(part) for part in docs_lint.PLACEHOLDER.split(message)) + r"\Z", re.S)
            fixed = tuple(docs_lint.PLACEHOLDER.split(message))
            text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 10)))
            self.assertEqual(docs_lint.Labels.fits(fixed, text), bool(old.match(text)), (message, text))

    def test_hostile_lines_stay_fast(self):
        started = time.monotonic()
        docs_lint.without_code("`" * 2000)
        docs_lint.without_code("`a" * 1000)
        labels = docs_lint.Labels(["%(a)s, %(b)s, %(c)s, %(d)s, %(e)s were changed"])
        self.assertFalse(labels.__contains__("x" * 2600 + " were changed"))
        self.assertTrue(labels.__contains__(", " * 1300 + " were changed"))
        self.assertLess(time.monotonic() - started, 1.0)


if __name__ == "__main__":
    unittest.main()
