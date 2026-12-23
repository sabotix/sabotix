"""Review of the user guide infrastructure (review/userdocs, head 904ec46): holes in the gates that keep internal
material out of the PUBLIC guide, and one slow path of the lint. Each test fails on that head and passes once the
finding in cloud/review-userdocs/REPORT.md is fixed. No app, no database, no MkDocs build.

- F1: `public: "false"` (a string, or any value that is not the boolean false) is not an error of the lint, so the page
  is built into the public site (tools/hooks.py and tools/check_public.py only look for `is False`).
- F2: `check_public.scan_text_files` reads .html .json .xml .txt only; a .svg, .js, .css, .csv, .md, .yml or .map in the
  public site is never searched for the forbidden patterns.
- F3: an `in-app-only` marker that is left in a built page (a block the hook could not remove, for example one inside a
  blockquote) is not a forbidden string, so the page ships with the internal text and the marker.
- F4: the upload job depends on the CI/CD settings (a protected variable, protected tags) for its guard; the file itself
  never checks that the ref is protected.
- F9: `check_public.check_language` reads the host of an `<a href>` with `urlsplit`; `/\\evil.example` has no scheme and
  does not start with `//`, but a browser reads the backslash as a slash and goes to evil.example, so a link that is not
  on public-link-allow.txt gets through.
- F5: a hostile line (600 backticks) makes docs_lint.INLINE_CODE take seconds; the cost grows faster than the length.
"""
import re
import shutil
import sys
import tempfile
import time
import unittest
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / "userdocs" / "tools"
FIXTURES = ROOT / "tests" / "userdocs" / "fixtures" / "lint"
TODAY = date(2026, 10, 10)
sys.path.insert(0, str(TOOLS))
import check_public  # noqa: E402
import docs_lint  # noqa: E402


def make_tree(target):
    root = target / "userdocs"
    shutil.copytree(FIXTURES / "_base", root)
    shutil.copy(TOOLS / "forbidden.txt", root / "tools" / "forbidden.txt")
    return root


def lint(root):
    return docs_lint.Lint(root, catalogue=root / "messages.po", glossary=root / "glossary.md",
                          changelog=root / "CHANGELOG.md", today=TODAY).run()


def set_front_matter_line(root, line):
    for lang in ("en", "tr"):
        page = root / "content" / lang / "guide" / "page.md"
        text = page.read_text(encoding="utf-8")
        page.write_text(text.replace("\n---\n\n#", f"\n{line}\n---\n\n#", 1), encoding="utf-8")


class PublicGateTestCase(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="review-userdocs-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def patterns(self):
        found = []
        for name in ("forbidden.txt", "forbidden-public.txt"):
            found += docs_lint.load_patterns(TOOLS / name)
        return found

    # -- F1 -------------------------------------------------------------------------------------------------

    def test_f1_public_must_be_a_boolean(self):
        root = make_tree(self.tmp)
        self.assertEqual([f.render() for f in lint(root)], [], "the base tree must be clean first")
        # both languages, so the parity rule (PAR-04) cannot be what reports it
        set_front_matter_line(root, 'public: "false"')
        errors = [f for f in lint(root) if f.severity == docs_lint.ERROR]
        self.assertTrue(any("public" in f.message.lower() for f in errors),
                        'public: "false" is a string: the page is published, and the lint says nothing. '
                        f"findings: {[f.render() for f in lint(root)]}")

    # -- F2 -------------------------------------------------------------------------------------------------

    def test_f2_every_text_file_of_the_public_site_is_searched(self):
        leaks = {"x.svg": '<svg xmlns="http://www.w3.org/2000/svg"><text>192.168.10.5</text></svg>',
                 "x.js": 'var h = "192.168.10.5";',
                 "x.css": '/* 192.168.10.5 */',
                 "x.csv": 'host\n192.168.10.5\n',
                 "x.md": '192.168.10.5',
                 "x.yml": 'host: 192.168.10.5',
                 "x.js.map": '{"sources": ["192.168.10.5"]}'}
        patterns = self.patterns()
        missed = []
        for name, content in leaks.items():
            site = self.tmp / name.replace(".", "_")
            (site / "en" / "img").mkdir(parents=True)
            (site / "en" / "img" / name).write_text(content, encoding="utf-8")
            problems = []
            check_public.scan_text_files(site, patterns, problems)
            if not problems:
                missed.append(name)
        self.assertEqual(missed, [], "files of these types hold an internal host name and check_public reports nothing")

    # -- F3 -------------------------------------------------------------------------------------------------

    def test_f3_a_left_over_in_app_only_marker_is_a_problem(self):
        site = self.tmp / "site"
        (site / "en" / "guide").mkdir(parents=True)
        (site / "en" / "guide" / "index.html").write_text(
            "<article><blockquote>\n<!-- in-app-only -->\n<p>Only for the dashboard.</p>\n"
            "<!-- /in-app-only -->\n</blockquote></article>\n", encoding="utf-8")
        problems = []
        check_public.scan_text_files(site, self.patterns(), problems)
        self.assertTrue(problems, "the hook leaves a block it cannot match (inside a blockquote) in the page, markers "
                                  "included, and check_public does not notice")

    # -- F4 -------------------------------------------------------------------------------------------------

    # -- F9 -------------------------------------------------------------------------------------------------

    def test_f9_a_backslash_link_is_not_a_way_round_the_link_allow_list(self):
        site = self.tmp / "site"
        (site / "en").mkdir(parents=True)
        for name, href in (("a", "/\\evil.example/x"), ("b", "\\\\evil.example/x")):
            (site / "en" / f"{name}.html").write_text(f'<html><body><article><a href="{href}">x</a></article></body></html>',
                                                      encoding="utf-8")
        ctx = {"base": "https://docs.example.com/", "version": "0.8.7", "content": self.tmp / "content",
               "verified_line": "if-present", "allowed_hosts": check_public.read_allowed_hosts(TOOLS / "public-link-allow.txt")}
        problems = []
        check_public.check_language(site, "en", ctx, problems)
        reported = sorted({p.split(":")[0] for p in problems if "public-link-allow" in p or "is not allowed" in p})
        self.assertEqual(reported, ["en/a.html", "en/b.html"], f"both links leave the site; problems: {problems}")

    # -- F5 -------------------------------------------------------------------------------------------------

    def test_f5_a_long_line_of_backticks_does_not_stall_the_lint(self):
        root = make_tree(self.tmp)
        page = root / "content" / "en" / "guide" / "page.md"
        page.write_text(page.read_text(encoding="utf-8") + "\na " + "`" * 600 + "\n", encoding="utf-8")
        started = time.monotonic()
        lint(root)
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 1.0, f"600 backticks on one line took {elapsed:.1f} s (INLINE_CODE backtracks)")


if __name__ == "__main__":
    unittest.main()
