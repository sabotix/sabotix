"""DOCS-INFRA-02: every rule of the user guide's lint (userdocs/tools/docs_lint.py), on fixtures; no app, no database.

tests/userdocs/fixtures/lint/_base/ is a small clean tree (inventory, catalogue, glossary, CHANGELOG, nav, two page
pairs); each `<CODE>/` directory lays the files it changes over it and lists in `expected.txt` the codes the lint must
report, nothing more. The real `userdocs/tools/forbidden.txt` is used, so its patterns are tested too. Also pinned:
every code has a case; the command line prints `<file>:<line>: <CODE> ...`, exits 1 on an error, 0 on warnings unless
`--warnings-as-errors` (TR-01 stays advisory), 2 without an inventory; `--page` lints one page pair; the catalogue reader
skips fuzzy and obsolete entries and reads plurals, contexts and multi-line strings; the real guide is clean against
the committed inventory, and that inventory carries no secret value.
"""
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / "userdocs" / "tools"
FIXTURES = ROOT / "tests" / "userdocs" / "fixtures" / "lint"
TODAY = date(2026, 10, 10)
sys.path.insert(0, str(TOOLS))
import docs_lint  # noqa: E402

LINE = re.compile(r"^(?P<path>[^:\n]+):(?P<line>\d+): (?P<code>[A-Z]+-\d\d)(?: warning:)? .+ Fix: .+\.$")


def cases():
    return sorted(p for p in FIXTURES.iterdir() if p.is_dir() and not p.name.startswith("_"))


def make_tree(target, case=None):
    """The base fixture tree under `target`, with the real forbidden.txt and `case`'s files laid over it."""
    root = target / "userdocs"
    shutil.copytree(FIXTURES / "_base", root)
    shutil.copy(TOOLS / "forbidden.txt", root / "tools" / "forbidden.txt")
    if case is not None:
        for path in case.rglob("*"):
            if path.is_file() and path.name != "expected.txt":
                destination = root / path.relative_to(case)
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(path, destination)
    return root


def lint(root):
    return docs_lint.Lint(root, catalogue=root / "messages.po", glossary=root / "glossary.md",
                          changelog=root / "CHANGELOG.md", today=TODAY).run()


def cli(root, *args):
    command = [sys.executable, str(TOOLS / "docs_lint.py"), "--userdocs", str(root), "--catalogue",
               str(root / "messages.po"), "--glossary", str(root / "glossary.md"), "--changelog",
               str(root / "CHANGELOG.md"), "--today", TODAY.isoformat(), *args]
    return subprocess.run(command, capture_output=True, text=True, timeout=120)


class LintRulesTestCase(unittest.TestCase):

    def setUp(self):
        self.trees = 0
        self.tmp = Path(tempfile.mkdtemp(prefix="docs-lint-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def tree(self, name=None):
        target = self.tmp / (name or "base")
        target.mkdir()
        return make_tree(target, FIXTURES / name if name else None)

    def test_the_base_tree_is_clean(self):
        self.assertEqual([f.render() for f in lint(self.tree())], [])

    def test_every_code_has_a_case(self):
        names = {case.name for case in cases()}
        self.assertEqual(names, set(docs_lint.CODES))
        for case in cases():
            self.assertIn(case.name, (case / "expected.txt").read_text().split(), case.name)

    def test_each_case_reports_exactly_its_codes(self):
        for case in cases():
            with self.subTest(case=case.name):
                findings = lint(self.tree(case.name))
                expected = set((case / "expected.txt").read_text().split())
                self.assertEqual({f.code for f in findings}, expected, "\n".join(f.render() for f in findings))

    def test_the_command_line(self):
        errors = cli(self.tree("LBL-01"))
        self.assertEqual(errors.returncode, 1, errors.stderr)
        lines = errors.stdout.strip().splitlines()
        self.assertTrue(lines and all(LINE.match(line) for line in lines), errors.stdout)
        self.assertIn("content/en/guide/page.md:14: LBL-01 **Request a risk exception**", errors.stdout)
        self.assertIn("1 error(s), 0 warning(s)", errors.stderr)

        for code in ("AGE-01", "TR-01"):    # the two advisory warnings: listed, never a failing exit
            result = cli(self.tree(code), "--warnings-as-errors")
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIn(f"{code} warning:", result.stdout)
        self.assertEqual(docs_lint.ADVISORY, {"AGE-01", "TR-01"})

        report = json.loads(cli(self.tree("REF-02"), "--json").stdout)
        self.assertEqual(report["errors"], 2)
        self.assertEqual({f["code"] for f in report["findings"]}, {"REF-02"})
        self.assertEqual({f["severity"] for f in report["findings"]}, {"error"})

        codes = cli(self.tree("FM-03"), "--list-codes")
        self.assertEqual(codes.returncode, 0)
        for code in docs_lint.CODES:
            self.assertIn(f"{code} (", codes.stdout)

    def releases_after_verified(self, count):
        """The base tree (pages verified 0.8.7) with `count` released headings newer than 0.8.7 and an Unreleased."""
        target = self.tmp / f"age-{self.trees}"
        self.trees += 1
        target.mkdir()
        root = make_tree(target)
        headings = [f"## [0.8.{7 + n}] - 2026-10-10\n\n- Fixture release.\n" for n in range(count, -1, -1)]
        (root / "CHANGELOG.md").write_text("# Changelog\n\n## [Unreleased]\n\n- Not released.\n\n" + "\n".join(headings))
        return root

    def test_age_counts_released_headings_newer_than_verified(self):
        at_limit = self.releases_after_verified(8)
        self.assertEqual([f.render() for f in lint(at_limit)], [])
        over = self.releases_after_verified(9)
        findings = [f for f in lint(over) if f.code == "AGE-01"]
        self.assertEqual(len(findings), 4)    # the base tree's four pages (two pairs), each verified 0.8.7
        self.assertIn("verified is 0.8.7, 9 releases before the running version 0.8.16 (limit 8). "
                      "Fix: check the page against the dashboard, then set verified to the running version "
                      "and updated to today.", findings[0].render())

    def test_age_does_not_count_unreleased_or_patch_distance(self):
        root = self.releases_after_verified(8)    # 0.8.8 .. 0.8.15 newer than 0.8.7, plus an Unreleased that does not count
        self.assertEqual([f for f in lint(root) if f.code == "AGE-01"], [])
        near = self.releases_after_verified(0)    # a minor version ahead would have fired the old rule
        (near / "CHANGELOG.md").write_text("# Changelog\n\n## [Unreleased]\n\n## [0.9.0] - 2026-10-10\n\n- x.\n\n"
                                          "## [0.8.7] - 2026-10-10\n\n- x.\n")
        self.assertEqual([f for f in lint(near) if f.code == "AGE-01"], [])

    def test_page_mode_lints_one_page_pair(self):
        root = self.tree("PAR-03")
        page = root / "content" / "en" / "index.md"
        self.assertEqual(cli(root, "--page", str(page)).returncode, 0)
        result = cli(root, "--page", str(root / "content" / "en" / "guide" / "page.md"))
        self.assertEqual(result.returncode, 1)
        self.assertIn("PAR-03", result.stdout)
        self.assertEqual(cli(root, "--page", str(self.tmp / "elsewhere.md")).returncode, 2)

    def test_it_cannot_run_without_an_inventory(self):
        root = self.tree()
        (root / "inventory.json").unlink()
        result = cli(root)
        self.assertEqual(result.returncode, 2)
        self.assertIn("inventory.json is missing", result.stderr)
        self.assertIn("do not write it by hand", result.stderr)

    def test_the_catalogue_reader(self):
        msgids, msgstrs = docs_lint.read_po(FIXTURES / "_base" / "messages.po")
        self.assertIn("Save changes", msgids)                       # a string over several lines
        self.assertIn("Değişiklikleri kaydet", msgstrs)
        self.assertIn("%(num)s findings selected", msgids)          # the plural form
        self.assertIn("Open", msgids)                               # an entry with a context
        self.assertIn("Açık", msgstrs)
        self.assertNotIn("Fuzzy label", msgids)                     # fuzzy: not used by the application
        self.assertNotIn("Bulanık etiket", msgstrs)
        self.assertNotIn("Old label", msgids)                       # obsolete
        self.assertNotIn("", msgids)                                # the header
        labels = docs_lint.Labels(msgids)
        self.assertIn("Delete 3 findings", labels)
        self.assertIn("1 finding selected", labels)
        self.assertNotIn("Delete findings", labels)
        self.assertIn("Search", labels)

    def test_the_real_forbidden_list(self):
        patterns = docs_lint.load_patterns(TOOLS / "forbidden.txt")
        self.assertGreaterEqual(len(patterns), 10)
        text = (TOOLS / "forbidden.txt").read_text(encoding="utf-8")
        self.assertIn("Organizer-provided patterns", text)
        allowed = ("Write to user@example.com", "https://secops.example.com/findings", "OWASP Top 10 2025",
                   "$SECOPS_API_TOKEN", "app:/help/api/v3", "Product, Project and Environment")
        for line in allowed:
            with self.subTest(line=line):
                self.assertEqual([reason for pattern, reason in patterns if pattern.search(line)], [])
        refused = ("someone@acme.test", "OWASP Top 10 2021", "OWASP (2021)", "an engagement", "product types",
                   "/api/v2/import-scan/", "kubectl get pods", "pg_restore dumps/x.dump", "the .env.dev file",
                   "DefectDojo")
        for line in refused:
            with self.subTest(line=line):
                self.assertTrue(any(pattern.search(line) for pattern, _reason in patterns), line)


class RealGuideTestCase(unittest.TestCase):
    """The committed tree: the lint is clean, and the committed inventory is well formed."""

    def test_the_guide_is_clean(self):
        result = subprocess.run([sys.executable, str(TOOLS / "docs_lint.py"), "--warnings-as-errors"],
                                capture_output=True, text=True, timeout=300, cwd=ROOT)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_the_committed_inventory_is_well_formed(self):
        inventory = json.loads((ROOT / "userdocs" / "inventory.json").read_text(encoding="utf-8"))
        for key in ("format", "generated_from", "endpoints", "settings", "roles", "nav", "nav_labels_en",
                    "whats_new_versions", "hint_keys", "highlight_keys", "enum_labels"):
            self.assertIn(key, inventory)
        self.assertNotIn("msgids", inventory)          # the lint reads the catalogue itself
        self.assertNotIn("app_version", inventory)     # and CHANGELOG.md
        for key, entry in inventory["settings"].items():
            with self.subTest(setting=key):
                self.assertIn(entry["type"], ("env", "secret", "text") + tuple(docs_lint_types()))
                if entry["secret"]:
                    self.assertIsNone(entry["default"])
        for name, entry in inventory["endpoints"].items():
            self.assertTrue(entry["rules"], name)


def docs_lint_types():
    """Every setting type the registry knows (services/setting_registry.SettingSpec.type), read from the source so
    this module needs no application import."""
    source = (ROOT / "services" / "setting_registry.py").read_text(encoding="utf-8")
    block = source[source.index("type: Literal["):source.index("]", source.index("type: Literal["))]
    return re.findall(r"'([a-z0-9_]+)'", block)


if __name__ == "__main__":
    unittest.main()
