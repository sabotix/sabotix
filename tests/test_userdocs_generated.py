"""DOCS-INFRA-05: the user guide's generated reference parts (userdocs/tools/gen_reference.py) and the page decorations
the hook prints (the `enabled_by` notice and the "Verified against" line).

No app, no database: the generator reads files (the committed inventory, services/whats_new.py, CHANGELOG.md, the
glossary, the Turkish catalogue). Pinned here:

- four files per language; every setting of the inventory exactly once in the settings table; the environment keys in
  a table of their own; a field that breaks a rule of the guide (API v1/v2, a CDN name) is withheld, not printed;
- the release notes hold every released What's new version and none that the CHANGELOG has not released, and the
  `ast` reading of `ENTRIES` equals the entries the application imports;
- the glossary table has as many rows as the glossary's tables together, in alphabetical order, and the Turkish file
  is sorted by the Turkish term; "Kept in English" is a table of its own;
- the roles table follows the inventory;
- the catalogue reader (patterns for `%(name)s` messages, no fuzzy, no context), the cell escaping, the decoration of a
  page (`decorate_page`), all on small fixtures;
- with the docs group installed, a real MkDocs build of a fixture page that includes the four files and sets
  `enabled_by`: strict clean in both languages, the notice under the title, the line at the end, `check_site.py
  --require-verified-line` clean, and a page that includes a file nobody generated stops the build.
"""
import html
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from datetime import date
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

ROOT = Path(__file__).resolve().parent.parent
USERDOCS = ROOT / "userdocs"
TOOLS = USERDOCS / "tools"
LANGUAGES = ("en", "tr")
sys.path.insert(0, str(TOOLS))
import check_site  # noqa: E402
import gen_reference as gen  # noqa: E402

HAVE_DOCS_GROUP = all(importlib.util.find_spec(name) for name in ("mkdocs", "material", "pymdownx"))
NO_DOCS_GROUP = ("the poetry `docs` dependency group (mkdocs, mkdocs-material, pymdown-extensions) is not installed "
                 "here: `poetry install --with docs`; the site cannot be built")
INVENTORY = json.loads((USERDOCS / "inventory.json").read_text(encoding="utf-8"))


def table_rows(text):
    """The cells of every data row of every table of `text` (header and separator rows left out)."""
    rows = []
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if not line.startswith("|") or re.match(r"^\|\s*:?-", line):
            continue
        if index + 1 < len(lines) and re.match(r"^\|\s*:?-", lines[index + 1]):
            continue    # the header of a table
        rows.append([c.strip() for c in line.strip()[1:-1].split(" | ")])
    return rows


def running_version():
    """The first released CHANGELOG heading: the version the application shows (`get_app_version`)."""
    for line in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").splitlines():
        match = re.match(r"^##\s*\[(\d+\.\d+\.\d+[^\]]*)\]", line.strip())
        if match:
            return match.group(1)


class GeneratedFilesTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files, cls.problems = gen.generate(gen.Inputs())
        cls.tmp = Path(tempfile.mkdtemp(prefix="userdocs-generated-"))
        gen.write(cls.files, cls.tmp)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def text(self, lang, name):
        return (self.tmp / lang / "_generated" / name).read_text(encoding="utf-8")

    def test_four_files_in_both_languages(self):
        for lang in LANGUAGES:
            for name in gen.FILES:
                with self.subTest(lang=lang, name=name):
                    path = self.tmp / lang / "_generated" / name
                    self.assertTrue(path.is_file())
                    self.assertGreater(len(path.read_text(encoding="utf-8").splitlines()), 10)
        self.assertEqual(sorted(gen.FILES),
                         ["glossary-table.md", "release-notes.md", "roles-table.md", "settings-table.md"])

    def test_no_generated_line_breaks_a_rule_of_the_guide(self):
        self.assertEqual([hit.line() for hit in gen.forbidden_hits(self.files, gen.Inputs().forbidden)], [])

    def test_warnings_are_reported_by_code_and_never_empty_a_row(self):
        self.assertTrue({p.code for p in self.problems} <= set(gen.CODES), self.problems)
        for problem in self.problems:
            self.assertRegex(problem.line(), r"^userdocs/content/(en|tr)/_generated/[a-z-]+\.md: GEN-0\d .+")
        # English has no missing translation by definition
        self.assertFalse([p for p in self.problems if "/en/" in p.path and p.code == "GEN-01"])

    # --- settings -------------------------------------------------------------------------------------------------

    def settings_keys(self, lang):
        keys = []
        for cells in table_rows(self.text(lang, "settings-table.md")):
            keys.append(cells[1] if len(cells) == 6 else cells[0])
        return keys

    def test_every_setting_of_the_inventory_exactly_once(self):
        wanted = sorted(f"`{key}`" for key in INVENTORY["settings"])
        for lang in LANGUAGES:
            with self.subTest(lang=lang):
                self.assertEqual(sorted(self.settings_keys(lang)), wanted)

    def test_environment_keys_are_a_table_of_their_own(self):
        environment = sorted(f"`{k}`" for k, v in INVENTORY["settings"].items() if v["source"] == "env")
        self.assertTrue(environment)
        for lang in LANGUAGES:
            with self.subTest(lang=lang):
                text = self.text(lang, "settings-table.md")
                tail = text[text.index("{#settings-environment}"):]
                self.assertEqual(sorted(c[0] for c in table_rows(tail)), environment)

    def test_a_secret_is_written_never_shown_and_has_no_value(self):
        secrets = [k for k, v in INVENTORY["settings"].items() if v["secret"]]
        self.assertTrue(secrets)
        for lang, words in (("en", "Written, never shown"), ("tr", "Yazılır, gösterilmez")):
            rows = {c[1]: c for c in table_rows(self.text(lang, "settings-table.md")) if len(c) == 6}
            for key in secrets:
                with self.subTest(lang=lang, key=key):
                    self.assertEqual(rows[f"`{key}`"][3], words)

    def test_a_bool_default_reads_on_or_off_and_who_edits_comes_from_the_roles(self):
        en = {c[1]: c for c in table_rows(self.text("en", "settings-table.md")) if len(c) == 6}
        tr = {c[1]: c for c in table_rows(self.text("tr", "settings-table.md")) if len(c) == 6}
        key = "ADV_CONTENT_CHECK_ENABLED"
        self.assertEqual(INVENTORY["settings"][key]["default"], "false")
        self.assertEqual(en[f"`{key}`"][3], "Off")
        self.assertEqual(tr[f"`{key}`"][3], "Kapalı")
        self.assertEqual(en[f"`{key}`"][4], "Admin, Sec admin")
        self.assertEqual(tr[f"`{key}`"][4], "Yönetici, Güvenlik yöneticisi")
        self.assertEqual(en["`API_KEY`"][4], "Admin")

    def test_the_turkish_table_uses_the_catalogue_and_a_pattern_message(self):
        tr = {c[1]: c for c in table_rows(self.text("tr", "settings-table.md")) if len(c) == 6}
        en = {c[1]: c for c in table_rows(self.text("en", "settings-table.md")) if len(c) == 6}
        # Two languages, one table: the rows are the same keys in the same order.
        self.assertEqual(list(tr), list(en))
        # A label that is built from a template ("... daily (05:15)") is found through its %(clock)s message.
        key = "`CPE_NVD_FETCH_ENABLED`"
        self.assertIn("05:15", en[key][0])
        self.assertIn("05:15", tr[key][0])
        self.assertNotEqual(tr[key][0], en[key][0])

    def test_a_field_that_breaks_a_rule_of_the_guide_is_withheld(self):
        for lang in LANGUAGES:
            with self.subTest(lang=lang):
                rows = {c[1]: c for c in table_rows(self.text(lang, "settings-table.md")) if len(c) == 6}
                self.assertEqual(rows["`API_KEY`"][5], "—")                  # names API v1 and v2
                # INTEL-ON-01: the installation question names this download host, so the guide does too
                self.assertEqual(rows["`VULN_INTEL_OSV_BASE_URL`"][3],
                                 "`https://osv-vulnerabilities.storage.googleapis.com`")
        self.assertTrue([p for p in self.problems if p.code == "GEN-03" and "API_KEY" in p.message])
        self.assertFalse([p for p in self.problems if p.code == "GEN-03" and "VULN_INTEL_OSV_BASE_URL" in p.message])

    def test_every_page_group_has_a_title_and_ids_are_unique(self):
        for lang in LANGUAGES:
            text = self.text(lang, "settings-table.md")
            ids = re.findall(r"\{#([a-z0-9-]+)\}", text)
            with self.subTest(lang=lang):
                self.assertEqual(len(ids), len(set(ids)))
                self.assertTrue(all(i.startswith("settings-") for i in ids))
        self.assertEqual(re.findall(r"\{#([a-z0-9-]+)\}", self.text("en", "settings-table.md")),
                         re.findall(r"\{#([a-z0-9-]+)\}", self.text("tr", "settings-table.md")))

    def test_every_setting_type_has_a_name_in_both_languages(self):
        types = {v["type"] for v in INVENTORY["settings"].values()}
        for lang in LANGUAGES:
            self.assertFalse(types - set(gen.TYPE_NAMES[lang]), lang)
        self.assertFalse([p for p in self.problems if p.code == "GEN-02"])

    def test_every_settings_category_has_a_title(self):
        # settings_by_page raises when a page has none; run it on the real inventory
        ordered, environment = gen.settings_by_page(INVENTORY)
        pages = {group["page"] for _key, group, _sections in ordered}
        self.assertEqual(pages, {v["page"] for v in INVENTORY["settings"].values() if v["page"]})
        routes_config = (ROOT / "routes" / "config.py").read_text(encoding="utf-8")
        for category in gen.CATEGORY_TITLES:
            if category == "threat-intel":
                continue
            if category == "connected-features":
                # its own page since INTG-SCM-TAB-RETIRE-01 part A (87cd344d), not a `settings/<category>` meta entry
                page = (ROOT / "templates" / "config" / "connected_features.html").read_text(encoding="utf-8")
                self.assertIn(f"page_head(_('{gen.CATEGORY_TITLES[category]}')", page)
                continue
            self.assertIn(f"'{category}': {{'title': lazy_gettext('{gen.CATEGORY_TITLES[category]}')", routes_config)

    # --- release notes --------------------------------------------------------------------------------------------

    def running_version(self):
        return running_version()

    def test_the_release_notes_hold_every_released_version_and_no_other(self):
        from packaging.version import Version
        from services import whats_new

        current = Version(self.running_version())
        numbered = whats_new.numbered_entries()  # the INT-09-OPENING placeholder is not a version
        published = [e for e in numbered if Version(e.version) <= current]
        self.assertTrue(published)
        # Between releases the tree usually holds a What's new entry of the next version; the loops below prove it is
        # left out. Right after a release commit there is none, and the release itself must be in.
        for lang in LANGUAGES:
            text = self.text(lang, "release-notes.md")
            headings = re.findall(r"^## (\S+) \{#", text, re.M)
            with self.subTest(lang=lang):
                self.assertEqual(headings, sorted({e.version for e in published}, key=Version, reverse=True))
                self.assertFalse([h for h in headings if Version(h) > current])
                self.assertEqual(len(re.findall(r"^### ", text, re.M)), len(published))
        english = self.text("en", "release-notes.md")
        for entry in published:
            self.assertIn(gen.cell(str(entry.title)), english)
        for entry in numbered:
            if Version(entry.version) > current:
                self.assertNotIn(gen.cell(str(entry.title)), english)

    def test_the_ast_reading_of_entries_equals_the_entries_the_application_imports(self):
        from services import whats_new

        read = gen.read_entries(gen.Inputs().whats_new)
        self.assertEqual(len(read), len(whats_new.ENTRIES))
        for mine, real in zip(read, whats_new.ENTRIES):
            self.assertEqual((mine.version, mine.title, mine.body, mine.roles, mine.enabled_by, mine.link_endpoint),
                             (real.version, str(real.title), str(real.body), real.roles, real.enabled_by,
                              real.link_endpoint))

    def test_the_turkish_release_notes_use_the_catalogue(self):
        english = self.text("en", "release-notes.md")
        turkish = self.text("tr", "release-notes.md")
        self.assertEqual(re.findall(r"\{#([a-z0-9-]+)\}", english), re.findall(r"\{#([a-z0-9-]+)\}", turkish))
        self.assertIn("Yayımlandı: ", turkish)
        self.assertNotEqual(english.split("### ", 1)[1].splitlines()[0], turkish.split("### ", 1)[1].splitlines()[0])

    # --- glossary -------------------------------------------------------------------------------------------------

    def glossary_data_rows(self):
        count = 0
        for line in gen.Inputs().glossary.read_text(encoding="utf-8").splitlines():
            if not line.startswith("|") or re.match(r"^\|\s*:?-", line):
                continue
            first = [c.strip() for c in line.strip()[1:-1].split("|")][:2]
            if first == ["English", "Turkish"]:
                continue
            count += 1
        return count

    def test_the_glossary_table_has_one_row_per_glossary_row(self):
        expected = self.glossary_data_rows()
        self.assertGreater(expected, 500)
        for lang in LANGUAGES:
            text = self.text(lang, "glossary-table.md")
            main = text[:text.index("{#kept-in-english}")]
            with self.subTest(lang=lang):
                self.assertEqual(len(table_rows(main)), expected)

    def test_the_glossary_table_is_alphabetical_and_the_turkish_one_follows_the_turkish_term(self):
        # the table holds the cells escaped ("&lt;date&gt;"); the order is that of the text
        en = [html.unescape(r[0]) for r in table_rows(self.text("en", "glossary-table.md").split("{#kept-in-english}")[0])]
        tr = [html.unescape(r[0]) for r in table_rows(self.text("tr", "glossary-table.md").split("{#kept-in-english}")[0])]
        self.assertEqual([gen.english_sort_key(x) for x in en], sorted(gen.english_sort_key(x) for x in en))
        self.assertEqual([gen.turkish_sort_key(x) for x in tr], sorted(gen.turkish_sort_key(x) for x in tr))

    def test_turkish_alphabetical_order(self):
        words = ["Zafiyet", "çıkış", "Cevap", "ışık", "iyi", "Şifre", "sıra", "Ürün", "Ulaş", "Öncelik", "Olay", "İzin",
                 "Gül", "ğ", "Hata"]
        ordered = sorted(words, key=gen.turkish_sort_key)
        self.assertEqual(ordered, ["Cevap", "çıkış", "Gül", "ğ", "Hata", "ışık", "iyi", "İzin", "Olay", "Öncelik",
                                   "sıra", "Şifre", "Ulaş", "Ürün", "Zafiyet"])

    def test_a_glossary_note_about_how_a_translation_was_decided_is_not_printed(self):
        notes = " ".join(r[2] for r in table_rows(self.text("en", "glossary-table.md").split("{#kept-in-english}")[0]))
        self.assertNotRegex(notes, r"\b[A-Z][A-Z0-9]+-\d+\b")
        self.assertNotIn("user decision", notes)
        self.assertNotIn("organizer", notes)

    def test_kept_in_english_is_a_table_of_its_own(self):
        for lang in LANGUAGES:
            text = self.text(lang, "glossary-table.md")
            kept = [r[0] for r in table_rows(text[text.index("{#kept-in-english}"):])]
            with self.subTest(lang=lang):
                for term in ("CVE", "KEV", "API", "token", "JSON", "XPath", "GitLab"):
                    self.assertIn(term, kept)
                self.assertNotIn("and file formats and query languages", " ".join(kept))

    # --- roles ----------------------------------------------------------------------------------------------------

    def test_the_roles_table_follows_the_inventory(self):
        for lang in LANGUAGES:
            text = self.text(lang, "roles-table.md")
            rows = table_rows(text)
            with self.subTest(lang=lang):
                app = len(INVENTORY["roles"]["app"])
                self.assertEqual([r[1] for r in rows[:app]], [f"`{role}`" for role in INVENTORY["roles"]["app"]])
                self.assertEqual([r[2] for r in rows[app:]], [f"`{lvl}`" for lvl in INVENTORY["roles"]["project"]])
                self.assertEqual([r[0] for r in rows[app:]], ["1", "2", "3", "4"])
                self.assertIn("`sec-admin`, `security-admin`", rows[1][2])
        total = len([v for v in INVENTORY["settings"].values() if v["source"] != "env"])
        admin_edits = len([v for v in INVENTORY["settings"].values() if "admin" in v["editable_by"]])
        self.assertEqual(table_rows(self.text("en", "roles-table.md"))[0][3], f"{admin_edits} of {total}")


class CatalogueTestCase(unittest.TestCase):
    PO = textwrap.dedent('''\
        msgid ""
        msgstr ""
        "Content-Type: text/plain; charset=UTF-8\\n"

        msgid "Save"
        msgstr "Kaydet"

        #, fuzzy
        msgid "Fuzzy"
        msgstr "Bulanık"

        msgctxt "menu"
        msgid "Context"
        msgstr "Bağlam"

        msgid "Empty"
        msgstr ""

        msgid "One"
        msgid_plural "Many"
        msgstr[0] "Bir"
        msgstr[1] "Çok"

        #~ msgid "Gone"
        #~ msgstr "Gitti"

        msgid "Fetch daily (%(clock)s)"
        msgstr "Her gün çek (%(clock)s)"

        msgid "%(n)d of %(n)s"
        msgstr "%(n)s tane"

        msgid "Two "
        "lines"
        msgstr "İki "
        "satır"
        ''')

    def test_exact_matches_patterns_and_what_is_left_out(self):
        catalogue = gen.Catalogue(self.PO)
        self.assertEqual(catalogue.translate("Save"), "Kaydet")
        self.assertEqual(catalogue.translate("Two lines"), "İki satır")
        self.assertEqual(catalogue.translate("Fetch daily (05:15)"), "Her gün çek (05:15)")
        self.assertEqual(catalogue.translate("5 of 5"), "5 tane")
        for left_out in ("Fuzzy", "Context", "Empty", "One", "Many", "Gone", "Unknown", "", None):
            with self.subTest(text=left_out):
                self.assertIsNone(catalogue.translate(left_out))

    def test_the_real_catalogue_reads(self):
        catalogue = gen.load_catalogue(gen.Inputs().catalogue)
        self.assertEqual(catalogue.translate("Admin"), "Yönetici")
        self.assertGreater(len(catalogue.exact), 5000)


class MarkdownTextTestCase(unittest.TestCase):
    def test_a_cell_is_one_line_and_cannot_break_the_table(self):
        self.assertEqual(gen.cell("a | b"), "a &#124; b")
        self.assertEqual(gen.cell("two\nlines   here"), "two lines here")
        self.assertEqual(gen.cell("<base>/x & y"), "&lt;base&gt;/x &amp; y")
        self.assertEqual(gen.cell("snake_case *bold* `code` [link] {#id}"),
                         "snake\\_case \\*bold\\* \\`code\\` \\[link\\] \\{\\#id\\}".replace("\\#", "#"))
        self.assertEqual(gen.cell(None), "")

    def test_code(self):
        self.assertEqual(gen.code("KEY"), "`KEY`")
        self.assertEqual(gen.code("a|b"), "<code>a&#124;b</code>")
        self.assertEqual(gen.code("a`b"), "`` a`b ``")

    def test_glossary_cells_keep_their_markdown_but_not_a_stray_html_tag(self):
        self.assertEqual(gen._glossary_cell("Outside <product> `<x>` a\\|b"), "Outside &lt;product&gt; `<x>` a&#124;b")
        self.assertEqual(gen._glossary_cell('"Taranan" **bold**\n  two'), '"Taranan" **bold** two')

    def test_a_note_about_how_a_translation_was_decided_is_dropped_and_a_usage_note_kept(self):
        for internal in ("ADV-12; never \"x\"", "Plan §3.11; the paths", "**Ürün everywhere (user, 2026-10-09).** x",
                         "Pages name `NativeProduct` \"Product\"", "user decision, 2026-09-30", "replaces x (organizer)",
                         "awaiting approval"):
            with self.subTest(note=internal):
                self.assertEqual(gen._glossary_note(internal), "")
        for kept in ("The Jira user the dashboard acts as.", "the per-user preferences page",
                     "Azure DevOps' type names (Bug, Issue, Task, User Story) stay as it gives them.",
                     "\"digest\" stays English"):
            with self.subTest(note=kept):
                self.assertEqual(gen._glossary_note(kept), kept)

    def test_slug_and_unique_ids(self):
        self.assertEqual(gen.slug("Package matching & content check"), "package-matching-content-check")
        seen = set()
        self.assertEqual([gen.unique_id("x", seen) for _ in range(3)], ["x", "x-2", "x-3"])


class ReleaseNotesTestCase(unittest.TestCase):
    """The rules on a small tree: the CHANGELOG decides what is released."""

    WHATS_NEW = textwrap.dedent('''\
        from dataclasses import dataclass
        from typing import Optional
        from flask_babel import lazy_gettext


        @dataclass(frozen=True)
        class Entry:
            version: str
            title: object
            body: object
            icon: str
            link_endpoint: Optional[str] = None
            roles: tuple = ()
            enabled_by: Optional[str] = None
            doc: Optional[str] = None


        ENTRIES = (
            Entry('1.1.0', lazy_gettext('Unreleased thing'), lazy_gettext('Not out yet.'), icon='x'),
            Entry('1.0.0', lazy_gettext('Admin thing'),
                  lazy_gettext("Part one, "
                               "part two."), icon='x', roles=('admin',), enabled_by='AI_REVIEW_ENABLED',
                  doc='findings/finding-page'),
            Entry('1.0.0', 'Plain thing', 'For everyone.', 'x', None, ('admin', 'sec_admin', 'manager', 'po', 'user')),
            Entry('0.9.0', lazy_gettext('Old thing'), lazy_gettext('Older.'), icon='x'),
        )
        ''')
    CHANGELOG = "# Changelog\n\n## [Unreleased]\n\n- later\n\n## [1.0.0] - 2026-01-02\n\n## [0.9.0]\n\n## [0.8.0] - 2025-12-01\n"

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="userdocs-notes-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        (self.tmp / "whats_new.py").write_text(self.WHATS_NEW, encoding="utf-8")
        (self.tmp / "CHANGELOG.md").write_text(self.CHANGELOG, encoding="utf-8")

    def notes(self, lang="en", content_dir=None):
        entries = gen.read_entries(self.tmp / "whats_new.py")
        versions = gen.released_versions(self.tmp / "CHANGELOG.md")
        catalogue = gen.Catalogue('msgid "Admin thing"\nmsgstr "Yönetici işi"\n')
        return gen.release_notes_markdown(INVENTORY, entries, versions, lang, catalogue, [], "notes.md", content_dir)

    def test_the_first_released_heading_is_the_running_version_and_unreleased_is_out(self):
        versions = gen.released_versions(self.tmp / "CHANGELOG.md")
        self.assertEqual(list(versions), ["1.0.0", "0.9.0", "0.8.0"])
        self.assertEqual(versions["1.0.0"], "2026-01-02")
        self.assertIsNone(versions["0.9.0"])
        text = self.notes()
        self.assertNotIn("Unreleased thing", text)
        self.assertEqual(re.findall(r"^## (\S+) ", text, re.M), ["1.0.0", "0.9.0"])
        self.assertIn("_Released: 2026-01-02_", text)

    def test_role_switch_and_guide_link(self):
        content = self.tmp / "content"
        (content / "findings").mkdir(parents=True)
        (content / "findings" / "finding-page.md").write_text("# x\n", encoding="utf-8")
        text = self.notes(content_dir=content)
        self.assertIn("_For: Admin._", text)
        self.assertEqual(text.count("_For:"), 1)                                  # "Plain thing" is for everyone
        self.assertIn("_Applies where **AI review** is turned on in **AI review**._", text)
        self.assertIn("[Read more in the guide](/findings/finding-page.md)", text)
        # a guide page that does not exist yet gets no link (the strict build would fail on it)
        self.assertNotIn("Read more", self.notes(content_dir=self.tmp / "empty"))

    def test_turkish_uses_the_catalogue_and_reports_the_rest(self):
        entries = gen.read_entries(self.tmp / "whats_new.py")
        versions = gen.released_versions(self.tmp / "CHANGELOG.md")
        problems = []
        catalogue = gen.Catalogue('msgid "Admin thing"\nmsgstr "Yönetici işi"\n\nmsgid "Admin"\nmsgstr "Yönetici"\n')
        text = gen.release_notes_markdown(INVENTORY, entries, versions, "tr", catalogue, problems, "notes.md")
        self.assertIn("### Yönetici işi", text)
        self.assertIn("_Kimler için: Yönetici._", text)
        self.assertTrue(problems and all(p.code == "GEN-01" for p in problems))

    def test_an_entry_the_generator_cannot_read_stops_the_run(self):
        (self.tmp / "whats_new.py").write_text(self.WHATS_NEW.replace("'Plain thing'", "TITLE"), encoding="utf-8")
        with self.assertRaises(gen.GenError):
            gen.read_entries(self.tmp / "whats_new.py")

    def test_a_changelog_without_a_release_stops_the_run(self):
        (self.tmp / "CHANGELOG.md").write_text("# Changelog\n\n## [Unreleased]\n", encoding="utf-8")
        with self.assertRaises(gen.GenError):
            gen.released_versions(self.tmp / "CHANGELOG.md")


class DecoratePageTestCase(unittest.TestCase):
    """What the hook prints on a page, without a build."""

    @classmethod
    def setUpClass(cls):
        cls.catalogue = gen.load_catalogue(gen.Inputs().catalogue)

    def decorate(self, markdown, meta, lang="en"):
        docs = USERDOCS / "content" / lang
        return gen.decorate_page(markdown, meta, lang, docs, INVENTORY, self.catalogue)

    META = {"verified": "0.8.7", "updated": date(2026, 10, 10), "enabled_by": "MANUAL_SCAN_ENABLED"}

    def test_the_notice_goes_under_the_title_and_the_line_at_the_end(self):
        out = self.decorate("# Run a scan\n\nBody text.\n", self.META)
        lines = out.split("\n")
        self.assertEqual(lines[0], "# Run a scan")
        self.assertEqual(lines[1], "")
        self.assertTrue(lines[2].startswith('!!! info "This feature may be switched off in your installation"'))
        self.assertIn("`MANUAL_SCAN_ENABLED`", out)
        self.assertIn("default off", out)
        self.assertLess(out.index("!!! info"), out.index("Body text."))
        self.assertTrue(out.endswith('<p class="doc-verified">Verified against 0.8.7 · updated 2026-10-10</p>\n'))
        self.assertNotIn("{label}", out)
        self.assertNotIn("<!--", out)

    def test_the_notice_names_the_page_and_label_of_the_setting(self):
        entry = INVENTORY["settings"]["MANUAL_SCAN_ENABLED"]
        out = self.decorate("# T\n", self.META)
        self.assertIn(f"**{entry['label_en']}**", out)
        self.assertIn(f"**{gen.page_title(INVENTORY, entry)}**", out)

    def test_turkish(self):
        out = self.decorate("# Tarama\n\nMetin.\n", self.META, "tr")
        self.assertIn('!!! info "Bu özellik kurulumunuzda kapalı olabilir"', out)
        self.assertIn("varsayılan kapalı", out)
        self.assertIn("`MANUAL_SCAN_ENABLED`", out)
        self.assertTrue(out.endswith("0.8.7 sürümüne göre doğrulandı · güncelleme 2026-10-10</p>\n"))

    def test_a_switch_that_is_on_by_default_says_so(self):
        on = [k for k, v in INVENTORY["settings"].items() if v["type"] == "bool" and v["page"] and v["default"] == "true"]
        self.assertTrue(on)
        out = self.decorate("# T\n", dict(self.META, enabled_by=on[0]))
        self.assertIn("default on", out)

    def test_no_enabled_by_no_notice_and_no_verified_no_line(self):
        out = self.decorate("# T\n\nText.\n", {"verified": "0.8.7", "updated": "2026-10-10", "enabled_by": None})
        self.assertNotIn("!!! info", out)
        self.assertIn("doc-verified", out)
        out = self.decorate("# T\n\nText.\n", {})
        self.assertEqual(out, "# T\n\nText.\n")

    def test_a_page_that_only_names_the_class_still_gets_its_line(self):
        out = self.decorate("# T\n\nThe `doc-verified` class styles the line.\n", {"verified": "0.8.7", "updated": "x"})
        self.assertIn('<p class="doc-verified">', out)

    def test_a_page_that_has_the_line_already_gets_no_second_one(self):
        out = self.decorate('# T\n\n<p class="doc-verified">own</p>\n', {"verified": "0.8.7", "updated": "2026-10-10"})
        self.assertEqual(out.count("doc-verified"), 1)

    def test_a_heading_inside_a_code_fence_is_not_the_title(self):
        out = self.decorate("```\n# not a title\n```\n\n# Title\n\nText.\n", self.META)
        self.assertLess(out.index("# Title"), out.index("!!! info"))
        self.assertGreater(out.index("!!! info"), out.index("```\n\n# Title"))

    def test_what_it_refuses(self):
        for meta in (dict(self.META, enabled_by="NO_SUCH_SETTING"),                    # not a setting
                     dict(self.META, enabled_by="AI_REVIEW_CACHE_TTL_SECONDS"),          # not an on/off switch
                     dict(self.META, enabled_by="DATABASE_URL")):                        # an environment key
            with self.subTest(enabled_by=meta["enabled_by"]):
                with self.assertRaises(gen.GenError):
                    self.decorate("# T\n", meta)
        with self.assertRaises(gen.GenError):
            self.decorate("No title here.\n", self.META)

    def test_the_lint_accepts_every_key_the_hook_does(self):
        # REF-04 and the hook agree on what enabled_by may be: a bool setting. The hook also wants a page.
        for key, entry in INVENTORY["settings"].items():
            if entry["type"] == "bool":
                self.assertTrue(entry["page"], key)


@unittest.skipUnless(HAVE_DOCS_GROUP, NO_DOCS_GROUP)
@pytest.mark.docs_build
class BuildWithGeneratedPartsTestCase(unittest.TestCase):
    """A copy of the guide with a fixture page that includes the four generated files and sets enabled_by."""

    PAGE = textwrap.dedent('''\
        ---
        title: Generated
        type: reference
        audience: [admin]
        verified: 0.8.7
        updated: 2026-10-10
        endpoints: []
        settings: []
        enabled_by: MANUAL_SCAN_ENABLED
        ---

        # Generated

        Introduction.

        ## Settings

        --8<-- "_generated/settings-table.md"

        ## Release notes

        --8<-- "_generated/release-notes.md"

        ## Glossary

        --8<-- "_generated/glossary-table.md"

        ## Roles

        --8<-- "_generated/roles-table.md"
        ''')

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="userdocs-generated-build-"))
        cls.src = cls.tmp / "userdocs"
        shutil.copytree(USERDOCS, cls.src, ignore=shutil.ignore_patterns("site", "site-public", "__pycache__",
                                                                          "_generated"))
        # The agent file page fills its version from <repository>/CHANGELOG.md (CIGEN-04 part 3), as in the image.
        shutil.copyfile(ROOT / "CHANGELOG.md", cls.tmp / "CHANGELOG.md")
        # The hook reads the Turkish catalogue from <repository>/translations (the image copies it there too).
        catalogue = cls.tmp / "translations" / "tr" / "LC_MESSAGES"
        catalogue.mkdir(parents=True)
        shutil.copy(gen.Inputs().catalogue, catalogue / "messages.po")
        files, _problems = gen.generate(gen.Inputs())
        cls.files = files
        for lang in LANGUAGES:
            (cls.src / "content" / lang / "fixtures").mkdir()
            (cls.src / "content" / lang / "fixtures" / "generated.md").write_text(cls.PAGE, encoding="utf-8")
            config = cls.src / f"mkdocs.{lang}.yml"
            config.write_text(config.read_text(encoding="utf-8").replace(
                "index.md\n", "index.md\n  - Fixtures:\n      - fixtures/generated.md\n", 1), encoding="utf-8")
        cls.without = cls.build("en", cls.tmp / "out-without")          # nothing generated yet: must stop
        gen.write(files, cls.src / "content")
        cls.built = {lang: cls.build(lang, cls.tmp / "out" / lang) for lang in LANGUAGES}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def build(cls, lang, site_dir):
        environment = {k: v for k, v in os.environ.items() if k not in ("MKDOCS_PROFILE", "DOCS_PUBLIC_URL")}
        environment["NO_MKDOCS_2_WARNING"] = "true"
        return subprocess.run([sys.executable, "-m", "mkdocs", "build", "--strict", "-q", "-f",
                               str(cls.src / f"mkdocs.{lang}.yml"), "-d", str(site_dir)],
                              env=environment, capture_output=True, text=True, timeout=600)

    def test_a_page_that_includes_a_file_nobody_generated_stops_the_build(self):
        self.assertNotEqual(self.without.returncode, 0)
        self.assertIn("settings-table.md", self.without.stdout + self.without.stderr)

    def test_both_languages_build_strict_clean(self):
        for lang, result in self.built.items():
            with self.subTest(lang=lang):
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_the_page_carries_the_notice_the_tables_and_the_line(self):
        for lang in LANGUAGES:
            html = (self.tmp / "out" / lang / "fixtures" / "generated.html").read_text(encoding="utf-8")
            with self.subTest(lang=lang):
                self.assertEqual(html.count('class="admonition info"'), 1)
                self.assertLess(html.index('class="admonition info"'), html.index("Introduction."))
                self.assertIn("<code>MANUAL_SCAN_ENABLED</code>", html)
                self.assertEqual(html.count('<p class="doc-verified">'), 1)
                self.assertIn("0.8.7", html[html.index('<p class="doc-verified">'):])
                # every setting is a row of the page (the table is drawn, not left as pipes)
                for key in ("API_KEY", "ADV_CONTENT_CHECK_ENABLED", "DATABASE_URL"):
                    self.assertIn(f"<code>{key}</code>", html)
                self.assertNotRegex(html, r"<td>[^<]*&#124;")
                self.assertEqual(html.count("<code>MANUAL_SCAN_ENABLED</code>"), 2)   # notice + table row
                self.assertIn('id="kept-in-english"', html)
                self.assertIn('id="application-roles"', html)
                running = running_version()
                self.assertIn(f'id="release-{running.replace(".", "-")}"', html)     # the running release is in

    def test_every_built_page_has_the_line_and_the_site_passes_the_check(self):
        for lang in LANGUAGES:
            with self.subTest(lang=lang):
                self.assertEqual(check_site.check(self.tmp / "out" / lang, "in-app", require_verified_line=True), [])
                index = (self.tmp / "out" / lang / "index.html").read_text(encoding="utf-8")
                self.assertIn('<p class="doc-verified">', index)

    def test_generated_files_are_not_pages_of_the_site(self):
        for lang in LANGUAGES:
            self.assertFalse((self.tmp / "out" / lang / "_generated").exists())


class WiringTestCase(unittest.TestCase):
    """The generator runs where the guide is built, and its output is not committed."""

    def test_generated_files_are_ignored_by_git_and_the_site_excludes_them(self):
        self.assertIn("userdocs/content/*/_generated/", (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines())
        base = (USERDOCS / "mkdocs.base.yml").read_text(encoding="utf-8")
        self.assertIn("  _generated/\n", base)
        self.assertIn("!relative $docs_dir\n", base)
        tracked = subprocess.run(["git", "ls-files", "userdocs/content"], cwd=ROOT, capture_output=True, text=True)
        self.assertNotIn("_generated", tracked.stdout)

    def test_the_generator_needs_nothing_of_the_application(self):
        source = (TOOLS / "gen_reference.py").read_text(encoding="utf-8")
        imports = re.findall(r"^\s*(?:import|from)\s+([A-Za-z_][\w.]*)", source, re.M)
        self.assertFalse({i.split(".")[0] for i in imports} & {"flask", "flask_babel", "sqlalchemy", "services", "models",
                                                              "routes", "app", "packaging"}, imports)

    def test_the_command_line_writes_the_files_and_exits_zero(self):
        tmp = Path(tempfile.mkdtemp(prefix="userdocs-generated-cli-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        result = subprocess.run([sys.executable, str(TOOLS / "gen_reference.py"), "--out-root", str(tmp)],
                                capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertRegex(result.stdout, r"gen_reference: wrote 8 file\(s\) under .* \(")
        self.assertEqual(sorted(p.name for p in (tmp / "tr" / "_generated").iterdir()), sorted(gen.FILES))
        strict = subprocess.run([sys.executable, str(TOOLS / "gen_reference.py"), "--out-root", str(tmp),
                                 "--strict-translations"], capture_output=True, text=True, timeout=120)
        self.assertEqual(strict.returncode, 1 if "GEN-01" in strict.stderr else 0)


if __name__ == "__main__":
    unittest.main()
