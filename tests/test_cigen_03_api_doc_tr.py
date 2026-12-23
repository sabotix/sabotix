"""CIGEN-03 part 4 (K8): the Turkish Import API document and the help page's language selection.

`docs/import-api-v3.tr.md` is a translation of `docs/import-api-v3.md`, and `/help/api/v3` serves it to a user whose
locale is Turkish. The two files must keep one structure, or the Turkish page silently falls behind the English one:
this file fails, naming the difference, when the English document gains a heading, a table row, a list item or a code
block the Turkish one lacks. Code blocks are the API's examples and must be byte for byte the same. Heading ids are
the English slugs in both files (the Turkish headings name them with `{#id}`), so a link into the page lands on the
same section whatever the reader's language.
"""
import os
import re
import unittest
from pathlib import Path
from unittest import mock

from tests import pg_support  # noqa: F401

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.test_cigen_03_wizard import WizardCase

ROOT = Path(__file__).resolve().parent.parent
EN = ROOT / 'docs' / 'import-api-v3.md'
TR = ROOT / 'docs' / 'import-api-v3.tr.md'

FENCE = re.compile(r'^\s*```')
HEADING = re.compile(r'^(#{1,6}) (.*?)(?:\s*\{#([^}\s]+)\})?\s*$')
RENDERED_HEADING = re.compile(r'<h([1-6])(?: id="([^"]*)")?>')
LIST_ITEM = re.compile(r'^\s*[-*] ')
TABLE_ROW = re.compile(r'^\|')
TABLE_RULE = re.compile(r'^\|\s*-')

# Sections whose first table column holds identifiers (field names, scanner names, response keys, HTTP codes); the
# rows must be the same in both files. The other tables (Known limitations) have prose keys and are compared by count.
IDENTIFIER_TABLES = ('fields', 'scanners-scan_type', 'response', 'errors', 'content-index')


def read(path):
    return path.read_text(encoding='utf-8')


def code_blocks(text):
    """Every fenced block, fence lines included, with its indentation (one is nested in a list)."""
    blocks, current = [], None
    for line in text.split('\n'):
        if current is None:
            if FENCE.match(line):
                current = [line]
        else:
            current.append(line)
            if re.match(r'^\s*```\s*$', line):
                blocks.append('\n'.join(current))
                current = None
    if current is not None:
        raise AssertionError('an unclosed code fence')
    return blocks


def without_code(text):
    for block in code_blocks(text):
        text = text.replace(block, '', 1)
    return text


def headings(text):
    """``[(level, text, explicit id or None)]`` of the document's headings, outside code blocks."""
    found = []
    for line in without_code(text).split('\n'):
        match = HEADING.match(line)
        if match:
            found.append((len(match.group(1)), match.group(2).strip(), match.group(3)))
    return found


def sections(text):
    """The body of each section, in heading order (the text before the first heading is dropped)."""
    bodies = re.split(r'^#{1,6} .*$', without_code(text), flags=re.M)
    return bodies[1:]


def tables(section):
    """``[[first cell of each row]]``, one list per table, header row included, separator rows left out."""
    found, current = [], None
    for line in section.split('\n'):
        if TABLE_ROW.match(line):
            if current is None:
                current = []
                found.append(current)
            if not TABLE_RULE.match(line):
                current.append(line.split('|')[1].strip())
        else:
            current = None
    return found


def list_items(section):
    return sum(1 for line in section.split('\n') if LIST_ITEM.match(line))


def render(text):
    """What the help page shows for this Markdown: the same extensions and the same sanitizer as the route."""
    import markdown
    from routes.help import DOC_HEADING_ATTRIBUTES, MARKDOWN_EXTENSIONS
    from utils.sanitizer import sanitize_html
    return sanitize_html(markdown.markdown(text, extensions=MARKDOWN_EXTENSIONS),
                         extra_attributes=DOC_HEADING_ATTRIBUTES)


def rendered_ids(html):
    return [(int(level), hid) for level, hid in RENDERED_HEADING.findall(html)]


def linked_anchors():
    """Every fragment the application links into /help/api/v3 with: `url_for('help.api_v3', _anchor='x')` and
    literal `/help/api/v3#x`, in templates, routes, services and the page JS."""
    anchors = {}
    patterns = (re.compile(r"""help\.api_v3['"][^)]*_anchor=['"]([A-Za-z0-9_-]+)['"]"""),
                re.compile(r'/help/api/v3#([A-Za-z0-9_-]+)'))
    roots = [ROOT / 'templates', ROOT / 'routes', ROOT / 'services', ROOT / 'static' / 'js']
    for root in roots:
        for path in root.rglob('*'):
            if path.suffix not in ('.html', '.py', '.js') or not path.is_file():
                continue
            text = path.read_text(encoding='utf-8', errors='replace')
            for pattern in patterns:
                for anchor in pattern.findall(text):
                    anchors.setdefault(anchor, []).append(str(path.relative_to(ROOT)))
    return anchors


class StructureDriftTest(unittest.TestCase):
    """The Turkish file keeps the English file's structure. A failure here means the English document changed and
    the Turkish one did not follow: translate the new part and keep the heading's English id."""

    @classmethod
    def setUpClass(cls):
        cls.en, cls.tr = read(EN), read(TR)

    def test_the_turkish_document_exists_and_is_a_translation(self):
        self.assertTrue(TR.is_file(), f'{TR.name} is missing: /help/api/v3 would show English to Turkish users')
        en_title, tr_title = headings(self.en)[0], headings(self.tr)[0]
        self.assertEqual(en_title[0], 1)
        self.assertEqual(tr_title[0], 1)
        self.assertNotEqual(en_title[1], tr_title[1], 'the Turkish title reads English')
        self.assertIn('İçe aktarma API', tr_title[1])

    def test_the_heading_structure_is_the_same_and_the_turkish_headings_carry_the_english_ids(self):
        en_headings, tr_headings = headings(self.en), headings(self.tr)
        en_ids = rendered_ids(render(self.en))
        self.assertEqual(len(en_ids), len(en_headings), 'every English heading renders with an id')
        for level, text, explicit in en_headings:
            self.assertIsNone(explicit, f'English heading {text!r} carries an explicit id; ids come from the '
                                        f'English text, the Turkish file repeats them')
        en_shape = [(level, hid) for (level, _text, _explicit), (_l, hid) in zip(en_headings, en_ids)]
        tr_shape = [(level, explicit) for level, _text, explicit in tr_headings]
        missing = [f'h{level} #{hid}' for level, hid in en_shape if (level, hid) not in tr_shape]
        extra = [f'h{level} #{hid}' for level, hid in tr_shape if (level, hid) not in en_shape]
        self.assertEqual((missing, extra), ([], []),
                         f'the Turkish document lacks {missing} and has {extra} the English one does not: translate '
                         f'the section and give its heading the English id, e.g. `## Alanlar {{#fields}}`')
        self.assertEqual(tr_shape, en_shape, 'the sections are in a different order')
        for level, text, explicit in tr_headings:
            self.assertIsNotNone(explicit, f'Turkish heading {text!r} has no `{{#id}}`: its id would be a Turkish '
                                           f'slug and a link to the English id would break')

    def test_code_blocks_are_byte_identical_and_in_the_same_order(self):
        en_blocks, tr_blocks = code_blocks(self.en), code_blocks(self.tr)
        self.assertEqual(len(tr_blocks), len(en_blocks),
                         f'{len(en_blocks)} code blocks in English, {len(tr_blocks)} in Turkish')
        for index, (en_block, tr_block) in enumerate(zip(en_blocks, tr_blocks), start=1):
            with self.subTest(block=index):
                self.assertEqual(tr_block, en_block, f'code block {index} differs; copy it from the English file')

    def test_identifier_keyed_tables_have_the_same_rows_and_every_table_the_same_size(self):
        en_ids = [hid for _level, hid in rendered_ids(render(self.en))]
        en_sections, tr_sections = sections(self.en), sections(self.tr)
        self.assertEqual(len(en_sections), len(tr_sections))
        checked = 0
        for hid, en_section, tr_section in zip(en_ids, en_sections, tr_sections):
            en_tables, tr_tables = tables(en_section), tables(tr_section)
            with self.subTest(section=hid):
                self.assertEqual(len(tr_tables), len(en_tables), f'section #{hid}: table count differs')
                for number, (en_table, tr_table) in enumerate(zip(en_tables, tr_tables), start=1):
                    self.assertEqual(len(tr_table), len(en_table),
                                     f'section #{hid}, table {number}: {len(en_table) - 1} rows in English, '
                                     f'{len(tr_table) - 1} in Turkish')
                    if hid in IDENTIFIER_TABLES:
                        self.assertEqual(tr_table[1:], en_table[1:],
                                         f'section #{hid}, table {number}: the row keys differ')
                        checked += 1
        self.assertEqual(checked, len(IDENTIFIER_TABLES), 'every identifier-keyed table was compared')

    def test_every_section_has_the_same_number_of_list_items(self):
        en_ids = [hid for _level, hid in rendered_ids(render(self.en))]
        for hid, en_section, tr_section in zip(en_ids, sections(self.en), sections(self.tr)):
            with self.subTest(section=hid):
                self.assertEqual(list_items(tr_section), list_items(en_section),
                                 f'section #{hid}: {list_items(en_section)} list items in English, '
                                 f'{list_items(tr_section)} in Turkish')

    def test_both_renderings_carry_the_same_heading_ids_and_no_attribute_syntax_leaks(self):
        en_html, tr_html = render(self.en), render(self.tr)
        self.assertEqual(rendered_ids(tr_html), rendered_ids(en_html))
        self.assertIn((2, 'fields'), rendered_ids(en_html))
        for html in (en_html, tr_html):
            self.assertNotIn('{#', html)
            self.assertNotRegex(html, r'<h[1-6]>', 'a heading without an id')

    def test_the_new_markdown_extensions_change_nothing_but_the_ids_in_the_english_page(self):
        import markdown
        before = markdown.markdown(self.en, extensions=['tables', 'fenced_code'])
        after = re.sub(r' id="[^"]*"', '', markdown.markdown(self.en, extensions=['tables', 'fenced_code',
                                                                                 'attr_list', 'toc']))
        self.assertEqual(after, before)

    def test_the_sanitizer_keeps_only_slug_shaped_ids_and_only_on_headings(self):
        from routes.help import DOC_HEADING_ATTRIBUTES
        from utils.sanitizer import sanitize_html
        dirty = '<h2 id="fields">a</h2><h2 id="Bad Id">b</h2><h3 id="x" onclick="1">c</h3><p id="fields">d</p>'
        self.assertEqual(sanitize_html(dirty, extra_attributes=DOC_HEADING_ATTRIBUTES),
                         '<h2 id="fields">a</h2><h2>b</h2><h3 id="x">c</h3><p>d</p>')
        self.assertEqual(sanitize_html(dirty), '<h2>a</h2><h2>b</h2><h3>c</h3><p>d</p>',
                         'without the opt-in, ids are stripped as before')

    def test_the_turkish_prose_keeps_the_identifiers_and_the_turkish_terms(self):
        tr = without_code(self.tr)
        for identifier in ('`close_old_findings`', '`scan_scope`', '`idempotent_replay`', '`would_create.stream`',
                           '`SECOPS_API_TOKEN`', '`Trivy Scan`', '`CycloneDX SBOM`', '**422**', '**409**'):
            self.assertIn(identifier, tr, identifier)
        for term in ('tarama akışı', 'Akış kimliği', 'yanlış pozitif', 'ön kontrol', 'Ürün', 'Proje', 'Ortam',
                     'bulgu', 'İçerik dizini', 'DAST yönlendirmesi', 'Ziyaret kanıtı', 'Tekrarlanan yüklemeler',
                     'Bilinen sınırlamalar'):
            self.assertIn(term, tr, f'{term!r}: the glossary term is missing from the Turkish prose')
        for english in ('The ', ' the ', 'closes findings', 'Known limitations'):
            self.assertNotIn(english, tr, f'{english!r} reads English in the Turkish prose')


class HelpPageLanguageTest(WizardCase):
    """`/help/api/v3` serves the Turkish document to a Turkish user, the English one to everyone else, and the
    anchors the application links resolve in both."""

    def help_page(self, role):
        # The class keeps one app context, and a test-client request reuses it (Flask 3.1), so Flask-Babel's locale,
        # cached on `g`, would be whichever user asked first. Clear it before every request.
        from flask_babel import refresh
        refresh()
        response = self.client(role).get('/help/api/v3')
        self.assertEqual(response.status_code, 200)
        page = response.get_data(as_text=True)
        return page, page.split('doc-content', 1)[1]

    def test_a_turkish_user_reads_the_turkish_document(self):
        page, body = self.help_page('tr')
        self.assertIn('class="changelog-content doc-content" lang="tr"', page)
        self.assertIn('<h2 id="fields">Alanlar</h2>', body)
        self.assertNotIn('<h2 id="fields">Fields</h2>', body)
        self.assertIn('herhangi bir kabuktan yükleyin.', page)
        self.assertNotIn('Belge İngilizcedir', page, 'the Turkish page does not call itself English')
        self.assertIn('--form-string', body, 'the examples are there, in English')

    def test_everyone_else_reads_the_english_document(self):
        for role in ('admin', 'dev', 'po'):
            with self.subTest(role=role):
                page, body = self.help_page(role)
                self.assertIn('class="changelog-content doc-content" lang="en"', page)
                self.assertIn('<h2 id="fields">Fields</h2>', body)
                self.assertIn('The document is in English.', page)

    def test_without_the_turkish_file_a_turkish_user_reads_english_and_is_told_so(self):
        with mock.patch('routes.help.API_V3_DOC_TR', os.path.join('docs', 'does-not-exist.tr.md')):
            page, body = self.help_page('tr')
        self.assertIn('class="changelog-content doc-content" lang="en"', page)
        self.assertIn('<h2 id="fields">Fields</h2>', body)
        self.assertIn('Belge İngilizcedir.', page)

    def test_every_anchor_the_application_links_resolves_in_both_languages(self):
        en_ids = {hid for _level, hid in rendered_ids(self.help_page('admin')[1])}
        tr_ids = {hid for _level, hid in rendered_ids(self.help_page('tr')[1])}
        self.assertEqual(tr_ids, en_ids, 'the two pages expose different anchors')
        self.assertIn('fields', en_ids)
        for anchor, where in sorted(linked_anchors().items()):
            with self.subTest(anchor=anchor):
                self.assertIn(anchor, en_ids, f'#{anchor} is linked from {where} but is not a heading of the page')
                self.assertIn(anchor, tr_ids, f'#{anchor} is linked from {where} but is missing in Turkish')
