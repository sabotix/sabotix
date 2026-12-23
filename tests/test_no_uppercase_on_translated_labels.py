"""
No upper-casing over a translated label (Turkish uppercase sweep, 2026-10-22).

Upper-casing a translated label in CSS turns the Turkish "i" into "I" instead of "İ" ("Ayarlar" is fine, "Bildirim"
becomes "BILDIRIM"). Two batches removed `text-uppercase`, the `.u`, `.table th`, `.nav-section-title`,
`.search-category-header` and similar rules, and the inline `text-transform: uppercase` on table-header rows. The small-label
style is `fw-semibold small text-body-secondary`, or the mono 10 px label with no case change and no letter-spacing.

This scan keeps it from coming back:

1. No stylesheet under static/css/ sets `text-transform: uppercase` (UPPERCASE_CSS_ALLOWED names an exception and why).
2. In a template, no element that carries `text-uppercase` or an inline `text-transform: uppercase` holds a translated text
   (`_()`, `gettext`, `{% trans %}`, `enum_label`) unless that text goes through `|upper_locale`, which upper-cases with
   Turkish rules.
3. A template `<style>` block of a web page (not an e-mail or a PDF, which carry their own CSS outside the design
   system) sets no `text-transform: uppercase`.

A code, an acronym, a severity code in an e-mail or a keyboard key is not translatable text: the scan only looks at
elements that hold a translation call, so those need no entry. An element that must stay upper-case and is not
translatable goes in ELEMENT_ALLOWED (template, line text) with the reason beside it.

Plain file scan, no database.
"""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEMPLATES_DIR = os.path.join(ROOT, 'templates')
CSS_DIR = os.path.join(ROOT, 'static', 'css')

#: (css file, selector text) -> reason. Empty: no stylesheet upper-cases anything now.
UPPERCASE_CSS_ALLOWED = {}

#: (template path relative to templates/, stripped source line) -> reason, for an upper-cased element whose text holds a
#: translation call and still must be upper-case. Empty: every such element lost the transform or uses |upper_locale.
ELEMENT_ALLOWED = {}

#: E-mails and PDFs are rendered outside the design system with their own <style> block; their translated labels carry
#: |upper_locale where the CSS rule stays (rule 2 still checks their inline styles and class names).
STYLE_BLOCK_EXEMPT_DIRS = ('email', 'reports')

_VOID = {'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'source', 'track', 'wbr'}
_UPPER_ATTR_RE = re.compile(
    r'''text-uppercase|text-transform\s*:\s*uppercase''', re.IGNORECASE)
_TRANSLATION_RE = re.compile(
    r'''(?<![A-Za-z0-9_])(?:_|gettext|ngettext|pgettext|npgettext)\(|{%-?\s*trans\b|\|\s*enum_label\b''')
_TAG_NAME_RE = re.compile(r'<([a-zA-Z][a-zA-Z0-9-]*)')
_CSS_UPPER_RE = re.compile(r'([^{}]*)\{[^{}]*text-transform\s*:\s*uppercase[^{}]*\}', re.IGNORECASE)
_STYLE_BLOCK_RE = re.compile(r'<style\b[^>]*>(.*?)</style\s*>', re.IGNORECASE | re.DOTALL)


def _tag_end(source, start):
    """Index just past the `>` that closes the tag opened at `start`; a `>` inside quotes or a Jinja tag is skipped."""
    quote = None
    jinja = False
    i = start
    while i < len(source):
        ch = source[i]
        two = source[i:i + 2]
        if jinja:
            if two in ('%}', '}}'):
                jinja = False
                i += 1
        elif two in ('{%', '{{'):
            jinja = True
            i += 1
        elif quote:
            if ch == quote:
                quote = None
        elif ch in ('"', "'"):
            quote = ch
        elif ch == '>':
            return i + 1
        i += 1
    return len(source)


def _inner_of(source, tag_start):
    """Text between the tag opened at `tag_start` and its matching close tag (same-name depth counting)."""
    name = _TAG_NAME_RE.match(source, tag_start).group(1).lower()
    begin = _tag_end(source, tag_start)
    if name in _VOID or source[begin - 2:begin] == '/>':
        return ''
    depth = 1
    pattern = re.compile(r'<(/?)' + re.escape(name) + r'(?=[\s>/])', re.IGNORECASE)
    for match in pattern.finditer(source, begin):
        if match.group(1):
            depth -= 1
            if depth == 0:
                return source[begin:match.start()]
        else:
            depth += 1
    return source[begin:]


def upper_cased_translated_elements(source):
    """[(line, tag line)] for every element carrying `text-uppercase` or an inline `text-transform: uppercase` whose
    content holds a translation call that does not go through `|upper_locale`."""
    found = []
    pos = 0
    while True:
        tag_start = source.find('<', pos)
        if tag_start < 0:
            break
        if not _TAG_NAME_RE.match(source, tag_start):
            pos = tag_start + 1
            continue
        tag_end = _tag_end(source, tag_start)
        tag = source[tag_start:tag_end]
        pos = tag_end
        if tag.lower().startswith(('<style', '<script')):
            continue
        if not _UPPER_ATTR_RE.search(tag):
            continue
        inner = _inner_of(source, tag_start)
        if _TRANSLATION_RE.search(inner) and 'upper_locale' not in inner:
            line = source.count('\n', 0, tag_start) + 1
            found.append((line, source.splitlines()[line - 1].strip()))
    return found


def _templates():
    for base, _dirs, files in os.walk(TEMPLATES_DIR):
        for name in sorted(files):
            if name.endswith('.html'):
                path = os.path.join(base, name)
                yield os.path.relpath(path, TEMPLATES_DIR), path


def _read(path):
    with open(path, encoding='utf-8') as handle:
        return handle.read()


class UppercaseOnTranslatedLabelsTests(unittest.TestCase):
    def test_scanner_finds_a_translated_label_and_ignores_the_allowed_forms(self):
        bad_class = '<small class="text-uppercase text-muted">{{ _("Scanner") }}</small>'
        bad_style = '<tr style="font-size: 10px; text-transform: uppercase;"><th>{{ _("Title") }}</th></tr>'
        bad_trans = '<span class="text-uppercase">{% trans %}Open{% endtrans %}</span>'
        bad_enum = '<span class="text-uppercase">{{ f.severity|enum_label("severity") }}</span>'
        jinja_gt = '<span class="text-uppercase {% if n > 0 %}a{% endif %}">{{ _("Count") }}</span>'
        ok_locale = '<span class="text-uppercase">{{ _("Recipients")|upper_locale }}</span>'
        ok_code = '<span class="text-uppercase">CVE-2026-0001</span>'
        ok_plain = '<span class="small">{{ _("Scanner") }}</span>'
        for source in (bad_class, bad_style, bad_trans, bad_enum, jinja_gt):
            self.assertEqual(len(upper_cased_translated_elements(source)), 1, source)
        for source in (ok_locale, ok_code, ok_plain):
            self.assertEqual(upper_cased_translated_elements(source), [], source)

    def test_nested_content_after_a_closed_sibling_is_not_attributed_to_the_element(self):
        source = '<div class="text-uppercase">KEV</div>\n<p>{{ _("Next step") }}</p>'
        self.assertEqual(upper_cased_translated_elements(source), [])

    def test_no_stylesheet_upper_cases_text(self):
        offenders = []
        for name in sorted(os.listdir(CSS_DIR)):
            if not name.endswith('.css'):
                continue
            for match in _CSS_UPPER_RE.finditer(_read(os.path.join(CSS_DIR, name))):
                selector = match.group(1).strip().splitlines()[-1].strip()
                if (name, selector) not in UPPERCASE_CSS_ALLOWED:
                    offenders.append(f'static/css/{name}: {selector}')
        self.assertEqual(
            offenders, [],
            'text-transform: uppercase turns the Turkish "i" into "I". Use the small-label style (no case change, no '
            'letter-spacing), or |upper_locale on the text, or name the rule in UPPERCASE_CSS_ALLOWED with its reason.')

    def test_no_upper_cased_element_holds_a_translated_label(self):
        offenders = []
        for rel, path in _templates():
            for line, text in upper_cased_translated_elements(_read(path)):
                if (rel, text) not in ELEMENT_ALLOWED:
                    offenders.append(f'templates/{rel}:{line}: {text[:140]}')
        self.assertEqual(
            offenders, [],
            'An element with text-uppercase or an inline text-transform: uppercase holds a translated text. Drop the '
            'transform (class "fw-semibold small text-body-secondary"), pass the text through |upper_locale, or add the '
            'element to ELEMENT_ALLOWED with the reason.')

    def test_no_web_template_style_block_upper_cases_text(self):
        offenders = []
        for rel, path in _templates():
            if rel.split(os.sep)[0] in STYLE_BLOCK_EXEMPT_DIRS and rel != os.path.join('reports', 'issues.html'):
                continue
            for block in _STYLE_BLOCK_RE.findall(_read(path)):
                for match in _CSS_UPPER_RE.finditer(block):
                    offenders.append(f'templates/{rel}: {match.group(1).strip().splitlines()[-1].strip()}')
        self.assertEqual(offenders, [], 'A <style> block of a web page upper-cases text; drop it (see the module docstring).')


if __name__ == '__main__':
    unittest.main()
