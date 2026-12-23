#!/usr/bin/env python3
"""Report user-facing template text that is not marked for translation.

    python scripts/i18n_lint.py                      # every template
    python scripts/i18n_lint.py --files a.html b.html

Checked: HTML text nodes, and the attributes a person reads (title, placeholder,
aria-label, alt, data-confirm-message, and value= on submit inputs). Anything with
two or more consecutive Latin letters is reported unless it is inside `{{ ... }}`,
`{% ... %}`, a `{% trans %}` block, `<script>`, `<style>`, a text node inside `<pre>`
(code and machine output only; attributes there are still checked), or a comment, or every
word in it is on the allow list (scripts/i18n_lint_allow.txt: terms that stay
English, see docs/i18n-glossary.md).

Deferred macros: scripts/i18n_lint_deferred.txt names macros, by file and macro
name, that a later task will mark (finding-page macros go to I18N-03). Their
bodies are skipped. A name listed there that no longer exists in its file is an
error, so the list cannot silently outlive its macros. A macro that is not listed
is checked, including one added after the list was written.

Not checked: string literals inside Jinja expressions (`{{ 'On track' if … }}`,
macro default arguments). Review those by eye; the catalog tests in I18N-08 cover
what extraction finds.

Exit code 1 when anything is reported.
"""
import argparse
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ALLOW_FILE = Path(__file__).resolve().parent / 'i18n_lint_allow.txt'
DEFERRED_FILE = Path(__file__).resolve().parent / 'i18n_lint_deferred.txt'

READ_ATTRS = {'title', 'placeholder', 'aria-label', 'alt', 'data-confirm-message',
              'data-confirm-submit', 'data-scan-confirm'}   # confirm() text (static/js/secops.js)
LETTERS = re.compile(r'[A-Za-z]{2,}')
WORD = re.compile(r"[A-Za-z][A-Za-z0-9'’.+-]*")


def _blank(match):
    """Replace a span with spaces, keeping its newlines so line numbers survive."""
    return re.sub(r'[^\n]', ' ', match.group(0))


def strip_template(source: str) -> str:
    """Blank out everything the lint must not look at."""
    s = re.sub(r'\{#.*?#\}', _blank, source, flags=re.S)
    s = re.sub(r'<!--.*?-->', _blank, s, flags=re.S)
    s = re.sub(r'\{%-?\s*trans\b.*?\{%-?\s*endtrans\s*-?%\}', _blank, s, flags=re.S)
    s = re.sub(r'<script\b.*?</script\s*>', _blank, s, flags=re.S | re.I)
    s = re.sub(r'<style\b.*?</style\s*>', _blank, s, flags=re.S | re.I)
    # A tag whose name is itself an expression (`<{{ tag }} …>`) must stay a tag.
    s = re.sub(r'(</?)\{\{.*?\}\}', lambda m: m.group(1) + 'x' + _blank(m)[len(m.group(1)) + 1:], s, flags=re.S)
    s = re.sub(r'\{\{.*?\}\}', _blank, s, flags=re.S)
    s = re.sub(r'\{%.*?%\}', _blank, s, flags=re.S)
    s = re.sub(r'&[A-Za-z]+;|&#\d+;', _blank, s)
    return s


def load_deferred(path: Path = DEFERRED_FILE) -> dict:
    """{relative template path: {macro name, ...}}"""
    deferred = {}
    if not path.exists():
        return deferred
    for line in path.read_text(encoding='utf-8').splitlines():
        line = line.split('#', 1)[0].split()
        if len(line) >= 2:
            deferred.setdefault(line[0], set()).add(line[1])
    return deferred


def strip_macros(source: str, names) -> tuple:
    """Blank the bodies of the named macros. Returns (source, names not found)."""
    missing = []
    for name in sorted(names):
        pattern = re.compile(r'\{%-?\s*macro\s+' + re.escape(name) + r'\s*\(.*?\{%-?\s*endmacro\s*-?%\}', re.S)
        source, count = pattern.subn(_blank, source)
        if not count:
            missing.append(name)
    return source, missing


def load_allow(path: Path = ALLOW_FILE) -> set:
    if not path.exists():
        return set()
    words = set()
    for line in path.read_text(encoding='utf-8').splitlines():
        line = line.split('#', 1)[0].strip()
        if line:
            words.add(line)
    return words


#: A value without whitespace that joins letters or digits with `.`, `:` or `@`, or ends in `://`, is an identifier,
#: an address or a URL (`org.apache.thrift:libfb303`, `name@example.com`, `https://`): an example value, not prose.
#: "Search..." is still prose: its dots follow a letter but no letter follows them.
IDENTIFIER = re.compile(r'^(?=\S*(?:[A-Za-z0-9][.:@][A-Za-z0-9/]|://$))\S+$')


def _is_unmarked(text: str, allow: set) -> bool:
    if IDENTIFIER.match(text.strip()):
        return False
    # SCREAMING_SNAKE names are setting keys and env vars, and snake_case names are API fields (`close_old_findings`,
    # `test_title` next to their labels): identifiers, not prose.
    text = re.sub(r'\b[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)+\b', ' ', text)
    # "CWE-" (before an id) and "CVE." count as the allowed word.
    remaining = WORD.sub(lambda m: ' ' if m.group(0).rstrip('.-') in allow else m.group(0), text)
    return bool(LETTERS.search(remaining))


class _Collector(HTMLParser):
    def __init__(self, allow):
        super().__init__(convert_charrefs=False)
        self.allow = allow
        self.found = []
        self.pre_depth = 0   # text inside <pre> is code or machine output (docs/i18n.md)

    def _report(self, text, line):
        text = ' '.join(text.split())
        if text and _is_unmarked(text, self.allow):
            self.found.append((line, text))

    def _attr_line(self, name, value):
        """The line the attribute's value is on, not the line its tag starts on."""
        raw = self.get_starttag_text() or ''
        at = raw.find(f'{name}=')
        return self.getpos()[0] + (raw[:at].count('\n') if at >= 0 else 0)

    def handle_starttag(self, tag, attrs):
        self._check_attrs(tag, attrs)
        if tag == 'pre':
            self.pre_depth += 1

    def handle_endtag(self, tag):
        if tag == 'pre' and self.pre_depth:
            self.pre_depth -= 1

    def _check_attrs(self, tag, attrs):
        attrs = dict((k, v or '') for k, v in attrs)
        for name, value in attrs.items():
            if name in READ_ATTRS:
                self._report(value, self._attr_line(name, value))
        if tag == 'input' and attrs.get('type', '').lower() in ('submit', 'button') and 'value' in attrs:
            self._report(attrs['value'], self._attr_line('value', attrs['value']))

    def handle_startendtag(self, tag, attrs):
        self._check_attrs(tag, attrs)

    def handle_data(self, data):
        if self.pre_depth:
            return
        # The node starts right after the previous tag; report the text's own line.
        lead = len(data) - len(data.lstrip())
        self._report(data, self.getpos()[0] + data[:lead].count('\n'))


SHADOW = re.compile(r'\{%-?\s*set\s+_\s*=')
INLINE_CONFIRM = re.compile(r'\bon(?:submit|click)="[^"]*\bconfirm\(\s*[\'`][A-Za-z]')
TRANSLATED_VALUE = re.compile(r'<(?!input[^>]*type="(?:submit|button)")[^>]*\bvalue="\{\{\s*_\(')


def lint_source(source: str, allow: set | None = None, skip_macros=()) -> list:
    """[(line, text), ...] for one template's source."""
    source, missing = strip_macros(source, skip_macros)
    found = [(0, f'deferred macro {name!r} is not in this file; update {DEFERRED_FILE.name}')
             for name in missing]
    # `{% set _ = … %}` makes `_` a plain value in that scope, and every `_('…')`
    # after it raises "not callable". Use another throwaway name.
    for m in SHADOW.finditer(source):
        found.append((source.count('\n', 0, m.start()) + 1,
                      '{% set _ = … %} shadows the gettext function _; use another name'))
    # A form value is data the server reads back (severity, status, filter keys);
    # translating it sends "Kritik" instead of "Critical". Translate the label only.
    # confirm('…') text inside an event handler cannot be translated safely (a
    # translated apostrophe ends the JS string). Use data-confirm-message.
    for m in INLINE_CONFIRM.finditer(source):
        found.append((source.count('\n', 0, m.start()) + 1,
                      "inline confirm('…') text; use data-confirm-message=\"{{ _('…') }}\""))
    for m in TRANSLATED_VALUE.finditer(source):
        found.append((source.count('\n', 0, m.start()) + 1,
                      'value="{{ _(…) }}" translates a form value; keep the raw value, translate the label'))
    collector = _Collector(load_allow() if allow is None else allow)
    collector.feed(strip_template(source))
    collector.close()
    return found + collector.found


def _relative(path: Path) -> str:
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return path.as_posix()


def lint_files(paths, allow=None, deferred=None) -> list:
    allow = load_allow() if allow is None else allow
    deferred = load_deferred() if deferred is None else deferred
    results = []
    for path in paths:
        path = Path(path)
        skip = deferred.get(_relative(path), ())
        for line, text in lint_source(path.read_text(encoding='utf-8'), allow, skip):
            results.append((path, line, text))
    return results


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--files', nargs='+', help='templates to check (default: every template)')
    args = parser.parse_args(argv)
    paths = args.files or sorted((ROOT / 'templates').rglob('*.html'))
    results = lint_files(paths)
    for path, line, text in results:
        print(f'{_relative(Path(path))}:{line}: {text}')
    if results:
        print(f'\n{len(results)} unmarked text(s). See docs/i18n.md.', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
