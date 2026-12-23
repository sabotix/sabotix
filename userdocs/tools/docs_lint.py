#!/usr/bin/env python3
"""The user guide's honesty lint (DOCS-INFRA-02): a page may not say what the dashboard does not do.

Run it from the repository root, before every commit of a page:

    python userdocs/tools/docs_lint.py                       # every page, both languages
    python userdocs/tools/docs_lint.py --page userdocs/content/en/findings/finding-page.md   # one page and its twin
    python userdocs/tools/docs_lint.py --list-codes          # every check, what it means and how to fix it

It reads files only: the pages under ``userdocs/content/``, ``userdocs/inventory.json`` (what the dashboard has; made
on the test VM, see ``userdocs/tools/build_inventory.py``), the Turkish catalogue
``translations/tr/LC_MESSAGES/messages.po`` (the UI's own texts), ``docs/i18n-glossary.md``, ``CHANGELOG.md`` (the
running version), the two ``mkdocs.<lang>.yml`` files, ``userdocs/shots.yml`` when it exists, and the lists in
``userdocs/tools/`` (``forbidden.txt``, ``labels_allow.txt``, ``keys_allow.txt``). No application, no database, no
network. Python 3.11+ with ``pyyaml``; ``markdown`` is used for heading ids when it is installed.

Output: one line per problem, ``<file>:<line>: <CODE> <message>``; the message says what to change. Exit code 1 when
there is an error (or a warning, with ``--warnings-as-errors``, which CI uses), 0 otherwise, 2 when the lint cannot
run (a missing input file). ``--json`` prints the same findings as JSON.
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import sys
import unicodedata
from dataclasses import asdict, dataclass, field as dataclass_field
from datetime import date, datetime, timedelta
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - the docs group and the application both install it
    sys.exit('docs_lint: pyyaml is not installed; run it with `poetry run python userdocs/tools/docs_lint.py`')

TOOLS_DIR = Path(__file__).resolve().parent
USERDOCS_DIR = TOOLS_DIR.parent
REPO_ROOT = USERDOCS_DIR.parent
LANGUAGES = ('en', 'tr')

ERROR, WARNING = 'error', 'warning'

#: Every check: (severity, what it means, how to fix it). `--list-codes` prints this table.
CODES = {
    'FM-01': (ERROR, 'the page has no readable front matter',
              'start the file with the front matter block of userdocs/templates/<type>.<lang>.md: a line "---", the '
              'fields, a line "---"'),
    'FM-02': (ERROR, 'a required front matter field is missing',
              'add the field; every page has title, type, audience, verified, updated, endpoints, settings and '
              'enabled_by (empty when the feature has no switch)'),
    'FM-03': (ERROR, 'type is not one of tutorial, how-to, reference, concept',
              'pick the page type from the style guide, section 2'),
    'FM-04': (ERROR, 'audience names something that is not a role, a project level or everyone',
              'use a list of: admin, sec_admin, po, user (application roles), viewer, developer, maintainer, owner '
              '(project levels), or [everyone]'),
    'FM-05': (ERROR, 'verified is not a version x.y.z, or is newer than the running version',
              'write the version you checked the page against: the first released heading of CHANGELOG.md'),
    'FM-06': (ERROR, 'updated is not a date YYYY-MM-DD, or is in the future',
              'write the day you last changed the page, for example 2026-10-10'),
    'FM-07': (ERROR, 'public is not the boolean true or false',
              'write public: false (no quotes) to keep a page off the public site, or leave the field out; a value '
              'such as "false" (quoted), "no" or [false] would publish the page'),
    'REF-01': (ERROR, 'an endpoints: entry is not an endpoint of the dashboard',
               'copy the name from userdocs/inventory.json "endpoints" (for example projects.finding_details); '
               'remove it if the page does not describe that screen'),
    'REF-02': (ERROR, 'a settings: entry is not a setting of the dashboard',
               'copy the key from userdocs/inventory.json "settings"; remove it if the dashboard has no such key'),
    'REF-03': (ERROR, 'the text names a setting key (in `code`) that front matter settings: does not list, or that '
                      'the dashboard does not have',
               'add a key the dashboard has to settings:; a key that is not in userdocs/inventory.json must not be '
               'written (if it is a real name that is not a setting, such as a CI variable, ask the organizer to add '
               'it to userdocs/tools/keys_allow.txt)'),
    'REF-04': (ERROR, 'enabled_by is not an on/off setting of the dashboard',
               'use a key whose "type" is "bool" in userdocs/inventory.json, or leave enabled_by empty'),
    'REF-05': (WARNING, 'an endpoints: entry is an API endpoint (under /api/), not a screen',
               'list the screens the page describes; link the API documentation with app:/help/api/v3 instead'),
    'LBL-01': (ERROR, 'bold text on an English page is not a text the dashboard shows',
               'bold is for UI labels, copied exactly as the dashboard shows them (find the text in '
               'translations/tr/LC_MESSAGES/messages.po as a msgid); if it is not a label, do not make it bold. A '
               'real exception goes into userdocs/tools/labels_allow.txt with a reason (organizer)'),
    'LBL-02': (ERROR, 'bold text on a Turkish page is not a Turkish text the dashboard shows',
               'copy the Turkish label exactly from translations/tr/LC_MESSAGES/messages.po (the msgstr of the '
               'English label); if it is not a label, do not make it bold'),
    'FORB-01': (ERROR, 'the page contains a forbidden string (userdocs/tools/forbidden.txt)',
                'remove it: no internal host or company names, no real e-mail addresses (use user@example.com), no '
                'OWASP Top 10 2021, no old names (engagement, product type, DefectDojo), no API v2, no operator '
                'commands or files'),
    'PAR-01': (ERROR, 'the page exists in one language only',
               'write the twin at the same path under userdocs/content/<other language>/'),
    'PAR-02': (ERROR, 'the English and Turkish pages do not have the same heading tree',
               'give both pages the same headings, in the same order and at the same levels'),
    'PAR-03': (ERROR, 'a Turkish heading does not carry the id of its English heading',
               'end the Turkish heading with {#id}, where id is the English heading\'s id (shown in the message)'),
    'PAR-04': (ERROR, 'a front matter field differs between the English and Turkish page',
               'type, audience, verified, endpoints, settings, enabled_by and public are the same in both languages'),
    'IMG-01': (ERROR, 'an image is neither in the tree nor defined in userdocs/shots.yml, or comes from another host',
               'add the shot to userdocs/shots.yml in the same commit (name = path under img/ without .png and '
               'without -dark), or comment the image line out until it is captured; images are never remote'),
    'IMG-02': (ERROR, 'an image has a #only-light variant without its #only-dark twin, or the reverse',
               'write both lines: ![...](img/x/name.png#only-light) and ![...](img/x/name-dark.png#only-dark)'),
    'NAV-01': (ERROR, 'the page is not in nav, or nav names a page that does not exist',
               'add the page to nav in both userdocs/mkdocs.en.yml and userdocs/mkdocs.tr.yml, in your section\'s '
               'block, with the same path'),
    'NAV-02': (ERROR, 'nav names different pages in the two languages',
               'make the nav of mkdocs.en.yml and mkdocs.tr.yml list the same paths'),
    'LNK-01': (ERROR, 'a link uses an absolute path',
               'link a page of the guide with a relative path to its .md file (../findings/finding-page.md); link a '
               'page of the dashboard with the app: scheme ([Import API](app:/help/api/v3))'),
    'LNK-02': (ERROR, 'an app: link does not match any page of the dashboard',
               'use a path that one of the rules in userdocs/inventory.json "endpoints" answers, for example '
               'app:/help/api/v3'),
    'AGE-01': (WARNING, 'more than 8 releases (## [x.y.z] headings of CHANGELOG.md) are newer than the page\'s verified '
                        '(advisory: never fails the lint, not even with --warnings-as-errors)',
               'check the page against the dashboard, then set verified to the running version and updated to today'),
    'LEN-02': (ERROR, 'a line of the page is longer than 2,000 characters',
               'break the line (one sentence a line, or one table row a line); a longer line is not checked and can '
               'stall the lint'),
    'LEN-01': (WARNING, 'the page is longer than 2,500 words',
               'split it into pages of one task or one topic each'),
    'ADM-01': (WARNING, 'the page has more than three admonitions (!!! or ???)',
               'keep at most three; the rest is plain text'),
    'TR-01': (WARNING, 'a glossary term on the English page has no Turkish counterpart on the Turkish page '
                       '(advisory: never fails the lint, not even with --warnings-as-errors)',
              'use the Turkish term from docs/i18n-glossary.md on the Turkish page'),
}
#: Warnings that stay warnings under --warnings-as-errors (TR-01 is a heuristic: first five letters of each word;
#: AGE-01 is a prompt to re-verify, listed at the release cut: it must not stop a train by itself).
ADVISORY = {'TR-01', 'AGE-01'}
#: AGE-01 fires when more releases than this are newer than a page's `verified`.
AGE_LIMIT = 8

REQUIRED_FIELDS = ('title', 'type', 'audience', 'verified', 'updated', 'endpoints', 'settings', 'enabled_by')
PAGE_TYPES = ('tutorial', 'how-to', 'reference', 'concept')
PARITY_FIELDS = ('type', 'audience', 'verified', 'endpoints', 'settings', 'enabled_by', 'public')
LIST_FIELDS = ('audience', 'endpoints', 'settings')
EVERYONE = 'everyone'

SKIP_DIRS = {'_snippets', '_generated', 'img'}
MAX_WORDS = 2500
MAX_LINE = 2000        # characters; a longer line is reported (LEN-02) and not read by the other checks
MAX_ADMONITIONS = 3
LABEL_MIN, LABEL_MAX = 3, 60
MENU_SEPARATOR = '›'

FRONT_MATTER = re.compile(r'\A---[ \t]*\n(.*?\n)?---[ \t]*(?:\n|\Z)', re.S)
FENCE = re.compile(r'^[ \t]*(`{3,}|~{3,})')
HEADING = re.compile(r'^(#{1,6})[ \t]+(.*?)[ \t]*#*[ \t]*$')
HEADING_ID = re.compile(r'\s*\{\s*:?\s*([^}]*?)\s*\}\s*$')
BACKTICK_RUN = re.compile(r'`+')
BOLD = re.compile(r'\*\*(?=\S)(.+?)(?<=\S)\*\*')
SETTING_KEY = re.compile(r'^[A-Z][A-Z0-9_]{3,}$')
VERSION = re.compile(r'^(\d+)\.(\d+)\.(\d+)$')
IMAGE = re.compile(r'!\[[^\]\n]*\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"\n]*")?\s*\)')
LINK = re.compile(r'(?<!!)\[(?P<text>[^\]\n]*)\]\(\s*<?(?P<target>[^)\s>]*)>?(?:\s+"[^"\n]*")?\s*\)')
REF_DEFINITION = re.compile(r'^[ ]{0,3}\[[^\]\n]+\]:[ \t]*<?(?P<target>\S+?)>?(?:[ \t]+.*)?$')
HTML_HREF = re.compile(r'\b(?:href|src)\s*=\s*"(?P<target>[^"]*)"')
ADMONITION = re.compile(r'^[ \t]*(?:!!!|\?\?\?\+?)[ \t]+\w')
WORD = re.compile(r'\w+')
CHANGELOG_VERSION = re.compile(r'^##\s*\[(\d+\.\d+\.\d+[^\]]*)\]')
FLASK_CONVERTER = re.compile(r'<(?:(?P<conv>\w+)(?:\((?P<conv_args>[^)]*)\))?:)?(?P<name>\w+)>')
PLACEHOLDER = re.compile(r'%\(\w+\)[sdif]|%[sdif]|\{\w*\}')
REASON_SEPARATOR = '  # '
#: Glossary terms TR-01 leaves alone: the style guide (section 4) calls the product "the dashboard" / "panel", while the
#: glossary's Dashboard -> Genel bakis is the overview page's name.
TR01_SKIP = {'Dashboard'}


@dataclass
class Finding:
    path: str
    line: int
    code: str
    message: str

    @property
    def severity(self) -> str:
        return CODES[self.code][0]

    def render(self) -> str:
        label = self.code if self.severity == ERROR else f'{self.code} warning:'
        return f'{self.path}:{self.line}: {label} {self.message} Fix: {CODES[self.code][2]}.'


class SetupError(Exception):
    """An input the lint needs is missing or unreadable; exit code 2."""


# --- inputs ------------------------------------------------------------------------------------------------------------

def shown_path(path: Path) -> str:
    try:
        return path.resolve().relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return str(path)


def read_po(path: Path) -> tuple[set, set]:
    """(msgids, msgstrs) of a .po file: plural forms included, the header, fuzzy and obsolete entries left out."""
    if not path.is_file():
        raise SetupError(f'the catalogue {shown_path(path)} is missing')
    msgids, msgstrs = set(), set()
    entry: dict = {}
    field = None

    def flush():
        if entry and not entry.get('obsolete') and not entry.get('fuzzy') and entry.get('msgid'):
            msgids.add(entry['msgid'])
            if entry.get('msgid_plural'):
                msgids.add(entry['msgid_plural'])
            msgstrs.update(value for key, value in entry.items() if key.startswith('msgstr') and value)

    for raw in path.read_text(encoding='utf-8').splitlines():
        line = raw.strip()
        if not line:
            flush()
            entry, field = {}, None
            continue
        if line.startswith('#~'):
            entry['obsolete'] = True
            continue
        if line.startswith('#,'):
            entry['fuzzy'] = entry.get('fuzzy') or 'fuzzy' in line
            continue
        if line.startswith('#'):
            continue
        match = re.match(r'^(msgctxt|msgid_plural|msgid|msgstr(?:\[\d+\])?)\s+(".*")$', line)
        if match:
            if match.group(1) == 'msgctxt' and entry.get('msgid') is not None:
                flush()
                entry = {}
            field = match.group(1)
            entry[field] = _po_string(match.group(2))
        elif line.startswith('"') and field:
            entry[field] = entry.get(field, '') + _po_string(line)
    flush()
    return msgids, msgstrs


def _po_string(literal: str) -> str:
    try:
        return ast.literal_eval(literal)
    except (ValueError, SyntaxError):
        return literal.strip('"')


def read_glossary(path: Path) -> list[tuple[str, list]]:
    """(English term, [Turkish alternatives]) from the glossary's tables. A cell "A / B" is paired one by one with a
    Turkish "C / D"; when the counts differ, every Turkish part is an alternative for the whole English cell."""
    if not path.is_file():
        raise SetupError(f'the glossary {shown_path(path)} is missing')
    pairs = []
    for line in path.read_text(encoding='utf-8').splitlines():
        if not line.startswith('|') or re.match(r'^\|\s*-', line):
            continue
        cells = [cell.strip() for cell in line.strip().strip('|').split('|')]
        if len(cells) < 2 or cells[0] in ('English', '') or cells[1] in ('Turkish', ''):
            continue
        english, turkish = (_glossary_cell(cell) for cell in cells[:2])
        en_parts = [part.strip() for part in english.split(' / ') if part.strip()]
        tr_parts = [part.strip() for part in turkish.split(' / ') if part.strip()]
        if len(en_parts) == len(tr_parts):
            candidates = [(en, [tr]) for en, tr in zip(en_parts, tr_parts)]
        else:
            candidates = [(en, tr_parts) for en in en_parts]
        for en, alternatives in candidates:
            alternatives = [tr for tr in alternatives if tr.lower() != en.lower()]
            if en and alternatives and en not in TR01_SKIP:
                pairs.append((en, alternatives))
    return pairs


def _glossary_cell(cell: str) -> str:
    cell = re.sub(r'\([^)]*\)', '', cell)
    return re.sub(r'[`"*“”]', '', cell).strip()


def running_version(changelog: Path) -> str:
    """The first released heading of CHANGELOG.md, as ``utils.helpers.get_app_version()`` reads it."""
    if not changelog.is_file():
        raise SetupError(f'{shown_path(changelog)} is missing')
    for line in changelog.read_text(encoding='utf-8').splitlines():
        match = CHANGELOG_VERSION.match(line.strip())
        if match:
            return match.group(1)
    raise SetupError(f'{shown_path(changelog)} has no released version heading')


def released_versions(changelog: Path) -> list[str]:
    """Every released ``## [x.y.z]`` heading of CHANGELOG.md, newest first (``[Unreleased]`` is not one)."""
    if not changelog.is_file():
        raise SetupError(f'{shown_path(changelog)} is missing')
    found = (CHANGELOG_VERSION.match(line.strip()) for line in changelog.read_text(encoding='utf-8').splitlines())
    return [match.group(1) for match in found if match]


PRIVATE_PATTERNS_NAME = 'forbidden-private.txt'


def load_patterns(path: Path) -> list[tuple[re.Pattern, str]]:
    """``forbidden.txt``: one regular expression per line (case-insensitive), optionally followed by two spaces, ``#``,
    a space and the reason. Lines starting with ``#`` are comments. Shared with check_site.py / check_public.py.

    Reading ``forbidden.txt`` also reads ``forbidden-private.txt`` next to it when that file exists: the company, host
    and project names live there, in a file the public export leaves out. Without it only the public patterns apply."""
    if not path.is_file():
        raise SetupError(f'{shown_path(path)} is missing')
    private = path.with_name(PRIVATE_PATTERNS_NAME)
    sources = [path, private] if path.name == 'forbidden.txt' and private.is_file() else [path]
    patterns = []
    for source in sources:
        patterns += _read_patterns(source)
    return patterns


def _read_patterns(path: Path) -> list[tuple[re.Pattern, str]]:
    patterns = []
    for number, raw in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
        line = raw.rstrip()
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        pattern, _, reason = line.partition(REASON_SEPARATOR)
        try:
            patterns.append((re.compile(pattern.strip(), re.IGNORECASE), reason.strip() or pattern.strip()))
        except re.error as exc:
            raise SetupError(f'{shown_path(path)}:{number}: not a regular expression ({exc})') from None
    return patterns


OPERATOR_PAGES_NAME = 'operator_pages.txt'


def load_operator_pages(tools_dir: Path) -> tuple[frozenset, frozenset]:
    """``operator_pages.txt``: the installation pages (``page <path below content/<lang>, without .md>``) and the
    forbidden patterns allowed on them alone (``allow <pattern>``). No file means no allowance. An ``allow`` line that
    is not, character for character, a pattern of ``forbidden.txt`` or ``forbidden-public.txt`` is refused: a mistyped
    line must not read as a rule that is off."""
    path = tools_dir / OPERATOR_PAGES_NAME
    if not path.is_file():
        return frozenset(), frozenset()
    pages, allowed = set(), {}
    for number, raw in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        kind, _, value = line.partition(' ')
        value = value.strip()
        if kind == 'page' and value:
            pages.add(value)
        elif kind == 'allow' and value:
            allowed[value] = number
        else:
            raise SetupError(f'{shown_path(path)}:{number}: expected "page <path>" or "allow <pattern>"')
    known = set()
    for name in ('forbidden.txt', 'forbidden-public.txt'):
        if (tools_dir / name).is_file():
            known.update(pattern.pattern for pattern, _reason in _read_patterns(tools_dir / name))
    for value, number in allowed.items():
        if value not in known:
            raise SetupError(f'{shown_path(path)}:{number}: "{value}" is not a pattern of forbidden.txt or '
                             f'forbidden-public.txt')
    return frozenset(pages), frozenset(allowed)


def load_allow_list(path: Path) -> set:
    """``labels_allow.txt`` / ``keys_allow.txt``: one entry per line, then two spaces, ``#``, a space and the reason."""
    if not path.is_file():
        return set()
    entries = set()
    for raw in path.read_text(encoding='utf-8').splitlines():
        if not raw.strip() or raw.lstrip().startswith('#'):
            continue
        entries.add(raw.partition(REASON_SEPARATOR)[0].strip())
    return entries


class _TolerantLoader(yaml.SafeLoader):
    """Reads mkdocs.yml files, whose tags (!!python/name, !relative) the lint does not need."""


_TolerantLoader.add_multi_constructor('', lambda loader, suffix, node: None)
_TolerantLoader.add_multi_constructor('tag:yaml.org,2002:python/', lambda loader, suffix, node: None)


def nav_paths(items) -> list[str]:
    paths = []
    for item in items or []:
        if isinstance(item, str):
            paths.append(item)
        elif isinstance(item, dict):
            for value in item.values():
                if isinstance(value, list):
                    paths.extend(nav_paths(value))
                elif isinstance(value, str):
                    paths.append(value)
    return paths


def shot_names(path: Path) -> set:
    if not path.is_file():
        return set()
    data = yaml.safe_load(path.read_text(encoding='utf-8')) or {}
    shots = data.get('shots') if isinstance(data, dict) else None
    return {str(shot['name']).strip('/') for shot in shots or [] if isinstance(shot, dict) and shot.get('name')}


# --- text helpers ------------------------------------------------------------------------------------------------------

def slugify(text: str) -> str:
    """The id MkDocs' toc extension gives a heading (``markdown.extensions.toc.slugify``)."""
    try:
        from markdown.extensions.toc import slugify as toc_slugify
    except ImportError:
        value = unicodedata.normalize('NFKD', text).encode('ascii', 'ignore').decode('ascii')
        value = re.sub(r'[^\w\s-]', '', value).strip().lower()
        return re.sub(r'[-\s]+', '-', value)
    return toc_slugify(text, '-')


def heading_text(text: str) -> str:
    """The visible text of a heading: links, code and emphasis markers removed."""
    text = re.sub(r'!?\[([^\]]*)\]\([^)]*\)', r'\1', text)
    text = re.sub(r'`+', '', text)
    text = re.sub(r'(\*\*|__|\*|_(?=\S))', '', text)
    return re.sub(r'<[^>]+>', '', text).strip()


def turkish_lower(text: str) -> str:
    return text.replace('İ', 'i').replace('I', 'ı').lower()


@dataclass
class Page:
    lang: str
    rel: str
    path: Path
    text: str
    meta: dict | None
    meta_error: str | None
    meta_lines: dict
    body_start: int                 # 1-based line number of the first body line
    lines: list                     # every line of the file
    prose: list                     # (line number, text) of body lines outside code blocks, comments masked
    long_lines: list = dataclass_field(default_factory=list)   # line numbers of body lines over MAX_LINE (LEN-02)

    def line_of(self, field: str) -> int:
        return self.meta_lines.get(field, 1)


def read_page(lang: str, rel: str, path: Path) -> Page:
    text = path.read_text(encoding='utf-8')
    lines = text.split('\n')
    meta, meta_error, meta_lines, body_start = None, None, {}, 1
    match = FRONT_MATTER.match(text)
    if not match:
        meta_error = 'the file does not start with a "---" front matter block.'
    else:
        block = match.group(1) or ''
        body_start = text[:match.end()].count('\n') + 1
        for number, line in enumerate(block.split('\n'), 2):
            key = re.match(r'^([A-Za-z_][\w-]*)\s*:', line)
            if key:
                meta_lines.setdefault(key.group(1), number)
        try:
            meta = yaml.safe_load(block) if block.strip() else {}
        except yaml.YAMLError as exc:
            meta_error = f'the front matter is not valid YAML ({str(exc).splitlines()[0]}).'
            meta = None
        if meta is not None and not isinstance(meta, dict):
            meta_error, meta = 'the front matter is not a set of "field: value" lines.', None
    prose = prose_lines(lines, body_start)
    long_lines = [number for number in range(body_start, len(lines) + 1) if len(lines[number - 1]) > MAX_LINE]
    if long_lines:
        # Not read by the checks below: some of their patterns cost more than linear time on hostile text.
        skipped = set(long_lines)
        prose = [(number, '' if number in skipped else line) for number, line in prose]
    return Page(lang, rel, path, text, meta, meta_error, meta_lines, body_start, lines, prose, long_lines)


def prose_lines(lines: list, body_start: int) -> list:
    """Body lines that are not inside a fenced code block, with HTML comments blanked out."""
    out, fence = [], None
    in_comment = False
    for number in range(body_start, len(lines) + 1):
        line = lines[number - 1]
        opener = FENCE.match(line)
        if fence:
            if opener and opener.group(1)[0] == fence[0] and len(opener.group(1)) >= len(fence) \
                    and not line.strip()[len(opener.group(1)):].strip():
                fence = None
            continue
        if opener:
            fence = opener.group(1)
            continue
        # HTML comments (also across lines) are not text.
        cleaned = ''
        rest = line
        while rest:
            if in_comment:
                end = rest.find('-->')
                if end < 0:
                    rest = ''
                    break
                rest, in_comment = rest[end + 3:], False
            start = rest.find('<!--')
            if start < 0:
                cleaned += rest
                break
            cleaned += rest[:start]
            rest, in_comment = rest[start + 4:], True
        out.append((number, cleaned))
    return out


def code_spans(text: str) -> list:
    """``(start, end, inner)`` of each inline code span: a run of n backticks up to the next run of exactly n. One pass
    (the regular expression this replaces backtracked: 600 backticks took seconds and the cost grew with the cube)."""
    runs = [(m.start(), m.end()) for m in BACKTICK_RUN.finditer(text)]
    next_same, last_seen = [None] * len(runs), {}
    for index in range(len(runs) - 1, -1, -1):
        length = runs[index][1] - runs[index][0]
        next_same[index] = last_seen.get(length)
        last_seen[length] = index
    spans, index = [], 0
    while index < len(runs):
        closer = next_same[index]
        if closer is None:
            index += 1
            continue
        start, end = runs[index][0], runs[closer][1]
        spans.append((start, end, text[runs[index][1]:runs[closer][0]]))
        index = closer + 1
    return spans


def without_code(text: str) -> str:
    spans = code_spans(text)
    if not spans:
        return text
    out, position = [], 0
    for start, end, _inner in spans:
        out.append(text[position:start])
        out.append(' ' * (end - start))
        position = end
    out.append(text[position:])
    return ''.join(out)


def headings(page: Page) -> list:
    """(line, level, text, explicit id or None) for every ATX heading outside code blocks."""
    found = []
    for number, line in page.prose:
        match = HEADING.match(line)
        if not match:
            continue
        text, explicit = match.group(2), None
        id_match = HEADING_ID.search(text)
        if id_match:
            attrs = id_match.group(1).split()
            ids = [a[1:] for a in attrs if a.startswith('#')]
            if ids:
                explicit = ids[0]
            text = text[:id_match.start()]
        found.append((number, len(match.group(1)), text.strip(), explicit))
    return found


def heading_ids(heads: list) -> list:
    """The id each heading gets: its explicit {#id}, else the toc slug, made unique as the toc extension does."""
    seen, ids = set(), []
    for _number, _level, text, explicit in heads:
        value = explicit or slugify(heading_text(text))
        if not explicit:
            base, n = value, 1
            while value in seen:
                value, n = f'{base}_{n}', n + 1
        seen.add(value)
        ids.append(value)
    return ids


# --- the lint ----------------------------------------------------------------------------------------------------------

class Labels:
    """Texts the dashboard shows: exact strings, and msgids with placeholders as patterns."""

    def __init__(self, texts):
        self.exact = set()
        self.patterns: dict = {}      # first three characters -> [the fixed parts of a message with placeholders]
        for text in texts:
            text = text.strip()
            if not text:
                continue
            self.exact.add(text)
            if PLACEHOLDER.search(text) and len(text) <= 120:
                parts = tuple(PLACEHOLDER.split(text))
                self.patterns.setdefault(parts[0][:3], []).append(parts)

    def __contains__(self, text: str) -> bool:
        if text in self.exact or any(text + tail in self.exact for tail in (':', '…', '...', '?')):
            return True
        candidates = self.patterns.get(text[:3], []) + self.patterns.get('', [])
        return any(self.fits(parts, text) for parts in candidates)

    @staticmethod
    def fits(parts: tuple, text: str) -> bool:
        """Whether ``text`` is the message whose fixed parts are ``parts``, each placeholder standing for one character
        or more (the pattern ``part.+?part...\\Z`` without its backtracking: the leftmost place for each part is the best
        one, so the cost is one search per part)."""
        first, last = parts[0], parts[-1]
        if not text.startswith(first) or not text.endswith(last):
            return False
        position = len(first)
        for part in parts[1:-1]:
            found = text.find(part, position + 1)
            if found < 0:
                return False
            position = found + len(part)
        return len(text) - len(last) >= position + 1


class Lint:
    def __init__(self, userdocs: Path, inventory: Path | None = None, catalogue: Path | None = None,
                 glossary: Path | None = None, changelog: Path | None = None, today: date | None = None):
        self.userdocs = userdocs
        self.content = userdocs / 'content'
        self.findings: list[Finding] = []
        inventory = inventory or userdocs / 'inventory.json'
        if not inventory.is_file():
            raise SetupError(f'{shown_path(inventory)} is missing. It is generated on the test VM (see '
                             f'userdocs/tools/build_inventory.py); ask the organizer, do not write it by hand')
        try:
            self.inventory = json.loads(inventory.read_text(encoding='utf-8'))
        except ValueError as exc:
            raise SetupError(f'{shown_path(inventory)} is not valid JSON ({exc})') from None
        self.endpoints = self.inventory.get('endpoints') or {}
        self.settings = self.inventory.get('settings') or {}
        roles = self.inventory.get('roles') or {}
        self.audiences = set(roles.get('app') or ()) | set(roles.get('project') or ()) | {EVERYONE}
        msgids, msgstrs = read_po(catalogue or REPO_ROOT / 'translations' / 'tr' / 'LC_MESSAGES' / 'messages.po')
        self.en_labels = Labels(msgids)
        # The Turkish of every UI text, the enum labels' (inventory "enum_labels") included: they are msgids too.
        self.tr_labels = Labels(msgstrs)
        self.glossary = read_glossary(glossary or REPO_ROOT / 'docs' / 'i18n-glossary.md')
        self.version = running_version(changelog or REPO_ROOT / 'CHANGELOG.md')
        self.releases = released_versions(changelog or REPO_ROOT / 'CHANGELOG.md')
        self.forbidden = load_patterns(userdocs / 'tools' / 'forbidden.txt')
        self.operator_pages, self.operator_allowed = load_operator_pages(userdocs / 'tools')
        self.labels_allowed = load_allow_list(userdocs / 'tools' / 'labels_allow.txt')
        self.keys_allowed = load_allow_list(userdocs / 'tools' / 'keys_allow.txt')
        self.shots = shot_names(userdocs / 'shots.yml')
        self.today = today or date.today()
        self.app_rules = [self._rule_pattern(rule) for entry in self.endpoints.values() for rule in entry.get('rules', ())]

    # -- reporting

    def report(self, path, line: int, code: str, message: str):
        self.findings.append(Finding(shown_path(path) if isinstance(path, Path) else path, line, code, message))

    # -- discovery

    def pages(self, lang: str) -> dict:
        root = self.content / lang
        found = {}
        if not root.is_dir():
            return found
        for path in sorted(root.rglob('*.md')):
            rel = path.relative_to(root)
            if SKIP_DIRS.intersection(rel.parts[:-1]):
                continue
            found[rel.as_posix()] = path
        return found

    def snippets(self) -> list:
        return [p for lang in LANGUAGES for d in ('_snippets', '_generated')
                for p in sorted((self.content / lang / d).rglob('*.md')) if (self.content / lang / d).is_dir()]

    # -- run

    def run(self, only: set | None = None) -> list[Finding]:
        """Lint every page, or only the pages whose relative path is in ``only`` (both languages)."""
        files = {lang: self.pages(lang) for lang in LANGUAGES}
        pages = {}
        for lang in LANGUAGES:
            for rel, path in files[lang].items():
                if only is None or rel in only:
                    pages[(lang, rel)] = read_page(lang, rel, path)
        for page in pages.values():
            self.check_page(page)
        for rel in sorted({rel for _lang, rel in pages}):
            en, tr = pages.get(('en', rel)), pages.get(('tr', rel))
            if en and tr:
                self.check_parity(en, tr)
            else:
                existing = en or tr
                other = 'tr' if existing.lang == 'en' else 'en'
                self.report(existing.path, 1, 'PAR-01',
                            f'there is no {other} page userdocs/content/{other}/{rel}.')
        self.check_nav(files, only)
        if only is None:
            for path in self.snippets():
                self.check_forbidden(path, path.read_text(encoding='utf-8').split('\n'))
        return self.findings

    # -- one page

    def check_page(self, page: Page):
        self.check_forbidden(page.path, page.lines)
        if page.meta is None:
            self.report(page.path, 1, 'FM-01', page.meta_error or 'the front matter cannot be read.')
            return
        self.check_front_matter(page)
        for number in page.long_lines:
            self.report(page.path, number, 'LEN-02', f'the line has {len(page.lines[number - 1])} characters.')
        self.check_references(page)
        self.check_labels(page)
        self.check_images(page)
        self.check_links(page)
        self.check_size(page)

    def check_front_matter(self, page: Page):
        meta = page.meta
        missing = [field for field in REQUIRED_FIELDS if field not in meta]
        for field in missing:
            self.report(page.path, 1, 'FM-02', f'front matter has no "{field}".')
        if 'type' in meta and meta['type'] not in PAGE_TYPES:
            self.report(page.path, page.line_of('type'), 'FM-03', f'type is {meta["type"]!r}.')
        if 'audience' in meta:
            audience = meta['audience']
            if not isinstance(audience, list) or not audience:
                self.report(page.path, page.line_of('audience'), 'FM-04',
                            f'audience must be a non-empty list, not {audience!r}.')
            else:
                for value in audience:
                    if value not in self.audiences:
                        self.report(page.path, page.line_of('audience'), 'FM-04',
                                    f'audience names {value!r}; allowed: {", ".join(sorted(self.audiences))}.')
                if EVERYONE in audience and len(audience) > 1:
                    self.report(page.path, page.line_of('audience'), 'FM-04',
                                'audience has "everyone" together with other values; use one or the other.')
        if 'verified' in meta:
            verified = str(meta['verified']) if meta['verified'] is not None else ''
            match = VERSION.match(verified)
            if not match:
                self.report(page.path, page.line_of('verified'), 'FM-05',
                            f'verified is {meta["verified"]!r}, not a version like {self.version}.')
            elif self._version(verified) > self._version(self.version):
                self.report(page.path, page.line_of('verified'), 'FM-05',
                            f'verified is {verified}, newer than the running version {self.version} (CHANGELOG.md).')
            elif self._releases_since(verified) > AGE_LIMIT:
                self.report(page.path, page.line_of('verified'), 'AGE-01',
                            f'verified is {verified}, {self._releases_since(verified)} releases before the running '
                            f'version {self.version} (limit {AGE_LIMIT}).')
        if 'updated' in meta:
            updated = meta['updated']
            if isinstance(updated, datetime):
                updated = updated.date()
            if isinstance(updated, str):
                try:
                    updated = date.fromisoformat(updated)
                except ValueError:
                    pass
            if not isinstance(updated, date):
                self.report(page.path, page.line_of('updated'), 'FM-06', f'updated is {meta["updated"]!r}.')
            elif updated > self.today + timedelta(days=1):
                self.report(page.path, page.line_of('updated'), 'FM-06', f'updated is {updated}, after today.')
        if 'public' in meta and not isinstance(meta['public'], bool):
            self.report(page.path, page.line_of('public'), 'FM-07',
                        f'public is {meta["public"]!r}, not the boolean true or false.')
        for field in LIST_FIELDS[1:]:
            if field in meta and meta[field] is not None and not isinstance(meta[field], list):
                code = 'REF-01' if field == 'endpoints' else 'REF-02'
                self.report(page.path, page.line_of(field), code, f'{field} must be a list ([] when empty).')

    def check_references(self, page: Page):
        meta = page.meta
        endpoints = meta.get('endpoints') if isinstance(meta.get('endpoints'), list) else []
        for endpoint in endpoints:
            entry = self.endpoints.get(str(endpoint))
            if entry is None:
                self.report(page.path, page.line_of('endpoints'), 'REF-01',
                            f'{endpoint!r} is not an endpoint of the dashboard.')
            elif entry.get('api'):
                self.report(page.path, page.line_of('endpoints'), 'REF-05',
                            f'{endpoint} answers {", ".join(entry.get("rules", []))}.')
        listed = meta.get('settings') if isinstance(meta.get('settings'), list) else []
        for key in listed:
            if str(key) not in self.settings:
                self.report(page.path, page.line_of('settings'), 'REF-02',
                            f'{key!r} is not a setting of the dashboard.')
        enabled_by = meta.get('enabled_by')
        if enabled_by not in (None, ''):
            entry = self.settings.get(str(enabled_by))
            if entry is None:
                self.report(page.path, page.line_of('enabled_by'), 'REF-04',
                            f'{enabled_by!r} is not a setting of the dashboard.')
            elif entry.get('type') != 'bool':
                self.report(page.path, page.line_of('enabled_by'), 'REF-04',
                            f'{enabled_by} is a {entry.get("type")} setting, not an on/off switch.')
        named = {str(key) for key in listed} | ({str(enabled_by)} if enabled_by else set())
        reported = set()
        for number, line in page.prose:
            for _start, _end, inner in code_spans(line):
                key = inner.strip()
                if not SETTING_KEY.match(key) or '_' not in key or key in reported or key in self.keys_allowed:
                    continue
                if key in self.settings:
                    if key not in named:
                        reported.add(key)
                        self.report(page.path, number, 'REF-03',
                                    f'`{key}` is named here but front matter settings: does not list it.')
                else:
                    reported.add(key)
                    self.report(page.path, number, 'REF-03', f'`{key}` is not a setting of the dashboard.')

    def check_labels(self, page: Page):
        labels, code = (self.en_labels, 'LBL-01') if page.lang == 'en' else (self.tr_labels, 'LBL-02')
        where = 'msgid' if page.lang == 'en' else 'msgstr'
        for number, line in page.prose:
            if HEADING.match(line):
                continue
            for match in BOLD.finditer(without_code(line)):
                bold = re.sub(r'\[([^\]]*)\]\([^)]*\)', r'\1', match.group(1)).strip()
                if MENU_SEPARATOR in bold:
                    parts = [part.strip() for part in bold.split(MENU_SEPARATOR)]
                elif LABEL_MIN <= len(bold) <= LABEL_MAX and '.' not in bold:
                    parts = [bold]
                else:
                    continue
                for part in parts:
                    text = part.rstrip(':').strip()
                    if not text or text in self.labels_allowed or part in self.labels_allowed or text in labels:
                        continue
                    self.report(page.path, number, code,
                                f'**{part}** is not a {where} of translations/tr/LC_MESSAGES/messages.po.')

    def patterns_for(self, path: Path) -> list:
        """The forbidden patterns of one file: an installation page (operator_pages.txt) may hold its commands."""
        operator = {self.content / lang / f'{page}.md' for lang in LANGUAGES for page in self.operator_pages}
        if path not in operator:
            return self.forbidden
        return [item for item in self.forbidden if item[0].pattern not in self.operator_allowed]

    def check_forbidden(self, path: Path, lines: list):
        patterns = self.patterns_for(path)
        for number, line in enumerate(lines, 1):
            for pattern, reason in patterns:
                match = pattern.search(line)
                if match:
                    self.report(path, number, 'FORB-01', f'"{match.group(0)}": {reason}.')

    def check_images(self, page: Page):
        light, dark = {}, {}
        lang_root = self.content / page.lang
        img_root = lang_root / 'img'
        for number, line in page.prose:
            for match in IMAGE.finditer(without_code(line)):
                target = match.group(1)
                if re.match(r'^(?:[a-z][a-z0-9+.-]*:)?//', target, re.I) or target.lower().startswith('data:'):
                    self.report(page.path, number, 'IMG-01', f'{target} is not a local image.')
                    continue
                address, _, fragment = target.partition('#')
                resolved = (page.path.parent / address).resolve()
                if fragment == 'only-light':
                    light[self._variant_base(resolved, '')] = (number, address)
                elif fragment == 'only-dark':
                    dark[self._variant_base(resolved, '-dark')] = (number, address)
                if resolved.is_file():
                    continue
                try:
                    name = resolved.relative_to(img_root.resolve()).with_suffix('').as_posix()
                except ValueError:
                    self.report(page.path, number, 'IMG-01', f'{address} does not exist.')
                    continue
                name = name[:-len('-dark')] if name.endswith('-dark') else name
                if name not in self.shots:
                    self.report(page.path, number, 'IMG-01',
                                f'{address} does not exist and userdocs/shots.yml has no shot named {name!r}.')
        for base, (number, address) in light.items():
            if base not in dark:
                self.report(page.path, number, 'IMG-02', f'{address}#only-light has no -dark.png#only-dark line.')
        for base, (number, address) in dark.items():
            if base not in light:
                self.report(page.path, number, 'IMG-02', f'{address}#only-dark has no #only-light line.')

    @staticmethod
    def _variant_base(path: Path, suffix: str) -> str:
        stem = path.stem[:-len(suffix)] if suffix and path.stem.endswith(suffix) else path.stem
        return (path.parent / stem).as_posix()

    def check_links(self, page: Page):
        for number, line in page.prose:
            text = without_code(line)
            targets = [m.group('target') for m in LINK.finditer(text)]
            definition = REF_DEFINITION.match(text)
            if definition:
                targets.append(definition.group('target'))
            targets += [m.group('target') for m in HTML_HREF.finditer(text)]
            for target in targets:
                if target.startswith('app:'):
                    path = target[len('app:'):]
                    if not self._app_path_exists(path):
                        self.report(page.path, number, 'LNK-02', f'{target} is not a page of the dashboard.')
                elif target.startswith('/') and not target.startswith('//'):
                    self.report(page.path, number, 'LNK-01',
                                f'{target} is an absolute path; did you mean app:{target}?')

    def check_size(self, page: Page):
        words = sum(len(WORD.findall(without_code(line))) for _number, line in page.prose)
        if words > MAX_WORDS:
            self.report(page.path, page.body_start, 'LEN-01', f'the page has {words} words.')
        admonitions = [number for number, line in page.prose if ADMONITION.match(line)]
        if len(admonitions) > MAX_ADMONITIONS:
            self.report(page.path, admonitions[MAX_ADMONITIONS], 'ADM-01', f'the page has {len(admonitions)} admonitions.')

    # -- two languages

    def check_parity(self, en: Page, tr: Page):
        if en.meta is not None and tr.meta is not None:
            for field in PARITY_FIELDS:
                a, b = en.meta.get(field), tr.meta.get(field)
                if field in LIST_FIELDS and isinstance(a, list) and isinstance(b, list):
                    a, b = sorted(map(str, a)), sorted(map(str, b))
                if (a in (None, '') and b in (None, '')) or a == b:
                    continue
                self.report(tr.path, tr.line_of(field), 'PAR-04',
                            f'{field} is {b!r} here and {a!r} on {shown_path(en.path)}.')
        en_heads, tr_heads = headings(en), headings(tr)
        same_tree = [h[1] for h in en_heads] == [h[1] for h in tr_heads]
        if not same_tree:
            index = next((i for i, (a, b) in enumerate(zip(en_heads, tr_heads)) if a[1] != b[1]),
                         min(len(en_heads), len(tr_heads)))
            line = tr_heads[index][0] if index < len(tr_heads) else (tr_heads[-1][0] if tr_heads else 1)
            en_desc = (f'"{"#" * en_heads[index][1]} {en_heads[index][2]}" (line {en_heads[index][0]})'
                       if index < len(en_heads) else 'no further heading')
            self.report(tr.path, line, 'PAR-02',
                        f'{len(tr_heads)} headings here, {len(en_heads)} on {shown_path(en.path)}; the first '
                        f'difference is heading {index + 1}, where the English page has {en_desc}.')
        en_ids = heading_ids(en_heads) if same_tree else []   # ids pair up only when the trees do
        for (number, level, text, explicit), en_id, en_head in zip(tr_heads, en_ids, en_heads):
            if explicit is None:
                self.report(tr.path, number, 'PAR-03', f'"{text}" has no {{#id}}; write {{#{en_id}}}.')
            elif explicit != en_id:
                self.report(tr.path, number, 'PAR-03', f'"{text}" has {{#{explicit}}}; the English heading '
                                                        f'"{en_head[2]}" has the id {en_id}.')
        self.check_glossary(en, tr)

    def check_glossary(self, en: Page, tr: Page):
        en_text = '\n'.join(without_code(line) for _n, line in en.prose)
        tr_text = turkish_lower(' '.join(without_code(line) for _n, line in tr.prose))
        tr_heads = headings(tr)
        line = tr_heads[0][0] if tr_heads else tr.body_start
        for english, alternatives in self.glossary:
            if len(english) < 4 or not self._uses_term(en_text, english):
                continue
            if not any(self._has_turkish(tr_text, turkish) for turkish in alternatives):
                self.report(tr.path, line, 'TR-01',
                            f'the English page says "{english}"; the glossary\'s Turkish '
                            f'"{" / ".join(alternatives)}" is not here.')

    @staticmethod
    def _uses_term(text: str, english: str) -> bool:
        """A term of several words, in any case; a single word only capitalised in mid-sentence (used as a name: "the
        Triage queue", "open Findings"), so ordinary words ("read", "next") and sentence starts do not count."""
        if ' ' in english:
            return re.search(r'(?<!\w)' + re.escape(english) + r'(?!\w)', text, re.I) is not None
        for match in re.finditer(r'(?<!\w)' + re.escape(english) + r'(?!\w)', text):
            before = text[:match.start()].rstrip(' *_["(')
            if before and not before.endswith(('\n', '.', '!', '?', ':', '#', '-', '|', '>')) \
                    and not re.search(r'(?:^|\n)\s*(?:\d+\.|[-*+])?$', before):
                return True
        return False

    @staticmethod
    def _has_turkish(text: str, turkish: str) -> bool:
        stems = [word[:5] for word in WORD.findall(turkish_lower(turkish))]
        return bool(stems) and all(stem in text for stem in stems)

    # -- nav

    def check_nav(self, files: dict, only: set | None):
        navs = {}
        for lang in LANGUAGES:
            config_path = self.userdocs / f'mkdocs.{lang}.yml'
            if not config_path.is_file():
                raise SetupError(f'{shown_path(config_path)} is missing')
            config = yaml.load(config_path.read_text(encoding='utf-8'), Loader=_TolerantLoader) or {}
            navs[lang] = nav_paths(config.get('nav'))
            listed = set(navs[lang])
            for rel, path in files[lang].items():
                if (only is None or rel in only) and rel not in listed:
                    self.report(path, 1, 'NAV-01', f'{rel} is not in the nav of {shown_path(config_path)}.')
            for rel in navs[lang]:
                if rel not in files[lang] and (only is None or rel in only):
                    self.report(config_path, self._line_in(config_path, rel), 'NAV-01',
                                f'nav names {rel}, which does not exist under userdocs/content/{lang}/.')
        if set(navs['en']) != set(navs['tr']):
            only_en = sorted(set(navs['en']) - set(navs['tr']))
            only_tr = sorted(set(navs['tr']) - set(navs['en']))
            config_path = self.userdocs / 'mkdocs.tr.yml'
            self.report(config_path, 1, 'NAV-02',
                        f'only in the English nav: {", ".join(only_en) or "-"}; only in the Turkish nav: '
                        f'{", ".join(only_tr) or "-"}.')

    @staticmethod
    def _line_in(path: Path, needle: str) -> int:
        for number, line in enumerate(path.read_text(encoding='utf-8').split('\n'), 1):
            if needle in line:
                return number
        return 1

    # -- versions and rules

    @staticmethod
    def _version(text: str) -> tuple:
        match = VERSION.match(text.split('-')[0].split('+')[0])
        return tuple(int(part) for part in match.groups()) if match else (0, 0, 0)

    def _releases_since(self, verified: str) -> int:
        """The released CHANGELOG.md headings newer than ``verified``."""
        return sum(1 for release in self.releases if self._version(release) > self._version(verified))

    @staticmethod
    def _rule_pattern(rule: str) -> re.Pattern:
        out, position = [], 0
        for match in FLASK_CONVERTER.finditer(rule):
            out.append(re.escape(rule[position:match.start()]))
            converter, args = match.group('conv') or 'default', match.group('conv_args') or ''
            if converter == 'int':
                out.append(r'\d+')
            elif converter == 'float':
                out.append(r'\d+(?:\.\d+)?')
            elif converter == 'path':
                out.append(r'.+')
            elif converter == 'uuid':
                out.append(r'[0-9a-fA-F-]{32,36}')
            elif converter == 'any':
                choices = [c.strip().strip('\'"') for c in args.split(',')]
                out.append('(?:' + '|'.join(re.escape(c) for c in choices if c) + ')')
            else:
                out.append(r'[^/]+')
            position = match.end()
        out.append(re.escape(rule[position:]))
        return re.compile(''.join(out).rstrip('/') + r'/?\Z')

    def _app_path_exists(self, path: str) -> bool:
        path = re.split(r'[?#]', path, maxsplit=1)[0]
        if not path.startswith('/') or path.startswith('//'):
            return False
        return any(pattern.match(path) for pattern in self.app_rules)


# --- command line ------------------------------------------------------------------------------------------------------

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='The user guide\'s honesty lint (DOCS-INFRA-02).')
    parser.add_argument('--page', action='append', type=Path, default=[],
                        help='lint only this page (and its twin in the other language); may be repeated')
    parser.add_argument('--json', action='store_true', help='print the findings as JSON')
    parser.add_argument('--warnings-as-errors', action='store_true',
                        help='exit 1 on warnings too (CI); TR-01 and AGE-01 stay advisory')
    parser.add_argument('--list-codes', action='store_true', help='print every check and how to fix it')
    parser.add_argument('--userdocs', type=Path, default=USERDOCS_DIR, help=argparse.SUPPRESS)
    parser.add_argument('--inventory', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--catalogue', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--glossary', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--changelog', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--today', type=date.fromisoformat, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if args.list_codes:
        for code, (severity, meaning, fix) in CODES.items():
            print(f'{code} ({severity}{", advisory" if code in ADVISORY else ""}): {meaning}.\n    Fix: {fix}.')
        return 0

    only = None
    if args.page:
        only = set()
        for page in args.page:
            resolved = page.resolve()
            try:
                rel = resolved.relative_to((args.userdocs / 'content').resolve())
            except ValueError:
                print(f'docs_lint: {page} is not under {shown_path(args.userdocs / "content")}', file=sys.stderr)
                return 2
            if rel.parts[0] not in LANGUAGES:
                print(f'docs_lint: {page} is not under content/en/ or content/tr/', file=sys.stderr)
                return 2
            only.add(Path(*rel.parts[1:]).as_posix())

    try:
        lint = Lint(args.userdocs, inventory=args.inventory, catalogue=args.catalogue, glossary=args.glossary,
                    changelog=args.changelog, today=args.today)
        findings = lint.run(only)
    except SetupError as exc:
        print(f'docs_lint: cannot run: {exc}', file=sys.stderr)
        return 2

    findings.sort(key=lambda f: (f.path, f.line, f.code))
    errors = [f for f in findings if f.severity == ERROR]
    warnings = [f for f in findings if f.severity == WARNING]
    failing = errors + ([f for f in warnings if f.code not in ADVISORY] if args.warnings_as_errors else [])
    if args.json:
        print(json.dumps({'findings': [dict(asdict(f), severity=f.severity) for f in findings],
                          'errors': len(errors), 'warnings': len(warnings)}, indent=1, ensure_ascii=False))
    else:
        for finding in findings:
            print(finding.render())
        print(f'docs_lint: {len(errors)} error(s), {len(warnings)} warning(s); running version {lint.version}. '
              f'`python userdocs/tools/docs_lint.py --list-codes` explains every code.', file=sys.stderr)
    return 1 if failing else 0


if __name__ == '__main__':
    sys.exit(main())
