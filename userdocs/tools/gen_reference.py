#!/usr/bin/env python3
"""The user guide's generated reference parts (DOCS-INFRA-05): what is written once from the code, never by hand.

    python userdocs/tools/gen_reference.py                  # writes userdocs/content/{en,tr}/_generated/*.md
    python userdocs/tools/gen_reference.py --strict-translations   # a text without Turkish stops the run (exit 1)

Run it before every ``mkdocs build`` (the image's ``userdocs`` stage, CI's ``docs-check`` and ``mkdocs serve`` all
do). The output is **not committed** (``.gitignore``): it is rebuilt from its sources each time, so it cannot be older
than the code.

Four files per language, ``userdocs/content/<lang>/_generated/``:

- ``settings-table.md``: every setting of ``userdocs/inventory.json``, grouped by the page it lives on and its
  section; label, key, type, default, who edits it, description. A secret is "written, never shown". The keys that stay
  in the environment (``source: env``) come last, in a table of their own.
- ``release-notes.md``: the entries of ``services/whats_new.py`` (``ENTRIES``), newest version first. An entry of a
  version that ``CHANGELOG.md`` has not released (``## [Unreleased]`` content, ``get_app_version()``'s rule: the first
  released heading) is left out, because an installation never shows what it has not got.
- ``glossary-table.md``: the tables of ``docs/i18n-glossary.md`` merged into one alphabetical table, then the "Kept in
  English" terms in a table of their own.
- ``roles-table.md``: the application roles and the project access levels of the inventory.

A page includes one with ``--8<-- "_generated/settings-table.md"`` (``pymdownx.snippets`` in ``mkdocs.base.yml``
resolves it from the language's docs directory). The files carry no level-1 heading; their headings start at level 2.

Sources, all read as files (no ``create_app()``, no database, nothing imported from the application, so the docs
group of the image is enough): ``userdocs/inventory.json``, ``services/whats_new.py`` (parsed with ``ast``),
``CHANGELOG.md``, ``docs/i18n-glossary.md``, ``translations/tr/LC_MESSAGES/messages.po``, ``userdocs/tools/forbidden.txt``.
Turkish text comes from the catalogue; a text with no Turkish there is written in English and reported as ``GEN-01``.
Warnings never stop the run unless ``--strict-translations`` is given.

The page decorations the hook ``tools/hooks.py`` prints (the ``enabled_by`` notice under the title and the "Verified
against" line at the end of a page) are written here too (``decorate_page``), so that they are tested without a build.

Exit code 0 when the files are written (also with warnings), 1 when a generated line contains a pattern of
``forbidden.txt`` or, with ``--strict-translations``, a text has no Turkish, 2 when an input is missing or unreadable.
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
from dataclasses import dataclass
from datetime import date, datetime
from functools import lru_cache
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
USERDOCS_DIR = TOOLS_DIR.parent
REPO_ROOT = USERDOCS_DIR.parent
LANGUAGES = ('en', 'tr')
GENERATED_DIRNAME = '_generated'
FILES = ('settings-table.md', 'release-notes.md', 'glossary-table.md', 'roles-table.md')

CODES = {
    'GEN-01': 'a text the code marks for translation has no Turkish in the catalogue; the English text is written',
    'GEN-02': 'a setting type this generator has no name for; the raw type is written',
    'GEN-03': 'a setting label, default or description matches a rule of the guide (forbidden.txt, a CDN name) and is withheld; a match anywhere else stops the run',
}


class GenError(Exception):
    """An input is missing or unreadable; exit code 2."""


@dataclass
class Inputs:
    inventory: Path = USERDOCS_DIR / 'inventory.json'
    changelog: Path = REPO_ROOT / 'CHANGELOG.md'
    whats_new: Path = REPO_ROOT / 'services' / 'whats_new.py'
    catalogue: Path = REPO_ROOT / 'translations' / 'tr' / 'LC_MESSAGES' / 'messages.po'
    glossary: Path = REPO_ROOT / 'docs' / 'i18n-glossary.md'
    forbidden: Path = USERDOCS_DIR / 'tools' / 'forbidden.txt'


@dataclass
class Problem:
    path: str
    code: str
    message: str

    def line(self) -> str:
        return f'{self.path}: {self.code} {self.message}'


# --- words the generated files use themselves (everything else comes from the code) ------------------------------------

WORDS = {
    'en': {
        'label': 'Label', 'key': 'Key', 'type': 'Type', 'default': 'Default', 'who': 'Who can edit',
        'description': 'Description', 'on': 'On', 'off': 'Off', 'none': '—', 'empty': '(empty)',
        'secret_default': 'Written, never shown', 'nobody': 'Nobody here (set outside the dashboard)',
        'env_heading': 'Environment variables',
        'env_intro': 'These keys are not settings of the dashboard: they belong to the installation, are set outside '
                     'the dashboard and cannot be changed on any settings page. Your administrator or the team that '
                     'installs the dashboard sets them.',
        'released': 'Released', 'for': 'For', 'applies': 'Applies where **{label}** is turned on in **{page}**.',
        'applies_key': 'Applies where `{key}` is turned on.', 'read_more': 'Read more in the guide',
        'english': 'English', 'turkish': 'Turkish', 'note': 'Note', 'kept_heading': 'Kept in English',
        'kept_column': 'Term', 'role': 'Role', 'groups': 'Keycloak group', 'settings_it_edits': 'Settings it can change',
        'of': '{n} of {total}', 'default_role': 'Everyone else (no matching group)', 'rank': 'Rank',
        'level': 'Level', 'roles_heading': 'Application roles', 'levels_heading': 'Project access levels',
        'range': '{minimum}–{maximum}',
        'notice_on': 'on', 'notice_off': 'off',
    },
    'tr': {
        'label': 'Etiket', 'key': 'Anahtar', 'type': 'Tür', 'default': 'Varsayılan', 'who': 'Kim düzenler',
        'description': 'Açıklama', 'on': 'Açık', 'off': 'Kapalı', 'none': '—', 'empty': '(boş)',
        'secret_default': 'Yazılır, gösterilmez', 'nobody': 'Burada kimse (panelin dışında ayarlanır)',
        'env_heading': 'Ortam değişkenleri',
        'env_intro': 'Bu anahtarlar panelin ayarları değildir: kuruluma aittir, panelin dışında ayarlanır ve hiçbir '
                     'ayarlar sayfasından değiştirilemez. Yöneticiniz ya da paneli kuran ekip ayarlar.',
        'released': 'Yayımlandı', 'for': 'Kimler için', 'applies': '**{page}** sayfasında **{label}** açık olan '
                                                                    'kurulumlar için.',
        'applies_key': '`{key}` açık olan kurulumlar için.', 'read_more': 'Rehberde okuyun',
        'english': 'İngilizce', 'turkish': 'Türkçe', 'note': 'Not', 'kept_heading': 'İngilizce kalan terimler',
        'kept_column': 'Terim', 'role': 'Rol', 'groups': 'Keycloak grubu', 'settings_it_edits': 'Değiştirebildiği ayarlar',
        'of': '{total} ayardan {n}', 'default_role': 'Diğer herkes (eşleşen grup yok)', 'rank': 'Sıra',
        'level': 'Seviye', 'roles_heading': 'Uygulama rolleri', 'levels_heading': 'Proje erişim seviyeleri',
        'range': '{minimum}–{maximum}',
        'notice_on': 'açık', 'notice_off': 'kapalı',
    },
}

#: The setting types of ``services/setting_registry.SettingSpec`` plus the page's own and ``env``.
TYPE_NAMES = {
    'en': {'bool': 'On/off', 'int': 'Whole number', 'float': 'Number', 'text': 'Text', 'url': 'Address (URL)',
           'secret': 'Secret', 'enum': 'Choice', 'multi': 'Several choices', 'schedule_time': 'Time of day',
           'duration': 'Duration', 'k8s_quantity': 'Kubernetes quantity', 'k8s_cpu': 'Kubernetes CPU quantity',
           'image_ref': 'Image reference', 'image_digest': 'Image digest', 'image_map': 'Image map',
           'git_ref': 'Git ref', 'k8s_name': 'Kubernetes name', 'k8s_pvc_ref': 'Kubernetes volume claim',
           'k8s_volume_ref': 'Kubernetes volume', 'dns_label': 'DNS label', 'idp_alias': 'Identity provider alias',
           'keycloak_group': 'Keycloak group',
           'env': 'Environment variable'},
    'tr': {'bool': 'Aç/kapat', 'int': 'Tam sayı', 'float': 'Sayı', 'text': 'Metin', 'url': 'Adres (URL)',
           'secret': 'Gizli değer', 'enum': 'Seçim', 'multi': 'Çoklu seçim', 'schedule_time': 'Günün saati',
           'duration': 'Süre', 'k8s_quantity': 'Kubernetes miktarı', 'k8s_cpu': 'Kubernetes CPU miktarı',
           'image_ref': 'İmaj başvurusu', 'image_digest': "İmaj digest'i", 'image_map': 'İmaj eşlemesi',
           'git_ref': 'Git başvurusu', 'k8s_name': 'Kubernetes adı', 'k8s_pvc_ref': 'Kubernetes birim talebi',
           'k8s_volume_ref': 'Kubernetes birimi', 'dns_label': 'DNS etiketi', 'idp_alias': "Kimlik sağlayıcı alias'ı",
           'keycloak_group': 'Keycloak grubu',
           'env': 'Ortam değişkeni'},
}

#: The title of a settings category whose page the sidebar does not link to (``routes/config.py`` ``category_meta``).
#: The sidebar's label is used whenever there is one; a category the inventory has and neither knows stops the run.
CATEGORY_TITLES = {
    'authentication': 'Authentication & SSO', 'mail': 'Mail Configuration',
    'application': 'Application Settings', 'scans': 'Scans', 'ai-review': 'AI Review', 'advisory': 'Advisory',
    'siem': 'SIEM Forwarding', 'branding': 'Instance Branding', 'threat-intel': 'Vulnerability Intelligence',
    'connected-features': 'Connected features',
}

#: Notes of the glossary that talk about how the translation was decided (a ticket id, "user decision", "organizer",
#: "plan"): the glossary is a developer's file and its Note column is written for the translators. Such a note is not
#: printed; every row stays.
INTERNAL_NOTE = re.compile(r"\b[A-Z][A-Z0-9]+-\d+[A-Za-z]?\b|\bNative[A-Z]\w+|\bPlan\s+§"
                           r"|(?i:\b(?:user decision|organizer|the plan|plan's|part \d+|awaiting approval|pending the user)\b"
                           r"|\(user\b)")

HEADER_COMMENT = ('<!-- Generated by userdocs/tools/gen_reference.py (DOCS-INFRA-05) from {sources}. Not committed, '
                  'not edited by hand: change the source and run the script again. -->\n\n')


# --- reading the sources -----------------------------------------------------------------------------------------------

def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding='utf-8')
    except OSError as exc:
        raise GenError(f'cannot read {path}: {exc.strerror or exc}') from None


def load_inventory(path: Path) -> dict:
    try:
        data = json.loads(read_text(path))
    except ValueError as exc:
        raise GenError(f'{path} is not valid JSON: {exc}') from None
    for key in ('settings', 'roles', 'nav', 'enum_labels'):
        if key not in data:
            raise GenError(f'{path} has no "{key}"; regenerate it (userdocs/README.md, "When the inventory is stale")')
    return data


def _po_string(literal: str) -> str:
    try:
        return ast.literal_eval(literal)
    except (ValueError, SyntaxError):
        return literal.strip('"')


_PLACEHOLDER = re.compile(r'%\((\w+)\)([sd])')


class Catalogue:
    """The Turkish catalogue as ``msgid -> msgstr``, plus the ``%(name)s`` messages as patterns.

    Entries with a context, plural forms, fuzzy and obsolete entries and empty translations are left out, as the lint
    does (``docs_lint.read_po``): they are not what the interface shows.
    """

    def __init__(self, text: str):
        self.exact: dict[str, str] = {}
        self.patterns: list[tuple[re.Pattern, str]] = []
        entry: dict = {}
        field_name = None

        def flush():
            if (entry and not entry.get('obsolete') and not entry.get('fuzzy') and 'msgctxt' not in entry
                    and 'msgid_plural' not in entry and entry.get('msgid') and entry.get('msgstr')):
                self._add(entry['msgid'], entry['msgstr'])

        for raw in text.splitlines():
            line = raw.strip()
            if not line:
                flush()
                entry, field_name = {}, None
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
                field_name = match.group(1)
                entry[field_name] = _po_string(match.group(2))
            elif line.startswith('"') and field_name:
                entry[field_name] = entry.get(field_name, '') + _po_string(line)
        flush()
        # The most specific message wins, whatever the order of the catalogue: a message that is only placeholders
        # ("%(text)s (%(reason)s)") fits almost any text and must not hide "... daily (%(time)s)".
        self.patterns.sort(key=lambda item: -len(re.sub(r'\(\?P[<=][^)]*\)', '', item[0].pattern)))

    def _add(self, msgid: str, msgstr: str):
        if not _PLACEHOLDER.search(msgid):
            self.exact[msgid] = msgstr
            return
        pieces, last, names = [], 0, []
        for found in _PLACEHOLDER.finditer(msgid):
            pieces.append(re.escape(msgid[last:found.start()].replace('%%', '%')))
            if found.group(1) in names:
                pieces.append('(?P=' + found.group(1) + ')')
            else:
                body = r'\d+' if found.group(2) == 'd' else '.+?'
                pieces.append('(?P<' + found.group(1) + '>' + body + ')')
            names.append(found.group(1))
            last = found.end()
        pieces.append(re.escape(msgid[last:].replace('%%', '%')))
        self.patterns.append((re.compile(''.join(pieces), re.DOTALL), msgstr))

    def translate(self, text: str):
        """The Turkish text, or None when the catalogue has none."""
        if not text:
            return None
        found = self.exact.get(text)
        if found:
            return found
        for pattern, msgstr in self.patterns:
            match = pattern.fullmatch(text)
            if match:
                try:
                    return msgstr % match.groupdict()
                except (KeyError, ValueError, TypeError):
                    return None
        return None


@lru_cache(maxsize=4)
def _catalogue_cached(path: str, mtime_ns: int) -> Catalogue:
    return Catalogue(read_text(Path(path)))


def load_catalogue(path: Path) -> Catalogue:
    try:
        stamp = path.stat().st_mtime_ns
    except OSError as exc:
        raise GenError(f'cannot read {path}: {exc.strerror or exc}') from None
    return _catalogue_cached(str(path), stamp)


@lru_cache(maxsize=4)
def _inventory_cached(path: str, mtime_ns: int) -> dict:
    return load_inventory(Path(path))


def cached_inventory(path: Path) -> dict:
    try:
        stamp = path.stat().st_mtime_ns
    except OSError as exc:
        raise GenError(f'cannot read {path}: {exc.strerror or exc}') from None
    return _inventory_cached(str(path), stamp)


CHANGELOG_HEADING = re.compile(r'^##\s*\[(?P<version>\d+\.\d+\.\d+[^\]]*)\](?:\s*-\s*(?P<date>\d{4}-\d{2}-\d{2}))?')
VERSION = re.compile(r'^(\d+)\.(\d+)\.(\d+)')


def version_key(value: str):
    """``(major, minor, patch)`` of ``0.8.7`` (anything after the third number is ignored); None when it is not one."""
    match = VERSION.match(str(value).strip())
    return tuple(int(part) for part in match.groups()) if match else None


def released_versions(changelog: Path) -> dict:
    """``{version: date or None}`` for every released heading of CHANGELOG.md, newest first as written. The first one
    is the running version (``utils.helpers.get_app_version()`` reads the same heading); ``## [Unreleased]`` is not a
    version and nothing under it is released."""
    versions: dict = {}
    for line in read_text(changelog).splitlines():
        match = CHANGELOG_HEADING.match(line.strip())
        if match and match.group('version') not in versions:
            versions[match.group('version')] = match.group('date')
    if not versions:
        raise GenError(f'{changelog} has no released version heading')
    return versions


# --- Markdown text -----------------------------------------------------------------------------------------------------

_ESCAPED = re.compile(r'([\\`*_{}\[\]])')


def cell(text) -> str:
    """Plain text as one table cell: one line, Markdown characters and the pipe made harmless."""
    text = ' '.join(str(text or '').split())
    text = text.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;').replace('|', '&#124;')
    return _ESCAPED.sub(r'\\\1', text)


def code(value) -> str:
    """A value as inline code, safe inside a table cell."""
    text = ' '.join(str(value).split())
    if '|' in text or '<' in text or '&' in text:
        return '<code>' + text.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;').replace('|', '&#124;') + '</code>'
    if '`' in text:
        return f'`` {text} ``'
    return f'`{text}`'


def slug(text: str) -> str:
    return re.sub(r'-+', '-', re.sub(r'[^a-z0-9]+', '-', str(text).lower())).strip('-') or 'x'


def unique_id(base: str, seen: set) -> str:
    candidate, n = base, 2
    while candidate in seen:
        candidate, n = f'{base}-{n}', n + 1
    seen.add(candidate)
    return candidate


def table(header: list, rows: list) -> str:
    lines = ['| ' + ' | '.join(header) + ' |', '|' + '|'.join('---' for _ in header) + '|']
    lines.extend('| ' + ' | '.join(row) + ' |' for row in rows)
    return '\n'.join(lines) + '\n'


# --- the translator ----------------------------------------------------------------------------------------------------

class Translator:
    """English text -> text in ``lang``, with the misses recorded for the report."""

    def __init__(self, lang: str, catalogue: Catalogue, problems: list, where: str):
        self.lang, self.catalogue, self.problems, self.where = lang, catalogue, problems, where

    def __call__(self, text, what: str = '') -> str:
        text = str(text or '')
        if self.lang == 'en' or not text.strip():
            return text
        found = self.catalogue.translate(text)
        if found:
            return found
        self.problems.append(Problem(self.where, 'GEN-01', f'{what or "text"} has no Turkish: {text[:80]!r}. Fix: add '
                                     f'the msgid to the catalogue (scripts/i18n.sh) and translate it.'))
        return text


def first_forbidden(text: str, patterns) -> str:
    """The reason of the first forbidden.txt pattern ``text`` matches, else an empty string."""
    for pattern, reason in patterns or ():
        if pattern.search(text):
            return reason
    return ''


def withhold(text: str, patterns, problems: list, where: str, key: str, what: str) -> str:
    """``text``, or an em dash (and a ``GEN-03``) when a forbidden pattern matches it."""
    reason = first_forbidden(text, patterns)
    if not reason:
        return text
    problems.append(Problem(where, 'GEN-03', f'the {what} of {key} matches a rule of the guide ({reason}) and is '
                            f'withheld. Fix: change the text in the application, or the rule (forbidden.txt, '
                            f'check_site.py).'))
    return WORDS['en']['none']


# --- settings ----------------------------------------------------------------------------------------------------------

def _plain_number(value) -> str:
    return str(int(value)) if float(value) == int(value) else str(value)


def role_labels(inventory: dict, translate) -> dict:
    labels = inventory.get('enum_labels', {}).get('role', {})
    return {role: translate(label, f'role {role}') for role, label in labels.items()}


def page_title(inventory: dict, entry: dict):
    """The label the sidebar gives the page a setting lives on, else the category's own title."""
    for item in inventory.get('nav', []):
        if item.get('endpoint') == entry.get('page_endpoint') and (item.get('args') or {}) == (entry.get('page_args') or {}):
            return item['label']
    return CATEGORY_TITLES.get(entry.get('page'))


def page_group_key(entry: dict):
    return (entry.get('page_endpoint'), json.dumps(entry.get('page_args') or {}, sort_keys=True))


def nav_index(inventory: dict, entry: dict) -> int:
    for index, item in enumerate(inventory.get('nav', [])):
        if item.get('endpoint') == entry.get('page_endpoint') and (item.get('args') or {}) == (entry.get('page_args') or {}):
            return index
    return len(inventory.get('nav', [])) + 1


def settings_by_page(inventory: dict):
    """``[(group key, English page title, [(section, [(key, entry)])])]`` for the keys that have a page, and the keys
    that stay in the environment. Order: the sidebar's, then the title; sections with General first, then
    alphabetically; keys alphabetically (the inventory does not record the page's own order)."""
    groups: dict = {}
    environment: list = []
    for key, entry in sorted(inventory['settings'].items()):
        if entry.get('source') == 'env' or not entry.get('page'):
            environment.append((key, entry))
            continue
        title = page_title(inventory, entry)
        if title is None:
            raise GenError(f'setting {key}: the page "{entry.get("page")}" has no title; add it to CATEGORY_TITLES '
                           f'in userdocs/tools/gen_reference.py')
        group = groups.setdefault(page_group_key(entry), {'title': title, 'order': nav_index(inventory, entry),
                                                          'page': entry['page'], 'sections': {}})
        group['sections'].setdefault(entry.get('section') or '', []).append((key, entry))
    ordered = []
    for group_key, group in sorted(groups.items(), key=lambda item: (item[1]['order'], item[1]['title'])):
        sections = sorted(group['sections'].items(), key=lambda item: (item[0] != 'General', item[0].lower()))
        ordered.append((group_key, group, sections))
    return ordered, environment


def type_cell(entry: dict, lang: str, translate, problems: list, where: str) -> str:
    names = TYPE_NAMES[lang]
    kind = entry.get('type')
    if kind in names:
        text = cell(names[kind])
    else:
        problems.append(Problem(where, 'GEN-02', f'the setting type {kind!r} has no name in TYPE_NAMES. '
                                f'Fix: add it to userdocs/tools/gen_reference.py.'))
        text = code(kind)
    extras = []
    if kind in ('int', 'float') and (entry.get('minimum') is not None or entry.get('maximum') is not None):
        low, high = entry.get('minimum'), entry.get('maximum')
        if low is not None and high is not None:
            extras.append(WORDS[lang]['range'].format(minimum=_plain_number(low), maximum=_plain_number(high)))
        elif low is not None:
            extras.append(f'≥ {_plain_number(low)}')
        else:
            extras.append(f'≤ {_plain_number(high)}')
    if kind in ('int', 'float') and entry.get('unit'):
        extras.append(cell(translate.catalogue.translate(entry['unit']) or entry['unit'] if lang != 'en' else entry['unit']))
    if kind in ('enum', 'multi') and entry.get('choices'):
        extras.append(', '.join(code(choice) for choice in entry['choices']))
    return text + (' (' + ' '.join(extras) + ')' if extras else '')


def default_cell(entry: dict, lang: str) -> str:
    words = WORDS[lang]
    if entry.get('secret') or entry.get('type') == 'secret':
        return words['secret_default']
    value = entry.get('default')
    if value is None:
        return words['none']
    if entry.get('type') == 'bool':
        return words['on'] if str(value).strip().lower() in ('true', '1', 'yes', 'on') else words['off']
    if value == '':
        return words['empty']
    return code(value)


def settings_markdown(inventory: dict, lang: str, catalogue: Catalogue, problems: list, where: str,
                      patterns: list | None = None) -> str:
    words = WORDS[lang]
    translate = Translator(lang, catalogue, problems, where)
    roles = role_labels(inventory, translate)
    ordered, environment = settings_by_page(inventory)
    seen_ids: set = set()
    out = [HEADER_COMMENT.format(sources='userdocs/inventory.json and translations/tr/LC_MESSAGES/messages.po')]
    header = [words['label'], words['key'], words['type'], words['default'], words['who'], words['description']]
    for _group_key, group, sections in ordered:
        page_id = unique_id('settings-' + slug(group['page']), seen_ids)
        out.append(f'## {translate(group["title"], "page title")} {{#{page_id}}}\n')
        for section, items in sections:
            if section:
                section_id = unique_id(f'{page_id}-{slug(section)}', seen_ids)
                out.append(f'### {translate(section, "section " + section)} {{#{section_id}}}\n')
            rows = []
            for key, entry in items:
                who = ', '.join(roles.get(role, role) for role in entry.get('editable_by', [])) or words['nobody']
                label = cell(translate(entry.get('label_en'), f'label of {key}')) or words['none']
                default = default_cell(entry, lang)
                description = cell(translate(entry.get('help_en'), f'description of {key}'))
                # The text is the application's own, and the guide's rules (forbidden.txt, and check_site.py's CDN
                # names, which would flag an address as a load) do not allow it: the row stays, the field is withheld,
                # and the run says so.
                label, default, description = (withhold(text, patterns, problems, where, key, name)
                                               for text, name in ((label, 'label'), (default, 'default'),
                                                                  (description, 'description')))
                rows.append([
                    label,
                    code(key),
                    type_cell(entry, lang, translate, problems, where),
                    default,
                    cell(who),
                    description,
                ])
            out.append(table(header, rows))
    if environment:
        env_id = unique_id('settings-environment', seen_ids)
        out.append(f'## {words["env_heading"]} {{#{env_id}}}\n')
        out.append(words['env_intro'] + '\n')
        out.append(table([words['key']], [[code(key)] for key, _entry in environment]))
    return '\n'.join(out)


# --- release notes ------------------------------------------------------------------------------------------------------

@dataclass
class NoteEntry:
    version: str
    title: str
    body: str
    icon: str = ''
    link_endpoint: str | None = None
    roles: tuple = ()
    enabled_by: str | None = None
    doc: str | None = None


def _literal(node, what: str):
    """A constant, a tuple of constants, or ``lazy_gettext("text")`` / ``gettext("text")``; anything else stops the run
    (an entry the generator cannot read must not silently go missing from the page)."""
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, (ast.Tuple, ast.List)):
        return tuple(_literal(item, what) for item in node.elts)
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ('lazy_gettext', 'gettext')
            and len(node.args) == 1 and not node.keywords and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)):
        return node.args[0].value
    raise GenError(f'services/whats_new.py: {what} is not a literal the generator can read '
                   f'(line {getattr(node, "lineno", "?")}); use a string or lazy_gettext("...")')


def read_entries(path: Path) -> list:
    """The ``Entry(...)`` calls of ``ENTRIES`` in ``services/whats_new.py``, in file order, without importing it."""
    try:
        tree = ast.parse(read_text(path))
    except SyntaxError as exc:
        raise GenError(f'{path} does not parse: {exc}') from None
    fields = []
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == 'Entry':
            fields = [item.target.id for item in node.body if isinstance(item, ast.AnnAssign)
                      and isinstance(item.target, ast.Name)]
    if not fields:
        raise GenError(f'{path} has no dataclass Entry')
    entries = None
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'ENTRIES' for t in node.targets):
            entries = node.value
    if not isinstance(entries, (ast.Tuple, ast.List)):
        raise GenError(f'{path} has no ENTRIES tuple')
    result = []
    for call in entries.elts:
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == 'Entry'):
            raise GenError(f'{path}:{call.lineno}: ENTRIES holds something other than Entry(...)')
        values = {name: _literal(arg, name) for name, arg in zip(fields, call.args)}
        for keyword in call.keywords:
            if keyword.arg not in fields:
                raise GenError(f'{path}:{call.lineno}: Entry has no field {keyword.arg!r}')
            values[keyword.arg] = _literal(keyword.value, keyword.arg)
        known = {name: values[name] for name in NoteEntry.__dataclass_fields__ if name in values}
        entry = NoteEntry(**known)
        if not entry.version or not entry.title or not entry.body:
            raise GenError(f'{path}:{call.lineno}: an Entry needs a version, a title and a body')
        entry.roles = tuple(entry.roles or ())
        result.append(entry)
    return result


def published_entries(entries: list, versions: dict) -> list:
    """The entries of a released version (``version <= running``): ``[(version, [entries])]``, newest version first."""
    running = version_key(next(iter(versions)))
    grouped: dict = {}
    for entry in entries:
        key = version_key(entry.version)
        if key is None or running is None or key > running:
            continue
        grouped.setdefault(key, []).append(entry)
    return [('.'.join(map(str, key)), grouped[key]) for key in sorted(grouped, reverse=True)]


def release_notes_markdown(inventory: dict, entries: list, versions: dict, lang: str, catalogue: Catalogue,
                           problems: list, where: str, content_dir: Path | None = None) -> str:
    words = WORDS[lang]
    translate = Translator(lang, catalogue, problems, where)
    roles = role_labels(inventory, translate)
    everyone = set(inventory['roles'].get('app', []))
    seen_ids: set = set()
    out = [HEADER_COMMENT.format(sources='services/whats_new.py and CHANGELOG.md')]
    for version, group in published_entries(entries, versions):
        version_id = unique_id('release-' + slug(version), seen_ids)
        out.append(f'## {version} {{#{version_id}}}\n')
        released = versions.get(version)
        if released:
            out.append(f'_{words["released"]}: {released}_\n')
        for entry in group:
            entry_id = unique_id(f'{version_id}-{slug(entry.title)}', seen_ids)
            out.append(f'### {cell(translate(entry.title, "title of an entry of " + version))} {{#{entry_id}}}\n')
            out.append(cell(translate(entry.body, f'body of "{entry.title[:40]}"')) + '\n')
            if entry.roles and not everyone <= set(entry.roles):
                out.append(f'_{words["for"]}: {cell(", ".join(roles.get(role, role) for role in entry.roles))}._\n')
            if entry.enabled_by:
                setting = inventory['settings'].get(entry.enabled_by)
                if setting and setting.get('label_en') and page_title(inventory, setting):
                    label = cell(translate(setting['label_en'], f'label of {entry.enabled_by}'))
                    page = cell(translate(page_title(inventory, setting), 'page title'))
                    out.append('_' + words['applies'].format(label=label, page=page) + '_\n')
                else:
                    out.append('_' + words['applies_key'].format(key=entry.enabled_by) + '_\n')
            if entry.doc:
                target = f'{entry.doc}.md'
                if content_dir is None or (content_dir / target).is_file():
                    out.append(f'[{words["read_more"]}](/{target})\n')
    return '\n'.join(out)


# --- glossary ----------------------------------------------------------------------------------------------------------

TURKISH_ALPHABET = 'abcçdefgğhıijklmnoöprsştuüvyz'
_TURKISH_RANK = {letter: index for index, letter in enumerate(TURKISH_ALPHABET)}


def turkish_sort_key(text: str):
    """Alphabetical order for Turkish text (ç after c, ğ after g, ı before i, ö after o, ş after s, ü after u)."""
    lowered = text.replace('İ', 'i').replace('I', 'ı').lower()
    lowered = re.sub(r'^[^0-9a-zçğıöşü]+', '', lowered)
    return [(0, _TURKISH_RANK[ch]) if ch in _TURKISH_RANK else (1, ord(ch)) for ch in lowered]


def english_sort_key(text: str):
    lowered = re.sub(r'^[^0-9a-z]+', '', text.casefold())
    return [(0, ord(ch)) for ch in lowered]


def glossary_rows(text: str) -> list:
    """``[(English, Turkish, note)]`` for every data row of every table of the glossary, in file order."""
    rows = []
    for line in text.splitlines():
        if not line.startswith('|') or re.match(r'^\|\s*:?-', line):
            continue
        cells = [part.strip() for part in line.strip().strip('|').split('|')]
        if len(cells) < 2 or (cells[0] == 'English' and cells[1] == 'Turkish'):
            continue
        rows.append((cells[0], cells[1], cells[2] if len(cells) > 2 else ''))
    return rows


def kept_in_english(text: str) -> list:
    """The terms of the glossary's "Kept in English" paragraph: the comma-separated list of its first sentence. Text in
    brackets is a group ("file formats and query languages (JSON, XML)"): its members are terms, the words around
    them are not."""
    match = re.search(r'^##\s+Kept in English\s*\n(.*?)(?=^##\s)', text, re.M | re.S)
    if not match:
        raise GenError('the glossary has no "Kept in English" section')
    paragraph = ' '.join(match.group(1).split())
    first = paragraph.split('. ')[0]
    terms = []
    depth, current = 0, ''
    for char in first + ',':
        if char == '(':
            depth += 1
        elif char == ')':
            depth -= 1
        if char == ',' and depth == 0:
            terms.append(current.strip())
            current = ''
        else:
            current += char
    result = []
    for term in terms:
        term = re.sub(r'^and\s+', '', term)
        group = re.match(r'^[^()]*\(([^()]*)\)\s*$', term)
        if group:
            result.extend(part.strip() for part in group.group(1).split(',') if part.strip())
        elif term:
            result.append(term)
    return result


def glossary_markdown(text: str, lang: str) -> str:
    words = WORDS[lang]
    rows = glossary_rows(text)
    if lang == 'tr':
        rows.sort(key=lambda row: (turkish_sort_key(row[1]), english_sort_key(row[0])))
        header = [words['turkish'], words['english'], words['note']]
        body = [[_glossary_cell(tr), _glossary_cell(en), _glossary_note(note)] for en, tr, note in rows]
    else:
        rows.sort(key=lambda row: (english_sort_key(row[0]), turkish_sort_key(row[1])))
        header = [words['english'], words['turkish'], words['note']]
        body = [[_glossary_cell(en), _glossary_cell(tr), _glossary_note(note)] for en, tr, note in rows]
    out = [HEADER_COMMENT.format(sources='docs/i18n-glossary.md'), table(header, body)]
    kept = kept_in_english(text)
    out.append(f'\n## {words["kept_heading"]} {{#kept-in-english}}\n')
    out.append(table([words['kept_column']], [[cell(term)] for term in kept]))
    return '\n'.join(out)


def _glossary_cell(text: str) -> str:
    """A glossary cell is already Markdown (inline code, quotes, emphasis); its pipes need care, and an angle bracket
    outside inline code ("<date>") would be read as an HTML tag, so it is written as text."""
    text = ' '.join(text.split()).replace('\\|', '&#124;')
    parts = re.split(r'(`[^`]*`)', text)
    return ''.join(part if part.startswith('`') else part.replace('<', '&lt;').replace('>', '&gt;') for part in parts)


def _glossary_note(note: str) -> str:
    return '' if INTERNAL_NOTE.search(note) else _glossary_cell(note)


# --- roles -------------------------------------------------------------------------------------------------------------

def roles_markdown(inventory: dict, lang: str, catalogue: Catalogue, problems: list, where: str) -> str:
    words = WORDS[lang]
    translate = Translator(lang, catalogue, problems, where)
    roles = role_labels(inventory, translate)
    levels = {key: translate(label, f'level {key}') for key, label in inventory['enum_labels'].get('access_level', {}).items()}
    settings = [entry for entry in inventory['settings'].values() if entry.get('source') != 'env']
    total = len(settings)
    groups = inventory['roles'].get('keycloak_groups', {})
    app_roles = inventory['roles']['app']
    default_role = app_roles[-1] if app_roles else None
    rows = []
    for role in app_roles:
        edits = sum(1 for entry in settings if role in entry.get('editable_by', []))
        group_cell = (', '.join(code(group) for group in groups[role]) if role in groups
                      else (words['default_role'] if role == default_role else words['none']))
        rows.append([cell(roles.get(role, role)), code(role), group_cell,
                     cell(words['of'].format(n=edits, total=total))])
    out = [HEADER_COMMENT.format(sources='userdocs/inventory.json'),
           f'## {words["roles_heading"]} {{#application-roles}}\n',
           table([words['role'], words['key'], words['groups'], words['settings_it_edits']], rows),
           f'\n## {words["levels_heading"]} {{#project-access-levels}}\n']
    level_rows = [[str(rank), cell(levels.get(level, level)), code(level)]
                  for rank, level in enumerate(inventory['roles'].get('project', []), 1)]
    out.append(table([words['rank'], words['level'], words['key']], level_rows))
    return '\n'.join(out)


# --- page decorations (the hook prints them) ---------------------------------------------------------------------------

_COMMENT = re.compile(r'<!--.*?-->', re.S)
_FENCE = re.compile(r'^[ \t]*(`{3,}|~{3,})')
_H1 = re.compile(r'^#[ \t]+\S')


def snippet_text(docs_dir: Path, name: str) -> str:
    """A snippet of the language's ``_snippets`` directory without its explanatory comment."""
    return _COMMENT.sub('', read_text(Path(docs_dir) / '_snippets' / name)).strip('\n')


def _fill(template: str, **values) -> str:
    for name, value in values.items():
        template = template.replace('{' + name + '}', str(value))
    return template


def enabled_by_notice(key: str, lang: str, inventory: dict, catalogue: Catalogue, docs_dir: Path) -> str:
    entry = inventory['settings'].get(key)
    if not entry or entry.get('type') != 'bool' or not entry.get('page'):
        raise GenError(f'enabled_by {key!r} is not an on/off setting that has a page in the inventory')
    problems: list = []
    translate = Translator(lang, catalogue, problems, 'enabled_by')
    title = page_title(inventory, entry)
    if title is None:
        raise GenError(f'enabled_by {key!r}: the page "{entry.get("page")}" has no title')
    on = str(entry.get('default')).strip().lower() in ('true', '1', 'yes', 'on')
    return _fill(snippet_text(docs_dir, 'enabled-by.md'), page=translate(title), label=translate(entry['label_en']),
                 key=key, default=WORDS[lang]['notice_on' if on else 'notice_off'])


def verified_line(verified, updated, docs_dir: Path) -> str:
    stamp = updated.isoformat() if isinstance(updated, (date, datetime)) else str(updated)
    return _fill(snippet_text(docs_dir, 'verified.md'), verified=verified, updated=stamp)


def decorate_page(markdown: str, meta: dict, lang: str, docs_dir: Path, inventory: dict, catalogue: Catalogue) -> str:
    """The page with its ``enabled_by`` notice under the first level-1 heading and its "Verified against" line at the
    end. A page whose front matter has no ``verified`` gets no line (the lint and ``check_site.py
    --require-verified-line`` are what hold real pages to it); an ``enabled_by`` the inventory does not know stops the
    build."""
    meta = meta or {}
    key = meta.get('enabled_by')
    if key not in (None, ''):
        notice = enabled_by_notice(str(key), lang, inventory, catalogue, docs_dir)
        lines = markdown.split('\n')
        fenced, at = False, None
        for index, line in enumerate(lines):
            if _FENCE.match(line):
                fenced = not fenced
            elif not fenced and _H1.match(line):
                at = index
                break
        if at is None:
            raise GenError('a page with enabled_by needs a level-1 heading ("# Title") to put the notice under')
        lines[at + 1:at + 1] = ['', notice, '']
        markdown = '\n'.join(lines)
    if meta.get('verified') not in (None, '') and meta.get('updated') not in (None, '') \
            and 'class="doc-verified"' not in markdown:
        markdown = markdown.rstrip('\n') + '\n\n' + verified_line(meta['verified'], meta['updated'], docs_dir) + '\n'
    return markdown


# --- running -----------------------------------------------------------------------------------------------------------

def generate(inputs: Inputs, languages=LANGUAGES) -> tuple[dict, list]:
    """``({(lang, file name): text}, problems)`` for every generated file. Writes nothing."""
    inventory = load_inventory(inputs.inventory)
    catalogue = load_catalogue(inputs.catalogue)
    versions = released_versions(inputs.changelog)
    entries = read_entries(inputs.whats_new)
    glossary = read_text(inputs.glossary)
    patterns = load_forbidden(inputs.forbidden)
    problems: list = []
    files = {}
    for lang in languages:
        base = f'userdocs/content/{lang}/{GENERATED_DIRNAME}'
        content_dir = USERDOCS_DIR / 'content' / lang
        files[(lang, 'settings-table.md')] = settings_markdown(inventory, lang, catalogue, problems,
                                                               f'{base}/settings-table.md', patterns)
        files[(lang, 'release-notes.md')] = release_notes_markdown(inventory, entries, versions, lang, catalogue,
                                                                   problems, f'{base}/release-notes.md', content_dir)
        files[(lang, 'glossary-table.md')] = glossary_markdown(glossary, lang)
        files[(lang, 'roles-table.md')] = roles_markdown(inventory, lang, catalogue, problems, f'{base}/roles-table.md')
    return files, problems


def load_forbidden(path: Path) -> list:
    """``forbidden.txt`` as ``[(compiled pattern, reason)]``, read by the lint's own loader."""
    sys.path.insert(0, str(TOOLS_DIR))
    try:
        import docs_lint
        try:
            patterns = docs_lint.load_patterns(path)
        except docs_lint.SetupError as exc:
            raise GenError(str(exc)) from None
        import check_site
        # check_site.py reads any CDN name in a built page as a load, so a generated line must not carry one either.
        return patterns + [(re.compile(re.escape(name), re.IGNORECASE), f'names {name}, a CDN host (check_site.py)')
                           for name in check_site.CDN_NAMES]
    finally:
        sys.path.remove(str(TOOLS_DIR))


def forbidden_hits(files: dict, forbidden: Path) -> list:
    """A generated line that matches a pattern of forbidden.txt (the public site must not carry it either)."""
    patterns = load_forbidden(forbidden)
    hits = []
    for (lang, name), text in files.items():
        for number, line in enumerate(text.splitlines(), 1):
            reason = first_forbidden(line, patterns)
            if reason:
                hits.append(Problem(f'userdocs/content/{lang}/{GENERATED_DIRNAME}/{name}:{number}', 'GEN-03',
                                    f'matches forbidden.txt ({reason}). Fix: change the source text.'))
    return hits


def write(files: dict, out_root: Path) -> list:
    written = []
    for (lang, name), text in files.items():
        target = out_root / lang / GENERATED_DIRNAME / name
        target.parent.mkdir(parents=True, exist_ok=True)
        # Written beside and renamed, so a build reading the file while another run writes it never sees half of it
        # (two test workers generate the same files before their builds).
        partial = target.with_name(f'.{target.name}.{os.getpid()}.tmp')
        partial.write_text(text.rstrip('\n') + '\n', encoding='utf-8')
        os.replace(partial, target)
        written.append(target)
    return written


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='Write the user guide generated reference parts (DOCS-INFRA-05).')
    parser.add_argument('--out-root', type=Path, default=USERDOCS_DIR / 'content',
                        help='the directory holding <lang>/ (default: userdocs/content)')
    parser.add_argument('--strict-translations', action='store_true',
                        help='exit 1 when a text marked for translation has no Turkish (GEN-01)')
    parser.add_argument('--list-codes', action='store_true', help='print every warning code and exit')
    args = parser.parse_args(argv)
    if args.list_codes:
        for name, text in CODES.items():
            print(f'{name}  {text}')
        return 0
    inputs = Inputs()
    try:
        files, problems = generate(inputs)
        hits = forbidden_hits(files, inputs.forbidden)
    except GenError as exc:
        print(f'gen_reference: {exc}', file=sys.stderr)
        return 2
    if hits:
        for hit in hits:
            print(hit.line(), file=sys.stderr)
        print(f'gen_reference: {len(hits)} generated line(s) match forbidden.txt; nothing was written', file=sys.stderr)
        return 1
    written = write(files, args.out_root)
    counts: dict = {}
    for problem in problems:
        counts[problem.code] = counts.get(problem.code, 0) + 1
        print(problem.line(), file=sys.stderr)
    summary = ', '.join(f'{count} {name}' for name, count in sorted(counts.items())) or '0 warnings'
    print(f'gen_reference: wrote {len(written)} file(s) under {args.out_root} ({summary})')
    if args.strict_translations and counts.get('GEN-01'):
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
