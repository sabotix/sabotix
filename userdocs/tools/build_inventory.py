"""The inventory of what the dashboard has, for the user guide's lint (DOCS-INFRA-02).

`userdocs/inventory.json` is committed. `userdocs/tools/docs_lint.py` reads it (and nothing that needs the application
or a database), so a content agent can check a page on a laptop. This module writes it, from the running application:

- ``endpoints``: every Flask endpoint of ``app.url_map`` with its rules and methods; a rule under ``/api/`` is
  ``api: true`` (the lint warns when a page lists one, since pages describe screens);
- ``settings``: every key an administrator can see (``routes/config.SETTINGS_META`` and
  ``services/setting_registry``), with its type, default, page, section, English label and help text, who may edit it
  and whether it is a secret, plus the keys that stay in the environment (``services/setting_key_policy.ENV_ONLY``,
  ``source: env``). A secret's **value** is never read; only its key and ``secret: true``;
- ``roles``: the application roles (``utils/role_mapping``) and the project access levels (``services/access_service``);
- ``nav``: the sidebar's links (the registry in ``services/navigation.py``, then the links ``templates/base.html``
  writes by hand) with their English labels, and ``nav_labels_en``;
- ``whats_new_versions``, ``hint_keys``, ``highlight_keys``, ``enum_labels`` (stored value -> English msgid).

Not here, on purpose: the translation catalogue (the lint reads ``translations/tr/LC_MESSAGES/messages.po`` itself, so a
translation change never makes this file stale) and the running version (the lint reads ``CHANGELOG.md`` the way
``get_app_version()`` does, so a release never does either). ``generated_from`` records where and when the file was
made, and the staleness test ignores it.

How the file is regenerated (it needs ``create_app()``, so it runs inside pytest, where the conftest guard rails hold;
never run ``create_app()`` from a plain script, it would read ``.env`` and connect to your own database):

    ~/projects/sand/ddvm/vm_pytest.sh <worktree> <label> tests/test_userdocs_inventory.py \\
        --userdocs-write -s -q
    python userdocs/tools/build_inventory.py --from-log ~/projects/sand/ddvm/runs/<label>.log

The first command prints the fresh inventory between two marker lines into the run log (``-s`` and no ``-n``: pytest
must not capture the output, and xdist workers would drop it); the second takes it out of the log and writes
``userdocs/inventory.json``. Where the test runs in the same checkout (CI with a database), ``--userdocs-write`` writes
the file directly too.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

USERDOCS_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = USERDOCS_DIR.parent
INVENTORY_PATH = USERDOCS_DIR / 'inventory.json'

FORMAT = 1
BEGIN_MARKER = '----- BEGIN userdocs/inventory.json -----'
END_MARKER = '----- END userdocs/inventory.json -----'
#: Top-level keys that describe the file, not the application; the staleness test ignores them.
VOLATILE_KEYS = ('generated_from',)

# Methods every rule answers that say nothing about the page.
_IMPLICIT_METHODS = {'HEAD', 'OPTIONS'}

# templates/base.html, a link written by hand (the activity drawer's):
# <a href="{{ nav_url('endpoint', key='value') }}" ...> ... {{ _('Label') }} ... </a>
_NAV_LINK = re.compile(r'<a\s[^>]*?href="\{\{\s*(?:nav_url|url_for|metrics_url)\(\s*\'(?P<endpoint>[\w.]+)\''
                       r'(?P<args>[^)]*)\)\s*\}\}"[^>]*>(?P<body>.*?)</a>', re.S)
_NAV_ARG = re.compile(r'(\w+)\s*=\s*\'([^\']*)\'')
_MSGID = re.compile(r'_\(\s*\'((?:[^\'\\]|\\.)*)\'\s*\)|_\(\s*"((?:[^"\\]|\\.)*)"\s*\)')
_SECTION_TITLE = re.compile(r'class="nav-section-title"[^>]*>\s*\{\{\s*_\(\s*\'([^\']+)\'\s*\)\s*\}\}')


def _text(value) -> str:
    """The English text of a lazy msgid (or a plain string). Needs an app context for a lazy string."""
    if value is None:
        return ''
    from flask_babel import force_locale
    with force_locale('en'):
        return str(value)


def _endpoints(app) -> dict:
    endpoints: dict = {}
    for rule in app.url_map.iter_rules():
        entry = endpoints.setdefault(rule.endpoint, {'rules': [], 'methods': set(), 'api': False})
        entry['rules'].append(rule.rule)
        entry['methods'].update(set(rule.methods or ()) - _IMPLICIT_METHODS)
        if rule.rule.startswith('/api/'):
            entry['api'] = True
    return {name: {'rules': sorted(set(e['rules'])), 'methods': sorted(e['methods']), 'api': e['api']}
            for name, e in sorted(endpoints.items())}


def _registry_settings() -> dict:
    from routes import config as config_routes
    from services import setting_registry as registry

    pages = getattr(config_routes, '_REGISTRY_PAGES', {})
    page_args = getattr(config_routes, '_REGISTRY_PAGE_ARGS', {})
    settings = {}
    for spec in registry.SETTINGS.values():
        editable_by = sorted(role for role in ('admin', 'sec_admin') if registry.may_edit(spec, role))
        if spec.secret:
            default = None
        else:
            default = registry.to_page(spec, registry.stored(spec, spec.default))
        entry = {
            'source': 'registry',
            'type': spec.type,
            'default': default,
            'page': spec.group[0],
            'section': spec.group[1],
            'label_en': _text(spec.label),
            'help_en': _text(spec.help),
            'editable_by': editable_by,
            'secret': bool(spec.secret),
            'confirm': bool(spec.confirm),
            'advanced': bool(spec.advanced),
            'effect': spec.effect,
            'page_endpoint': pages.get(tuple(spec.group), 'config.settings'),
            'page_args': dict(page_args.get(tuple(spec.group), {'category': spec.group[0]})),
        }
        if spec.unit:
            entry['unit'] = _text(spec.unit)
        if spec.choices:
            entry['choices'] = list(spec.choices)
        if spec.minimum is not None:
            entry['minimum'] = spec.minimum / spec.scale if spec.scale != 1 else spec.minimum
        if spec.maximum is not None:
            entry['maximum'] = spec.maximum / spec.scale if spec.scale != 1 else spec.maximum
        settings[spec.key] = entry
    return settings


def _page_settings() -> dict:
    from routes import config as config_routes

    toggles = {**config_routes.SETTINGS_SELECT_TOGGLES, **config_routes.SETTINGS_SWITCHES}
    shown = config_routes.SETTINGS_SHOWN_DEFAULTS
    secret_keys = config_routes.SECRET_SETTING_KEYS
    sec_admin_pages = config_routes.SEC_ADMIN_SETTINGS_CATEGORIES
    labels = config_routes.SETTINGS_LABELS
    settings = {}
    for key, description, category, section in config_routes.SETTINGS_META:
        secret = key in secret_keys
        if key in toggles:
            kind, default = 'bool', ('true' if toggles[key] else 'false')
        else:
            kind, default = ('secret' if secret else 'text'), shown.get(key)
        if secret:
            default = None
        settings[key] = {
            'source': 'meta',
            'type': kind,
            'default': default,
            'page': category,
            'section': section,
            'label_en': _text(labels.get(key)) or _text(description),
            'help_en': _text(description),
            'editable_by': ['admin', 'sec_admin'] if category in sec_admin_pages else ['admin'],
            'secret': secret,
            'confirm': False,
            'advanced': False,
            'effect': 'live',
            'page_endpoint': 'config.settings',
            'page_args': {'category': category},
        }
    return settings


def _environment_settings() -> dict:
    from services.setting_key_policy import ENV_ONLY

    return {key: {'source': 'env', 'type': 'env', 'default': None, 'page': None, 'section': None, 'label_en': '',
                  'help_en': reason, 'editable_by': [], 'secret': False, 'confirm': False, 'advanced': False,
                  'effect': 'restart', 'page_endpoint': None, 'page_args': {}}
            for key, reason in ENV_ONLY.items() if '{}' not in key}


def _settings() -> dict:
    settings = _environment_settings()
    settings.update(_page_settings())
    settings.update(_registry_settings())    # the registry is the newer home of a key that is in both
    return dict(sorted(settings.items()))


def _roles() -> dict:
    from services.access_service import ACCESS_LEVELS
    from utils.role_mapping import DEFAULT_ROLE, ROLE_GROUPS

    return {'app': [role for role, _groups in ROLE_GROUPS] + [DEFAULT_ROLE],
            'project': list(ACCESS_LEVELS),
            'keycloak_groups': {role: list(groups) for role, groups in ROLE_GROUPS}}


def _unescape(literal: str) -> str:
    return literal.replace("\\'", "'").replace('\\"', '"')


def _registry_nav() -> tuple[list, list]:
    """The sidebar menu from its registry (services/navigation.py, NAV-01): every link of every role, in drawing order,
    and the section titles. A collapsible group's toggle is not a link."""
    from services.navigation import SIDEBAR, iter_items

    links = [{'label': _text(item.label), 'endpoint': item.endpoint, 'args': dict(item.values)}
             for item in iter_items(SIDEBAR) if item.endpoint]
    return links, [_text(section.title) for section in SIDEBAR]


def _nav(base_html: str) -> tuple[list, list]:
    """The sidebar menu (the registry), then the other links base.html writes by hand (the activity drawer's)."""
    links, titles = _registry_nav()
    for match in _NAV_LINK.finditer(base_html):
        found = _MSGID.search(match.group('body'))
        if not found:
            continue
        label = _unescape(found.group(1) if found.group(1) is not None else found.group(2))
        links.append({'label': label, 'endpoint': match.group('endpoint'),
                      'args': dict(_NAV_ARG.findall(match.group('args')))})
    labels = {link['label'] for link in links} | set(titles) | set(_SECTION_TITLE.findall(base_html))
    return links, sorted(labels)


def _enum_labels() -> dict:
    from services.locale_service import ENUM_LABELS

    return {name: {raw: _text(label) for raw, label in sorted(values.items())}
            for name, values in sorted(ENUM_LABELS.items())}


def build(app) -> dict:
    """The inventory of ``app``. Call inside ``app.app_context()``."""
    from services.hints import HINTS
    from services.whats_new import HIGHLIGHTS, numbered_entries

    nav, nav_labels = _nav((REPO_ROOT / 'templates' / 'base.html').read_text(encoding='utf-8'))
    # A placeholder version (INT-09-OPENING) is not a version: numbered_entries leaves it out, as the application does.
    versions = sorted({entry.version for entry in numbered_entries()},
                      key=lambda v: tuple(int(p) for p in v.split('.')), reverse=True)
    return {
        'format': FORMAT,
        'generated_from': {'head': _git_head(), 'at': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')},
        'endpoints': _endpoints(app),
        'settings': _settings(),
        'roles': _roles(),
        'nav': nav,
        'nav_labels_en': nav_labels,
        'whats_new_versions': versions,
        'hint_keys': sorted(hint.key for hint in HINTS),
        'highlight_keys': sorted(highlight.key for highlight in HIGHLIGHTS),
        'enum_labels': _enum_labels(),
    }


def _git_head():
    try:
        result = subprocess.run(['git', '-C', str(REPO_ROOT), 'rev-parse', 'HEAD'], capture_output=True, text=True,
                                timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout.strip() or None if result.returncode == 0 else None


def dumps(inventory: dict) -> str:
    return json.dumps(inventory, indent=1, sort_keys=True, ensure_ascii=False) + '\n'


def comparable(inventory: dict) -> dict:
    return {key: value for key, value in inventory.items() if key not in VOLATILE_KEYS}


def differences(committed: dict, fresh: dict, limit: int = 15) -> list[str]:
    """Readable lines saying what differs between two inventories (``generated_from`` ignored); empty when equal."""
    old, new = comparable(committed), comparable(fresh)
    lines = []
    for section in sorted(set(old) | set(new)):
        a, b = old.get(section), new.get(section)
        if a == b:
            continue
        if isinstance(a, dict) and isinstance(b, dict):
            added = sorted(set(b) - set(a))
            removed = sorted(set(a) - set(b))
            changed = sorted(k for k in set(a) & set(b) if a[k] != b[k])
            for word, keys in (('added', added), ('removed', removed), ('changed', changed)):
                if keys:
                    shown = ', '.join(keys[:limit]) + (f' and {len(keys) - limit} more' if len(keys) > limit else '')
                    lines.append(f'{section}: {word} {shown}')
        else:
            lines.append(f'{section}: differs')
    return lines


def framed(inventory: dict) -> str:
    return f'{BEGIN_MARKER}\n{dumps(inventory)}{END_MARKER}\n'


def from_log(text: str) -> dict:
    start = text.rfind(BEGIN_MARKER)
    end = text.find(END_MARKER, start + 1)
    if start < 0 or end < 0:
        raise ValueError('no inventory in this log: run the write mode with `--userdocs-write -s` and without `-n`')
    inventory = json.loads(text[start + len(BEGIN_MARKER):end])
    if not isinstance(inventory, dict) or inventory.get('format') != FORMAT:
        raise ValueError(f'the inventory in this log is not format {FORMAT}')
    return inventory


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description='Write userdocs/inventory.json from a VM run log (see the module docstring). The inventory itself '
                    'is built inside pytest: tests/test_userdocs_inventory.py --userdocs-write -s.')
    parser.add_argument('--from-log', required=True, type=Path,
                        help='the run log of `vm_pytest.sh ... tests/test_userdocs_inventory.py --userdocs-write -s -q`')
    parser.add_argument('--output', type=Path, default=INVENTORY_PATH)
    args = parser.parse_args(argv)
    try:
        inventory = from_log(args.from_log.read_text(encoding='utf-8', errors='replace'))
    except (OSError, ValueError) as exc:
        print(f'build_inventory: {exc}', file=sys.stderr)
        return 2
    # The VM copy has no .git; the inventory describes this checkout's working tree as shipped.
    if not inventory['generated_from'].get('head'):
        inventory['generated_from']['head'] = _git_head()
    args.output.write_text(dumps(inventory), encoding='utf-8')
    print(f'build_inventory: wrote {args.output} ({len(inventory["endpoints"])} endpoints, '
          f'{len(inventory["settings"])} settings)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
