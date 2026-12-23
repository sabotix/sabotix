"""Links from the dashboard into the user guide (DOCS-INFRA-03).

`userdocs/routes.yml` maps a Flask endpoint to the guide page that explains it:

    dashboard.index: index                                  # a page path (no language, no .html)
    dashboard.triage_queue: findings/triage#queue           # with an anchor
    config.settings:                                        # one page per value of a view argument
      path: administration/settings                         # used when no value below matches
      by_arg:
        category:
          mail: administration/mail#scan-reports

The map is read once at start-up (`app.config['USERDOCS_ROUTES']`); a request never reads the file. A link is the
site's own path, `/docs/<lang>/<path>.html[#anchor]`, built from the map and the reader's language, never from
anything in the request. An endpoint the map does not name, a path or anchor of the wrong shape, or a language the
guide does not have gives the guide's start page, not a broken link. `tools/check_site.py` checks every target of the
map against a built site, and `tests/test_userdocs_routes_map.py` against the page sources.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

import yaml

LANGUAGES = ('en', 'tr')
ROUTES_FILE = Path(__file__).resolve().parent.parent / 'userdocs' / 'routes.yml'

# (fullmatch below: a trailing newline is not part of a path or an anchor.)
# A page path: lower-case segments of letters, digits, `-` and `_` (the sources under `userdocs/content/<lang>/`).
_PATH = re.compile(r'[a-z0-9][a-z0-9_-]*(?:/[a-z0-9][a-z0-9_-]*)*')
# A heading id, as the Markdown extension writes it (`{#steps}`).
_ANCHOR = re.compile(r'[A-Za-z][A-Za-z0-9_.:-]*')


class RoutesError(ValueError):
    """`routes.yml` is not in the documented shape; the message lists every problem."""


def split_target(target: object) -> tuple[str, Optional[str]]:
    """`'findings/triage#queue'` -> `('findings/triage', 'queue')`. Raises ValueError for anything else."""
    if not isinstance(target, str):
        raise ValueError(f'a page path is a string, not {type(target).__name__}')
    path, _, anchor = target.partition('#')
    if not _PATH.fullmatch(path):
        raise ValueError(f'{target!r} is not a page path (lower-case segments joined by "/", no extension)')
    if '#' in target and not _ANCHOR.fullmatch(anchor):
        raise ValueError(f'{target!r} has an anchor that is not a heading id')
    return path, (anchor or None)


def clean_anchor(anchor: object) -> Optional[str]:
    """The anchor when it has the shape of a heading id, else None (never part of a link)."""
    return anchor if isinstance(anchor, str) and _ANCHOR.fullmatch(anchor) else None


def parse_routes(data: object) -> dict:
    """Validate a parsed `routes.yml` and return `{endpoint: {'target': (path, anchor), 'by_arg': {arg: {value: target}}}}`."""
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise RoutesError('routes.yml must be a mapping of endpoint to page path')
    routes, problems = {}, []
    for endpoint, value in data.items():
        where = f'{endpoint}'
        try:
            if not isinstance(endpoint, str) or '.' not in endpoint:
                raise ValueError('an endpoint is written blueprint.function')
            if isinstance(value, str):
                routes[endpoint] = {'target': split_target(value), 'by_arg': {}}
                continue
            if not isinstance(value, dict) or set(value) - {'path', 'by_arg'} or 'path' not in value:
                raise ValueError('use a page path, or {path: ..., by_arg: {...}}')
            by_arg = {}
            for arg, mapping in (value.get('by_arg') or {}).items():
                if not isinstance(arg, str) or not isinstance(mapping, dict) or not mapping:
                    raise ValueError(f'by_arg.{arg} must map argument values to page paths')
                by_arg[arg] = {str(raw): split_target(target) for raw, target in mapping.items()}
            routes[endpoint] = {'target': split_target(value['path']), 'by_arg': by_arg}
        except ValueError as error:
            problems.append(f'{where}: {error}')
    if problems:
        raise RoutesError('routes.yml: ' + '; '.join(problems))
    return routes


def load_routes(path: Path = ROUTES_FILE) -> dict:
    """Read and validate the map. A missing file is an empty map (the guide's start page for every endpoint)."""
    if not Path(path).is_file():
        return {}
    return parse_routes(yaml.safe_load(Path(path).read_text(encoding='utf-8')))


def route_targets(routes: dict) -> list[tuple[str, Optional[str]]]:
    """Every (path, anchor) the map can send a reader to, `by_arg` values included."""
    targets = []
    for entry in routes.values():
        targets.append(entry['target'])
        for mapping in entry['by_arg'].values():
            targets.extend(mapping.values())
    return sorted(set(targets), key=lambda t: (t[0], t[1] or ''))


def _href(lang: str, path: str = '', anchor: Optional[str] = None) -> str:
    lang = lang if lang in LANGUAGES else 'en'
    if not path:
        return f'/docs/{lang}/'
    return f'/docs/{lang}/{path}.html' + (f'#{anchor}' if anchor else '')


def page_href(lang: str, target: object) -> Optional[str]:
    """The link to a page given as `'path'` or `'path#anchor'` (a What's new or hint `doc`), None when it is malformed."""
    try:
        path, anchor = split_target(target)
    except ValueError:
        return None
    return _href(lang, path, anchor)


def endpoint_href(routes: dict, endpoint: Optional[str], lang: str, anchor: Optional[str] = None,
                  view_args: Optional[dict] = None) -> str:
    """The guide page for `endpoint` in `lang`: a `by_arg` match, else the endpoint's page, else the start page."""
    entry = routes.get(endpoint) if endpoint else None
    if entry is None:
        return _href(lang)
    path, own_anchor = entry['target']
    for arg, mapping in entry['by_arg'].items():
        value = (view_args or {}).get(arg)
        if value is not None and str(value) in mapping:
            path, own_anchor = mapping[str(value)]
            break
    return _href(lang, path, clean_anchor(anchor) or own_anchor)
