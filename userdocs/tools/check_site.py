#!/usr/bin/env python3
"""Checks a built user guide (DOCS-INFRA-02): nothing loads from another host, search works offline, every page the
dashboard's Help links point at exists.

    python userdocs/tools/check_site.py                      # userdocs/site/en and userdocs/site/tr (in-app build)
    python userdocs/tools/check_site.py userdocs/site        # the same, named
    python userdocs/tools/check_site.py --profile public userdocs/site-public    # DOCS-INFRA-07 calls it this way

A site directory is a language's output (``site/en``) or a directory holding the language outputs (``site``). Checks:

- no ``<script src>``, ``<link href>`` (other than canonical/alternate), ``<img src>``/``srcset``, ``<iframe>``,
  ``<source>``, ``<object data>``, inline ``style`` or ``<style>`` ``url()``, or CSS ``url()``/``@import`` that loads
  from another host, and no CDN name anywhere in a page (AIR: an air-gapped installation must render it). An
  ``<a href>`` to another host is a link, not a load, and is allowed;
- in-app: ``search/search_index.js`` exists (Material's offline search); public: ``search/search_index.json``;
- every target of ``userdocs/routes.yml`` (DOCS-INFRA-03: endpoint -> page path, optional ``#anchor``) exists as a page,
  with that anchor, in every language; skipped while the file does not exist;
- with ``--require-verified-line`` (DOCS-INFRA-05 turns it on once its hook prints the line), every content page
  carries the ``doc-verified`` line.

Exit code 1 with one line per problem, 0 when clean, 2 when a site directory is missing.
"""
from __future__ import annotations

import argparse
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

USERDOCS_DIR = Path(__file__).resolve().parent.parent
LANGUAGES = ('en', 'tr')
PROFILES = ('in-app', 'public')

# Anything that loads from another host. `<a href>` is a link, not a load, and is not checked.
REMOTE = re.compile(r'^\s*(?:[a-z][a-z0-9+.-]*:)?//', re.I)
CSS_REMOTE = re.compile(r'(?:@import\s+(?:url\()?|url\()\s*["\']?\s*(?:[a-z][a-z0-9+.-]*:)?//', re.I)
# Google's two script and font hosts by name: a page may name its storage host, where the OSV advisories come from.
CDN_NAMES = ('unpkg', 'jsdelivr', 'fonts.googleapis', 'ajax.googleapis', 'gstatic', 'cdnjs', 'bootstrapcdn')
#: The only exceptions to the scan: none.
ALLOWED_REMOTE = ()
VERIFIED_LINE = 'doc-verified'


class AssetLoads(HTMLParser):
    """Every address the page makes the browser fetch by itself, and the ids it defines."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.loads, self.styles, self.ids, self._in_style = [], [], set(), False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if a.get('id'):
            self.ids.add(a['id'])
        if tag == 'style':
            self._in_style = True
        if a.get('style'):
            self.styles.append(a['style'])
        if tag in ('script', 'img', 'iframe', 'source', 'audio', 'video', 'embed', 'track', 'input') and a.get('src'):
            self.loads.append((tag, a['src']))
        if tag in ('img', 'source') and a.get('srcset'):
            self.loads.extend((tag, part.strip().split(' ')[0]) for part in a['srcset'].split(','))
        if tag == 'object' and a.get('data'):
            self.loads.append((tag, a['data']))
        if tag == 'link' and a.get('href'):
            rel = set((a.get('rel') or '').lower().split())
            if not rel <= {'canonical', 'alternate'}:   # canonical/alternate name an address, they load nothing
                self.loads.append(('link ' + ' '.join(sorted(rel)), a['href']))

    def handle_endtag(self, tag):
        if tag == 'style':
            self._in_style = False

    def handle_data(self, data):
        if self._in_style:
            self.styles.append(data)


def remote_assets(site: Path) -> list[str]:
    """``['<file>: <what> <address>']`` for every load from another host in the built site (HTML and CSS)."""
    offenders = []
    for path in sorted(site.rglob('*.html')):
        text = path.read_text(encoding='utf-8')
        parser = AssetLoads()
        parser.feed(text)
        rel = path.relative_to(site)
        offenders += [f'{rel}: {tag} {url}' for tag, url in parser.loads if REMOTE.match(url)]
        offenders += [f'{rel}: inline style {s[:80]}' for s in parser.styles if CSS_REMOTE.search(s)]
        offenders += [f'{rel}: names {name}' for name in CDN_NAMES if name in text.lower()]
    for path in sorted(site.rglob('*.css')):
        for match in CSS_REMOTE.finditer(path.read_text(encoding='utf-8', errors='replace')):
            offenders.append(f'{path.relative_to(site)}: {match.group(0)}')
    return [o for o in offenders if not any(allowed in o for allowed in ALLOWED_REMOTE)]


def route_targets(routes_file: Path) -> list[str]:
    """Every page path (with an optional ``#anchor``) ``routes.yml`` names, ``by_arg`` maps included."""
    import yaml

    data = yaml.safe_load(routes_file.read_text(encoding='utf-8')) or {}
    targets = []

    def walk(value):
        if isinstance(value, str):
            targets.append(value)
        elif isinstance(value, dict):
            for key, inner in value.items():
                if key == 'path' and isinstance(inner, str):
                    targets.append(inner)
                elif isinstance(inner, (dict, str)) and key != 'path':
                    walk(inner)

    for value in data.values() if isinstance(data, dict) else ():
        walk(value)
    return sorted(set(targets))


def page_file(site: Path, path: str, profile: str) -> Path | None:
    """The built file of page ``path`` (no extension, as routes.yml writes it), or None."""
    path = path.strip('/')
    candidates = [site / f'{path}.html', site / path / 'index.html'] if profile == 'in-app' else \
        [site / path / 'index.html', site / f'{path}.html']
    if path.endswith('/index') or path == 'index':
        candidates.insert(0, site / f'{path}.html')
    return next((c for c in candidates if c.is_file()), None)


def language_sites(root: Path) -> list[Path]:
    if (root / 'index.html').is_file():
        return [root]
    return [root / lang for lang in LANGUAGES if (root / lang).is_dir()]


def check(site: Path, profile: str = 'in-app', routes_file: Path | None = None,
          require_verified_line: bool = False) -> list[str]:
    """Problems found in one language's built site, as ``'<site>/<file>: <problem>'`` lines."""
    problems = [f'{site}/{offender}: loads from another host' for offender in remote_assets(site)]
    index_name = 'search_index.js' if profile == 'in-app' else 'search_index.json'
    if not (site / 'search' / index_name).is_file():
        problems.append(f'{site}: search/{index_name} is missing (search would not work)')
    if routes_file is not None and routes_file.is_file():
        for target in route_targets(routes_file):
            path, _, anchor = target.partition('#')
            built = page_file(site, path, profile)
            if built is None:
                problems.append(f'{site}: routes.yml names {path}, which is not a page of the site')
            elif anchor:
                parser = AssetLoads()
                parser.feed(built.read_text(encoding='utf-8'))
                if anchor not in parser.ids:
                    problems.append(f'{built}: routes.yml names #{anchor}, which this page does not have')
    if require_verified_line:
        for path in sorted(site.rglob('*.html')):
            text = path.read_text(encoding='utf-8')
            if path.name != '404.html' and '<article' in text and VERIFIED_LINE not in text:
                problems.append(f'{path}: no "{VERIFIED_LINE}" line')
    return problems


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='Check a built user guide (DOCS-INFRA-02).')
    parser.add_argument('sites', nargs='*', type=Path,
                        help='site directories (default: userdocs/site); a language output or its parent')
    parser.add_argument('--profile', choices=PROFILES, default='in-app')
    parser.add_argument('--routes', type=Path, default=USERDOCS_DIR / 'routes.yml',
                        help='the Help link map (DOCS-INFRA-03); skipped while it does not exist')
    parser.add_argument('--require-verified-line', action='store_true',
                        help='every content page must carry the doc-verified line (DOCS-INFRA-05)')
    args = parser.parse_args(argv)
    roots = args.sites or [USERDOCS_DIR / ('site' if args.profile == 'in-app' else 'site-public')]
    problems, checked = [], 0
    for root in roots:
        sites = language_sites(root)
        if not sites:
            print(f'check_site: {root} holds no built site; build it first (userdocs/README.md)', file=sys.stderr)
            return 2
        for site in sites:
            checked += 1
            problems += check(site, args.profile, args.routes, args.require_verified_line)
    for problem in problems:
        print(problem)
    print(f'check_site: {len(problems)} problem(s) in {checked} site(s)', file=sys.stderr)
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
