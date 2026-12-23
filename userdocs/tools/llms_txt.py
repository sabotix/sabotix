#!/usr/bin/env python3
"""``llms.txt`` for the PUBLIC user guide (CIGEN-04 part 3, user decision K7 = a).

The file follows https://llmstxt.org: an H1 with the site's name, a blockquote, then H2 sections of Markdown link lists.
It is written by ``build_public.py`` after both languages are built and is never part of the in-app guide:

- **Agents:** the generic instructions file for a coding agent (``agents/secops-agent-generic.md``, the plain Markdown
  file ``tools/hooks.py`` writes next to its page) and the guide page that explains it. No installation data is in it
  (``check_public.py`` checks that);
- **Docs:** the English guide pages;
- **Optional:** the Turkish guide pages, which an agent can skip when its context is short (llmstxt.org's meaning of
  "Optional").

The pages are the ones the build really made: the titles and addresses come from each language's search index, which
lists exactly the built pages (a ``public: false`` page is not in it). Nothing is typed twice, so
the list cannot drift. Addresses are absolute and start with ``DOCS_PUBLIC_URL``.

    python userdocs/tools/llms_txt.py userdocs/site-public --url https://docs.example.com

Standard library only.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS_DIR))

import agent_file  # noqa: E402
import public_common as common  # noqa: E402

FILENAME = 'llms.txt'
#: The guide page that explains the generic file, as a search-index location (public profile: directory URLs).
AGENT_PAGE = 'agents/secops-agent/'

DESCRIPTION = ('Documentation for {name}, a security findings dashboard: what each page shows, who can do what and how '
               'to get a task done. This is documentation version {version}. This index is for coding agents and '
               'other tools that read documentation.')
AGENT_FILE_NOTE = ('the generic instructions file for connecting a repository to the dashboard: example names, no '
                   'ids and no secrets. The dashboard\'s CI integration wizard gives a signed-in person the same file '
                   'with their own names and ids; prefer that one.')
AGENT_PAGE_NOTE = 'when to use the generic file and your own file, and the rules the file gives an agent.'


class LlmsError(Exception):
    """The site cannot produce an ``llms.txt`` (a language is not built)."""


def guide_pages(site: Path) -> list[tuple[str, str]]:
    """``(title, location)`` of every page of one built language, in the order of its search index (the order of the built files). A location is
    relative to the language directory (``''`` is the start page)."""
    index = site / 'search' / 'search_index.json'
    if not index.is_file():
        raise LlmsError(f'{index} is missing; build the public site first')
    docs = json.loads(index.read_text(encoding='utf-8')).get('docs', [])
    pages, seen = [], set()
    for doc in docs:
        location = str(doc.get('location', ''))
        if '#' in location or location in seen:
            continue
        seen.add(location)
        pages.append((' '.join(str(doc.get('title', '')).split()) or location or 'Start', location))
    return pages


def address(base: str, lang: str, location: str) -> str:
    return f'{base}{lang}/{location}'


def link(title: str, url: str, note: str = '') -> str:
    title = title.replace('[', '(').replace(']', ')')
    return f'- [{title}]({url})' + (f': {note}' if note else '')


def render(base: str, site_name: str, version: str, pages: dict[str, list[tuple[str, str]]]) -> str:
    lines = [f'# {site_name}', '', f'> {DESCRIPTION.format(name=site_name, version=version)}', '',
             '## Agents', '',
             link('Instructions for a coding agent (Markdown)', address(base, 'en', agent_file.ASSET), AGENT_FILE_NOTE),
             link('The same file in the guide', address(base, 'en', AGENT_PAGE), AGENT_PAGE_NOTE), '',
             '## Docs', '']
    lines += [link(title, address(base, 'en', location)) for title, location in pages['en'] if location != AGENT_PAGE]
    lines += ['', '## Optional', '',
              'The guide in Turkish.', '']
    lines += [link(title, address(base, 'tr', location)) for title, location in pages['tr']]
    return '\n'.join(lines) + '\n'


def write(site_root: Path, base: str, site_name: str, version: str) -> Path:
    pages = {lang: guide_pages(site_root / lang) for lang in common.LANGUAGES}
    if AGENT_PAGE not in {location for _title, location in pages['en']}:
        raise LlmsError(f'the English guide has no {AGENT_PAGE} page; llms.txt would link to nothing')
    target = site_root / FILENAME
    target.write_text(render(base, site_name, version, pages), encoding='utf-8')
    return target


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='Write llms.txt for a built public site (CIGEN-04 part 3).')
    parser.add_argument('site', type=Path, help='the built public site (userdocs/site-public)')
    parser.add_argument('--url', required=True, help='the public address, https://<host>')
    args = parser.parse_args(argv)
    try:
        base = common.public_base_url(args.url)
        target = write(args.site, base, common.default_site_name(), common.running_version())
    except (LlmsError, common.PublicSetupError) as exc:
        print(f'llms_txt: {exc}', file=sys.stderr)
        return 2
    print(f'llms_txt: wrote {target}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
