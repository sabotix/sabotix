"""MkDocs hook for the public site only (DOCS-INFRA-07). Listed in ``mkdocs.public.<lang>.yml`` after ``hooks.py``,
never in the in-app configuration; it does nothing unless ``extra.profile`` is ``public``.

What it adds to a public page, with no theme override:

- the site name is the default product name (``BrandingService.DEFAULT_SITE_NAME``), with a short description for
  search results; the in-app guide keeps the neutral "User guide" because an installation may rename the dashboard;
- the documentation version: in the header (``v0.8.7``) and as ``<meta name="docs-version">``. It is the first released
  heading of CHANGELOG.md. When ``DOCS_VERSION`` is set (the release tag's version, in CI) it must be the same, or the
  build stops: a tag whose CHANGELOG was not released cannot publish;
- ``<link rel="alternate" hreflang>`` with absolute addresses, one for each language and ``x-default``, pointing at
  the same page in the other language (both languages use the same paths), and the header's language menu pointing
  at the same page instead of the other language's start page.

``hooks.py`` has already stopped the build when ``DOCS_PUBLIC_URL`` is missing and has set ``site_url`` from it.
"""
from __future__ import annotations

import logging
import os
import re
import sys
from html import escape
from pathlib import Path

from mkdocs.exceptions import PluginError

sys.path.insert(0, str(Path(__file__).resolve().parent))
import public_common as common  # noqa: E402

log = logging.getLogger('mkdocs.hooks.userdocs.public')

DESCRIPTIONS = {
    'en': 'User guide for {name}: what each page shows, who can do what, and how to get a task done.',
    'tr': '{name} kullanıcı rehberi: her sayfa neyi gösterir, kim ne yapabilir ve bir iş nasıl yapılır.',
}
BADGE_TITLE = {'en': 'Documentation version', 'tr': 'Belge sürümü'}
# currentColor and an em-based size: the badge follows both colour schemes without a stylesheet of its own.
BADGE_STYLE = ('margin-left:.5em;padding:.05em .5em;border:1px solid currentColor;border-radius:.7em;'
               'font-size:.7em;opacity:.85;vertical-align:middle')

HEADER_TOPIC = re.compile(r'(<div class="md-header__topic">\s*<span class="md-ellipsis">.*?</span>)', re.DOTALL)
ALTERNATE_LINK = re.compile(r'[ \t]*<link rel="alternate"[^>]*>[ \t]*\n?')
LANGUAGE_MENU_LINK = re.compile(r'(<a href=")((?:\.\./|\./)*)(?P<lang>[a-z]{2})/index\.html(" hreflang="(?P=lang)")')


def is_public(config) -> bool:
    return (config.extra or {}).get('profile') == 'public'


def language_of(config) -> str:
    return str(config.theme.get('language') or 'en')


def on_config(config):
    if not is_public(config):
        return config
    try:
        version = common.running_version()
        named = os.environ.get('DOCS_VERSION', '').strip()
        if named and named != version:
            raise PluginError(f'DOCS_VERSION is {named} but the first released heading of CHANGELOG.md is {version}: '
                              f'release the CHANGELOG (and pyproject.toml) before tagging, or fix the tag')
        name = common.default_site_name()
    except common.PublicSetupError as exc:
        raise PluginError(str(exc)) from None
    language = language_of(config)
    if language not in DESCRIPTIONS:
        raise PluginError(f'theme.language {language!r} has no public description in tools/hooks_public.py')
    config.site_name = name
    config.site_description = DESCRIPTIONS[language].format(name=name)
    config.extra['docs_version'] = version
    log.info('userdocs: public site %s, documentation version %s', name, version)
    return config


def on_post_page(output, page, config):
    if not is_public(config):
        return output
    language = language_of(config)
    version = config.extra['docs_version']
    site_url = str(config.site_url)                     # https://<host>/<lang>/, set by hooks.py
    root = site_url[: -(len(language) + 1)]
    where = page.file.src_uri

    badge = (f'<span class="docs-version" title="{escape(BADGE_TITLE[language])}" style="{BADGE_STYLE}">'
             f'v{escape(version)}</span>')
    output, count = HEADER_TOPIC.subn(lambda m: m.group(1) + badge, output, count=1)
    if not count:
        raise PluginError(f'{where}: the header has no site-name topic to put the version badge in; '
                          f'Material changed its markup (tools/hooks_public.py)')

    alternates = ''.join(
        f'<link rel="alternate" hreflang="{code}" href="{escape(address)}">\n'
        for code, address in [(lang, f'{root}{lang}/{page.url}') for lang in common.LANGUAGES] + [('x-default', root)])
    meta = f'<meta name="docs-version" content="{escape(version)}">\n'
    output = ALTERNATE_LINK.sub('', output)
    if '</head>' not in output:
        raise PluginError(f'{where}: the page has no <head>')
    output = output.replace('</head>', meta + alternates + '</head>', 1)

    # The language menu goes to the same page in the other language (both languages share their paths).
    if page.url:
        output = LANGUAGE_MENU_LINK.sub(lambda m: f'{m.group(1)}{m.group(2)}{m.group("lang")}/{page.url}{m.group(4)}',
                                        output)
    return output
