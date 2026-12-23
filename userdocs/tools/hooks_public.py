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
  at the same page instead of the other language's start page;
- with ``DOCS_SOURCE=public``, a link to the source repository at the end of the header, by its mark alone;
- with ``DOCS_IMAGES=soon``, a note at the top of the installation pages (``operator_pages.txt``): the ready-made images
  their commands name cannot be pulled yet. The publishing script sets it while a pull without a sign-in fails.

``hooks.py`` has already stopped the build when ``DOCS_PUBLIC_URL`` is missing and has set ``site_url`` from it.
"""
from __future__ import annotations

import logging
import os
import posixpath
import re
import sys
from html import escape
from pathlib import Path

from mkdocs.exceptions import PluginError

sys.path.insert(0, str(Path(__file__).resolve().parent))
import docs_lint  # noqa: E402
import public_common as common  # noqa: E402

log = logging.getLogger('mkdocs.hooks.userdocs.public')

DESCRIPTIONS = {
    'en': 'User guide for {name}: what each page shows, who can do what, and how to get a task done.',
    'tr': '{name} kullanıcı rehberi: her sayfa neyi gösterir, kim ne yapabilir ve bir iş nasıl yapılır.',
}
IMAGES_SOON = {
    'en': ('The ready-made images open soon', 'The images on `ghcr.io` cannot be downloaded yet. Until then, build them '
           'yourself from the source code: [Build the images yourself]({build}#build-from-source).'),
    'tr': ('Hazır imajlar yakında açılıyor', '`ghcr.io` üzerindeki imajlar henüz indirilemiyor. O güne kadar onları kaynak '
           'koddan kendiniz derleyin: [İmajları kendiniz derlemek]({build}#build-from-source).'),
}
BUILD_PAGE = 'install/try-with-docker-compose.md'
REPOSITORY = re.compile(r"^SOURCE_REPOSITORY_URL = '(https://[^']+)'$", re.MULTILINE)
HEADER_END = re.compile(r'(</nav>\s*</header>)')
REPOSITORY_LINK = ('<a class="md-header__button md-icon" href="{url}" title="{label}" aria-label="{label}">'
                   '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><path d="M8 0c4.42 0 8 3.58 8 8a8.013 8.013 0 0 1-5.45 7.59c-.4.08-.55-.17-.55-.38 0-.27.01-1.13.01-2.2 0-.75-.25-1.23-.54-1.48 1.78-.2 3.65-.88 3.65-3.95 0-.88-.31-1.59-.82-2.15.08-.2.36-1.02-.08-2.12 0 0-.67-.22-2.2.82-.64-.18-1.32-.27-2-.27-.68 0-1.36.09-2 .27-1.53-1.03-2.2-.82-2.2-.82-.44 1.1-.16 1.92-.08 2.12-.51.56-.82 1.28-.82 2.15 0 3.06 1.86 3.75 3.64 3.95-.23.2-.44.55-.51 1.07-.46.21-1.61.55-2.33-.66-.15-.24-.6-.83-1.23-.82-.67.01-.27.38.01.53.34.19.73.9.82 1.13.16.45.68 1.31 2.69.94 0 .67.01 1.3.01 1.49 0 .21-.15.45-.55.38A7.995 7.995 0 0 1 0 8c0-4.42 3.58-8 8-8Z"/></svg></a>')
REPOSITORY_LABEL = {'en': 'Source code on GitHub', 'tr': "Kaynak kodu GitHub'da"}
FIRST_HEADING = re.compile(r'^# .+$', re.MULTILINE)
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


def images_soon_note(markdown: str, language: str, page: str) -> str:
    title, text = IMAGES_SOON[language]
    text = text.format(build='' if page == BUILD_PAGE else posixpath.relpath(BUILD_PAGE, posixpath.dirname(page)))
    marked, count = FIRST_HEADING.subn(lambda m: f'{m.group(0)}\n\n!!! warning "{title}"\n    {text}', markdown, count=1)
    if not count:
        raise PluginError('an installation page has no first heading to put the note under (tools/hooks_public.py)')
    return marked


def add_repository_link(output: str, language: str, where: str) -> str:
    found = REPOSITORY.search((common.REPO_ROOT / 'services' / 'product_identity.py').read_text(encoding='utf-8'))
    if not found:
        raise PluginError('services/product_identity.py names no public repository (SOURCE_REPOSITORY_URL)')
    link = REPOSITORY_LINK.format(url=escape(found.group(1)), label=escape(REPOSITORY_LABEL[language]))
    output, count = HEADER_END.subn(lambda m: link + m.group(1), output, count=1)
    if not count:
        raise PluginError(f'{where}: the header has no end to put the repository link at (tools/hooks_public.py)')
    return output


def on_page_markdown(markdown, page, config, files):
    if not is_public(config) or os.environ.get('DOCS_IMAGES') != 'soon':
        return markdown
    pages, _allowed = docs_lint.load_operator_pages(Path(__file__).resolve().parent)
    where = page.file.src_uri
    return images_soon_note(markdown, language_of(config), where) if where.removesuffix('.md') in pages else markdown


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

    if os.environ.get('DOCS_SOURCE') == 'public':
        output = add_repository_link(output, language, where)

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
