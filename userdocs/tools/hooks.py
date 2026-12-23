"""MkDocs hooks for the user guide (DOCS-INFRA-01; DOCS-INFRA-05 added the page decorations at the end of the list).

A hook, not a plugin: MkDocs 1.6 loads this file from the ``hooks:`` entry in mkdocs.base.yml, so the site needs no
third-party package (docs-00 §3.1).

Build profiles (docs-infra-01 §2.1). The profile is the configuration's ``extra.profile``: ``in-app`` in
mkdocs.<lang>.yml (served by the dashboard under /docs/<lang>/ and packed into the offline zip), ``public`` in
mkdocs.public.<lang>.yml (the public site, DOCS-INFRA-07). The ``MKDOCS_PROFILE`` environment variable may name the
profile too, and the build stops when it disagrees with the configuration, so a public build cannot come out of the
in-app files by mistake (or the reverse).

What the profiles change in the pages:

- ``app:`` links (``[Import API](app:/help/api/v3)``) point at a page of the dashboard itself. In-app they become that
  path (``/help/api/v3``). On the public site there is no dashboard, so the link is removed and its text kept, followed
  by "(in the dashboard)" / "(panelde)". A target must be an absolute path without a scheme, host or ``..``.
- A block between ``<!-- in-app-only -->`` and ``<!-- /in-app-only -->`` (each on its own line) is kept in-app and
  dropped on the public site; the offline zip line of the start page is one. The build stops (both profiles) when a
  page has an opening marker without its closing one (or the reverse), nests two blocks, or has a marker anywhere but
  alone on its line (inside a blockquote, a list, a sentence): such a block would reach the public site with its text.
- ``@APP_VERSION@`` in a page becomes the running version, in both profiles (the installation commands).
- A page whose front matter says ``public: false`` is built in-app and left out of the public site, together with its
  ``nav`` entry. ``public`` must be the boolean ``true`` or ``false`` (``"false"`` (quoted), ``[false]`` and the like stop the build,
  both profiles), and a page whose front matter is not valid YAML stops the public build: the hook cannot tell what
  that page says about ``public``.
- The public profile takes its address from ``DOCS_PUBLIC_URL`` (https, no path other than ``/``); no host is written
  in a configuration file. The build stops without it.

Page decorations (DOCS-INFRA-05), printed for every page so that no page writes them:

- a page whose front matter names ``enabled_by`` (a bool setting) gets the notice of ``_snippets/enabled-by.md`` under its
  level-1 heading, with the setting's label, the page it is on and its default filled in from ``inventory.json`` (the
  Turkish site takes label and page from the catalogue);
- a page with ``verified`` and ``updated`` in its front matter ends with the line of ``_snippets/verified.md``
  (``<p class="doc-verified">``). A page without them gets none: the lint (``FM-01``..) and
  ``check_site.py --require-verified-line`` are what hold a real page to it.

The wording and the work are in ``tools/gen_reference.py`` (``decorate_page``), which the reference generator shares, so the
two cannot disagree and both are tested without a build. Run ``tools/gen_reference.py`` before building: the pages
include its output (``--8<-- "_generated/settings-table.md"``).

The generic agent file (CIGEN-04 part 3, ``tools/agent_file.py``): the marker line ``<!-- agent-file -->`` on a page becomes
the instructions file for a coding agent in a code block, ``@AGENT_FILE_HREF@`` becomes the address of the same file as
plain Markdown, and the build writes that file next to the page (``agents/secops-agent-generic.md``) in every site.
The file is read from ``userdocs/agent-file/`` (a tested copy of ``render_generic``), never produced here.

Shared files: ``userdocs/assets/`` (extra.css, the Mermaid copy, mermaid-init.js) live once, outside the language
directories, and are added to each language's site here.
"""
from __future__ import annotations

import importlib.util
import logging
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

import yaml
from mkdocs.exceptions import PluginError
from mkdocs.structure.files import File

sys.path.insert(0, str(Path(__file__).resolve().parent))
import agent_file  # noqa: E402

log = logging.getLogger('mkdocs.hooks.userdocs')

USERDOCS_DIR = Path(__file__).resolve().parent.parent
ASSETS_DIR = USERDOCS_DIR / 'assets'
# Bookkeeping next to the vendored files, not part of the site.
ASSET_SKIP = {'checksums.sha256', 'README.md'}

REPO_ROOT = USERDOCS_DIR.parent
INVENTORY_PATH = USERDOCS_DIR / 'inventory.json'
CHANGELOG_PATH = REPO_ROOT / 'CHANGELOG.md'
CATALOGUE_PATH = REPO_ROOT / 'translations' / 'tr' / 'LC_MESSAGES' / 'messages.po'

#: Written in a page where a command names a release; filled with the running version in every build.
VERSION_TOKEN = '@APP_VERSION@'
PROFILES = ('in-app', 'public')

# "(in the dashboard)" after the text of an app: link on the public site, per site language.
IN_THE_DASHBOARD = {'en': 'in the dashboard', 'tr': 'panelde'}

# [text](app:/path) and [text](app:/path "title"). Images (![...]) never point at the dashboard.
APP_LINK = re.compile(r'(?<!!)\[(?P<text>[^\]\n]+)\]\(app:(?P<target>[^)\s]*)(?:\s+"[^"\n]*")?\)')
APP_HREF = re.compile(r'href="app:(?P<target>[^"]*)"')
SAFE_APP_TARGET = re.compile(r'^/(?!/)[A-Za-z0-9._~!$&\'()*+,;=:@%/?#-]*$')

# A marker on a line of its own (indent allowed). Every other appearance of the words is a mistake (strip_in_app_blocks).
IN_APP_OPEN = re.compile(r'[ \t]*<!-- in-app-only -->[ \t\r]*\Z')
IN_APP_CLOSE = re.compile(r'[ \t]*<!-- /in-app-only -->[ \t\r]*\Z')
IN_APP_MENTION = re.compile(r'<!--\s*/?\s*in-app-only')

FRONT_MATTER = re.compile(r'\A---\s*\n(.*?\n)---\s*(?:\n|\Z)', re.DOTALL)


def profile_of(config) -> str:
    """The build profile named by the configuration, checked against ``MKDOCS_PROFILE`` when that is set."""
    profile = (config.extra or {}).get('profile') or 'in-app'
    if profile not in PROFILES:
        raise PluginError(f'extra.profile must be one of {PROFILES}, not {profile!r}')
    named = os.environ.get('MKDOCS_PROFILE', '').strip()
    if named and named != profile:
        raise PluginError(f'MKDOCS_PROFILE={named!r} but this configuration builds the {profile!r} profile; '
                          f'use mkdocs.<lang>.yml for in-app and mkdocs.public.<lang>.yml for public')
    return profile


def site_language(config) -> str:
    language = str(config.theme.get('language') or 'en')
    if language not in IN_THE_DASHBOARD:
        raise PluginError(f'theme.language {language!r} has no "(in the dashboard)" text in tools/hooks.py')
    return language


def public_base_url() -> str:
    """``DOCS_PUBLIC_URL`` with one trailing slash. https only, no query, fragment or credentials."""
    value = os.environ.get('DOCS_PUBLIC_URL', '').strip()
    if not value:
        raise PluginError('the public profile needs DOCS_PUBLIC_URL (for example https://docs.example.com)')
    parts = urlsplit(value)
    if parts.scheme != 'https' or not parts.hostname or parts.username or parts.password \
            or parts.query or parts.fragment or parts.path not in ('', '/'):
        raise PluginError('DOCS_PUBLIC_URL must be https://<host> with no path, query or credentials')
    return f'https://{parts.netloc}/'


def reference():
    """``tools/gen_reference.py`` as a module, loaded from this directory (a hook has no import path of its own)."""
    name = 'userdocs_gen_reference'
    module = sys.modules.get(name)
    if module is None:
        spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name('gen_reference.py'))
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return module


def strip_in_app_blocks(markdown: str, source: str) -> str:
    """``markdown`` without its ``<!-- in-app-only -->`` blocks. Raises PluginError for any marker the removal could not
    pair (F3): an unmatched or nested marker, or one that is not alone on its line (a blockquote's ``>``, a list item, a
    sentence). Such a marker would otherwise ship with its text. One pass over the lines, so the cost grows with the
    length of the page and not with the number of markers."""
    kept, opened_at = [], None
    for number, line in enumerate(markdown.split('\n'), 1):
        if IN_APP_OPEN.match(line):
            if opened_at is not None:
                raise PluginError(f'{source}:{number}: <!-- in-app-only --> inside the block opened on line {opened_at}')
            opened_at = number
        elif IN_APP_CLOSE.match(line):
            if opened_at is None:
                raise PluginError(f'{source}:{number}: <!-- /in-app-only --> without an opening marker')
            opened_at = None
        elif IN_APP_MENTION.search(line):
            raise PluginError(f'{source}:{number}: an in-app-only marker must be alone on its line, as '
                              f'<!-- in-app-only --> or <!-- /in-app-only -->')
        elif opened_at is None:
            kept.append(line)
    if opened_at is not None:
        raise PluginError(f'{source}:{opened_at}: <!-- in-app-only --> is never closed')
    return '\n'.join(kept)


def front_matter(path: Path, strict: bool = False) -> dict:
    """The page's front matter. ``strict`` raises PluginError for a block that is not valid YAML (or not a mapping)
    instead of answering {}: the public profile cannot tell what such a page says about ``public``."""
    try:
        text = path.read_text(encoding='utf-8')
    except OSError:
        return {}
    match = FRONT_MATTER.match(text)
    if not match:
        return {}
    try:
        meta = yaml.safe_load(match.group(1))
    except yaml.YAMLError:
        if strict:
            raise PluginError(f'{path.name}: the front matter is not valid YAML; the public profile cannot tell whether '
                              f'the page is public') from None
        return {}
    if strict and meta is not None and not isinstance(meta, dict):
        raise PluginError(f'{path.name}: the front matter is not a set of "field: value" lines')
    return meta if isinstance(meta, dict) else {}


def check_public_flag(meta: dict, source: str) -> bool:
    """The page's ``public`` field: the boolean it says, True when absent. Anything else raises (F1, fail closed): a
    string ``"false"`` or ``no`` would otherwise publish a page its author meant to keep in the dashboard."""
    if 'public' not in meta:
        return True
    value = meta['public']
    if not isinstance(value, bool):
        raise PluginError(f'{source}: front matter public is {value!r}; it must be the boolean true or false')
    return value


def prune_nav(items, removed: set[str]):
    """``items`` without the entries whose page is in ``removed`` (and without sections that end up empty)."""
    if items is None:
        return None
    kept = []
    for item in items:
        if isinstance(item, str):
            if item not in removed:
                kept.append(item)
        elif isinstance(item, dict):
            entry = {}
            for title, value in item.items():
                if isinstance(value, list):
                    value = prune_nav(value, removed)
                    if value:
                        entry[title] = value
                elif value not in removed:
                    entry[title] = value
            if entry:
                kept.append(entry)
        else:
            kept.append(item)
    return kept


def check_app_target(target: str, page) -> None:
    if not SAFE_APP_TARGET.match(target) or '/../' in target + '/' or '\\' in target:
        raise PluginError(f'{page.file.src_uri}: app: link target {target!r} must be an absolute dashboard path '
                          f'such as app:/help/api/v3')


# --- MkDocs events -------------------------------------------------------------------------------------------------

def on_config(config):
    profile = profile_of(config)
    language = site_language(config)
    config.extra['profile'] = profile
    if profile == 'public':
        if 'offline' in config.plugins and getattr(config.plugins['offline'].config, 'enabled', False):
            raise PluginError('the public profile builds without the offline plugin')
        config.site_url = f'{public_base_url()}{language}/'
    log.info('userdocs: %s profile, %s', profile, language)
    return config


def on_files(files, config):
    # The shared assets, once for every language.
    for path in sorted(ASSETS_DIR.rglob('*')):
        if path.is_file() and path.name not in ASSET_SKIP and not path.name.startswith('.'):
            rel = path.relative_to(USERDOCS_DIR).as_posix()
            if files.get_file_from_path(rel) is None:
                files.append(File(rel, str(USERDOCS_DIR), config.site_dir, config.use_directory_urls))

    public_profile = profile_of(config) == 'public'
    removed = set()
    for file in list(files):
        if not (file.is_documentation_page() and file.abs_src_path):
            continue
        # Both profiles check the field, so a wrong value stops the in-app build too and is found before a release.
        meta = front_matter(Path(file.abs_src_path), strict=public_profile)
        if not check_public_flag(meta, file.src_uri) and public_profile:
            removed.add(file.src_uri)
            files.remove(file)
    if not public_profile:
        return files
    if removed:
        log.info('userdocs: public profile leaves out %d page(s): %s', len(removed), ', '.join(sorted(removed)))
        config.nav = prune_nav(config.nav, removed)
    return files


def on_page_markdown(markdown, page, config, files):
    profile = profile_of(config)
    for match in APP_LINK.finditer(markdown):
        check_app_target(match.group('target'), page)
    pruned = strip_in_app_blocks(markdown, page.file.src_uri)    # also checks the markers of an in-app build
    if profile == 'public':
        markdown = pruned
        suffix = IN_THE_DASHBOARD[site_language(config)]
        markdown = APP_LINK.sub(lambda m: f'{m.group("text")} ({suffix})', markdown)
    markdown = place_agent_file(markdown, page, config)
    markdown = place_version(markdown)
    return decorate(markdown, page, config)


def place_version(markdown) -> str:
    """``@APP_VERSION@`` becomes the running version, so an installation command names the release the guide is of."""
    return markdown.replace(VERSION_TOKEN, running_version()) if VERSION_TOKEN in markdown else markdown


def running_version() -> str:
    """The first released heading of CHANGELOG.md: the version the guide, the file and the public site all name."""
    try:
        return next(iter(reference().released_versions(CHANGELOG_PATH)))
    except reference().GenError as exc:
        raise PluginError(str(exc)) from None


def agent_file_text() -> str:
    try:
        return agent_file.plain(running_version())
    except agent_file.AgentFileError as exc:
        raise PluginError(str(exc)) from None


def place_agent_file(markdown, page, config):
    """The marker line becomes the generic instructions file; its address token becomes the plain file's address."""
    if agent_file.HREF_TOKEN in markdown:
        markdown = markdown.replace(agent_file.HREF_TOKEN, agent_file.href_for(bool(config.use_directory_urls)))
    if agent_file.MARKER in markdown:
        lines = markdown.split('\n')
        at = [i for i, line in enumerate(lines) if line.strip() == agent_file.MARKER]
        if len(at) != 1:
            raise PluginError(f'{page.file.src_uri}: {agent_file.MARKER} must be on a line of its own, once')
        lines[at[0]] = agent_file.code_block(agent_file_text())
        markdown = '\n'.join(lines)
    return markdown


def decorate(markdown, page, config):
    """The ``enabled_by`` notice and the "Verified against" line (DOCS-INFRA-05), from the page's front matter."""
    ref = reference()
    language = site_language(config)
    meta = page.meta or {}
    try:
        inventory = ref.cached_inventory(INVENTORY_PATH) if meta.get('enabled_by') else None
        catalogue = ref.load_catalogue(CATALOGUE_PATH) if meta.get('enabled_by') and language != 'en' else None
        return ref.decorate_page(markdown, meta, language, Path(config.docs_dir), inventory, catalogue)
    except ref.GenError as exc:
        raise PluginError(f'{page.file.src_uri}: {exc}') from None


def on_page_content(html, page, config, files):
    # In-app only (the public profile removed every app: link from the Markdown). The link was written with a scheme
    # so that MkDocs' link validation left it alone; here it becomes the dashboard path it names.
    if profile_of(config) == 'public':
        if 'app:' in html and APP_HREF.search(html):
            raise PluginError(f'{page.file.src_uri}: an app: link survived the public profile')
        return html

    def rewrite(match):
        target = match.group('target')
        check_app_target(target, page)
        return f'href="{target}"'

    return APP_HREF.sub(rewrite, html)


def on_post_build(config):
    """The generic agent file as a plain Markdown file next to its page, when the site has the page."""
    docs = Path(config.docs_dir)
    if not (docs / agent_file.PAGE).is_file():
        return
    target = Path(config.site_dir) / agent_file.ASSET
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(agent_file_text(), encoding='utf-8')
    log.info('userdocs: wrote %s', agent_file.ASSET)
