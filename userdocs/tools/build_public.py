#!/usr/bin/env python3
"""Builds the PUBLIC user guide into ``userdocs/site-public/`` and checks it (DOCS-INFRA-07). CI and a developer run
the same command; it uploads nothing.

    DOCS_PUBLIC_URL=https://docs.example.com python userdocs/tools/build_public.py
    python userdocs/tools/build_public.py --url https://docs.example.com --tag fortify-0.8.7 --verified-line require

Steps, from the repository root (the documented sequence, one command):

1. ``userdocs/site-public/`` is removed and ``tools/gen_reference.py`` runs when it exists (DOCS-INFRA-05; until then
   there is nothing to generate);
2. ``mkdocs build --strict`` for ``mkdocs.public.en.yml`` and ``mkdocs.public.tr.yml``, with ``MKDOCS_PROFILE=public``
   and the address from ``DOCS_PUBLIC_URL`` (https, host only; the build stops without it);
3. ``public-root/`` is copied to the top of ``site-public/``: the language chooser, ``404.html``, ``robots.txt``,
   ``_headers`` and ``_redirects``. The tokens ``@DOCS_PUBLIC_URL@``, ``@DOCS_SITE_NAME@`` and ``@DOCS_VERSION@`` in
   them are filled in; a token left over stops the build;
4. ``tools/llms_txt.py`` writes ``llms.txt`` at the top of the site (CIGEN-04 part 3): the generic agent instructions file
   and the guide pages, as built;
5. with ``--demo-card <address of the project site>``, ``public-card/`` is added to every guide page: a
   button in the header and, from the reader's second page until it is closed, a card; both link to the site's demo form. Without the option (the
   default) the site has no trace of it, and the guide bundled with the product never gets it;
6. ``tools/check_public.py`` checks the result. Exit code 1 means nothing may be uploaded.

``--tag fortify-x.y.z`` (or ``DOCS_VERSION=x.y.z``) says the build is for a release: its version must be the first
released heading of CHANGELOG.md, or the build stops. Without it the build is a preview of the CHANGELOG's version.

``--verified-line``: ``require`` (default) insists that every page prints the ``doc-verified`` line (DOCS-INFRA-05's
hook), ``if-present`` only checks the pages that print it. CI uses ``if-present`` on branches until that hook exists
and ``require`` on a release tag.
"""
from __future__ import annotations

import argparse
import html
import os
import shutil
import subprocess
import sys
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS_DIR))

import agent_file  # noqa: E402
import llms_txt  # noqa: E402
import public_common as common  # noqa: E402

USERDOCS_DIR = common.USERDOCS_DIR
REPO_ROOT = common.REPO_ROOT
SITE_DIR = USERDOCS_DIR / 'site-public'
ROOT_DIR = USERDOCS_DIR / 'public-root'
CARD_DIR = USERDOCS_DIR / 'public-card'
# language -> (the page of the project site that holds the form, the link, the card's title, its text, its close button)
CARD_TEXT = {
    'en': ('', 'Request a demo', 'Want to see it live?', 'Look around with sample data. Nothing to install.', 'Close'),
    'tr': ('tr/', 'Demo isteyin', 'Canlı görmek ister misiniz?', 'Örnek verilerle inceleyin, kurulum gerekmez.', 'Kapat'),
}
SUBSTITUTED_SUFFIXES = {'.html', '.txt'}


def fail(message: str) -> int:
    print(f'build_public: {message}', file=sys.stderr)
    return 2


def run(command: list[str], env: dict) -> int:
    print('+ ' + ' '.join(command), flush=True)
    return subprocess.run(command, cwd=REPO_ROOT, env=env).returncode


def assemble_root(site: Path, tokens: dict[str, str]) -> None:
    """``public-root/`` into the top of the site, tokens filled in."""
    for source in sorted(ROOT_DIR.iterdir()):
        target = site / source.name
        if source.suffix not in SUBSTITUTED_SUFFIXES:
            shutil.copyfile(source, target)
            continue
        text = source.read_text(encoding='utf-8')
        escape = html.escape if source.suffix == '.html' else str
        for token, value in tokens.items():
            text = text.replace(token, escape(value))
        if '@DOCS_' in text:
            raise common.PublicSetupError(f'{source.name}: an @DOCS_ token is left after the substitution')
        target.write_text(text, encoding='utf-8')


def add_demo_card(site: Path, address: str) -> None:
    """``public-card/`` into both languages of the built site; ``address`` is the project site, with a trailing slash."""
    for lang, (page, label, title, body, close) in CARD_TEXT.items():
        root = site / lang
        for name in ('demo-card.js', 'demo-card.css'):
            (root / 'assets').mkdir(parents=True, exist_ok=True)
            shutil.copyfile(CARD_DIR / name, root / 'assets' / name)
        tags = (f'<link rel="stylesheet" href="/{lang}/assets/demo-card.css">\n'
                f'<script src="/{lang}/assets/demo-card.js" defer data-href="{html.escape(address + page)}#demo" '
                f'data-label="{label}" data-title="{title}" data-text="{body}" data-close="{close}"></script>\n')
        for built in sorted(root.rglob('*.html')):
            if built.name == '404.html':
                continue
            text = built.read_text(encoding='utf-8')
            if '</head>' not in text:
                raise common.PublicSetupError(f'{built.relative_to(site)}: the page has no <head>')
            built.write_text(text.replace('</head>', tags + '</head>', 1), encoding='utf-8')


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='Build and check the public user guide (DOCS-INFRA-07).')
    parser.add_argument('--url', default=os.environ.get('DOCS_PUBLIC_URL'), help='the public address (default: $DOCS_PUBLIC_URL)')
    parser.add_argument('--tag', default='', help='the release tag (fortify-x.y.z); its version must equal CHANGELOG.md')
    parser.add_argument('--verified-line', choices=('require', 'if-present'), default='require')
    parser.add_argument('--demo-card', default='', metavar='URL',
                        help='the project site (https://<host>): add the card that links to its demo form')
    args = parser.parse_args(argv)

    try:
        base = common.public_base_url(args.url)
        card_site = common.public_base_url(args.demo_card) if args.demo_card else ''
        tagged = common.tag_version(args.tag)
        named = os.environ.get('DOCS_VERSION', '').strip()
        if tagged and named and tagged != named:
            raise common.PublicSetupError(f'--tag names {tagged} but DOCS_VERSION is {named}')
        release = tagged or named or None
        version = common.running_version()
        if release and release != version:
            raise common.PublicSetupError(
                f'the release is {release} but the first released heading of CHANGELOG.md is {version}: release the '
                f'CHANGELOG (and pyproject.toml) before tagging, or fix the tag')
        site_name = common.default_site_name()
    except common.PublicSetupError as exc:
        return fail(str(exc))

    env = {k: v for k, v in os.environ.items() if k != 'DOCS_VERSION'}
    env.update({'MKDOCS_PROFILE': 'public', 'DOCS_PUBLIC_URL': base.rstrip('/'), 'NO_MKDOCS_2_WARNING': 'true'})
    if release:
        env['DOCS_VERSION'] = release
    # One minute for both languages' builds: each is its own process, and the generic agent file must be the same in both.
    env.setdefault(agent_file.TIME_ENV, agent_file.current_minute())

    if SITE_DIR.exists():
        shutil.rmtree(SITE_DIR)
    generator = TOOLS_DIR / 'gen_reference.py'
    if generator.is_file() and run([sys.executable, str(generator)], env):
        return fail('gen_reference.py failed')
    for lang in common.LANGUAGES:
        if run([sys.executable, '-m', 'mkdocs', 'build', '--strict', '-f', str(USERDOCS_DIR / f'mkdocs.public.{lang}.yml')], env):
            return fail(f'the {lang} build failed')
    try:
        assemble_root(SITE_DIR, {'@DOCS_PUBLIC_URL@': base.rstrip('/'), '@DOCS_SITE_NAME@': site_name,
                                 '@DOCS_VERSION@': version})
    except common.PublicSetupError as exc:
        return fail(str(exc))

    try:
        llms_txt.write(SITE_DIR, base, site_name, version)
    except (llms_txt.LlmsError, common.PublicSetupError) as exc:
        return fail(str(exc))

    if card_site:
        try:
            add_demo_card(SITE_DIR, card_site)
        except common.PublicSetupError as exc:
            return fail(str(exc))

    checked = [sys.executable, str(TOOLS_DIR / 'check_public.py'), str(SITE_DIR), '--url', base,
               '--verified-line', args.verified_line]
    if release:
        checked += ['--tag-version', release]
    return run(checked, env)


if __name__ == '__main__':
    sys.exit(main())
