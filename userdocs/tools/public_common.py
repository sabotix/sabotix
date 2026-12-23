"""Small helpers the public site's three tools share (DOCS-INFRA-07): the MkDocs hook ``hooks_public.py``, the checker
``check_public.py`` and the build script ``build_public.py``. Standard library only.

The release version is read the way ``utils.helpers.get_app_version()`` reads it: the first released heading of
CHANGELOG.md. The public site is built only from a release tag, and the tag must name that version.
"""
from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlsplit

TOOLS_DIR = Path(__file__).resolve().parent
USERDOCS_DIR = TOOLS_DIR.parent
REPO_ROOT = USERDOCS_DIR.parent
LANGUAGES = ('en', 'tr')

CHANGELOG_VERSION = re.compile(r'^##\s*\[(\d+\.\d+\.\d+[^\]]*)\]')
VERSION = re.compile(r'^(\d+)\.(\d+)\.(\d+)')
DEFAULT_SITE_NAME = re.compile(r'''^DEFAULT_SITE_NAME\s*=\s*['"]([^'"]+)['"]''', re.MULTILINE)
#: The tag the release flow pushes; the version is the part after ``fortify-``.
RELEASE_TAG = re.compile(r'^fortify-(\d+\.\d+\.\d+)$')


class PublicSetupError(Exception):
    """An input the public build cannot work without is missing or malformed."""


def running_version(changelog: Path | None = None) -> str:
    """The first released heading of CHANGELOG.md (``## [Unreleased]`` does not count)."""
    changelog = changelog or REPO_ROOT / 'CHANGELOG.md'
    if not changelog.is_file():
        raise PublicSetupError(f'{changelog} is missing')
    for line in changelog.read_text(encoding='utf-8').splitlines():
        match = CHANGELOG_VERSION.match(line.strip())
        if match:
            return match.group(1)
    raise PublicSetupError(f'{changelog} has no released version heading')


def version_key(version: str) -> tuple[int, int, int]:
    """``'0.8.7'`` as ``(0, 8, 7)`` for ordering; a suffix such as ``-rc1`` is ignored."""
    match = VERSION.match(str(version).strip())
    if not match:
        raise PublicSetupError(f'{version!r} is not a version (x.y.z)')
    return tuple(int(part) for part in match.groups())


def default_site_name(repo_root: Path | None = None) -> str:
    """``BrandingService.DEFAULT_SITE_NAME``, the product name an installation shows until it renames itself. Read from
    the source file so that the public site and the dashboard cannot drift apart."""
    path = (repo_root or REPO_ROOT) / 'services' / 'branding_service.py'
    if not path.is_file():
        raise PublicSetupError(f'{path} is missing; the public site takes its name from DEFAULT_SITE_NAME')
    match = DEFAULT_SITE_NAME.search(path.read_text(encoding='utf-8'))
    if not match:
        raise PublicSetupError(f'{path} has no DEFAULT_SITE_NAME')
    return match.group(1).strip()


def public_base_url(value: str | None) -> str:
    """``DOCS_PUBLIC_URL`` with one trailing slash: https, a host, no path, query, fragment or credentials."""
    value = (value or '').strip()
    if not value:
        raise PublicSetupError('DOCS_PUBLIC_URL is not set (for example https://docs.example.com)')
    parts = urlsplit(value)
    if parts.scheme != 'https' or not parts.hostname or parts.username or parts.password \
            or parts.query or parts.fragment or parts.path not in ('', '/'):
        raise PublicSetupError('DOCS_PUBLIC_URL must be https://<host> with no path, query or credentials')
    return f'https://{parts.netloc}/'


def tag_version(tag: str | None) -> str | None:
    """The version a release tag names (``fortify-0.8.7`` -> ``0.8.7``), None for an empty tag; anything else that is
    not a release tag is an error, so a stray tag can never publish."""
    tag = (tag or '').strip()
    if not tag:
        return None
    match = RELEASE_TAG.match(tag)
    if not match:
        raise PublicSetupError(f'{tag!r} is not a release tag (fortify-x.y.z)')
    return match.group(1)
