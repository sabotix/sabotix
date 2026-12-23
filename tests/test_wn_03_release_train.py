"""WN-03: the release train rule (the release rule "Every release — CHANGELOG and What's new in the same train").

The version the application shows is the first released CHANGELOG heading (`get_app_version`), and `pyproject.toml`
must name the same one, or a release ships with two version numbers. A released version with no What's new entry is
allowed (a release without a user-facing change), so that part only warns.
"""
import os
import sys
import tomllib
import warnings
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.helpers import get_app_version  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def _declared_version():
    with open(ROOT / 'pyproject.toml', 'rb') as handle:
        data = tomllib.load(handle)
    return (data.get('tool', {}).get('poetry', {}).get('version')
            or data.get('project', {}).get('version'))


def test_pyproject_names_the_released_changelog_version():
    declared, released = _declared_version(), get_app_version()
    assert declared == released, (
        f'pyproject.toml says {declared} but the first released CHANGELOG.md heading is {released}; '
        'a release moves both together (the "Every release" rule)')


def test_a_released_version_without_a_whats_new_entry_is_reported():
    from services.whats_new import ENTRIES
    version = get_app_version()
    if not any(entry.version == version for entry in ENTRIES):
        warnings.warn(f"What's new has no entry for {version}: right only for a release without a user-facing change")
