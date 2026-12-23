import unittest
import tempfile
import os
from utils.helpers import get_app_version


class TestAppVersion(unittest.TestCase):

    def test_get_app_version_from_real_changelog(self):
        """Verify get_app_version returns valid semver from repo CHANGELOG.md."""
        get_app_version.cache_clear()
        version = get_app_version()
        self.assertRegex(version, r'^\d+\.\d+\.\d+')

    def test_get_app_version_with_unreleased_header(self):
        """Verify get_app_version skips [Unreleased] and returns first real semver."""
        content = """# Changelog
## [Unreleased]
### Added
- Feature X

## [0.3.5] - 2026-08-15
### Fixed
- Bug Y
"""
        with tempfile.NamedTemporaryFile('w', delete=False, suffix='.md') as f:
            f.write(content)
            tmp_path = f.name

        try:
            get_app_version.cache_clear()
            version = get_app_version(changelog_path=tmp_path)
            self.assertEqual(version, "0.3.5")
        finally:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
            get_app_version.cache_clear()

    def test_get_app_version_fallback_when_file_missing(self):
        """Verify fallback when changelog file is nonexistent."""
        get_app_version.cache_clear()
        version = get_app_version(changelog_path="/path/that/does/not/exist.md")
        self.assertRegex(version, r'^\d+\.\d+\.\d+')
        get_app_version.cache_clear()
