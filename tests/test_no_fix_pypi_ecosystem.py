"""No-Fix identity: an advisory entry's ecosystem is compared in its canonical spelling.

`n_advisory_intel` stores OSV's lowercase names (`pypi`); a live GitHub lookup and legacy rows say `pip`. The No-Fix
identity check compared the finding's GitHub-style name (`pip`) with the entry's lowercased spelling (`pypi`), so a PyPI
finding never matched any entry and its decision was always UNKNOWN. Both sides now go through
`services.advisory_ecosystems.canonical_ecosystem`.
"""
import os
import sys
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from services import no_fix_outcome as nfo  # noqa: E402


class _Registry:
    ok = True
    latest_version = None
    error = None
    registry_name = 'registry'
    registry_profile_id = None


def _entry(ecosystem, name='demo', patched=None, vulnerable='>= 0'):
    return {'ecosystem': ecosystem, 'name': name,
            'vulnerable_version_range': vulnerable, 'first_patched_version': patched}


def _advisory(entries, source='github_advisory_database'):
    return {
        'source': source, 'lookup_status': 'found', 'package_match': True,
        'advisory_ids': ['GHSA-x'], 'advisory_urls': [], 'affected_packages': entries,
        'machine_verified_package_mismatch': False,
        'fetched_at': datetime.now(timezone.utc).isoformat(),
    }


def _classify(entries, ecosystem='pypi', package='demo', installed='1.0.0', source='github_advisory_database',
              trust_local_ranges=True):
    return nfo.classify(registry_result=_Registry(), advisory=_advisory(entries, source=source),
                        ecosystem=ecosystem, package_name=package, installed_version=installed,
                        trust_local_ranges=trust_local_ranges)


class NoFixPypiEcosystemTest(unittest.TestCase):

    def test_pypi_finding_matches_a_canonical_pypi_entry(self):
        outcome, _reason, evidence = _classify([_entry('pypi')])
        self.assertEqual(outcome, nfo.CONFIRMED_NO_FIX)
        self.assertEqual(evidence['identity_matched_entries'], 1)
        self.assertEqual(evidence['covering_entries'], 1)

    def test_pypi_finding_matches_a_legacy_pip_entry(self):
        outcome, _reason, evidence = _classify([_entry('pip')])
        self.assertEqual(outcome, nfo.CONFIRMED_NO_FIX)
        self.assertEqual(evidence['identity_matched_entries'], 1)

    def test_spelling_and_case_of_either_side_do_not_matter(self):
        for finding_side, entry_side in (('pip', 'pypi'), ('PyPI', 'pip'), ('pypi', ' PyPI ')):
            with self.subTest(finding=finding_side, entry=entry_side):
                self.assertTrue(nfo._entry_matches_identity(_entry(entry_side), finding_side, 'demo'))

    def test_pypi_name_is_normalised_under_either_spelling(self):
        entry = _entry('pypi', name='My_Package')
        for ecosystem in ('pypi', 'pip'):
            with self.subTest(ecosystem=ecosystem):
                self.assertTrue(nfo._entry_matches_identity(entry, ecosystem, 'my-package'))

    def test_local_feed_entry_follows_the_trust_switch(self):
        entries = [_entry('pypi')]
        off, off_reason, _ = _classify(entries, source='local_advisory_database', trust_local_ranges=False)
        self.assertEqual(off, nfo.UNKNOWN)
        self.assertIn('NO_FIX_TRUST_LOCAL_ADVISORY_RANGES', off_reason)
        on, _reason, _ = _classify(entries, source='local_advisory_database', trust_local_ranges=True)
        self.assertEqual(on, nfo.CONFIRMED_NO_FIX)

    def test_github_sourced_entry_is_not_held_by_the_trust_switch(self):
        outcome, _reason, _ = _classify([_entry('pypi')], trust_local_ranges=False)
        self.assertEqual(outcome, nfo.CONFIRMED_NO_FIX)

    def test_an_entry_with_no_ecosystem_never_matches(self):
        for missing in (None, '', '   '):
            with self.subTest(ecosystem=missing):
                outcome, reason, evidence = _classify([_entry(missing)])
                self.assertEqual(outcome, nfo.UNKNOWN)
                self.assertIn('no entry for this package in this ecosystem', reason)
                self.assertEqual(evidence['identity_matched_entries'], 0)

    def test_an_entry_of_another_ecosystem_never_matches(self):
        for other in ('npm', 'maven', 'nuget', 'go', 'packagist', 'composer'):
            with self.subTest(entry=other):
                outcome, _reason, evidence = _classify([_entry(other)])
                self.assertEqual(outcome, nfo.UNKNOWN)
                self.assertEqual(evidence['identity_matched_entries'], 0)

    def test_a_pypi_entry_does_not_match_an_npm_finding_of_the_same_name(self):
        outcome, _reason, evidence = _classify([_entry('pypi')], ecosystem='npm')
        self.assertEqual(outcome, nfo.UNKNOWN)
        self.assertEqual(evidence['identity_matched_entries'], 0)

    def test_a_pypi_patch_is_read_from_the_matching_entry(self):
        patched = nfo.advisory_patched_versions(
            _advisory([_entry('pypi', patched='1.5.0', vulnerable='< 1.5.0'),
                       _entry('npm', patched='9.9.9', vulnerable='< 9.9.9')]), 'pip', 'demo', '1.0.0')
        self.assertEqual(patched, ['1.5.0'])

    def test_other_ecosystems_are_unchanged(self):
        for ecosystem, name in (('npm', 'left-pad'), ('maven', 'org.x:demo'), ('nuget', 'Demo.Lib')):
            with self.subTest(ecosystem=ecosystem):
                outcome, _reason, evidence = _classify([_entry(ecosystem, name=name)], ecosystem=ecosystem,
                                                       package=name)
                self.assertEqual(outcome, nfo.CONFIRMED_NO_FIX)
                self.assertEqual(evidence['identity_matched_entries'], 1)

    def test_every_alias_the_canonical_map_rewrites_matches_its_osv_name(self):
        from services.advisory_ecosystems import github_aliases
        for alias, canonical in github_aliases():
            with self.subTest(alias=alias, canonical=canonical):
                self.assertTrue(nfo._entry_matches_identity(_entry(alias), canonical, 'demo'))
                self.assertTrue(nfo._entry_matches_identity(_entry(canonical), alias, 'demo'))

    def test_a_finding_with_no_ecosystem_matches_nothing(self):
        self.assertFalse(nfo._entry_matches_identity(_entry('pypi'), None, 'demo'))
        self.assertFalse(nfo._entry_matches_identity(_entry('pypi'), '', 'demo'))


if __name__ == '__main__':
    unittest.main()
