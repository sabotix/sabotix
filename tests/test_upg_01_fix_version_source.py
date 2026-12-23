"""UPG-01 part 1: `fix_version_source`, the one place a finding's "fixed in" version comes from.

Two sources (the advisory table's feed rows, the finding's own `mitigation`), the per-finding rule (the smallest
candidate above the installed version, pre-releases skipped, an unreadable order is "cannot say") and the per-package
highest. An internal advisory (`source='internal'`) is not a source (INV-03, K2 a).

Run with `vm_pytest.sh --guard-lite <wt> <label> tests/test_upg_01_fix_version_source.py -q -n 2`.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import sql_counter
from tests.intg12_support import RuleCase


class MitigationSourceTest(unittest.TestCase):

    def test_a_bare_version_list_is_split_in_its_own_order(self):
        from services.fix_version_source import mitigation_fix_versions
        self.assertEqual(mitigation_fix_versions('2.18.8, 2.21.4'), ['2.18.8', '2.21.4'])
        self.assertEqual(mitigation_fix_versions('5.38.2-3.2ubuntu0.4'), ['5.38.2-3.2ubuntu0.4'])

    def test_a_fix_sentence_gives_its_versions_and_prose_gives_none(self):
        from services.fix_version_source import mitigation_fix_versions
        self.assertEqual(mitigation_fix_versions('Versions 4.1.135.Final and 4.2.15.Final patch the issue'),
                         ['4.1.135.Final', '4.2.15.Final'])
        self.assertEqual(mitigation_fix_versions('Replace the library with something else.'), [])
        self.assertEqual(mitigation_fix_versions(None), [])
        self.assertEqual(mitigation_fix_versions(''), [])


class FindingFixTest(unittest.TestCase):

    def fix(self, installed, candidates, ecosystem='maven', **kwargs):
        from services.fix_version_source import finding_fix
        return finding_fix(installed, candidates, ecosystem, **kwargs)

    def test_the_smallest_candidate_above_the_installed_version_wins(self):
        result = self.fix('2.14.1', ['2.17.1', '2.15.0', '2.12.4'])
        self.assertEqual((result.state, result.version), ('fixed', '2.15.0'))

    def test_a_prerelease_is_never_the_fix(self):
        result = self.fix('1.0.0', ['1.3.0-beta.1', '1.3.0'], 'npm')
        self.assertEqual((result.state, result.version), ('fixed', '1.3.0'))
        self.assertEqual(self.fix('1.0.0', ['1.3.0-beta.1'], 'npm').state, 'unknown')

    def test_no_candidate_at_all_is_unknown(self):
        self.assertEqual(self.fix('2.14.1', []).state, 'unknown')
        self.assertEqual(self.fix('2.14.1', [' ', None]).state, 'unknown')

    def test_candidates_all_at_or_below_the_installed_version_are_not_unknown(self):
        # UPG-01-F2: the scanner names a fix the installed version already has (likely a false positive).
        below = self.fix('2.14.1', ['2.12.4'])
        self.assertEqual((below.state, below.version), ('at_or_below_installed', None))
        self.assertEqual(self.fix('1.9.25', ['1.4.21'], 'maven').state, 'at_or_below_installed')
        self.assertEqual(self.fix('1.9.25', ['1.9.25'], 'maven').state, 'at_or_below_installed')   # equal is not above
        self.assertEqual(self.fix('1.0.0', ['0.9.0', '0.8.0'], 'npm').state, 'at_or_below_installed')

    def test_one_candidate_above_still_wins_over_candidates_below(self):
        result = self.fix('1.9.25', ['1.4.21', '2.4.20'], 'maven')
        self.assertEqual((result.state, result.version), ('fixed', '2.4.20'))

    def test_a_prerelease_is_skipped_when_deciding_at_or_below(self):
        self.assertEqual(self.fix('1.0.0', ['0.9.0', '1.3.0-beta.1'], 'npm').state, 'at_or_below_installed')
        self.assertEqual(self.fix('1.0.0', ['0.9.0-rc.1'], 'npm').state, 'unknown')

    def test_an_unreadable_order_is_never_at_or_below(self):
        self.assertEqual(self.fix('1.0.0', ['0.9.0', 'not-a-version'], 'npm').state, 'unorderable')
        self.assertEqual(self.fix('weird', ['0.9.0'], 'npm').state, 'unorderable')

    def test_an_os_package_is_never_at_or_below(self):
        result = self.fix('3.0.11-1~deb12u2', ['3.0.11-1~deb12u1'], 'debian:12', os_package=True)
        self.assertEqual((result.state, result.version), ('fixed', '3.0.11-1~deb12u1'))

    def test_an_unreadable_order_is_cannot_say_never_equal(self):
        result = self.fix('1.0.0', ['not-a-version', '1.3.0'], 'npm')
        self.assertEqual((result.state, result.version), ('unorderable', None))
        self.assertEqual(self.fix('weird', ['1.3.0'], 'npm').state, 'unorderable')

    def test_pypi_uses_pep440(self):
        result = self.fix('1.9', ['1.10', '1.9.1'], 'pypi')
        self.assertEqual((result.state, result.version), ('fixed', '1.9.1'))

    def test_an_os_package_is_never_ordered_one_candidate_is_the_fix(self):
        one = self.fix('3.0.11-1~deb12u1', ['3.0.11-1~deb12u2'], 'debian:12', os_package=True)
        self.assertEqual((one.state, one.version), ('fixed', '3.0.11-1~deb12u2'))
        two = self.fix('3.0.11-1~deb12u1', ['3.0.11-1~deb12u2', '3.0.12-1~deb12u1'], 'debian:12', os_package=True)
        self.assertEqual((two.state, two.version), ('unorderable', None))

    def test_the_highest_of_a_packages_fixes(self):
        from services.fix_version_source import highest
        self.assertEqual(highest(['2.15.0', '2.17.1', '2.16.0'], 'maven'), ('2.17.1', True))
        self.assertEqual(highest([], 'maven'), (None, True))
        self.assertEqual(highest(['1.3.0', 'not-a-version'], 'npm'), (None, False))
        self.assertEqual(highest(['1-1~deb12u2', '1-1~deb12u2'], 'debian:12', os_package=True),
                         ('1-1~deb12u2', True))
        self.assertEqual(highest(['1-1~deb12u2', '1-1~deb12u3'], 'debian:12', os_package=True), (None, False))

    def test_pypi_package_names_are_normalised_others_only_case_folded(self):
        from services.fix_version_source import same_package
        self.assertTrue(same_package('Foo_Bar.baz', 'foo-bar-baz', 'pypi'))
        self.assertTrue(same_package('Left-Pad', 'left-pad', 'npm'))
        self.assertFalse(same_package('foo_bar', 'foo-bar', 'npm'))


class AdvisorySourceTest(RuleCase):

    def advisory(self, cve, package, fixed, *, ecosystem='Maven', advisory_id=None, source='osv'):
        from models.native import NativeAdvisoryIntel
        self.db.session.add(NativeAdvisoryIntel(advisory_id=advisory_id or f'GHSA-{cve[-4:]}-aaaa-bbbb', cve=cve,
                                                ecosystem=ecosystem, package_name=package,
                                                first_patched_version=fixed, source=source))
        self.db.session.commit()

    def test_versions_come_by_cve_and_by_advisory_id_on_the_same_package_and_ecosystem(self):
        from services.fix_version_source import advisory_fix_versions
        self.advisory('CVE-2021-44228', 'log4j-core', '2.15.0')
        self.advisory('CVE-2021-45046', 'log4j-core', '2.16.0', advisory_id='GHSA-aaaa-bbbb-cccc')
        self.advisory('CVE-2021-44228', 'other', '9.9.9', advisory_id='GHSA-zzzz-aaaa-bbbb')
        self.advisory('CVE-2021-44228', 'log4j-core', '2.99.0', ecosystem='npm', advisory_id='GHSA-yyyy-aaaa-bbbb')
        found = advisory_fix_versions(self.db.session, ecosystem='maven', package='log4j-core',
                                      cves=['CVE-2021-44228'], advisory_ids=['GHSA-aaaa-bbbb-cccc'])
        self.assertEqual(found, {'CVE-2021-44228': ['2.15.0'], 'GHSA-aaaa-bbbb-cccc': ['2.16.0']})
        self.assertEqual(advisory_fix_versions(self.db.session, ecosystem=None, package='log4j-core',
                                               cves=['CVE-2021-44228'], advisory_ids=[]), {})

    def test_pypi_names_match_normalised(self):
        from services.fix_version_source import advisory_fix_versions
        self.advisory('CVE-2022-0001', 'Foo_Bar', '1.2.3', ecosystem='PyPI')
        found = advisory_fix_versions(self.db.session, ecosystem='pypi', package='foo-bar',
                                      cves=['CVE-2022-0001'], advisory_ids=[])
        self.assertEqual(found, {'CVE-2022-0001': ['1.2.3']})

    def test_an_internal_advisory_row_is_not_a_source(self):
        from services.fix_version_source import advisory_fix_versions
        self.advisory('CVE-2022-0002', 'left-pad', '1.3.0', ecosystem='npm', source='osv')
        self.advisory('CVE-2022-0002', 'left-pad', '9.0.0', ecosystem='npm', advisory_id='INT-7', source='internal')
        found = advisory_fix_versions(self.db.session, ecosystem='npm', package='left-pad',
                                      cves=['CVE-2022-0002'], advisory_ids=['INT-7'])
        self.assertEqual(found, {'CVE-2022-0002': ['1.3.0']})

    def test_any_number_of_packages_is_one_statement(self):
        from services.fix_version_source import AdvisoryIndex, advisory_fix_rows
        for n in range(30):
            self.advisory(f'CVE-2022-{2000 + n}', f'lib-{n}', '2.0.0', ecosystem='npm')
        cves = [f'CVE-2022-{2000 + n}' for n in range(30)]
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
            index = AdvisoryIndex(advisory_fix_rows(self.db.session, cves=cves, advisory_ids=[]))
        self.assertEqual(len(seen), 1, seen)
        self.assertEqual(index.versions(ecosystem='npm', package='lib-7', cve='CVE-2022-2007'), ['2.0.0'])
        self.assertEqual(index.versions(ecosystem='npm', package='lib-8', cve='CVE-2022-2007'), [])


if __name__ == '__main__':
    unittest.main()
