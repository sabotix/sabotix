"""Package-name matching between the component inventory and advisory rows (MAL-01 and SBOM-01 share it):
`inventory_match_common.matched_rows`, `scan_component_service.component_key` / `sql_package_key`.

Three misses the plan listed, none of them a wrong match:
- crates.io: `-` and `_` are one name (the stored key keeps the spelling; the comparison folds both sides, so a row stored
  before the fold existed matches too);
- Go: an advisory path below a listed module (`golang.org/x/net/http2`) matches the module, at the module's version, on
  path boundaries only, the longest listed module first, and never across a major-version element (`/v2`);
- NuGet: names are case-insensitive.

Run with `vm_pytest.sh --guard-lite <wt> <label> tests/test_inventory_key_normalization.py
tests/test_mal_01_malicious_packages.py tests/test_inventory_match_service.py -q -n 2`.
"""
import os
import sys
import unittest

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.inventory_match_support import InventoryBase


class KeyFunctionsTest(unittest.TestCase):

    def test_go_module_prefixes_cut_at_slashes_longest_first(self):
        from services.inventory_match_common import go_module_prefixes
        self.assertEqual(go_module_prefixes('golang.org/x/net/http2/h2c'),
                         ['golang.org/x/net/http2', 'golang.org/x/net', 'golang.org/x', 'golang.org'])
        self.assertEqual(go_module_prefixes('stdlib'), [])

    def test_a_major_version_element_closes_the_module_below_it(self):
        from services.inventory_match_common import go_module_prefixes
        self.assertEqual(go_module_prefixes('github.com/a/b/v2'), ['github.com/a', 'github.com'])
        self.assertEqual(go_module_prefixes('github.com/a/b/v2/c'), ['github.com/a/b/v2', 'github.com/a', 'github.com'])
        # v1 and a word that only starts with v are not major-version elements
        self.assertIn('github.com/a/b', go_module_prefixes('github.com/a/b/v1/c'))
        self.assertIn('github.com/a/b', go_module_prefixes('github.com/a/b/vendor/c'))

    def test_the_stored_key_keeps_crates_spelling_and_lower_cases_nuget(self):
        from services.scan_component_service import component_key
        self.assertEqual(component_key('crates.io', 'Serde_Json'), 'serde_json')
        self.assertEqual(component_key('nuget', 'Newtonsoft.JSON'), 'newtonsoft.json')
        self.assertEqual(component_key('NuGet', 'NEWTONSOFT.json'), component_key('nuget', 'newtonsoft.Json'))

    def test_the_sql_key_folds_crates_only_when_asked(self):
        from sqlalchemy import literal
        from services.scan_component_service import sql_package_key
        plain = str(sql_package_key(literal('crates.io'), literal('A_B')).compile())
        folded = str(sql_package_key(literal('crates.io'), literal('A_B'), fold_crates=True).compile())
        self.assertNotIn("replace(lower(", plain)
        self.assertIn("replace(lower(", folded)


class _Base(InventoryBase):

    def mal(self, *args, **kwargs):
        from services import malicious_package_service
        return malicious_package_service.evaluate(self.db.session, *args, **kwargs)

    def record(self, advisory_id, ecosystem, package, rng=None, fixed=None):
        return self.advisory(advisory_id, '', ecosystem, package, rng=rng, fixed=fixed)

    def versions(self, targets):
        return sorted((t['package_key'], t['version']) for t in targets.values())


class CratesTest(_Base):

    def test_an_underscore_inventory_name_meets_a_hyphen_advisory_name(self):
        self.scan([('crates.io', '', 'serde_json', '1.0.0')])
        self.advisory('GHSA-aaaa-bbbb-cccc', 'CVE-2024-2001', 'crates.io', 'serde-json', rng='< 1.0.5', fixed='1.0.5')
        self.assertEqual(self.versions(self.targets()), [('serde_json', '1.0.0')])

    def test_a_hyphen_inventory_name_meets_an_underscore_advisory_name_and_case_is_folded(self):
        self.scan([('crates.io', '', 'Tokio-Util', '0.7.0')])
        self.advisory('GHSA-aaaa-bbbb-cccd', 'CVE-2024-2002', 'crates.io', 'tokio_util', rng='< 0.7.4', fixed='0.7.4')
        self.assertEqual(self.versions(self.targets()), [('tokio-util', '0.7.0')])

    def test_a_row_stored_with_an_unfolded_key_still_matches(self):
        # An inventory row written by the earlier key function and a later one are the same package to the fold.
        self.scan([('crates.io', '', 'my_crate', '2.0.0'), ('crates.io', '', 'my-crate', '2.0.0')], title='both')
        self.advisory('GHSA-aaaa-bbbb-ccce', 'CVE-2024-2003', 'crates.io', 'my_crate', rng='< 2.1.0', fixed='2.1.0')
        self.assertEqual(self.versions(self.targets()), [('my-crate', '2.0.0'), ('my_crate', '2.0.0')])

    def test_an_identical_spelling_is_one_match_not_two(self):
        self.scan([('crates.io', '', 'serde_json', '1.0.0')])
        self.advisory('GHSA-aaaa-bbbb-cccf', 'CVE-2024-2004', 'crates.io', 'serde_json', rng='< 1.0.5', fixed='1.0.5')
        target = self.only()
        self.assertEqual(len(target['component_ids']), 1)

    def test_the_fold_stays_inside_crates_io(self):
        # npm and PyPI keep their own rules: npm `a_b` and `a-b` are two packages
        self.scan([('npm', '', 'left_pad', '1.1.0')])
        self.advisory('GHSA-aaaa-bbbb-cccg', 'CVE-2024-2005', 'npm', 'left-pad', rng='< 1.2.0', fixed='1.2.0')
        self.assertEqual(self.targets(), {})

    def test_a_different_crate_name_is_no_match(self):
        self.scan([('crates.io', '', 'serde_jsonx', '1.0.0')])
        self.advisory('GHSA-aaaa-bbbb-ccch', 'CVE-2024-2006', 'crates.io', 'serde-json', rng='< 1.0.5', fixed='1.0.5')
        self.assertEqual(self.targets(), {})

    def test_malicious_package_matching_folds_crates_too(self):
        self.scan([('crates.io', '', 'evil_crate', '0.1.0')])
        self.record('MAL-2024-9001', 'crates.io', 'evil-crate')
        self.assertEqual(self.versions(self.mal()), [('evil_crate', '0.1.0')])


class NuGetTest(_Base):

    def test_names_compare_without_case(self):
        self.scan([('nuget', '', 'Newtonsoft.JSON', '12.0.1')])
        self.advisory('GHSA-aaaa-bbbb-cccj', 'CVE-2024-2010', 'nuget', 'newtonsoft.json', rng='< 13.0.1', fixed='13.0.1')
        self.assertEqual(self.versions(self.targets()), [('newtonsoft.json', '12.0.1')])

    def test_the_advisory_side_may_carry_the_capitals(self):
        self.scan([('nuget', '', 'system.text.json', '6.0.0')])
        self.advisory('GHSA-aaaa-bbbb-cccj', 'CVE-2024-2011', 'nuget', 'System.Text.Json', rng='< 6.0.10', fixed='6.0.10')
        self.assertEqual(self.versions(self.targets()), [('system.text.json', '6.0.0')])

    def test_malicious_package_matching_is_case_blind_for_nuget(self):
        self.scan([('nuget', '', 'Evil.Package', '1.0.0')])
        self.record('MAL-2024-9002', 'nuget', 'evil.package')
        self.assertEqual(self.versions(self.mal()), [('evil.package', '1.0.0')])


class GoSubPathTest(_Base):

    def test_an_advisory_path_below_the_module_matches_at_the_module_version(self):
        self.scan([('go', '', 'golang.org/x/net', 'v0.10.0')])
        self.advisory('GHSA-aaaa-bbbb-cccl', 'CVE-2024-3001', 'go', 'golang.org/x/net/http2',
                      rng='< 0.17.0', fixed='0.17.0')
        target = self.only()
        self.assertEqual((target['package_key'], target['version']), ('golang.org/x/net', 'v0.10.0'))

    def test_the_module_version_decides_not_the_path(self):
        self.scan([('go', '', 'golang.org/x/net', 'v0.20.0')])
        self.advisory('GHSA-aaaa-bbbb-cccm', 'CVE-2024-3002', 'go', 'golang.org/x/net/http2',
                      rng='< 0.17.0', fixed='0.17.0')
        self.assertEqual(self.targets(), {})

    def test_a_longer_name_that_only_starts_the_same_is_no_match(self):
        self.scan([('go', '', 'golang.org/x/net', 'v0.10.0')])
        self.advisory('GHSA-aaaa-bbbb-cccn', 'CVE-2024-3003', 'go', 'golang.org/x/netx', rng='< 1.0.0', fixed='1.0.0')
        self.advisory('GHSA-aaaa-bbbb-ccco', 'CVE-2024-3004', 'go', 'golang.org/x/netx/http2', rng='< 1.0.0',
                      fixed='1.0.0')
        self.assertEqual(self.targets(), {})

    def test_a_shorter_listed_path_is_no_match_for_the_module_advisory(self):
        # the advisory names `golang.org/x/net`; the inventory lists a path below it, which is not that module
        self.scan([('go', '', 'golang.org/x/net/http2', 'v0.1.0')])
        self.advisory('GHSA-aaaa-bbbb-cccp', 'CVE-2024-3005', 'go', 'golang.org/x/net', rng='< 1.0.0', fixed='1.0.0')
        self.assertEqual(self.targets(), {})

    def test_the_longest_listed_module_wins(self):
        self.scan([('go', '', 'github.com/acme/mono', 'v1.0.0'), ('go', '', 'github.com/acme/mono/sub', 'v3.0.0')])
        self.advisory('GHSA-aaaa-bbbb-cccq', 'CVE-2024-3006', 'go', 'github.com/acme/mono/sub/pkg',
                      rng='< 2.0.0', fixed='2.0.0')
        # the parent module's v1.0.0 would be affected, the sub module's v3.0.0 is not: the sub module decides
        self.assertEqual(self.targets(), {})
        self.advisory('GHSA-aaaa-bbbb-cccr', 'CVE-2024-3007', 'go', 'github.com/acme/mono/other',
                      rng='< 2.0.0', fixed='2.0.0')
        target = self.only()
        self.assertEqual((target['package_key'], target['version']), ('github.com/acme/mono', 'v1.0.0'))

    def test_the_advisorys_own_path_listed_is_the_exact_match_not_a_prefix_one(self):
        self.scan([('go', '', 'golang.org/x/net', 'v0.10.0'), ('go', '', 'golang.org/x/net/http2', 'v9.0.0')])
        self.advisory('GHSA-aaaa-bbbb-cccs', 'CVE-2024-3008', 'go', 'golang.org/x/net/http2',
                      rng='< 1.0.0', fixed='1.0.0')
        self.assertEqual(self.targets(), {})

    def test_a_major_version_path_is_not_the_module_without_it(self):
        self.scan([('go', '', 'github.com/acme/lib', 'v1.2.0')])
        self.advisory('GHSA-aaaa-bbbb-ccct', 'CVE-2024-3009', 'go', 'github.com/acme/lib/v2', rng='< 2.5.0',
                      fixed='2.5.0')
        self.advisory('GHSA-aaaa-bbbb-cccu', 'CVE-2024-3010', 'go', 'github.com/acme/lib/v2/internal/x',
                      rng='< 2.5.0', fixed='2.5.0')
        self.assertEqual(self.targets(), {})
        self.scan([('go', '', 'github.com/acme/lib/v2', 'v2.1.0')], env=self.env2)
        self.assertEqual(sorted((t['package_key'], t['version']) for t in self.targets().values()),
                         [('github.com/acme/lib/v2', 'v2.1.0'), ('github.com/acme/lib/v2', 'v2.1.0')])

    def test_the_match_is_per_test_list(self):
        self.scan([('go', '', 'golang.org/x/net', 'v0.10.0')], title='one')
        self.scan([('go', '', 'golang.org/x/text', 'v0.1.0')], env=self.env2, title='two')
        self.advisory('GHSA-aaaa-bbbb-cccv', 'CVE-2024-3011', 'go', 'golang.org/x/net/http2',
                      rng='< 0.17.0', fixed='0.17.0')
        target = self.only()
        self.assertEqual(target['environment_id'], self.env1)

    def test_case_is_folded(self):
        self.scan([('go', '', 'github.com/Azure/azure-sdk', 'v1.0.0')])
        self.advisory('GHSA-aaaa-bbbb-cccw', 'CVE-2024-3012', 'go', 'github.com/azure/azure-sdk/sub',
                      rng='< 1.5.0', fixed='1.5.0')
        self.assertEqual(self.versions(self.targets()), [('github.com/azure/azure-sdk', 'v1.0.0')])

    def test_malicious_package_matching_reads_go_sub_paths_too(self):
        self.scan([('go', '', 'github.com/evil/mod', 'v1.0.0')])
        self.record('MAL-2024-9003', 'go', 'github.com/evil/mod/cmd/run')
        self.assertEqual(self.versions(self.mal()), [('github.com/evil/mod', 'v1.0.0')])

    def test_malicious_package_boundary_is_a_path_boundary(self):
        self.scan([('go', '', 'github.com/evil/mod', 'v1.0.0')])
        self.record('MAL-2024-9004', 'go', 'github.com/evil/modx/cmd')
        self.assertEqual(self.mal(), {})

    def test_the_inventory_rows_are_not_changed(self):
        self.scan([('go', '', 'golang.org/x/net', 'v0.10.0')])
        self.advisory('GHSA-aaaa-bbbb-cccx', 'CVE-2024-3013', 'go', 'golang.org/x/net/http2', rng='< 0.17.0',
                      fixed='0.17.0')
        self.targets()
        packages = [p for (p,) in self.db.session.execute(text('SELECT package FROM n_scan_component'))]
        self.assertEqual(packages, ['golang.org/x/net'])


if __name__ == '__main__':
    unittest.main()
