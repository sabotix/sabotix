"""UPG-01 part 1: `upgrade_plan_service.build`, a Project's (or Environment's) open package findings as "upgrade this
package to that version".

The fix comes from `fix_version_source` (advisory feed rows and the finding's `mitigation`); per finding the smallest
candidate above the installed version, per package the highest of those. Findings with no known fix are counted, not
guessed; a version order that cannot be read gives no target; an internal advisory is not a source; OS packages are
read from `mitigation` and never ordered. The service issues the same few SELECTs for 3 packages and for 60.

Run with `vm_pytest.sh --guard-lite <wt> <label> tests/test_upg_01_upgrade_plan_service.py -q -n 2`.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import sql_counter
from tests.intg12_support import RuleCase

LOG4J = 'org.apache.logging.log4j:log4j-core'


class PlanCase(RuleCase):

    def advisory(self, cve, package, fixed, *, ecosystem='Maven', advisory_id=None, source='osv'):
        from models.native import NativeAdvisoryIntel
        self.db.session.add(NativeAdvisoryIntel(advisory_id=advisory_id or f'GHSA-{cve[-4:]}-aaaa-bbbb', cve=cve,
                                                ecosystem=ecosystem, package_name=package,
                                                first_patched_version=fixed, source=source))
        self.db.session.commit()

    def kev(self, *cves, listed=True):
        """The live intel rows of the CVEs; the findings themselves carry no flag, as after an import."""
        from models.native import NativeVulnIntel
        self.db.session.add_all([NativeVulnIntel(cve=cve, kev_listed=listed) for cve in cves])
        self.db.session.commit()

    def maven(self, cve, severity='High', version='2.14.1', **kwargs):
        return self.sca_finding(LOG4J, version, cve=cve, severity=severity, tags=['ecosystem:maven'], **kwargs)

    def npm(self, cve, severity='High', component='left-pad', version='1.0.0', **kwargs):
        return self.sca_finding(component, version, cve=cve, severity=severity, tags=['ecosystem:npm'], **kwargs)

    def plan(self, environment_id=None):
        from services.upgrade_plan_service import build
        self.db.session.expire_all()
        self.ensure_project()
        return build(self.db.session, self.project_id, environment_id)

    def only_row(self, plan):
        self.assertEqual(len(plan.rows), 1, plan.rows)
        return plan.rows[0]


class FixRuleTest(PlanCase):

    def test_both_sources_the_smallest_candidate_and_the_target_that_closes_everything(self):
        self.advisory('CVE-2021-44228', LOG4J, '2.15.0')
        self.advisory('CVE-2021-44228', LOG4J, '2.12.4', advisory_id='GHSA-old-aaaa-bbbb')   # below installed: ignored
        self.advisory('CVE-2021-45105', LOG4J, '2.17.0')
        self.kev('CVE-2021-44228', 'CVE-2021-45046')
        self.maven('CVE-2021-44228', 'Critical')
        self.maven('CVE-2021-45046', 'Critical', mitigation='2.16.0')      # the mitigation source
        self.maven('CVE-2021-45105', 'High', mitigation='2.17.1')                          # advisory 2.17.0 is smaller
        self.maven('CVE-2021-44832', 'Medium', mitigation='Fixed in 2.17.1')               # a fix sentence
        row = self.only_row(self.plan())
        self.assertEqual((row.ecosystem, row.name, row.installed), ('maven', LOG4J, '2.14.1'))
        self.assertEqual(row.target, '2.17.1')
        self.assertEqual(row.closes, {'Critical': 2, 'High': 1, 'Medium': 1})
        self.assertEqual((row.kev, row.unknown_fix, row.unorderable), (2, 0, 0))
        self.assertEqual(row.open, row.closes)
        self.assertEqual(len(row.finding_ids), 4)

    def test_kev_follows_the_live_catalogue_not_the_findings_own_flag(self):
        self.advisory('CVE-2022-0007', 'left-pad', '1.0.1', ecosystem='npm')
        self.advisory('CVE-2022-0008', 'left-pad', '1.0.1', ecosystem='npm')
        self.kev('CVE-2022-0008')
        self.kev('CVE-2022-0007', listed=False)
        self.npm('CVE-2022-0007', kev_listed=True)          # left the catalogue after the import
        self.npm(None, resolved_cve='CVE-2022-0008')        # the scanner named only the advisory
        self.assertEqual(self.only_row(self.plan()).kev, 1)

    def test_the_smallest_of_two_sources_for_one_finding(self):
        self.advisory('CVE-2021-45105', LOG4J, '2.17.0')
        self.maven('CVE-2021-45105', mitigation='2.17.1')
        self.assertEqual(self.only_row(self.plan()).target, '2.17.0')

    def test_a_prerelease_candidate_is_skipped(self):
        self.advisory('CVE-2022-0001', 'left-pad', '1.3.0-beta.1', ecosystem='npm')
        self.advisory('CVE-2022-0001', 'left-pad', '1.3.0', ecosystem='npm', advisory_id='GHSA-bbbb-aaaa-cccc')
        self.npm('CVE-2022-0001')
        self.assertEqual(self.only_row(self.plan()).target, '1.3.0')

    def test_a_finding_without_a_fix_is_counted_and_does_not_count_as_closed(self):
        self.advisory('CVE-2022-0001', 'left-pad', '1.3.0', ecosystem='npm')
        self.npm('CVE-2022-0001', 'High')
        self.npm('CVE-2022-0002', 'Critical')                      # no advisory, no mitigation
        row = self.only_row(self.plan())
        self.assertEqual(row.target, '1.3.0')
        self.assertEqual(row.closes, {'High': 1})
        self.assertEqual(row.open, {'High': 1, 'Critical': 1})
        self.assertEqual((row.unknown_fix, row.unorderable), (1, 0))

    def test_no_known_fix_at_all_gives_no_target_and_no_closed_count(self):
        self.kev('CVE-2022-0002')
        self.npm('CVE-2022-0002', 'Critical')
        row = self.only_row(self.plan())
        self.assertIsNone(row.target)
        self.assertEqual((row.closes, row.kev, row.unknown_fix), ({}, 0, 1))

    def kotlin(self, cve, severity, mitigation, **kwargs):
        return self.sca_finding('org.jetbrains.kotlin:kotlin-stdlib', '1.9.25', cve=cve, severity=severity,
                                tags=['ecosystem:maven'], mitigation=mitigation, **kwargs)

    def test_fixes_at_or_below_the_installed_version_are_counted_apart_and_never_touch_the_target(self):
        # UPG-01-F2, the production case: installed 1.9.25, fixes 2.4.20 (3 findings) and 1.4.21 (3 findings).
        for number in range(3):
            self.kotlin(f'CVE-2026-5391{number}', 'Critical', '2.4.20')
            self.kotlin(f'CVE-2020-2958{number}', 'Medium', '1.4.21')
        row = self.only_row(self.plan())
        self.assertEqual(row.target, '2.4.20')
        self.assertEqual(row.closes, {'Critical': 3})
        self.assertEqual((row.unknown_fix, row.at_or_below, row.unorderable), (0, 3, 0))
        self.assertEqual(row.open, {'Critical': 3, 'Medium': 3})

    def test_only_fixes_below_the_installed_version_give_no_target_and_no_unknown(self):
        self.kotlin('CVE-2020-29582', 'Medium', '1.4.21')
        row = self.only_row(self.plan())
        self.assertIsNone(row.target)
        self.assertEqual((row.closes, row.kev, row.unknown_fix, row.at_or_below), ({}, 0, 0, 1))

    def test_no_candidate_at_all_stays_unknown_and_a_mixed_row_counts_each_kind(self):
        self.kotlin('CVE-2026-53914', 'Critical', '2.4.20')
        self.kotlin('CVE-2020-29582', 'Medium', '1.4.21')
        self.kotlin('CVE-2022-0001', 'Low', None)
        row = self.only_row(self.plan())
        self.assertEqual((row.target, row.closes), ('2.4.20', {'Critical': 1}))
        self.assertEqual((row.unknown_fix, row.at_or_below), (1, 1))

    def test_an_unreadable_order_is_not_counted_as_at_or_below(self):
        self.npm('CVE-2022-0001', 'Medium', mitigation='0.9.0')
        self.advisory('CVE-2022-0002', 'left-pad', 'not-a-version', ecosystem='npm')
        self.npm('CVE-2022-0002', 'Low')
        row = self.only_row(self.plan())
        self.assertEqual((row.target, row.unorderable, row.at_or_below), (None, 1, 1))

    def test_an_unreadable_version_order_gives_no_target(self):
        self.advisory('CVE-2022-0001', 'left-pad', '1.3.0', ecosystem='npm')
        self.advisory('CVE-2022-0003', 'left-pad', 'not-a-version', ecosystem='npm', advisory_id='GHSA-cccc-aaaa-bbbb')
        self.npm('CVE-2022-0001')
        self.npm('CVE-2022-0003')
        row = self.only_row(self.plan())
        self.assertIsNone(row.target)
        self.assertEqual((row.closes, row.unorderable), ({}, 1))

    def test_pypi_names_are_normalised_against_the_advisory(self):
        self.advisory('CVE-2022-0004', 'Foo_Bar', '1.2.3', ecosystem='PyPI')
        self.sca_finding('foo-bar', '1.0', cve='CVE-2022-0004', tags=['ecosystem:pypi'])
        row = self.only_row(self.plan())
        self.assertEqual((row.ecosystem, row.target), ('pypi', '1.2.3'))

    def test_an_internal_advisory_is_not_a_source(self):
        self.advisory('CVE-2022-0005', 'left-pad', '9.0.0', ecosystem='npm', advisory_id='INT-4', source='internal')
        self.npm('CVE-2022-0005')
        row = self.only_row(self.plan())
        self.assertIsNone(row.target)
        self.assertEqual(row.unknown_fix, 1)

    def test_a_ghsa_only_finding_is_read_by_its_advisory_id(self):
        self.advisory('CVE-2022-0006', 'left-pad', '1.4.0', ecosystem='npm', advisory_id='GHSA-1111-2222-3333')
        self.sca_finding('left-pad', '1.0.0', tags=['ecosystem:npm'], advisory_id='GHSA-1111-2222-3333')
        self.assertEqual(self.only_row(self.plan()).target, '1.4.0')

    def test_one_package_at_two_installed_versions_is_two_rows(self):
        self.advisory('CVE-2022-0001', 'left-pad', '1.3.0', ecosystem='npm')
        self.npm('CVE-2022-0001', version='1.0.0')
        self.npm('CVE-2022-0001', version='1.2.0')
        rows = self.plan().rows
        self.assertEqual(sorted((row.installed, row.target) for row in rows), [('1.0.0', '1.3.0'), ('1.2.0', '1.3.0')])


class OsPackageTest(PlanCase):

    def os_finding(self, cve, fixed, severity='High'):
        return self.sca_finding('openssl', '3.0.11-1~deb12u1', cve=cve, severity=severity, source_type='os',
                                tags=['os-package', 'trivy'], os_family='debian', os_release='12', mitigation=fixed)

    def test_the_single_fixed_version_trivy_names_is_the_target(self):
        self.os_finding('CVE-2024-1001', '3.0.11-1~deb12u2')
        self.os_finding('CVE-2024-1002', '3.0.11-1~deb12u2', 'Critical')
        row = self.only_row(self.plan())
        self.assertTrue(row.os_package)
        self.assertEqual(row.target, '3.0.11-1~deb12u2')
        self.assertEqual(row.closes, {'High': 1, 'Critical': 1})

    def test_two_different_fixes_cannot_be_ordered_and_give_no_target(self):
        self.os_finding('CVE-2024-1001', '3.0.11-1~deb12u2')
        self.os_finding('CVE-2024-1002', '3.0.12-1~deb12u1')
        row = self.only_row(self.plan())
        self.assertIsNone(row.target)
        self.assertEqual((row.closes, row.unorderable), ({}, 2))

    def test_an_os_package_ignores_the_advisory_table(self):
        self.advisory('CVE-2024-1003', 'openssl', '9.9.9', ecosystem='Debian:12')
        self.os_finding('CVE-2024-1003', None)
        row = self.only_row(self.plan())
        self.assertIsNone(row.target)


class ScopeTest(PlanCase):

    def test_only_open_package_findings_of_the_scope_count(self):
        self.advisory('CVE-2022-0001', 'left-pad', '1.3.0', ecosystem='npm')
        self.npm('CVE-2022-0001')
        self.npm('CVE-2022-0007', false_p=True)
        self.npm('CVE-2022-0008', risk_accepted=True)
        self.npm('CVE-2022-0009', mitigated=True)
        fid = self.make_finding('SQL injection', component='left-pad', version='1.0.0', cve='CVE-2022-0010')
        self.classify(fid, 'sast')
        row = self.only_row(self.plan())
        self.assertEqual(sum(row.open.values()), 1)

    def test_a_package_finding_is_recognised_by_its_sca_tag_without_a_classification_row(self):
        from models.native import NativeFinding
        self.advisory('CVE-2022-0001', 'left-pad', '1.3.0', ecosystem='npm')
        fid = self.make_finding('left-pad', component='left-pad', version='1.0.0', cve='CVE-2022-0001',
                                tags=['sca', 'ecosystem:npm'])
        self.assertIsNotNone(self.db.session.get(NativeFinding, fid))
        self.assertEqual(self.only_row(self.plan()).target, '1.3.0')

    def test_a_finding_without_a_version_is_counted_unidentified(self):
        self.sca_finding('left-pad', None, cve='CVE-2022-0001', tags=['ecosystem:npm'])
        plan = self.plan()
        self.assertEqual((plan.rows, plan.unidentified), ([], 1))

    def test_the_environment_scope_narrows_the_rows_and_names_the_environments(self):
        from models.native import NativeTest
        self.advisory('CVE-2022-0001', 'left-pad', '1.3.0', ecosystem='npm')
        self.advisory('CVE-2022-0002', 'right-pad', '2.0.0', ecosystem='npm', advisory_id='GHSA-dddd-aaaa-bbbb')
        self.npm('CVE-2022-0001')
        other_test = self.other_environment('prod')
        other_env = self.db.session.get(NativeTest, other_test).environment_id
        self.npm('CVE-2022-0002', component='right-pad', test_id=other_test)
        both = self.plan()
        self.assertEqual({row.name for row in both.rows}, {'left-pad', 'right-pad'})
        only_prod = self.plan(other_env)
        self.assertEqual([row.name for row in only_prod.rows], ['right-pad'])
        self.assertEqual(only_prod.rows[0].environment_ids, (other_env,))
        only_first = self.plan(self.environment_id)
        self.assertEqual([row.name for row in only_first.rows], ['left-pad'])

    def test_another_projects_findings_are_never_read(self):
        from models.native import NativeEnvironment, NativeProject, NativeTest
        self.advisory('CVE-2022-0001', 'left-pad', '1.3.0', ecosystem='npm')
        self.npm('CVE-2022-0001')
        project = self.db.session.get(NativeProject, self.project_id)
        other = NativeProject(name='other-project', prod_type_id=project.prod_type_id)
        self.db.session.add(other)
        self.db.session.flush()
        env = NativeEnvironment(name='env', product_id=other.id)
        self.db.session.add(env)
        self.db.session.flush()
        tool_id = self.db.session.get(NativeTest, self._test_id).scan_tool_id
        from datetime import date
        test = NativeTest(environment_id=env.id, scan_tool_id=tool_id, scan_date=date.today())
        self.db.session.add(test)
        self.db.session.commit()
        self.npm('CVE-2022-0001', component='left-pad', test_id=test.id)
        self.assertEqual(sum(self.only_row(self.plan()).open.values()), 1)

    def test_too_many_findings_are_not_built(self):
        from services import upgrade_plan_service
        self.npm('CVE-2022-0001')
        self.npm('CVE-2022-0002')
        self.npm('CVE-2022-0003')
        original = upgrade_plan_service.MAX_FINDINGS
        upgrade_plan_service.MAX_FINDINGS = 2
        try:
            plan = self.plan()
        finally:
            upgrade_plan_service.MAX_FINDINGS = original
        self.assertTrue(plan.truncated)
        self.assertEqual(plan.rows, [])


class OrderTest(PlanCase):

    def test_kev_first_then_the_most_severe_and_rows_without_a_target_last(self):
        self.advisory('CVE-2022-1001', 'plain-lib', '2.0.0', ecosystem='npm', advisory_id='GHSA-aaaa-1111-bbbb')
        self.advisory('CVE-2022-1002', 'kev-lib', '2.0.0', ecosystem='npm', advisory_id='GHSA-aaaa-2222-bbbb')
        self.advisory('CVE-2022-1003', 'crit-lib', '2.0.0', ecosystem='npm', advisory_id='GHSA-aaaa-3333-bbbb')
        self.npm('CVE-2022-1001', 'High', component='plain-lib')
        self.kev('CVE-2022-1002', 'CVE-2022-1004')
        self.npm('CVE-2022-1002', 'Low', component='kev-lib')
        self.npm('CVE-2022-1003', 'Critical', component='crit-lib')
        self.npm('CVE-2022-1004', 'Critical', component='nofix-lib')
        self.assertEqual([row.name for row in self.plan().rows], ['kev-lib', 'crit-lib', 'plain-lib', 'nofix-lib'])


class StatementCountTest(PlanCase):

    def selects(self):
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
            self.plan()
        return len(seen)

    def populate(self, packages, per_package):
        for n in range(packages):
            for k in range(per_package):
                cve = f'CVE-2023-{n:03d}{k}'
                self.advisory(cve, f'lib-{n}', f'2.{k}.0', ecosystem='npm', advisory_id=f'GHSA-{n:04d}-{k:04d}-xxxx')
                self.npm(cve, component=f'lib-{n}')

    def test_a_few_packages_and_many_issue_the_same_selects(self):
        self.populate(3, 4)
        small = self.selects()
        self.populate_more()
        large = self.selects()
        self.assertEqual(small, large)
        self.assertLessEqual(large, 4)

    def populate_more(self):
        for n in range(3, 60):
            for k in range(4):
                cve = f'CVE-2023-{n:03d}{k}'
                self.advisory(cve, f'lib-{n}', f'2.{k}.0', ecosystem='npm', advisory_id=f'GHSA-{n:04d}-{k:04d}-xxxx')
                self.npm(cve, component=f'lib-{n}')
        self.assertEqual(len(self.plan().rows), 60)


if __name__ == '__main__':
    unittest.main()
