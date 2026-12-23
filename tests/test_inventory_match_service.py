"""SBOM-01 phase 1 (Inventory Watch): the matcher, `inventory_match_service.evaluate`, read only.

Plan: internal plan SBOM-01. Run with
`vm_pytest.sh --guard-lite <wt> <label> tests/test_inventory_match_service.py tests/test_retro_inventory_matches.py
tests/test_mal_01_malicious_packages.py -q -n 2`.

- matching: ecosystem and range, same ecosystem only, an unreadable version never matches, one target per CVE even when
  two advisories name it, the uid is ADV-14's;
- K3 staleness, K4 revised (SBOM-01-F2: a row naming no versions is counted, never a target; an explicit OSV list
  matches exactly; `MAL-*` records are MAL-01's), K5 the scanner already reports it (open, decided by a person,
  dropped by the import), K7 rows without a CVE only counted, K12 a covering scanner that ran after the advisory
  arrived;
- the derived finding service knows the third kind (constants, withdraw, lifecycle dispatch, ADV-09 siblings);
- the two switches are registered off, admin only, confirmed, and phase 1 reads neither;
- MAL-01 and SBOM-01 share one implementation of the version judgement and the join.
"""
import os
import sys
import unittest
from datetime import date, timedelta
from unittest.mock import patch

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.inventory_match_support import DC, SBOM, TRIVY, InventoryBase, now


class ScannerCoverageTest(unittest.TestCase):

    def test_the_mapping_is_in_one_place(self):
        from services.inventory_match_common import scanner_covers
        for ecosystem in ('maven', 'npm', 'pypi', 'nuget'):
            self.assertTrue(scanner_covers('Dependency Check Scan', ecosystem), ecosystem)
        self.assertFalse(scanner_covers('Dependency Check Scan', 'crates.io'))
        self.assertTrue(scanner_covers('Trivy Scan', 'crates.io'))
        self.assertTrue(scanner_covers('trivy-scan', 'go'))
        for name in ('Semgrep', 'CycloneDX SBOM', '', None, 'Something Unknown'):
            self.assertFalse(scanner_covers(name, 'npm'), name)
        # INV-06 part 3: OS packages by Trivy and Syft (a CycloneDX SBOM); a JDK unpacked from a tarball by Syft only.
        self.assertTrue(scanner_covers('Trivy Scan', 'amazon:2023'))
        self.assertTrue(scanner_covers('CycloneDX SBOM', 'debian:12'))
        self.assertFalse(scanner_covers('Trivy Scan', 'jdk'))
        self.assertTrue(scanner_covers('CycloneDX SBOM', 'jdk'))
        for name in ('Dependency Check Scan', 'Semgrep', '', None):
            self.assertFalse(scanner_covers(name, 'amazon:2023'), name)
            self.assertFalse(scanner_covers(name, 'jdk'), name)

    def test_mal_01_and_sbom_01_share_one_implementation(self):
        from services import inventory_match_common as common
        from services import inventory_match_service as inv
        from services import malicious_package_service as mal
        self.assertIs(mal.record_affects, common.record_affects)
        self.assertIs(mal.version_affected, common.version_affected)
        self.assertIs(mal.matched_rows, common.matched_rows)
        self.assertIs(mal.start_import_check, common.start_import_check)
        self.assertIs(inv.record_affects, common.record_affects)
        self.assertIs(inv.matched_rows, common.matched_rows)


class MatchingTest(InventoryBase):

    def test_an_ecosystem_and_range_match(self):
        self.scan([('npm', '', 'left-pad', '1.1.0'), ('npm', '', 'left-pad', '1.2.0'), ('npm', '', 'other', '1.1.0')])
        self.advisory('GHSA-aaaa-bbbb-cccc', 'CVE-2024-1111', 'npm', 'left-pad', rng='>= 1.0.0, < 1.2.0', fixed='1.2.0')
        target = self.only()
        self.assertEqual((target['cve'], target['ecosystem'], target['package_key'], target['version']),
                         ('CVE-2024-1111', 'npm', 'left-pad', '1.1.0'))
        self.assertEqual(target['environment_id'], self.env1)
        self.assertEqual(target['project_id'], self.project1)
        self.assertEqual(target['advisory_id'], 'GHSA-aaaa-bbbb-cccc')
        self.assertEqual(target['fixed_versions'], ['1.2.0'])
        self.assertEqual(target['ranges'], ['>= 1.0.0, < 1.2.0'])
        self.assertIsNone(target['reason'], 'a fresh list, nobody reports it: it would be opened')
        self.assertIn('https://osv.dev/vulnerability/CVE-2024-1111', target['urls'])

    def test_the_uid_is_adv_14s(self):
        from services.derived_finding_service import derived_uid
        self.scan([('pypi', '', 'Foo_Bar', '1.0.0')])
        self.advisory('PYSEC-1', 'CVE-2024-2222', 'pypi', 'foo-bar')
        (env, uid), = self.targets().keys()
        self.assertEqual(uid, derived_uid('CVE-2024-2222', 'pypi', 'foo-bar', '1.0.0'))
        self.assertEqual(uid, 'derived:advisory|CVE-2024-2222|pypi|foo-bar|1.0.0')
        self.assertEqual(env, self.env1)

    def test_no_match_across_ecosystems(self):
        self.scan([('pypi', '', 'requests-toolbelt', '1.0.0')])
        self.advisory('GHSA-x', 'CVE-2024-3333', 'npm', 'requests-toolbelt', rng=None)
        self.assertEqual(self.targets(), {})

    def test_an_unreadable_version_never_matches_and_is_counted(self):
        self.scan([('npm', '', 'left-pad', 'not a version!')])
        self.advisory('GHSA-y', 'CVE-2024-4444', 'npm', 'left-pad', rng='>= 1.0.0, < 2.0.0')
        result = self.inv.evaluate(self.db.session)
        self.assertEqual(result['targets'], {})
        self.assertEqual(result['counts']['version_unreadable'], 1)

    def test_two_advisories_naming_one_cve_are_one_target_with_the_ghsa_first(self):
        self.scan([('pypi', '', 'django', '3.0')])
        self.advisory('PYSEC-2024-1', 'CVE-2024-5555', 'pypi', 'django', rng='< 3.1', source='osv')
        self.advisory('GHSA-zzzz-zzzz-zzzz', 'CVE-2024-5555', 'pypi', 'django', rng='< 3.1', source='github_advisory')
        target = self.only()
        self.assertEqual(target['advisory_ids'], ['GHSA-zzzz-zzzz-zzzz', 'PYSEC-2024-1'])
        self.assertEqual(target['advisory_id'], 'GHSA-zzzz-zzzz-zzzz')

    def test_two_cves_are_two_targets(self):
        self.scan([('npm', '', 'left-pad', '1.0.0')])
        self.advisory('GHSA-1', 'CVE-2024-0001', 'npm', 'left-pad')
        self.advisory('GHSA-2', 'CVE-2024-0002', 'npm', 'left-pad')
        self.assertEqual(sorted(t['cve'] for t in self.targets().values()), ['CVE-2024-0001', 'CVE-2024-0002'])

    def test_a_package_in_both_projects_is_a_target_in_each(self):
        self.scan([('npm', '', 'left-pad', '1.0.0')], env=self.env1)
        self.scan([('npm', '', 'left-pad', '1.0.0')], env=self.env2)
        self.advisory('GHSA-1', 'CVE-2024-0003', 'npm', 'left-pad')
        self.assertEqual({t['environment_id'] for t in self.targets().values()}, {self.env1, self.env2})
        self.assertEqual({t['environment_id'] for t in self.targets(environment_ids=[self.env2]).values()},
                         {self.env2})

    def test_only_the_newest_list_of_a_stream_counts(self):
        self.scan([('npm', '', 'left-pad', '1.0.0')], scan_date=date.today() - timedelta(days=3))
        self.scan([('npm', '', 'other', '1.0.0')])
        self.advisory('GHSA-1', 'CVE-2024-0004', 'npm', 'left-pad')
        self.assertEqual(self.targets(), {})

    def test_phase_1_never_reads_the_switch(self):
        self.scan([('npm', '', 'left-pad', '1.0.0')])
        self.advisory('GHSA-1', 'CVE-2024-0005', 'npm', 'left-pad')
        with patch.object(self.inv, 'enabled', side_effect=AssertionError('the switch was read')):
            self.assertEqual(len(self.targets()), 1)

    def test_a_preview_writes_nothing(self):
        from models.native import NativeFinding
        self.scan([('npm', '', 'left-pad', '1.0.0')])
        self.advisory('GHSA-1', 'CVE-2024-0006', 'npm', 'left-pad')
        before = self.db.session.query(NativeFinding).count()
        self.targets()
        self.assertEqual(self.db.session.query(NativeFinding).count(), before)


class StalenessAndAllVersionsTest(InventoryBase):

    def test_a_list_older_than_30_days_is_previewed_not_opened(self):
        self.scan([('npm', '', 'left-pad', '1.0.0')], scan_date=date.today() - timedelta(days=40))
        self.advisory('GHSA-1', 'CVE-2024-0010', 'npm', 'left-pad')
        target = self.only()
        self.assertTrue(target['stale'])
        self.assertEqual(target['reason'], 'inventory_stale')

    def test_a_list_of_29_days_is_fresh(self):
        self.scan([('npm', '', 'left-pad', '1.0.0')], scan_date=date.today() - timedelta(days=29))
        self.advisory('GHSA-1', 'CVE-2024-0011', 'npm', 'left-pad')
        self.assertIsNone(self.only()['reason'])

    def test_a_fresh_list_of_another_stream_keeps_the_target_open(self):
        self.scan([('npm', '', 'left-pad', '1.0.0')], scan_date=date.today() - timedelta(days=40), title='old')
        self.scan([('npm', '', 'left-pad', '1.0.0')], scan_date=date.today(), title='new', tool=TRIVY)
        self.advisory('GHSA-1', 'CVE-2024-0012', 'npm', 'left-pad')
        target = self.only()
        self.assertFalse(target['stale'])
        self.assertEqual(target['scanner'], 'Trivy Scan')
        self.assertEqual(target['scanners'], ['Dependency Check Scan', 'Trivy Scan'])

    def test_a_range_less_row_with_a_fix_is_every_version_before_it(self):
        self.scan([('npm', '', 'left-pad', '1.0.0'), ('npm', '', 'fixed', '2.0.0')])
        self.advisory('GHSA-1', 'CVE-2024-0015', 'npm', 'left-pad', rng=None, fixed='1.5.0')
        target = self.only()
        self.assertEqual(target['ranges'], ['< 1.5.0'])
        self.assertEqual(target['version'], '1.0.0')


class KFourRevisedTest(InventoryBase):
    """SBOM-01-F2 (owner, 2026-10-23): a feed row that names no versions never opens; an explicit OSV version list is
    matched exactly; malicious-package records are MAL-01's."""

    def evaluation(self):
        return self.inv.evaluate(self.db.session)

    def test_a_range_less_list_less_row_is_counted_never_a_target(self):
        self.scan([('npm', '', 'left-pad', '9.9.9'), ('npm', '', 'ranged', '9.9.9')])
        self.advisory('GHSA-1', 'CVE-2024-0013', 'npm', 'left-pad', rng=None, fixed=None)
        self.advisory('GHSA-2', 'CVE-2024-0014', 'npm', 'ranged', rng='>= 9.0.0', fixed=None)
        result = self.evaluation()
        self.assertEqual([t['package_key'] for t in result['targets'].values()], ['ranged'])
        self.assertEqual(result['counts']['all_versions_row'], 1)
        self.assertEqual([t['package_key'] for t in self.inv.eligible(result)], ['ranged'])

    def test_an_explicit_list_matches_exactly_its_versions(self):
        self.scan([('npm', '', 'debug', '4.4.2'), ('npm', '', 'debug', '4.4.3')])
        self.advisory('OSV-2025-1', 'CVE-2025-59144', 'npm', 'debug', rng=None, fixed=None,
                      affected_versions=['4.4.2'])
        target = self.only()
        self.assertEqual(target['version'], '4.4.2')
        self.assertEqual(target['ranges'], ['versions 4.4.2'])
        self.assertEqual(self.evaluation()['counts']['all_versions_row'], 0)

    def test_the_list_compares_with_the_ecosystems_own_equality(self):
        self.scan([('pypi', '', 'requests', '2.0.0')])
        self.advisory('PYSEC-1', 'CVE-2025-0001', 'pypi', 'requests', rng=None, fixed=None, affected_versions=['2.0'])
        self.assertEqual(self.only()['version'], '2.0.0')

    def test_a_malicious_package_record_is_skipped_and_counted(self):
        self.scan([('npm', '', 'debug', '4.4.2'), ('npm', '', 'debug', '4.4.3')])
        self.advisory('MAL-2025-46974', 'CVE-2025-59144', 'npm', 'debug', rng=None, fixed=None,
                      affected_versions=['4.4.2'])
        result = self.evaluation()
        self.assertEqual(result['targets'], {})
        self.assertEqual(result['counts']['malicious_package'], 1, 'debug 4.4.2 only: the list is read')
        self.assertEqual(result['counts']['all_versions_row'], 0)

    def test_a_ghsa_range_is_unchanged_beside_a_malicious_record(self):
        # The production case: GHSA-4x49-vf9v-38px names debug >= 4.4.2, < 4.4.3; MAL-2025-46974 had no range.
        self.scan([('npm', '', 'debug', '4.4.2'), ('npm', '', 'debug', '4.4.3')])
        self.advisory('GHSA-4x49-vf9v-38px', 'CVE-2025-59144', 'npm', 'debug', rng='>= 4.4.2, < 4.4.3',
                      fixed='4.4.3')
        self.advisory('MAL-2025-46974', 'CVE-2025-59144', 'npm', 'debug', rng=None, fixed=None)
        target = self.only()
        self.assertEqual((target['version'], target['advisory_ids']), ('4.4.2', ['GHSA-4x49-vf9v-38px']))
        self.assertEqual(target['ranges'], ['>= 4.4.2, < 4.4.3'])
        self.assertIsNone(target['reason'])

    def test_a_list_less_row_beside_a_range_adds_nothing(self):
        self.scan([('npm', '', 'error-ex', '1.3.3'), ('npm', '', 'error-ex', '1.3.4')])
        self.advisory('GHSA-6jp5-hh4c-8c5h', 'CVE-2025-59330', 'npm', 'error-ex', rng='>= 1.3.3, < 1.3.4',
                      fixed='1.3.4')
        self.advisory('OSV-2025-2', 'CVE-2025-59330', 'npm', 'error-ex', rng=None, fixed=None)
        result = self.evaluation()
        self.assertEqual([t['version'] for t in result['targets'].values()], ['1.3.3'])
        self.assertEqual(result['counts']['all_versions_row'], 1, '1.3.4: only the list-less row would match')

    def test_an_internal_every_version_row_still_matches(self):
        # INV-03: a person wrote "every version"; that is a statement, not a dropped list.
        self.scan([('npm', '', 'in-house', '1.0.0')])
        self.advisory('INT-1', 'CVE-2025-0002', 'npm', 'in-house', rng=None, fixed=None, source='internal')
        self.assertEqual(self.only()['ranges'], ['all versions'])

    def test_mal_01_reads_the_list_too(self):
        from services import malicious_package_service as mal
        self.scan([('npm', '', 'debug', '4.4.2'), ('npm', '', 'debug', '4.4.3')])
        self.advisory('MAL-2025-46974', 'CVE-2025-59144', 'npm', 'debug', rng=None, fixed=None,
                      affected_versions=['4.4.2'])
        self.assertEqual([t['version'] for t in mal.evaluate(self.db.session).values()], ['4.4.2'])

    def test_mal_01_still_reads_a_list_less_record_as_every_version(self):
        from services import malicious_package_service as mal
        self.scan([('npm', '', 'evil-pkg', '1.0.0')])
        self.advisory('MAL-2025-1', '', 'npm', 'evil-pkg', rng=None, fixed=None)
        self.assertEqual([t['version'] for t in mal.evaluate(self.db.session).values()], ['1.0.0'])


class VersionJudgementTest(unittest.TestCase):

    def test_list_and_range_rules(self):
        from services.inventory_match_common import is_all_versions_row, version_affected
        self.assertIs(version_affected('npm', '4.4.2', None, None, ['4.4.2']), True)
        self.assertIs(version_affected('npm', '4.4.3', None, None, ['4.4.2']), False)
        self.assertIsNone(version_affected('npm', 'zz!', None, None, ['4.4.2']))
        self.assertIs(version_affected('npm', '4.4.3', None, None), True, 'MAL-01: no list, no fix = every version')
        self.assertIs(version_affected('npm', '4.4.2', '>= 4.4.2, < 4.4.3', '4.4.3'), True)
        self.assertIs(version_affected('npm', '4.4.3', '>= 4.4.2, < 4.4.3', '4.4.3'), False)
        self.assertTrue(is_all_versions_row({'vulnerable_version_range': None, 'first_patched_version': None}))
        self.assertTrue(is_all_versions_row({'vulnerable_version_range': '', 'first_patched_version': '',
                                             'affected_versions': []}))
        self.assertFalse(is_all_versions_row({'vulnerable_version_range': None, 'first_patched_version': None,
                                              'affected_versions': ['1.0']}))
        self.assertFalse(is_all_versions_row({'vulnerable_version_range': None, 'first_patched_version': '1.0'}))


class NoCveTest(InventoryBase):

    def test_rows_without_a_cve_are_counted_never_matched(self):
        self.scan([('npm', '', 'left-pad', '1.0.0'), ('npm', '', 'other', '1.0.0')])
        self.advisory('GHSA-empty', '', 'npm', 'left-pad')
        self.advisory('GHSA-null', None, 'npm', 'other')
        result = self.inv.evaluate(self.db.session)
        self.assertEqual(result['targets'], {})
        self.assertEqual(result['counts']['no_cve'], 2)

    def test_malicious_package_records_are_mal_01s_not_no_cve(self):
        self.scan([('npm', '', 'evil', '1.0.0')])
        self.advisory('MAL-2024-0001', '', 'npm', 'evil', rng=None)
        result = self.inv.evaluate(self.db.session)
        self.assertEqual((result['targets'], result['counts']['no_cve']), ({}, 0))

    def test_the_count_can_be_skipped(self):
        self.scan([('npm', '', 'left-pad', '1.0.0')])
        self.advisory('GHSA-empty', '', 'npm', 'left-pad')
        self.assertEqual(self.inv.evaluate(self.db.session, count_no_cve=False)['counts']['no_cve'], 0)

    def test_a_cve_row_is_not_counted_as_no_cve(self):
        self.scan([('npm', '', 'left-pad', '1.0.0')])
        self.advisory('GHSA-1', 'CVE-2024-0020', 'npm', 'left-pad')
        result = self.inv.evaluate(self.db.session)
        self.assertEqual((len(result['targets']), result['counts']['no_cve']), (1, 0))

    def test_other_sources_are_not_matched(self):
        self.scan([('npm', '', 'left-pad', '1.0.0')])
        self.advisory('X-1', 'CVE-2024-0021', 'npm', 'left-pad', source='nvd')
        self.assertEqual(self.targets(), {})


class ScannerAlreadyReportsTest(InventoryBase):
    """K5: the environment's own scanner findings, read once per environment."""

    def setUp(self):
        super().setUp()
        self.scan([('npm', '', 'left-pad', '1.0.0')], env=self.env1)
        self.scan([('npm', '', 'left-pad', '1.0.0')], env=self.env2)
        self.advisory('GHSA-1', 'CVE-2024-0030', 'npm', 'left-pad')

    def _by_env(self):
        return {t['environment_id']: t for t in self.targets().values()}

    def test_an_open_scanner_finding_of_the_same_identity_is_scanner_reports(self):
        finding = self.scanner_finding('CVE-2024-0030', 'left-pad', '1.0.0')
        by_env = self._by_env()
        self.assertEqual(by_env[self.env1]['reason'], 'scanner_reports')
        self.assertEqual(by_env[self.env1]['scanner_finding_ids'], [finding.id])
        self.assertIsNone(by_env[self.env2]['reason'], "another environment's scan does not dedupe this one")

    def test_a_different_version_is_not_the_same_identity(self):
        self.scanner_finding('CVE-2024-0030', 'left-pad', '0.9.0')
        self.assertIsNone(self._by_env()[self.env1]['reason'])

    def test_a_different_package_is_not_the_same_identity(self):
        self.scanner_finding('CVE-2024-0030', 'right-pad', '1.0.0')
        self.assertIsNone(self._by_env()[self.env1]['reason'])

    def test_a_different_cve_is_not_the_same_identity(self):
        self.scanner_finding('CVE-2024-9999', 'left-pad', '1.0.0')
        self.assertIsNone(self._by_env()[self.env1]['reason'])

    def test_the_advisory_id_identifies_a_finding_with_no_cve(self):
        self.scanner_finding(None, 'left-pad', '1.0.0', advisory_id='GHSA-1')
        self.assertEqual(self._by_env()[self.env1]['reason'], 'scanner_reports')

    def test_the_resolved_cve_counts_while_the_cve_is_blank(self):
        self.scanner_finding(None, 'left-pad', '1.0.0', resolved_cve='CVE-2024-0030')
        self.assertEqual(self._by_env()[self.env1]['reason'], 'scanner_reports')

    def test_a_false_positive_is_person_decided_and_sticky(self):
        self.scanner_finding('CVE-2024-0030', 'left-pad', '1.0.0', false_p=True)
        self.assertEqual(self._by_env()[self.env1]['reason'], 'person_decided')

    def test_a_risk_acceptance_is_person_decided(self):
        self.scanner_finding('CVE-2024-0030', 'left-pad', '1.0.0', risk_accepted=True)
        self.assertEqual(self._by_env()[self.env1]['reason'], 'person_decided')

    def test_a_finding_the_import_closed_is_scanner_dropped_and_still_opens(self):
        self.scanner_finding('CVE-2024-0030', 'left-pad', '1.0.0', active=False, mitigated=now())
        target = self._by_env()[self.env1]
        self.assertEqual(target['scanner_state'], 'scanner_dropped')
        self.assertIsNone(target['reason'])

    def test_an_open_finding_beats_a_dropped_one(self):
        self.scanner_finding('CVE-2024-0030', 'left-pad', '1.0.0', active=False, mitigated=now(), title='old')
        self.scanner_finding('CVE-2024-0030', 'left-pad', '1.0.0', title='new')
        self.assertEqual(self._by_env()[self.env1]['reason'], 'scanner_reports')

    def test_a_derived_finding_with_the_uid_holds_the_target(self):
        from models.native import NativeFinding
        from services import derived_finding_service as derived
        uid = derived.derived_uid('CVE-2024-0030', 'npm', 'left-pad', '1.0.0')
        test = derived.derived_test(self.db.session, self.env1)
        self.db.session.add(NativeFinding(
            test_id=test.id, title='x', severity='High', active=True, date=date.today(), tags=['sca', 'derived'],
            unique_id_from_tool=uid, hash_code=derived.derived_hash(uid), derived_kind=derived.DERIVED_KIND_ADVISORY,
            component_name='left-pad', component_version='1.0.0', cve='CVE-2024-0030'))
        self.db.session.commit()
        target = self._by_env()[self.env1]
        self.assertEqual((target['reason'], target['existing_kind']), ('already_derived', 'advisory_relocation'))
        self.assertIsNone(self._by_env()[self.env2]['reason'])

    def test_reason_precedence(self):
        # A stale list that a scanner already reports is counted as reported, not as stale.
        self.scanner_finding('CVE-2024-0030', 'left-pad', '1.0.0')
        self.db.session.execute(text(
            "UPDATE n_test SET scan_date = :d WHERE id IN (SELECT test_id FROM n_scan_component)"),
            {'d': date.today() - timedelta(days=60)})
        self.db.session.commit()
        self.assertEqual(self._by_env()[self.env1]['reason'], 'scanner_reports')
        self.assertEqual(self._by_env()[self.env2]['reason'], 'inventory_stale')


class ScannerRanAfterAdvisoryTest(InventoryBase):
    """K12 (revised): a covering scanner that ran after the advisory was first stored and does not report the CVE does
    not keep the target from opening; it starts with one unconfirmed run."""

    def _target(self, tool, ecosystem='npm', age_days=10):
        self.scan([(ecosystem, '', 'left-pad', '1.0.0')], tool=tool)
        self.advisory('GHSA-1', 'CVE-2024-0040', ecosystem, 'left-pad', created_at=now() - timedelta(days=age_days))
        return self.only()

    def test_a_covering_scanner_after_the_advisory_is_one_unconfirmed_run(self):
        target = self._target(DC)
        self.assertTrue(target['scanner_ran_after_advisory'])
        self.assertEqual(target['unconfirmed_runs'], 1)
        self.assertIsNone(target['reason'], 'still opened')
        self.assertIsNotNone(target['advisory_first_seen'])

    def test_a_scan_before_the_advisory_is_not(self):
        target = self._target(DC, age_days=-2)      # the advisory row arrives two days from now, after the scan
        self.assertFalse(target['scanner_ran_after_advisory'])
        self.assertEqual(target['unconfirmed_runs'], 0)

    def test_the_same_day_is_not_after(self):
        target = self._target(DC, age_days=0)
        self.assertFalse(target['scanner_ran_after_advisory'])

    def test_a_scanner_that_does_not_cover_the_ecosystem_is_not(self):
        self.assertFalse(self._target(DC, ecosystem='crates.io')['scanner_ran_after_advisory'])

    def test_an_sbom_is_not_a_scanner(self):
        self.assertFalse(self._target(SBOM)['scanner_ran_after_advisory'])

    def test_trivy_covers_every_language_registry(self):
        self.assertTrue(self._target(TRIVY, ecosystem='crates.io')['scanner_ran_after_advisory'])

    def test_the_first_seen_is_the_oldest_row_of_the_cve(self):
        self.scan([('npm', '', 'left-pad', '1.0.0')])
        newer = now() - timedelta(days=2)
        older = now() - timedelta(days=20)
        self.advisory('GHSA-1', 'CVE-2024-0041', 'npm', 'left-pad', created_at=newer)
        self.advisory('PYSEC-1', 'CVE-2024-0041', 'npm', 'left-pad', created_at=older, source='github_advisory')
        self.assertEqual(self.only()['advisory_first_seen'], older)


class DerivedKindTest(InventoryBase):
    """`derived_finding_service` knows the third kind; nothing opens it in phase 1."""

    def _inventory_finding(self, env=None, **values):
        from models.native import NativeFinding
        from services import derived_finding_service as derived
        uid = derived.derived_uid('CVE-2024-0050', 'npm', 'left-pad', '1.0.0')
        test = derived.derived_test(self.db.session, env or self.env1)
        finding = NativeFinding(
            test_id=test.id, title='CVE-2024-0050: left-pad 1.0.0', severity='High',
            active=True, date=date.today(), tags=['sca', 'derived', 'inventory-match'], unique_id_from_tool=uid,
            hash_code=derived.derived_hash(uid), derived_kind=derived.DERIVED_KIND_INVENTORY,
            component_name='left-pad', component_version='1.0.0', cve='CVE-2024-0050', **values)
        self.db.session.add(finding)
        self.db.session.commit()
        return finding

    def test_the_constants(self):
        from services import derived_finding_service as derived
        self.assertEqual((derived.DERIVED_KIND_INVENTORY, derived.DERIVED_KIND_INVENTORY_WITHDRAWN),
                         ('inventory_match', 'inventory_match_withdrawn'))
        self.assertIn('inventory_match', derived.DERIVED_KINDS)
        self.assertIn('inventory_match_withdrawn', derived.DERIVED_KINDS)
        self.assertIn('inventory_match', derived.LIVE_KINDS)
        self.assertIn('inventory_match_withdrawn', derived.WITHDRAWN_KINDS)
        self.assertEqual(derived._WITHDRAWN_OF['inventory_match'], 'inventory_match_withdrawn')
        self.assertEqual(self.inv.KIND, 'inventory_match')

    def test_the_names_people_read(self):
        from services import derived_finding_service as derived
        self.assertEqual(derived.INVENTORY_KIND_LABEL, 'Inventory Watch')
        self.assertEqual(self.inv.DISPLAY_NAME, 'Inventory Watch')
        self.assertEqual(self.inv.SYSTEM_ACTOR_NAME, 'Inventory Watch')

    def test_the_adv_14_lifecycle_leaves_the_kind_to_its_own_module(self):
        from services import derived_finding_service as derived
        finding = self._inventory_finding()
        stats = derived.lifecycle_pass(self.db.session)
        self.assertEqual(stats['checked'], 0)
        self.db.session.expire_all()
        self.assertTrue(self.db.session.get(type(finding), finding.id).active)
        self.assertEqual(self.db.session.get(type(finding), finding.id).derived_kind, 'inventory_match')

    def test_withdraw_takes_the_kind_to_its_withdrawn_kind(self):
        from services import derived_finding_service as derived
        finding = self._inventory_finding()
        entries, wrong = derived.withdraw(self.db.session, finding, actor=derived._actor(),
                                          actor_email=derived.SYSTEM_ACTOR_EMAIL, actor_name=derived.SYSTEM_ACTOR_NAME,
                                          reason='test')
        self.db.session.commit()
        self.assertEqual(wrong, set())
        self.db.session.expire_all()
        reread = self.db.session.get(type(finding), finding.id)
        self.assertEqual(reread.derived_kind, 'inventory_match_withdrawn')
        self.assertTrue(reread.out_of_scope)

    def test_adv_09_reads_it_as_tracking_the_cve(self):
        from services.advisory_verdict_service import _derived_siblings
        finding = self._inventory_finding()
        scanner = self.scanner_finding('CVE-2024-0050', 'left-pad', '1.0.0')
        siblings = _derived_siblings(self.db.session, scanner.test_id)
        self.assertEqual([(s['id'], s['cve'], s['open']) for s in siblings], [(finding.id, 'CVE-2024-0050', True)])

    def test_adv_09_does_not_count_a_withdrawn_one(self):
        from services.advisory_verdict_service import _derived_siblings
        self._inventory_finding()
        scanner = self.scanner_finding('CVE-2024-0050', 'left-pad', '1.0.0')
        self.db.session.execute(text(
            "UPDATE n_finding SET derived_kind = 'inventory_match_withdrawn' WHERE derived_kind = 'inventory_match'"))
        self.db.session.commit()
        self.assertEqual(_derived_siblings(self.db.session, scanner.test_id), [])


class SwitchTest(InventoryBase):

    def test_both_switches_are_registered_off_admin_only_and_confirmed(self):
        from services import setting_registry as registry
        for key in ('INVENTORY_MATCH_FINDINGS_ENABLED', 'INVENTORY_MATCH_AUTO_CLOSE_UNCONFIRMED'):
            spec = registry.spec_for(key)
            self.assertEqual((spec.type, spec.default, spec.edit_role, spec.confirm, spec.group),
                             ('bool', False, 'admin', True, registry.ADVISORY_CONTENT_PAGE), key)
            self.assertTrue(spec.warning, key)

    def test_the_confirmation_names_the_numbers(self):
        self.scan([('npm', '', 'left-pad', '1.0.0')])
        self.advisory('GHSA-1', 'CVE-2024-0060', 'npm', 'left-pad')
        from services import retro_service
        with self.app.test_request_context('/'):
            # Review fix 6: no preview, no count (the confirmation never evaluates the install itself).
            self.assertIn('run the preview', self.inv.switch_confirmation('true'))
            retro_service.preview('inventory_matches', self.admin)
            self.assertIn('1 findings', self.inv.switch_confirmation('true'))
            self.assertIn('0 open', self.inv.switch_confirmation('false'))

    def test_the_switch_is_off_by_default(self):
        self.assertFalse(self.inv.enabled(self.app.config['SETTINGS_SERVICE']))


if __name__ == '__main__':
    unittest.main()
