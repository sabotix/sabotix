"""SBOM-01-F4 (K14, owner 2026-10-26): Inventory Watch holds a target back as `not_installed` when only Dependency-Check's
lists hold the package and a current installed-package list of the same environment (another scanner that covers the
ecosystem) does not hold it at any version.

Plan: SBOM-01-F4 (sbom-01-f4-lockfile-only-hold-back). Run with
`vm_pytest.sh --guard-lite <wt> <label> tests/test_sbom_01_f4_not_installed.py tests/test_inventory_match_service.py
tests/test_retro_inventory_matches.py -q -n 4`.

- the rule and each of its three conditions (no other list, another version, a stale list, a scanner that does not
  cover the ecosystem, the package in both lists, another environment's list);
- the reason order: `inventory_stale` and `scanner_reports` come first;
- a fixed number of statements, however many targets there are;
- the nightly step, the import check and the RETRO apply read the same `evaluate` (nothing opens, nothing differs);
- the preview counts the reason and shows it in the held-back box;
- a finding opened before the rule is not closed by it.
"""
import json
import os
import sys
import unittest
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import sql_counter
from tests.inventory_match_support import DC, KEY, SBOM, TRIVY, InventoryBase, now

CVE = 'CVE-2026-1001'
OLD = date.today() - timedelta(days=45)


class _Base(InventoryBase):

    def setUp(self):
        super().setUp()
        self.settings = self.app.config['SETTINGS_SERVICE']

    def _pair(self, other_components=(), env=None, other_date=None, tool=TRIVY, dc_date=None):
        """DC lists npm left-pad 1.0.0 (advisory range == 1.0.0); `tool`'s list holds `other_components`."""
        env = env or self.env1
        self.scan([('npm', '', 'left-pad', '1.0.0')], env=env, tool=DC, scan_date=dc_date)
        if tool is not None:
            self.scan(list(other_components), env=env, tool=tool, scan_date=other_date)
        self.advisory('GHSA-f4-1', CVE, 'npm', 'left-pad')

    def _switch(self, on):
        self.settings.set(KEY, 'true' if on else 'false')

    def _fresh_ingest(self):
        from models.native import NativeVulnIntelIngestLog
        self.db.session.add(NativeVulnIntelIngestLog(source='advisory', mode='auto', record_count=1, created_at=now()))
        self.db.session.commit()

    def _derived(self):
        from models.native import NativeFinding
        self.db.session.expire_all()
        return self.db.session.query(NativeFinding).filter(NativeFinding.derived_kind.isnot(None)).all()


class RuleTest(_Base):

    def test_only_dependency_check_holds_it_and_a_current_trivy_list_does_not(self):
        self._pair([('npm', '', 'other', '1.0.0')])
        target = self.only()
        self.assertEqual((target['reason'], target['not_installed']), (self.inv.REASON_NOT_INSTALLED, True))
        self.assertEqual(target['scanners'], [DC])
        self.assertEqual(self.inv.eligible({'targets': {1: target}}), [])
        self.assertIn('Not installed', str(self.inv.reason_label(self.inv.REASON_NOT_INSTALLED)))

    def test_with_no_other_list_it_opens_as_before(self):
        self.scan([('npm', '', 'left-pad', '1.0.0')], tool=DC)
        self.advisory('GHSA-f4-1', CVE, 'npm', 'left-pad')
        target = self.only()
        self.assertIsNone(target['reason'])
        self.assertFalse(target['not_installed'])

    def test_the_installed_list_holds_the_package_in_another_version(self):
        self._pair([('npm', '', 'left-pad', '2.0.0')])
        self.assertIsNone(self.only()['reason'], 'a version difference is the version rule, not this one')

    def test_a_trivy_list_older_than_the_stale_days_does_not_count(self):
        self._pair([('npm', '', 'other', '1.0.0')], other_date=OLD)
        self.assertIsNone(self.only()['reason'])

    def test_a_list_of_a_scanner_that_does_not_cover_the_ecosystem_does_not_count(self):
        self._pair([('npm', '', 'other', '1.0.0')], tool=SBOM)
        self.assertIsNone(self.only()['reason'], 'CycloneDX is not read for npm (SCANNER_COVERAGE)')

    def test_the_package_in_both_lists_follows_the_existing_rules(self):
        self._pair([('npm', '', 'left-pad', '1.0.0')])
        target = self.only()
        self.assertIsNone(target['reason'])
        self.assertEqual(target['scanners'], [DC, TRIVY])

    def test_another_environments_list_does_not_count(self):
        self.scan([('npm', '', 'left-pad', '1.0.0')], env=self.env1, tool=DC)
        self.scan([('npm', '', 'other', '1.0.0')], env=self.env2, tool=TRIVY)
        self.advisory('GHSA-f4-1', CVE, 'npm', 'left-pad')
        self.assertIsNone(self.only()['reason'])

    def test_the_key_is_compared_by_ecosystem_and_package(self):
        # The same name in another ecosystem is not the package.
        self._pair([('pypi', '', 'left-pad', '1.0.0')])
        self.assertEqual(self.only()['reason'], self.inv.REASON_NOT_INSTALLED)

    def test_the_reason_comes_after_stale(self):
        self._pair([('npm', '', 'other', '1.0.0')], dc_date=OLD)
        self.assertEqual(self.only()['reason'], self.inv.REASON_STALE)
        self.assertLess(self.inv.REASONS.index(self.inv.REASON_STALE),
                        self.inv.REASONS.index(self.inv.REASON_NOT_INSTALLED))

    def test_the_scanners_own_finding_comes_first(self):
        self._pair([('npm', '', 'other', '1.0.0')])
        self.scanner_finding(CVE, 'left-pad', '1.0.0', tool=DC)
        self.assertEqual(self.only()['reason'], self.inv.REASON_SCANNER_REPORTS)

    def test_the_lists_are_read_in_a_fixed_number_of_statements(self):
        for env, count in ((self.env1, 2), (self.env2, 12)):
            self.scan([('npm', '', f'pkg{i}', '1.0.0') for i in range(count)], env=env, tool=DC)
            self.scan([('npm', '', 'other', '1.0.0')], env=env, tool=TRIVY)
        for i in range(12):
            self.advisory(f'GHSA-f4-{i}', f'CVE-2026-{2000 + i}', 'npm', f'pkg{i}')

        def statements(env, count):
            with sql_counter.statements(self.db.engine) as seen:
                result = self.inv.evaluate(self.db.session, environment_ids=[env])
            self.assertEqual({t['reason'] for t in result['targets'].values()}, {self.inv.REASON_NOT_INSTALLED})
            self.assertEqual(len(result['targets']), count)
            return len(seen)
        self.assertEqual(statements(self.env1, 2), statements(self.env2, 12))


class SameEvaluationTest(_Base):
    """Every opening path reads `evaluate`: the rule needs no branch of its own."""

    def setUp(self):
        super().setUp()
        self._fresh_ingest()
        self._pair([('npm', '', 'other', '1.0.0')])

    def test_the_nightly_step_opens_nothing(self):
        self._switch(True)
        self.assertEqual(self.inv.create_findings(self.db.session, settings=self.settings)['created'], 0)
        self.assertEqual(self._derived(), [])

    def test_the_import_pass_opens_nothing(self):
        self._switch(True)
        result = self.inv.run_pass(self.db.session, settings=self.settings, environment_ids=[self.env1],
                                   trigger='import')
        self.assertEqual(result['created']['created'], 0)
        self.assertEqual(self._derived(), [])

    def test_the_retro_preview_counts_it_and_the_apply_opens_nothing(self):
        from models.retro import RetroRun
        from services import retro_service
        from services.retro_inventory_matches import InventoryMatchKind
        self._switch(True)
        with self.app.test_request_context('/'):
            run = retro_service.preview('inventory_matches', self.admin)
            metrics = json.loads(run.metrics_json)
            self.assertEqual((run.eligible_count, metrics['eligible'], metrics['not_installed'], metrics['matched']),
                             (0, 0, 1, 1))
            self.assertEqual(metrics['reasons'], {self.inv.REASON_NOT_INSTALLED: 1})
            blocks = {b['key']: dict(b['rows']) for b in InventoryMatchKind().metric_blocks(metrics)}
            self.assertEqual(blocks['held']['Not installed (lock file only)'], 1)
            text_lines = '\n'.join(str(line) for line in InventoryMatchKind().metric_lines(metrics))
            self.assertIn('Held back as not installed (only a lock or requirements file lists it): 1', text_lines)
            retro_service.start_apply(run.id, self.admin, run.eligible_count)
        retro_service.execute_apply(self.app, run.id)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(RetroRun, run.id).applied_count, 0)
        self.assertEqual(self._derived(), [])

    def test_the_item_is_held_back_with_the_reason(self):
        from models.native import NativeScanComponent
        from services.retro_inventory_matches import InventoryMatchKind
        kind = InventoryMatchKind()
        item = self.db.session.query(NativeScanComponent).filter_by(package='left-pad').one()
        memo = kind._evaluation(self.db.session, None)
        self.assertEqual(kind.decide(self.db.session, item, None, memo), (False, self.inv.REASON_NOT_INSTALLED))


class LifecycleTest(_Base):

    def test_a_finding_opened_before_is_not_closed_by_the_rule(self):
        self._fresh_ingest()
        self.scan([('npm', '', 'left-pad', '1.0.0')], tool=DC)
        self.advisory('GHSA-f4-1', CVE, 'npm', 'left-pad', created_at=now() - timedelta(days=10))
        self._switch(True)
        self.assertEqual(self.inv.create_findings(self.db.session, settings=self.settings)['created'], 1)
        self.scan([('npm', '', 'other', '1.0.0')], tool=TRIVY)
        self.assertEqual(self.only()['reason'], self.inv.REASON_EXISTS)
        self.inv.lifecycle_pass(self.db.session, settings=self.settings)
        findings = self._derived()
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0].active and findings[0].mitigated is None)
        self.assertEqual(self.inv.create_findings(self.db.session, settings=self.settings)['created'], 0)


if __name__ == '__main__':
    unittest.main()
