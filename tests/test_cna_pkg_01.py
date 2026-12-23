"""CNA-PKG-01: real NVD shapes, approved identities, inventory-based lifecycle, bounded discovery."""
import io
import json
from pathlib import Path
from unittest import mock

from tests.inventory_match_support import InventoryBase, TRIVY, now
from tests.test_cvp_11_nvd_content import FakeClient, _page
from services import cna_package_service as cna, nvd_cve_service as nvd, nvd_content_service as content

RECORDS = [v['cve'] for v in json.loads((Path(__file__).parent / 'fixtures/cna_pkg_01/nvd.json').read_text())['vulnerabilities']]
LITELLM = ('CVE-2026-89032', 'CVE-2026-93355', 'CVE-2026-108575')


class ProductClient(FakeClient):
    def for_product(self, product, start_index=0):
        self._call(('product', product, start_index))
        records = list(self.records.values())
        return _page(records[start_index:start_index + self.per_page], start=start_index, total=len(records))


class CnaPackageTest(InventoryBase):
    def setUp(self):
        super().setUp()
        from models.native import NativeCpePackageMapping, NativeNvdCve, NativeNvdContentState, NativeCveSourceRecord
        for model in (NativeCpePackageMapping, NativeNvdCve, NativeNvdContentState, NativeCveSourceRecord):
            self.db.session.query(model).delete()
        self.db.session.commit()

    def mapping(self, **kwargs):
        from services.cpe_mapping_service import create_mapping
        from utils.audit import human_actor
        values = dict(ecosystem='pypi', package_pattern='litellm', cpe_vendor='berriai', cpe_product='litellm',
                      evidence_url='https://github.com/BerriAI/litellm', note=None, actor=human_actor(self.admin))
        values.update(kwargs)
        return create_mapping(self.db.session, **values)

    def seed(self, version='1.90.0'):
        self.mapping()
        self.scan([('pypi', '', 'litellm', version)], tool=TRIVY)
        nvd.write_rows(self.db.session, [nvd.reduce_nvd_record(r) for r in RECORDS], source=nvd.SOURCE_API)
        self.db.session.commit()

    def test_actual_api_shapes_and_all_95_versions_survive(self):
        rows = {r['id']: nvd.reduce_nvd_record(r) for r in RECORDS}
        versions = rows[LITELLM[2]]['cna_packages'][0]['versions']
        self.assertEqual(len(versions), 95)
        self.assertEqual(versions[-1]['version'], '1.94.0')
        self.assertEqual(rows[LITELLM[0]]['cna_packages'][0]['repo'], 'https://github.com/BerriAI/litellm')
        for original in RECORDS:
            self.assertEqual(nvd.reduce_nvd_record(original)['cna_packages'],
                             nvd.reduce_nvd_record(original, nvd.api_cna_packages(original))['cna_packages'])

    def test_approved_litellm_inventory_opens_one_signal_per_cve_idempotently(self):
        from models.native import NativeFinding, NativeAdvisoryIntel
        from models.dashboard import AuditLog
        self.seed()
        targets = self.targets()
        self.assertEqual({t['cve'] for t in targets.values()}, set(LITELLM))
        self.assertTrue(all(t['cna_signal'] and not t['fixed_versions'] for t in targets.values()))
        self.assertIn('== 1.94.0', next(t for t in targets.values() if t['cve'] == LITELLM[2])['ranges'])
        made = self.inv.create_findings(self.db.session, settings={'INVENTORY_MATCH_FINDINGS_ENABLED': '1'})
        self.assertEqual((made['created'], made['failed']), (3, 0))
        rows = self.db.session.query(NativeFinding).filter(NativeFinding.id.in_(made['finding_ids'])).all()
        self.assertTrue(all(f.component_version == '1.90.0' and f.derived_kind == 'inventory_match'
                            and cna.SIGNAL_TAG in f.tags and f.active for f in rows))
        self.assertTrue(all('Fixed in:' not in f.description and 'Upgrade' not in f.mitigation for f in rows))
        self.assertEqual(self.db.session.query(NativeAdvisoryIntel).count(), 0)
        self.assertGreaterEqual(self.db.session.query(AuditLog).filter_by(action='inventory_match_finding_created').count(), 3)
        again = self.inv.create_findings(self.db.session, settings={'INVENTORY_MATCH_FINDINGS_ENABLED': '1'})
        self.assertEqual(again['created'], 0)

    def test_new_version_is_not_affected_and_the_switch_defaults_to_off(self):
        self.seed('1.103.0')
        self.assertEqual(self.targets(), {})
        self.assertFalse(self.inv.create_findings(self.db.session)['enabled'])

    def test_no_mapping_disabled_or_unreviewed_mapping_never_matches(self):
        self.seed()
        from models.native import NativeCpePackageMapping
        row = self.db.session.query(NativeCpePackageMapping).one()
        row.active = False
        self.db.session.commit()
        self.assertEqual(self.targets(), {})
        row.active, row.reviewed_by = True, ''
        self.db.session.commit()
        self.assertEqual(self.targets(), {})
        self.db.session.delete(row)
        self.db.session.commit()
        self.assertEqual(self.targets(), {})

    def test_npm_maven_short_versions_and_inclusive_exclusive_bounds(self):
        from services.inventory_match_common import record_affects
        for eco in ('pypi', 'npm', 'maven'):
            entry = {'versions': [{'status': 'affected', 'version': '1.90'}]}
            specs = cna.ranges_for(entry, eco)
            self.assertEqual(specs, ['== 1.90'])
            rows = [{'vulnerable_version_range': spec, 'first_patched_version': None} for spec in specs]
            self.assertTrue(record_affects(eco, '1.90.0', rows))
            for key, expected in [('lessThan', False), ('lessThanOrEqual', True)]:
                entry = {'versions': [{'status': 'affected', 'version': '0', key: '1.102.1'}]}
                rows = [{'vulnerable_version_range': spec, 'first_patched_version': None}
                        for spec in cna.ranges_for(entry, eco)]
                self.assertEqual(record_affects(eco, '1.102.1', rows), expected)
        entry = nvd.reduce_nvd_record(RECORDS[0])['cna_packages'][0]
        rows = [{'vulnerable_version_range': spec, 'first_patched_version': None}
                for spec in cna.ranges_for(entry, 'pypi')]
        self.assertFalse(record_affects('pypi', '1.101.0rc1', rows))
        self.assertTrue(record_affects('pypi', '1.90.0', rows))

    def test_php_src_no_ecosystem_and_unsupported_ranges_are_left_alone(self):
        self.seed()
        mapping = cna.installed_mappings(self.db.session)[0]
        php = nvd.reduce_nvd_record(RECORDS[3])['cna_packages'][0]
        self.assertFalse(cna.entry_matches(php, dict(mapping, pattern='php-src', canonical='php group:php')))
        self.assertFalse(cna.entry_matches(dict(php, collectionURL='https://pypi.org.evil.test'), mapping))
        for entry in ({'versions_truncated': True}, {'version_changes': True},
                      {'versions': [{'status': 'affected', 'version': '0', 'lessThan': 'deadbeef', 'versionType': 'git'}]},
                      {'versions': [{'status': 'affected', 'version': '8.2.*', 'lessThan': '8.2.35'}]},
                      {'defaultStatus': 'affected'}, {'versions': [{'status': 'unaffected', 'version': '1.90.0'}]}):
            self.assertEqual(cna.ranges_for(entry, 'pypi'), [])

    def test_repo_evidence_and_vendor_product_mappings_without_guessing(self):
        self.seed()
        mapping = cna.installed_mappings(self.db.session)[0]
        self.assertTrue(cna.entry_matches({'repo': 'https://github.com/BerriAI/litellm.git'}, mapping))
        self.assertTrue(cna.entry_matches({'vendor': 'BerriAI', 'product': 'LiteLLM'}, mapping))
        self.assertTrue(cna.entry_matches({'vendor': 'BerriAI', 'product': 'LiteLLM'},
                                         dict(mapping, canonical='litellm:litellm')))
        self.assertFalse(cna.entry_matches({'vendor': 'other', 'product': 'litellm'}, mapping))
        self.assertFalse(cna.entry_matches({'repo': 'https://github.com/other/litellm'}, mapping))
        self.assertFalse(cna.entry_matches({'packageName': 'litellm'}, mapping))

    def opened_signals(self):
        from models.native import NativeFinding
        self.seed()
        made = self.inv.create_findings(self.db.session, settings={'INVENTORY_MATCH_FINDINGS_ENABLED': '1'})
        self.assertEqual(made['created'], 3)
        return self.db.session.query(NativeFinding).filter(NativeFinding.id.in_(made['finding_ids'])).all()

    def test_upgrade_closes_signals_and_the_affected_version_returning_reopens_them(self):
        findings = self.opened_signals()
        self.scan([('pypi', '', 'litellm', '1.103.0')], tool=TRIVY)
        result = self.inv.lifecycle_pass(self.db.session)
        self.assertEqual((result['mitigated'], result['failed']), (3, 0))
        self.assertTrue(all(not f.active and f.mitigated is not None for f in findings))
        self.scan([('pypi', '', 'litellm', '1.90.0')], tool=TRIVY)
        result = self.inv.lifecycle_pass(self.db.session)
        self.assertEqual((result['reopened'], result['failed']), (3, 0))
        self.assertTrue(all(f.active and f.mitigated is None for f in findings))

    def test_package_gone_from_all_current_lists_closes_signals(self):
        findings = self.opened_signals()
        self.scan([('pypi', '', 'other-package', '1.0')], tool=TRIVY)
        self.assertEqual(self.inv.lifecycle_pass(self.db.session)['mitigated'], 3)
        self.assertTrue(all(not f.active for f in findings))
        self.scan([('pypi', '', 'litellm', '1.90.0')], tool=TRIVY)
        self.assertEqual(self.inv.lifecycle_pass(self.db.session)['reopened'], 3)

    def test_scanner_silence_never_counts_or_closes_even_with_auto_close_on(self):
        from models.native import NativeFindingLifecycleEvent, NativeReviewCase
        findings = self.opened_signals()
        for _ in range(3):
            self.scan([('pypi', '', 'litellm', '1.90.0')], tool=TRIVY)
            result = self.inv.lifecycle_pass(self.db.session, settings={'INVENTORY_MATCH_AUTO_CLOSE_UNCONFIRMED': '1'})
            self.assertEqual((result['unconfirmed'], result['auto_closed'], result['review'], result['kept']), (0, 0, 0, 3))
        self.assertTrue(all(f.active for f in findings))
        self.assertEqual(self.db.session.query(NativeFindingLifecycleEvent).filter_by(
            event_type=self.inv.EVENT_UNCONFIRMED).count(), 0)
        self.assertEqual(self.db.session.query(NativeReviewCase).filter_by(case_type='inventory_unconfirmed').count(), 0)

    def test_unreadable_current_version_keeps_the_finding(self):
        findings = self.opened_signals()
        self.scan([('pypi', '', 'litellm', 'not-a-version')], tool=TRIVY)
        result = self.inv.lifecycle_pass(self.db.session, settings={'INVENTORY_MATCH_AUTO_CLOSE_UNCONFIRMED': '1'})
        self.assertEqual((result['kept'], result['mitigated']), (3, 0))
        self.assertTrue(all(f.active for f in findings))
        # A readable fixed version elsewhere cannot override an unreadable current version.
        self.scan([('pypi', '', 'litellm', '1.103.0')], tool=TRIVY, title='other-stream')
        self.assertEqual(self.inv.lifecycle_pass(self.db.session)['kept'], 3)

    def test_an_affected_version_in_any_current_list_keeps_the_finding(self):
        findings = self.opened_signals()
        self.scan([('pypi', '', 'litellm', '1.103.0')], tool=TRIVY, title='other-stream')
        self.assertEqual(self.inv.lifecycle_pass(self.db.session)['kept'], 3)
        self.assertTrue(all(f.active for f in findings))
        # The original version can leave while another affected version keeps the risk present.
        self.scan([('pypi', '', 'litellm', '1.91.0')], tool=TRIVY)
        self.assertEqual(self.inv.lifecycle_pass(self.db.session)['kept'], 3)

    def test_missing_rejected_withdrawn_or_deactivated_evidence_never_changes_the_finding(self):
        from models.native import NativeNvdCve, NativeCpePackageMapping
        findings = self.opened_signals()
        # Even clear inventory upgrade evidence cannot act without the reviewed mapping and usable CNA record.
        self.scan([('pypi', '', 'litellm', '1.103.0')], tool=TRIVY)
        mapping = self.db.session.query(NativeCpePackageMapping).one()
        mapping.active = False
        self.db.session.commit()
        self.assertEqual(self.inv.lifecycle_pass(self.db.session)['kept'], 3)
        mapping.active = True
        for row in self.db.session.query(NativeNvdCve):
            row.vuln_status = 'Rejected'
        self.db.session.commit()
        self.assertEqual(self.inv.lifecycle_pass(self.db.session)['kept'], 3)
        for row in self.db.session.query(NativeNvdCve):
            row.vuln_status = 'Withdrawn'
        self.db.session.commit()
        self.assertEqual(self.inv.lifecycle_pass(self.db.session)['kept'], 3)
        self.db.session.query(NativeNvdCve).delete()
        self.db.session.commit()
        self.assertEqual(self.inv.lifecycle_pass(self.db.session)['kept'], 3)
        nvd.write_rows(self.db.session, [nvd.reduce_nvd_record(r) for r in RECORDS], source=nvd.SOURCE_API)
        self.db.session.delete(mapping)
        self.db.session.commit()
        self.assertEqual(self.inv.lifecycle_pass(self.db.session)['kept'], 3)
        self.assertTrue(all(f.active for f in findings))
        for f in findings:
            f.active, f.false_p = False, True
        self.db.session.commit()
        self.inv.lifecycle_pass(self.db.session)
        self.assertTrue(all(not f.active and f.false_p for f in findings))

    def test_a_persons_closure_is_not_reopened_by_inventory(self):
        findings = self.opened_signals()
        for f in findings:
            f.active, f.false_p = False, True
        self.db.session.commit()
        self.assertEqual(self.inv.lifecycle_pass(self.db.session)['reopened'], 0)
        self.assertTrue(all(not f.active and f.false_p for f in findings))

    def test_scanner_risk_and_person_decision_prevent_an_additional_signal(self):
        self.seed()
        self.scanner_finding(LITELLM[0], 'litellm', '1.90.0', tool=TRIVY)
        self.scanner_finding(LITELLM[1], 'litellm', '1.90.0', tool=TRIVY, active=False, false_p=True)
        made = self.inv.create_findings(self.db.session, settings={'INVENTORY_MATCH_FINDINGS_ENABLED': '1'})
        self.assertEqual(made['created'], 1)

    def test_discovery_from_inventory_without_a_finding_and_weekly_checkpoint(self):
        from models.native import NativeNvdCve, NativeNvdContentState
        self.mapping()
        self.scan([('pypi', '', 'litellm', '1.90.0')], tool=TRIVY)
        client = ProductClient(RECORDS, per_page=100)
        stats = content.sync(self.db.session, client, now=now(), scope=[])
        self.assertEqual(stats['cna_candidates'], 3)
        self.assertEqual(client.calls[0], ('product', 'litellm', 0))
        self.assertEqual(self.db.session.query(NativeNvdCve).count(), 3)
        self.assertEqual(len(self.targets()), 3)
        state = self.db.session.get(NativeNvdContentState, 1)
        self.assertTrue(state.cna_discovery['litellm']['checked'])
        client = ProductClient(RECORDS)
        content.sync(self.db.session, client, now=now(), scope=[])
        self.assertFalse(any(c[0] == 'product' for c in client.calls))

    def test_budget_resume_page_total_changes_and_failed_read_do_not_erase_data(self):
        from models.native import NativeNvdContentState, NativeNvdCve
        self.mapping()
        self.scan([('pypi', '', 'litellm', '1.90.0')], tool=TRIVY)
        stats = content.sync(self.db.session, ProductClient(RECORDS, per_page=1, max_requests=4), now=now(), scope=[])
        self.assertEqual(stats['cna_requests'], 1)
        state = self.db.session.get(NativeNvdContentState, 1)
        self.assertEqual(state.cna_discovery['litellm']['index'], 1)
        client = ProductClient(RECORDS, fail={0: nvd.NvdApiError('http_403', 403)})
        stats = content.sync(self.db.session, client, now=now(), scope=[])
        self.assertEqual(stats['failed_requests'], 1)
        self.assertEqual(self.db.session.get(NativeNvdContentState, 1).cna_discovery['litellm']['index'], 1)
        self.assertEqual(self.db.session.query(NativeNvdCve).count(), 1)
        # A changed total cannot skip entries: restart the product from zero, then resume on the next run.
        client = ProductClient(RECORDS[:3], per_page=1, max_requests=4)
        content.sync(self.db.session, client, now=now(), scope=[])
        self.assertEqual(self.db.session.get(NativeNvdContentState, 1).cna_discovery['litellm']['index'], 0)

    def test_content_windows_and_feed_keep_cna_candidates_without_findings(self):
        self.mapping()
        self.scan([('pypi', '', 'litellm', '1.90.0')], tool=TRIVY)
        content._write(self.db.session, RECORDS)
        self.db.session.commit()
        self.assertEqual(len(self.targets()), 3)
        from models.native import NativeNvdCve
        self.db.session.query(NativeNvdCve).delete()
        self.db.session.commit()
        payload = b'\n'.join(json.dumps({'cve': r, 'cna_packages': nvd.api_cna_packages(r)}).encode() for r in RECORDS)
        stats = nvd.ingest_feed_file(io.BytesIO(payload), self.db.session, source='feed:1')
        self.assertEqual(stats['written'], 3)
        self.assertEqual(len(self.targets()), 3)

    def test_no_discovery_without_installed_approved_package(self):
        self.mapping()
        client = ProductClient(RECORDS)
        content.sync(self.db.session, client, now=now(), scope=[])
        self.assertFalse(any(c[0] == 'product' for c in client.calls))

    def test_content_job_retains_the_existing_switch_feed_claim_and_health(self):
        settings = {'NVD_CVE_CONTENT_SYNC_ENABLED': '0'}
        with mock.patch.object(content, 'sync') as sync:
            self.app.config['SETTINGS_SERVICE'] = settings
            self.assertIsNone(content.run_nvd_content_sync(self.app))
            sync.assert_not_called()
        self.app.config.pop('SETTINGS_SERVICE', None)

    def test_migration_269_is_additive_and_rerunnable_and_preserves_progress(self):
        from sqlalchemy import text
        from services.migration_service import _migrate_269_cna_product_discovery
        with self.db.engine.begin() as conn:
            conn.execute(text('ALTER TABLE n_nvd_content_state DROP COLUMN cna_discovery'))
        self.assertTrue(_migrate_269_cna_product_discovery(self.app))
        self.assertFalse(_migrate_269_cna_product_discovery(self.app))
        state = content._state(self.db.session)
        state.cna_discovery = {'litellm': {'index': 17}}
        self.db.session.commit()
        self.assertFalse(_migrate_269_cna_product_discovery(self.app))
        self.db.session.expire_all()
        self.assertEqual(state.cna_discovery, {'litellm': {'index': 17}})

    def test_malformed_and_capped_versions_fail_closed(self):
        for versions in (None, 2, 'wrong', {'version': '1.90'}):
            packages = nvd.clean_cna_packages([{'vendor': 'BerriAI', 'product': 'litellm', 'versions': versions}])
            self.assertEqual(cna.ranges_for(packages[0], 'pypi'), [])
        entry = {'vendor': 'BerriAI', 'product': 'litellm',
                 'versions': [{'version': '1.90', 'status': 'affected', 'changes': [{'at': '1.90.1', 'status': 'unaffected'}]}]}
        cleaned = nvd.clean_cna_packages([entry])
        self.assertTrue(cleaned[0]['version_changes'])
        self.assertEqual(nvd.clean_cna_packages(cleaned), cleaned)
        self.assertEqual(cna.ranges_for(cleaned[0], 'pypi'), [])

    def test_a_nonmatching_cna_range_does_not_change_a_feed_finding_lifecycle(self):
        self.seed('1.103.0')
        self.advisory('GHSA-aaaa-bbbb-cccc', LITELLM[0], 'pypi', 'litellm', rng='< 1.200')
        target = self.only()
        self.assertFalse(target['cna_signal'])

    def test_feed_and_cna_for_one_target_use_the_normal_feed_finding(self):
        self.seed()
        self.advisory('GHSA-aaaa-bbbb-cccc', LITELLM[0], 'pypi', 'litellm', rng='< 1.101', fixed='1.101')
        target = next(t for t in self.targets().values() if t['cve'] == LITELLM[0])
        self.assertFalse(target['cna_signal'])
        self.assertEqual(target['ranges'], ['< 1.101'])
        finding, created, _ = self.inv.open_target(self.db.session, target)
        self.db.session.commit()
        self.assertTrue(created)
        self.assertNotIn(cna.SIGNAL_TAG, finding.tags)
        self.assertEqual(finding.derived_kind, 'inventory_match')
        self.assertTrue(finding.description.startswith('Created by Inventory Watch.'))
        self.assertIn('Upgrade', finding.mitigation)
        self.assertNotIn('CNA affected data', finding.description)
        self.assertEqual(self.inv.create_findings(
            self.db.session, settings={'INVENTORY_MATCH_FINDINGS_ENABLED': '1'})['created'], 2)

    def test_feed_range_outside_installed_version_is_not_overridden_by_cna(self):
        self.seed()
        self.advisory('GHSA-aaaa-bbbb-cccc', LITELLM[0], 'pypi', 'litellm', rng='< 1.0')
        self.assertNotIn(LITELLM[0], {t['cve'] for t in self.targets().values()})

    def test_sync_computes_installed_mappings_once_for_discovery_ids_and_windows(self):
        self.mapping()
        self.scan([('pypi', '', 'litellm', '1.90.0')], tool=TRIVY)
        client = ProductClient(RECORDS, window=RECORDS)
        with mock.patch.object(cna, 'installed_mappings', wraps=cna.installed_mappings) as installed:
            stats = content.sync(self.db.session, client, now=now(), scope=LITELLM)
        installed.assert_called_once_with(self.db.session)
        self.assertGreater(stats['cna_requests'], 0)
        self.assertGreater(stats['id_requests'], 0)
        self.assertGreater(stats['pages'], 0)

    def test_no_inventory_is_not_package_gone_and_old_unconfirmed_events_do_not_close(self):
        from models.native import NativeScanComponent
        findings = self.opened_signals()
        test_id = self.db.session.query(NativeScanComponent.test_id).first()[0]
        for f in findings:
            for prior_id in (test_id, test_id + 100):
                self.inv._record_unconfirmed(self.db.session, f, prior_id, now().date(), TRIVY,
                                             cve=f.cve, name='litellm', version='1.90.0')
        self.db.session.query(NativeScanComponent).delete()
        self.db.session.commit()
        result = self.inv.lifecycle_pass(self.db.session, settings={'INVENTORY_MATCH_AUTO_CLOSE_UNCONFIRMED': '1'})
        self.assertEqual((result['kept'], result['auto_closed'], result['review']), (3, 0, 0))
        self.assertTrue(all(f.active for f in findings))
