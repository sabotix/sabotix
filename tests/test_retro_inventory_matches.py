"""SBOM-01 (Inventory Watch): the RETRO kind `inventory_matches`, its preview (phase 1) and its switch gate (phase 2;
apply and undo themselves: tests/test_inventory_match_lifecycle.py).

Plan: internal plan SBOM-01. Run with
`vm_pytest.sh --guard-lite <wt> <label> tests/test_inventory_match_service.py tests/test_retro_inventory_matches.py
tests/test_mal_01_malicious_packages.py -q -n 2`.

- the kind is registered, its items are component rows, a preview writes no finding;
- the preview metrics: per scanner and ecosystem, stale, range-less, no CVE, already reported, decided by a person,
  dropped, scanned after the advisory, KEV, projects and environments, a sample with the inventory date;
- apply refuses cleanly while INVENTORY_MATCH_FINDINGS_ENABLED is off (`start_apply` refuses, the kind's own `apply`
  raises);
- MAL-01's kind is unaffected by the new one;
- INV-03 part 3: the kind reads internal advisory rows exactly as the matcher does, and a scoped pilot (K13) with the
  switch off opens them.
"""
import json
import os
import sys
import unittest
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.inventory_match_support import DC, TRIVY, InventoryBase, now

KIND = 'inventory_matches'


class RetroInventoryMatchesTest(InventoryBase):

    def test_samples_show_the_opening_severity_unrated_and_legacy_missing_value(self):
        from flask import url_for
        from lxml.html import fromstring
        from models.native import NativeCveSourceRecord, NativeFinding
        from tests import sql_counter
        self.scan([('npm', '', 'rated-package', '1.0.0'), ('npm', '', 'unrated-package', '1.0.0')])
        self.advisory('GHSA-sample-rated', 'CVE-2026-8301', 'npm', 'rated-package')
        self.advisory('GHSA-sample-unrated', 'CVE-2026-8302', 'npm', 'unrated-package')
        source = NativeCveSourceRecord(cve='CVE-2026-8301', source='nvd', cvss=[
            {'version': '3.1', 'score': 9.8, 'provider': 'nvd', 'severity': 'Critical'}])
        self.db.session.add(source)
        self.db.session.commit()
        try:
            before = self.db.session.query(NativeFinding).count()
            run, _metrics = self._preview()
            samples = json.loads(run.sample_json)
            by_cve = {row['cves'][0]: row for row in samples}
            self.assertEqual((by_cve['CVE-2026-8301']['severity'], by_cve['CVE-2026-8301']['severity_unrated']),
                             ('Critical', False))
            self.assertEqual((by_cve['CVE-2026-8302']['severity'], by_cve['CVE-2026-8302']['severity_unrated']),
                             ('Medium', True))
            self.assertEqual(self.db.session.query(NativeFinding).count(), before)
            kind = self._kind()
            memo = kind._evaluation(self.db.session, {})
            item = kind.load_items(self.db.session, [samples[0]['id']])[samples[0]['id']]
            first = kind.sample_row(item, memo)
            with sql_counter.statements(self.db.engine, kinds=('select',)) as seen:
                self.assertEqual(kind.sample_row(item, memo), first)
            self.assertEqual(seen, [], 'the preview memo reuses severity reads')

            # Already saved previews carry None. The calling table, not the shared severity macro, handles it.
            samples.append({'id': 0, 'no_finding': True, 'title': 'Legacy missing severity', 'severity': None})
            run.sample_json = json.dumps(samples)
            self.db.session.commit()
            client = self.app.test_client()
            with client.session_transaction() as sess:
                sess['_user_id'], sess['_fresh'] = self.admin.id, True
            with self.app.test_request_context('/'):
                address = url_for('config_retro.index')
            response = client.get(address)
            self.assertEqual(response.status_code, 200)
            card = fromstring(response.data).xpath('//*[@data-retro-kind="inventory_matches"]')[0]
            rows = card.xpath('.//tr[.//*[@data-retro-no-finding]]')
            displayed = {row.xpath('.//*[@data-retro-no-finding]')[0].text_content().strip():
                         ' '.join(row.xpath('./td')[1].text_content().split())
                         for row in rows}
            self.assertEqual(displayed[by_cve['CVE-2026-8301']['title']], 'Critical')
            self.assertEqual(displayed[by_cve['CVE-2026-8302']['title']], 'Medium (unrated)')
            self.assertEqual(displayed['Legacy missing severity'], '—')
            self.admin.locale = 'tr'
            self.db.session.commit()
            from flask_babel import refresh
            refresh()
            self.assertIn('puanlanmamış', fromstring(client.get(address).data).text_content())
        finally:
            self.admin.locale = 'en'
            self.db.session.delete(source)
            self.db.session.commit()

    def _kind(self):
        from services.retro_inventory_matches import InventoryMatchKind
        return InventoryMatchKind()

    def test_sample_uses_the_first_eligible_target_and_has_no_severity_without_one(self):
        from unittest.mock import patch
        from models.native import NativeScanComponent
        self.scan([('npm', '', 'one-package', '1.0.0')])
        item = self.db.session.query(NativeScanComponent).first()
        held = dict(reason='scanner_reports', cve='CVE-2026-8401')
        eligible = dict(reason=None, cve='CVE-2026-8402', name=item.name, version=item.version,
                        scan_date=date.today(), advisory_ids=['INT-12'])
        memo = {'by_component': {item.id: [held, eligible]}}
        with patch('services.inventory_match_service.severity_for', return_value=('High', None, False)) as severity:
            row = self._kind().sample_row(item, memo)
        self.assertEqual((row['severity'], row['severity_unrated'], row['cves']), ('High', False, [eligible['cve']]))
        self.assertEqual(severity.call_args.args[1:], (eligible['cve'], memo['severity_cache'], ['INT-12']))
        memo['by_component'][item.id] = [held]
        with patch('services.inventory_match_service.severity_for') as severity:
            row = self._kind().sample_row(item, memo)
        severity.assert_not_called()
        self.assertIsNone(row['severity'])
        self.assertFalse(row['severity_unrated'])

    def test_sample_uses_the_open_scanner_fallback(self):
        self.scan([('npm', '', 'scanner-rated', '1.0.0')])
        self.advisory('GHSA-scanner-rated', 'CVE-2026-8501', 'npm', 'scanner-rated')
        self.scanner_finding('CVE-2026-8501', 'scanner-rated', '1.0.0', env=self.env2, severity='Low')
        run, _metrics = self._preview()
        sample, = json.loads(run.sample_json)
        self.assertEqual((sample['severity'], sample['severity_unrated']), ('Low', False))

    def _preview(self):
        from services import retro_service
        with self.app.test_request_context('/'):
            run = retro_service.preview(KIND, self.admin)
        return run, json.loads(run.metrics_json)

    def _fill(self):
        """Two projects. env1 (Dependency-Check, fresh): npm left-pad 1.0.0 (CVE-A, KEV), pypi django 3.0 (CVE-B, an
        explicit OSV version list), npm nolist 1.0.0 (CVE-G, a row naming no versions: counted, never a target), npm
        left-pad also in malicious-package record MAL-H (MAL-01's: counted, never a target), npm reported 1.0.0 (CVE-C,
        the scanner already reports it), npm decided 1.0.0 (CVE-D, a person closed it), npm dropped 1.0.0 (CVE-E, the
        import closed it). env2 (Trivy, 45 days old): npm old-pad 1.0.0 (CVE-F)."""
        from models.native import NativeVulnIntel
        self.scan([('npm', '', 'left-pad', '1.0.0'), ('pypi', '', 'django', '3.0'), ('npm', '', 'reported', '1.0.0'),
                   ('npm', '', 'decided', '1.0.0'), ('npm', '', 'dropped', '1.0.0'), ('npm', '', 'badver', 'zz!'),
                   ('npm', '', 'nolist', '1.0.0')],
                  env=self.env1, tool=DC)
        self.scan([('npm', '', 'old-pad', '1.0.0')], env=self.env2, tool=TRIVY,
                  scan_date=date.today() - timedelta(days=45))
        self.advisory('GHSA-a', 'CVE-2024-0101', 'npm', 'left-pad', created_at=now() - timedelta(days=5))
        self.advisory('PYSEC-b', 'CVE-2024-0102', 'pypi', 'django', rng=None, fixed=None, affected_versions=['3.0'])
        self.advisory('OSV-g', 'CVE-2024-0108', 'npm', 'nolist', rng=None, fixed=None)
        self.advisory('MAL-2025-1', 'CVE-2024-0109', 'npm', 'left-pad', rng=None, fixed=None,
                      affected_versions=['1.0.0'])
        self.advisory('GHSA-c', 'CVE-2024-0103', 'npm', 'reported')
        self.advisory('GHSA-d', 'CVE-2024-0104', 'npm', 'decided')
        self.advisory('GHSA-e', 'CVE-2024-0105', 'npm', 'dropped')
        self.advisory('GHSA-f', 'CVE-2024-0106', 'npm', 'old-pad')
        self.advisory('GHSA-g', 'CVE-2024-0107', 'npm', 'badver', rng='>= 1.0.0, < 2.0.0')
        self.advisory('GHSA-h', '', 'npm', 'left-pad')
        self.scanner_finding('CVE-2024-0103', 'reported', '1.0.0')
        self.scanner_finding('CVE-2024-0104', 'decided', '1.0.0', false_p=True)
        self.scanner_finding('CVE-2024-0105', 'dropped', '1.0.0', active=False, mitigated=now())
        self.db.session.add(NativeVulnIntel(cve='CVE-2024-0101', kev_listed=True))
        self.db.session.commit()

    def test_the_kind_is_registered_and_previews_only_while_off(self):
        from services import retro_service
        kind = retro_service.get_kind(KIND)
        self.assertTrue(kind.preview_only, 'the switch is off by default')
        self.assertEqual(kind.settings_keys, ('INVENTORY_MATCH_FINDINGS_ENABLED',))
        self.assertIn(KIND, {k.key for k in retro_service.kinds()})
        self.assertIn('malicious_packages', {k.key for k in retro_service.kinds()})

    def test_the_preview_metrics(self):
        self._fill()
        run, metrics = self._preview()
        # would open: left-pad (CVE-A), django (CVE-B), dropped (CVE-E)
        self.assertEqual(metrics['eligible'], 3)
        self.assertEqual(metrics['matched'], 6)
        self.assertEqual(metrics['by_ecosystem'], {'npm': 2, 'pypi': 1})
        self.assertEqual(metrics['by_scanner'], {'Dependency Check Scan': 3})
        self.assertEqual(metrics['by_scanner_ecosystem'],
                         {'Dependency Check Scan | npm': 2, 'Dependency Check Scan | pypi': 1})
        self.assertEqual((metrics['stale'], metrics['already_reported'], metrics['person_decided'],
                          metrics['already_derived']), (1, 1, 1, 0))
        self.assertEqual(metrics['all_versions_row'], 1, 'nolist: counted, not among the six')
        self.assertEqual(metrics['malicious_package'], 1, 'MAL-2025-1 on left-pad: MAL-01 opens it')
        self.assertEqual(metrics['scanner_dropped'], 1)
        self.assertEqual(metrics['scanner_ran_after_advisory'], 1, 'left-pad: a covering scanner, after the advisory')
        self.assertEqual(metrics['no_cve'], 1)
        self.assertEqual(metrics['version_unreadable'], 1)
        self.assertEqual(metrics['kev'], 1)
        self.assertEqual((metrics['projects'], metrics['environments']), (1, 1))
        self.assertEqual(metrics['lists'], 2)
        self.assertEqual(len(metrics['sample']), 3)
        self.assertEqual(metrics['sample'][0]['inventory_date'], date.today().isoformat())

    def test_the_run_counts_component_rows_and_their_reasons(self):
        self._fill()
        run, _metrics = self._preview()
        # candidates: one row per target (6), eligible rows 3
        self.assertEqual((run.candidate_count, run.eligible_count), (6, 3))
        reasons = json.loads(run.reasons_json)
        self.assertEqual(reasons, {'scanner_reports': 1, 'person_decided': 1, 'inventory_stale': 1})

    def test_the_items_are_component_rows(self):
        from models.native import NativeScanComponent
        from models.retro import RetroRunItem
        self._fill()
        run, _metrics = self._preview()
        item_ids = {i.finding_id for i in self.db.session.query(RetroRunItem).filter_by(run_id=run.id)}
        rows = self.db.session.query(NativeScanComponent).filter(NativeScanComponent.id.in_(item_ids)).all()
        self.assertEqual(sorted(r.name for r in rows), ['django', 'dropped', 'left-pad'])

    def test_a_preview_writes_no_finding(self):
        from models.native import NativeFinding
        self._fill()
        before = self.db.session.query(NativeFinding).count()
        self._preview()
        self.assertEqual(self.db.session.query(NativeFinding).count(), before)

    def test_the_metric_lines_say_the_numbers(self):
        from services import retro_service
        self._fill()
        _run, metrics = self._preview()
        with self.app.test_request_context('/'):
            lines = retro_service.get_kind(KIND).metric_lines(metrics)
        text = '\n'.join(str(line) for line in lines)
        self.assertIn('3 findings would be opened', text)
        self.assertIn('1 from a list older than 30 days', text)
        self.assertIn('1 advisory matches without a CVE', text)
        self.assertIn('Never opened: 1 matches only by an advisory row that names no versions, 1 malicious-package '
                      'matches', text)
        self.assertIn('Dependency Check Scan | npm: 2', text)

    def test_apply_refuses_cleanly_while_the_switch_is_off(self):
        from services import retro_service
        self._fill()
        run, _metrics = self._preview()
        with self.app.test_request_context('/'):
            with self.assertRaises(retro_service.RetroRefused) as caught:
                retro_service.start_apply(run.id, self.admin, run.eligible_count)
        self.assertEqual(caught.exception.code, 'preview_only')
        kind = retro_service.get_kind(KIND)
        with self.assertRaises(RuntimeError):
            kind.apply(self.db.session, None, {}, None)

    def test_the_page_card_shows_the_preview_with_no_apply(self):
        from services import retro_service
        self._fill()
        self._preview()
        with self.app.test_request_context('/'):
            card = next(c for c in retro_service.page_context() if c['kind'].key == KIND)
        self.assertTrue(card['kind'].preview_only)
        self.assertTrue(card['latest'])
        self.assertTrue(card['latest_metric_lines'])

    def test_an_empty_installation_previews_zero(self):
        run, metrics = self._preview()
        self.assertEqual((run.candidate_count, run.eligible_count, metrics['eligible'], metrics['matched']),
                         (0, 0, 0, 0))

    def test_internal_advisory_rows_are_matched_and_a_scoped_pilot_opens_them(self):
        """INV-03 part 3: a CVE-less internal advisory is matched by its INT- key, the same targets `evaluate` gives;
        a scoped pilot with the switch off opens its finding in the scope only."""
        from models.native import NativeFinding
        from services import internal_advisory_service as ias
        from services import retro_service
        from sqlalchemy import text
        with self.db.engine.begin() as conn:
            conn.execute(text('DELETE FROM n_internal_advisory'))
        self.scan([('npm', '', 'left-pad', '1.0.0')], env=self.env1)
        self.scan([('npm', '', 'left-pad', '1.0.0')], env=self.env2)
        advisory = ias.create_draft(
            self.db.session, self.admin, title='Zero day', severity='High',
            affected=[{'ecosystem': 'npm', 'package': 'left-pad', 'vulnerable_version_range': '>=1.0.0, <1.4.2',
                       'first_patched_version': '1.4.2'}])
        ias.publish(self.db.session, advisory.id, self.admin)
        key = advisory.advisory_id.upper()
        run, metrics = self._preview()
        self.assertEqual((run.eligible_count, metrics['eligible'], metrics['no_cve']), (2, 2, 0))
        self.assertEqual({(s['severity'], s['severity_unrated']) for s in json.loads(run.sample_json)}, {('High', False)})
        self.assertEqual({s['cve'] for s in metrics['sample']}, {key})
        open_targets = [t for t in self.inv.evaluate(self.db.session)['targets'].values() if t['reason'] is None]
        self.assertEqual(sorted((t['environment_id'], t['cve']) for t in open_targets),
                         [(self.env1, key), (self.env2, key)])
        with self.app.test_request_context('/'):
            pilot = retro_service.preview(KIND, self.admin, scope={'project_ids': [self.project1]})
            retro_service.start_apply(pilot.id, self.admin, pilot.eligible_count)
        retro_service.execute_apply(self.app, pilot.id)
        self.db.session.expire_all()
        findings = self.db.session.query(NativeFinding).filter(NativeFinding.derived_kind == self.inv.KIND).all()
        self.assertEqual([(f.test.environment_id, f.advisory_id, f.cve) for f in findings], [(self.env1, key, None)])
        self.assertIn('internal-advisory', findings[0].tags)
        self.assertFalse(self.inv.enabled(self.app.config['SETTINGS_SERVICE']), 'the pilot leaves the switch off')

    def test_mal_01s_kind_is_unaffected(self):
        from services import retro_service
        self.scan([('npm', '', 'evil', '1.0.0')])
        self.advisory('MAL-2024-0001', '', 'npm', 'evil', rng=None)
        with self.app.test_request_context('/'):
            run = retro_service.preview('malicious_packages', self.admin)
        self.assertEqual(run.eligible_count, 1)
        _run, metrics = self._preview()
        self.assertEqual((metrics['eligible'], metrics['no_cve']), (0, 0))


if __name__ == '__main__':
    unittest.main()
