"""SBOM-01 phase 2 (Inventory Watch): opening findings and their lifecycle.

Plan: internal plan SBOM-01. Run with
`vm_pytest.sh --guard-lite <wt> <label> tests/test_inventory_match_lifecycle.py tests/test_inventory_match_service.py
tests/test_mal_01_malicious_packages.py -q -n 2`.

- opening only behind INVENTORY_MATCH_FINDINGS_ENABLED, in the derived stream, "Created by Inventory Watch", severity by
  K6, KEV urgent, the derived guards (No-Fix, AI triage), an audit row under the factory actor;
- K11: the scanner's report verifies it: one open finding, linked both ways;
- K12: unconfirmed runs counted in lifecycle events, review at two, closed with the second switch on;
- closing as mitigated when the package leaves or moves to a fixed version, and reopening only that;
- a withdrawn and a narrowed advisory; a person's decision kept;
- migration 245 is a no-op when run again, and `scanner_ran_after_advisory` reads `published_at`; so is 253;
- SBOM-01-F2: a row naming no versions neither closes nor reopens, an explicit list narrows, a `MAL-*` row is no
  evidence;
- the RETRO kind applies and undoes once the switch is on; the nightly step, its claim and the import check.
"""
import json
import os
import sys
import unittest
from datetime import date, timedelta
from unittest.mock import patch

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.inventory_match_support import DC, KEY, TRIVY, InventoryBase, now

AUTO_KEY = 'INVENTORY_MATCH_AUTO_CLOSE_UNCONFIRMED'
CVE = 'CVE-2024-7001'


class _Base(InventoryBase):

    def setUp(self):
        from models import db
        with self.app.app_context():
            with db.engine.begin() as conn:
                for table in ('n_review_case', 'n_cve_source_record', 'n_vuln_intel_ingest_log'):
                    conn.execute(text(f'DELETE FROM {table}'))
                conn.execute(text('DELETE FROM system_setting WHERE key = :k'), {'k': AUTO_KEY})
                conn.execute(text("DELETE FROM scheduled_job_claim WHERE job_name = 'inventory_match_sweep'"))
                conn.execute(text("DELETE FROM scheduled_job_run WHERE job_name = 'inventory_match_sweep'"))
            db.session.remove()
        super().setUp()
        self.settings = self.app.config['SETTINGS_SERVICE']
        self._fresh_ingest()

    # -- fixtures -----------------------------------------------------------------------------------------------------

    def _switch(self, on, key=KEY):
        self.settings.set(key, 'true' if on else 'false')

    def _fresh_ingest(self):
        from models.native import NativeVulnIntelIngestLog
        self.db.session.add(NativeVulnIntelIngestLog(source='advisory', mode='auto', record_count=1, created_at=now()))
        self.db.session.commit()

    def _findings(self, kind=None):
        from models.native import NativeFinding
        self.db.session.expire_all()
        query = self.db.session.query(NativeFinding).filter(NativeFinding.derived_kind.isnot(None))
        if kind:
            query = query.filter(NativeFinding.derived_kind == kind)
        return query.order_by(NativeFinding.id).all()

    def _open(self, finding):
        from models.native import NativeFinding
        from services.findings_service import FindingsService
        return self.db.session.query(NativeFinding.id).filter(
            NativeFinding.id == finding.id, FindingsService._robust_active_filter()).first() is not None

    def _opened(self, age_days=10, tool=DC, rng='== 1.0.0', **advisory):
        """One Inventory Watch finding on npm left-pad 1.0.0 in env1 (the advisory stored `age_days` ago)."""
        self.scan([('npm', '', 'left-pad', '1.0.0')], tool=tool)
        self.advisory('GHSA-7001', CVE, 'npm', 'left-pad', rng=rng, created_at=now() - timedelta(days=age_days),
                      **advisory)
        self._switch(True)
        result = self.inv.create_findings(self.db.session, settings=self.settings)
        self.assertEqual(result['created'], 1, result)
        return self._findings(self.inv.KIND)[0]

    def _events(self, finding_id, event_type):
        from models.native import NativeFindingLifecycleEvent
        return (self.db.session.query(NativeFindingLifecycleEvent)
                .filter_by(finding_id=finding_id, event_type=event_type).order_by(NativeFindingLifecycleEvent.id).all())

    def _audits(self, action):
        from models.dashboard import AuditLog
        return self.db.session.query(AuditLog).filter_by(action=action).all()

    def _pass(self):
        return self.inv.lifecycle_pass(self.db.session, settings=self.settings)


class OpeningTest(_Base):

    def test_nothing_opens_while_the_switch_is_off(self):
        self.scan([('npm', '', 'left-pad', '1.0.0')])
        self.advisory('GHSA-7001', CVE, 'npm', 'left-pad')
        result = self.inv.create_findings(self.db.session, settings=self.settings)
        self.assertEqual((result['enabled'], result['created']), (False, 0))
        self.assertEqual(self._findings(), [])
        self.assertFalse(self.inv.pass_needed(self.db.session, self.settings))

    def test_opening_in_the_derived_stream_created_by_inventory_watch(self):
        from services import derived_finding_service as derived
        finding = self._opened(age_days=0)
        self.assertEqual(finding.derived_kind, 'inventory_match')
        self.assertEqual(finding.unique_id_from_tool, derived.derived_uid(CVE, 'npm', 'left-pad', '1.0.0'))
        self.assertEqual(finding.test.title, derived.DERIVED_TEST_TITLE)
        self.assertEqual(finding.test.environment_id, self.env1)
        self.assertEqual(set(finding.tags), {'sca', 'derived', 'inventory-match', 'ecosystem:npm', 'severity:unrated'})
        self.assertEqual((finding.cve, finding.advisory_id), (CVE, 'GHSA-7001'))
        self.assertTrue(finding.description.startswith('Created by Inventory Watch.'))
        self.assertEqual(finding.severity, 'Medium', 'K6: no score anywhere')
        self.assertEqual(finding.sla_start_date, finding.date)
        created = self._events(finding.id, 'inventory_match_created')
        self.assertEqual(len(created), 1)
        self.assertEqual(created[0].actor_email, 'inventory-watch@secops.local')
        audits = self._audits('inventory_match_finding_created')
        self.assertEqual(len(audits), 1)
        self.assertIn(f'#{finding.id}', audits[0].detail)
        self.assertEqual(self.inv.create_findings(self.db.session, settings=self.settings)['created'], 0,
                         'the same uid is never a second row')

    def test_severity_from_the_cves_cvss_and_kev_is_urgent(self):
        from models.native import NativeCveSourceRecord, NativeVulnIntel
        self.db.session.add(NativeCveSourceRecord(cve=CVE, source='nvd', cvss=[
            {'version': '3.1', 'score': 9.8, 'severity': 'CRITICAL', 'vector': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
             'provider': 'nvd'}]))
        self.db.session.add(NativeVulnIntel(cve=CVE, kev_listed=True))
        self.db.session.commit()
        finding = self._opened(age_days=0)
        self.assertEqual(finding.severity, 'Critical')
        self.assertNotIn('severity:unrated', finding.tags)
        self.assertTrue(finding.kev_listed)
        self.assertEqual(finding.risk_level, 'urgent')

    def test_severity_falls_back_to_an_open_scanner_finding_elsewhere(self):
        self.scanner_finding(CVE, 'left-pad', '1.0.0', env=self.env2, severity='High')
        finding = self._opened(age_days=0)
        self.assertEqual(finding.severity, 'High')
        self.assertNotIn('severity:unrated', finding.tags)

    def test_the_derived_guards_hold(self):
        from services.ai_review_service import _derived_finding_ids
        from services.no_fix_auto_ra_service import is_no_fix_eligible
        finding = self._opened(age_days=0)
        eligible, reason, _detail = is_no_fix_eligible(finding, session=self.db.session)
        self.assertFalse(eligible)
        self.assertIn('Derived', reason)
        self.assertEqual(_derived_finding_ids([finding.id], session=self.db.session), {finding.id})


class VerificationTest(_Base):
    """K11: the scanner's finding is the record; one finding stays open, linked both ways."""

    def test_a_scanner_report_verifies_and_closes_it(self):
        from models.native import NativeFinding, NativeNote, NativeTest
        from services.findings_service import FindingsService
        finding = self._opened(age_days=0)
        scanner = self.scanner_finding(CVE, 'left-pad', '1.0.0')
        stats = self._pass()
        self.assertEqual(stats['verified'], 1)
        finding = self._findings(self.inv.KIND)[0]
        self.assertTrue(finding.duplicate)
        self.assertEqual(finding.duplicate_of_id, scanner.id)
        self.assertFalse(self._open(finding))
        notes = [n.entry for n in self.db.session.query(NativeNote).filter_by(finding_id=scanner.id)]
        self.assertEqual(len(notes), 1)
        self.assertTrue(notes[0].startswith(f'First found by Inventory Watch on {finding.date.isoformat()}; '
                                            f'verified by {DC}.'), notes[0])
        events = self._events(scanner.id, 'inventory_match_verified')
        self.assertEqual(json.loads(events[0].payload_json)['inventory_match_finding_id'], finding.id)
        self.assertEqual(len(self._audits('inventory_match_finding_verified')), 1)
        open_rows = (self.db.session.query(NativeFinding.id)
                     .join(NativeTest, NativeTest.id == NativeFinding.test_id)
                     .filter(NativeTest.environment_id == self.env1, NativeFinding.cve == CVE,
                             FindingsService._robust_active_filter()).all())
        self.assertEqual([fid for (fid,) in open_rows], [scanner.id], 'one finding in the list')
        self.assertEqual(self._pass()['reopened'], 0, 'a verified finding is never reopened')


class UnconfirmedRunsTest(_Base):
    """K12: counted in lifecycle events; review at two; closed with the second switch on."""

    def test_an_inventory_scanned_after_the_advisory_starts_at_one(self):
        finding = self._opened(age_days=10)
        self.assertEqual(self.inv.unconfirmed_count(self.db.session, finding.id), 1)
        events = self._events(finding.id, 'inventory_match_unconfirmed')
        self.assertEqual(events[0].reason, f'Not confirmed by {DC} (run {date.today().isoformat()})')
        self.assertIn('Not confirmed by', finding.description)

    def test_the_same_run_is_counted_once(self):
        finding = self._opened(age_days=10)
        self._pass()
        self._pass()
        self.assertEqual(self.inv.unconfirmed_count(self.db.session, finding.id), 1)

    def test_a_run_before_the_advisory_does_not_count(self):
        finding = self._opened(age_days=-3)
        self.assertEqual(self.inv.unconfirmed_count(self.db.session, finding.id), 0)
        self.scan([('npm', '', 'left-pad', '1.0.0')])
        self._pass()
        self.assertEqual(self.inv.unconfirmed_count(self.db.session, finding.id), 0)

    def test_two_unconfirmed_runs_send_it_to_review(self):
        from models.native import NativeReviewCase
        finding = self._opened(age_days=10)
        self.scan([('npm', '', 'left-pad', '1.0.0')])          # the stream's next run, still no report
        stats = self._pass()
        self.assertEqual((stats['unconfirmed'], stats['review'], stats['auto_closed']), (1, 1, 0))
        self.assertEqual(self.inv.unconfirmed_count(self.db.session, finding.id), 2)
        cases = self.db.session.query(NativeReviewCase).filter_by(finding_id=finding.id).all()
        self.assertEqual([(c.case_type, c.status) for c in cases], [('inventory_unconfirmed', 'open')])
        self.assertIn('2 runs', cases[0].reason)
        self.assertTrue(self._open(self._findings(self.inv.KIND)[0]), 'review keeps it open')
        self.assertEqual(self._pass()['review'], 0, 'one case per cycle')

    def test_with_the_second_switch_on_it_closes_instead(self):
        from models.native import NativeReviewCase
        finding = self._opened(age_days=10)
        self._switch(True, AUTO_KEY)
        self.scan([('npm', '', 'left-pad', '1.0.0')])
        stats = self._pass()
        self.assertEqual((stats['auto_closed'], stats['review']), (1, 0))
        finding = self._findings(self.inv.KIND)[0]
        self.assertTrue(finding.out_of_scope)
        self.assertFalse(self._open(finding))
        self.assertEqual(self.db.session.query(NativeReviewCase).filter_by(finding_id=finding.id).count(), 0)
        self.assertEqual(self._pass()['reopened'], 0, 'the unconfirmed close is not reopened by the lifecycle')

    def test_a_scanner_that_does_not_cover_the_ecosystem_is_no_run(self):
        self.scan([('crates.io', '', 'serde-x', '1.0.0')])
        self.advisory('GHSA-7002', 'CVE-2024-7002', 'crates.io', 'serde-x', created_at=now() - timedelta(days=10))
        self._switch(True)
        self.inv.create_findings(self.db.session, settings=self.settings)
        finding = self._findings(self.inv.KIND)[0]
        self.scan([('crates.io', '', 'serde-x', '1.0.0')])
        self._pass()
        self.assertEqual(self.inv.unconfirmed_count(self.db.session, finding.id), 0)


class ClosingTest(_Base):

    def test_package_gone_closes_as_mitigated_and_comes_back(self):
        finding = self._opened(age_days=0)
        self.scan([('npm', '', 'left-pad', '1.2.0')])            # upgraded to a version outside the range
        stats = self._pass()
        self.assertEqual(stats['mitigated'], 1)
        finding = self._findings(self.inv.KIND)[0]
        self.assertIsNotNone(finding.mitigated)
        self.assertFalse(self._open(finding))
        self.scan([('npm', '', 'left-pad', '1.0.0')])            # back
        self.assertEqual(self._pass()['reopened'], 1)
        self.assertTrue(self._open(self._findings(self.inv.KIND)[0]))

    def test_a_withdrawn_advisory_closes_it_out_of_scope(self):
        finding = self._opened(age_days=0)
        self.advisory('GHSA-other', 'CVE-2024-7999', 'npm', 'unrelated')   # the ecosystem still has rows
        self.db.session.execute(text("DELETE FROM n_advisory_intel WHERE advisory_id = 'GHSA-7001'"))
        self.db.session.commit()
        stats = self._pass()
        self.assertEqual(stats['withdrawn'], 1)
        finding = self._findings(self.inv.KIND)[0]
        self.assertTrue(finding.out_of_scope)
        self.assertFalse(self._open(finding))

    def test_a_narrowed_advisory_closes_it_and_a_widened_one_reopens_it(self):
        self._opened(age_days=0)
        self.db.session.execute(text("UPDATE n_advisory_intel SET vulnerable_version_range = '== 0.9.0' "
                                     "WHERE advisory_id = 'GHSA-7001'"))
        self.db.session.commit()
        self.assertEqual(self._pass()['narrowed'], 1)
        self.assertTrue(self._findings(self.inv.KIND)[0].out_of_scope)
        self.db.session.execute(text("UPDATE n_advisory_intel SET vulnerable_version_range = '== 1.0.0' "
                                     "WHERE advisory_id = 'GHSA-7001'"))
        self.db.session.commit()
        self.assertEqual(self._pass()['reopened'], 1)

    def test_a_row_naming_no_versions_neither_closes_nor_reopens(self):
        # SBOM-01-F2 (K4 revised): such a row opens nothing, and says nothing a closure could rest on either.
        self._opened(age_days=0)
        self.db.session.execute(text("UPDATE n_advisory_intel SET vulnerable_version_range = NULL "
                                     "WHERE advisory_id = 'GHSA-7001'"))
        self.db.session.commit()
        stats = self._pass()
        self.assertEqual((stats['narrowed'], stats['withdrawn']), (0, 0))
        self.assertTrue(self._open(self._findings(self.inv.KIND)[0]))

    def test_an_explicit_list_without_the_version_narrows_it(self):
        self._opened(age_days=0)
        self.db.session.execute(text("UPDATE n_advisory_intel SET vulnerable_version_range = NULL, "
                                     "affected_versions = CAST('[\"0.9.0\"]' AS JSON) WHERE advisory_id = 'GHSA-7001'"))
        self.db.session.commit()
        self.assertEqual(self._pass()['narrowed'], 1)
        self.assertTrue(self._findings(self.inv.KIND)[0].out_of_scope)

    def test_a_malicious_package_record_is_no_evidence(self):
        # SBOM-01-F2: the lifecycle reads the CVE's rows without `MAL-*` ones, as the matcher does.
        self._opened(age_days=0)
        self.advisory('MAL-2025-9', CVE, 'npm', 'left-pad', rng=None, fixed=None)
        self.advisory('GHSA-other', 'CVE-2024-7999', 'npm', 'unrelated')   # the ecosystem still has rows
        self.db.session.execute(text("DELETE FROM n_advisory_intel WHERE advisory_id = 'GHSA-7001'"))
        self.db.session.commit()
        self.assertEqual(self._pass()['withdrawn'], 1)

    def test_a_stale_advisory_sync_withdraws_nothing(self):
        self._opened(age_days=0)
        self.db.session.execute(text('DELETE FROM n_vuln_intel_ingest_log'))
        self.db.session.execute(text("DELETE FROM n_advisory_intel WHERE advisory_id = 'GHSA-7001'"))
        self.db.session.commit()
        self.assertEqual(self._pass()['withdrawn'], 0)
        self.assertTrue(self._open(self._findings(self.inv.KIND)[0]))


class PersonDecisionTest(_Base):

    def test_a_persons_false_positive_is_never_undone(self):
        from services.finding_state_service import transition_finding_status
        from utils.audit import human_actor
        finding = self._opened(age_days=0)
        ok, _error = transition_finding_status(self.db.session, finding.id, 'false_p', True,
                                               actor=human_actor(self.admin), actor_email=self.admin.email,
                                               reason='Not in the shipped build.')
        self.assertTrue(ok)
        stats = self._pass()
        self.assertEqual(stats['reopened'], 0)
        self.assertTrue(self._findings(self.inv.KIND)[0].false_p)

    def test_a_persons_reopening_is_never_closed_again(self):
        from services.finding_state_service import transition_finding_status
        from utils.audit import human_actor
        self._opened(age_days=0)
        self.scan([('npm', '', 'left-pad', '1.2.0')])
        self.assertEqual(self._pass()['mitigated'], 1)
        finding = self._findings(self.inv.KIND)[0]
        ok, _error = transition_finding_status(self.db.session, finding.id, 'active', True,
                                               actor=human_actor(self.admin), actor_email=self.admin.email,
                                               reason='Still shipped in the old image.')
        self.assertTrue(ok)
        stats = self._pass()
        self.assertEqual((stats['mitigated'], stats['held_by_person']), (0, 1))
        self.assertTrue(self._open(self._findings(self.inv.KIND)[0]))


class PublishedAtTest(_Base):

    def test_migration_245_is_a_no_op_when_run_again(self):
        from services.migration_service import _migrate_245_advisory_intel_published_at as m245
        self.assertFalse(m245(self.app), 'the model built the column already')
        self.db.session.remove()
        with self.db.engine.begin() as conn:
            conn.execute(text('ALTER TABLE n_advisory_intel DROP COLUMN published_at'))
        try:
            self.assertTrue(m245(self.app))
        finally:
            with self.db.engine.begin() as conn:
                conn.execute(text('ALTER TABLE n_advisory_intel ADD COLUMN IF NOT EXISTS published_at TIMESTAMP'))
        self.assertFalse(m245(self.app))

    def test_migration_253_is_a_no_op_when_run_again(self):
        from services.migration_service import _migrate_253_advisory_intel_affected_versions as m253
        self.assertFalse(m253(self.app), 'the model built the column already')
        self.db.session.remove()
        with self.db.engine.begin() as conn:
            conn.execute(text('ALTER TABLE n_advisory_intel DROP COLUMN affected_versions'))
        try:
            self.assertTrue(m253(self.app))
            self.assertFalse(m253(self.app), 'a second run changes nothing')
        finally:
            with self.db.engine.begin() as conn:
                conn.execute(text('ALTER TABLE n_advisory_intel ADD COLUMN IF NOT EXISTS affected_versions JSON'))

    def test_scanner_ran_after_advisory_reads_published_at(self):
        self.scan([('npm', '', 'left-pad', '1.0.0')])
        row = self.advisory('GHSA-7001', CVE, 'npm', 'left-pad', created_at=now())
        target = self.only()
        self.assertFalse(target['scanner_ran_after_advisory'], 'stored today, scanned today')
        row.published_at = now() - timedelta(days=30)
        self.db.session.commit()
        target = self.only()
        self.assertTrue(target['scanner_ran_after_advisory'], 'published a month ago')
        self.assertEqual(target['advisory_first_seen'], row.published_at)

    def test_the_sync_stores_published_and_never_clears_it(self):
        from models.native import NativeAdvisoryIntel
        from services.vuln_intel_service import _parse_osv_record, _upsert_advisory_batch
        record = {'id': 'GHSA-pub1-pub1-pub1', 'aliases': ['CVE-2024-7100'], 'published': '2024-03-01T10:00:00Z',
                  'affected': [{'package': {'ecosystem': 'npm', 'name': 'left-pad'},
                                'ranges': [{'type': 'SEMVER', 'events': [{'introduced': '0'}, {'fixed': '1.2.0'}]}]}]}
        _upsert_advisory_batch(self.db.session, _parse_osv_record(record))
        self.db.session.commit()
        row = self.db.session.query(NativeAdvisoryIntel).filter_by(advisory_id='GHSA-pub1-pub1-pub1').one()
        self.assertEqual(row.published_at.date(), date(2024, 3, 1))
        record.pop('published')
        _upsert_advisory_batch(self.db.session, _parse_osv_record(record))
        self.db.session.commit()
        self.db.session.expire_all()
        row = self.db.session.query(NativeAdvisoryIntel).filter_by(advisory_id='GHSA-pub1-pub1-pub1').one()
        self.assertEqual(row.published_at.date(), date(2024, 3, 1))


class RetroAndTriggersTest(_Base):

    def test_preview_apply_and_undo(self):
        from models.retro import RetroRun
        from services import retro_service
        self.scan([('npm', '', 'left-pad', '1.0.0')])
        self.advisory('GHSA-7001', CVE, 'npm', 'left-pad')
        with self.app.test_request_context('/'):
            run = retro_service.preview('inventory_matches', self.admin)
            self.assertEqual(run.eligible_count, 1)
            with self.assertRaises(retro_service.RetroRefused):
                retro_service.start_apply(run.id, self.admin, 1)      # the switch is off: preview only
        self._switch(True)
        with self.app.test_request_context('/'):
            run = retro_service.preview('inventory_matches', self.admin)
            retro_service.start_apply(run.id, self.admin, run.eligible_count)
        retro_service.execute_apply(self.app, run.id)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(RetroRun, run.id).applied_count, 1)
        self.assertEqual(len(self._findings(self.inv.KIND)), 1)
        with self.app.test_request_context('/'):
            retro_service.start_undo(run.id, self.admin)
        retro_service.execute_undo(self.app, run.id)
        findings = self._findings()
        self.assertEqual({f.derived_kind for f in findings}, {'inventory_match_withdrawn'})
        self.assertTrue(all(f.out_of_scope for f in findings))
        self.assertEqual(self.inv.create_findings(self.db.session, settings=self.settings)['created'], 0,
                         'a withdrawn uid is never opened again')

    def test_the_step_runs_in_the_chain_after_the_malicious_package_check(self):
        from services import intel_chain_service as chain
        from services import job_health_service as health
        from services import schedule
        steps = chain.INTEL_CHAIN_STEPS
        self.assertEqual(steps.index('inventory_match_sweep'), steps.index('malicious_package_sweep') + 1)
        runs = schedule.TIMETABLE['intel_chain_job'].runs
        self.assertEqual(runs.index('inventory_match_sweep'), runs.index('malicious_package_sweep') + 1)
        self.assertIn('inventory_match_sweep', health.KNOWN_DAILY_JOBS)
        self.assertIn('inventory_match_sweep', health.CONDITIONAL_JOBS)
        with patch('services.inventory_match_service.run_sweep') as sweep:
            chain.run_inventory_match_sweep(self.app)
        sweep.assert_called_once_with(self.app)

    def test_an_idle_night_takes_no_claim(self):
        from models.dashboard import ScheduledJobClaim
        self.assertIsNone(self.inv.run_sweep(self.app))
        self.assertIsNone(self.db.session.get(ScheduledJobClaim, 'inventory_match_sweep'))

    def test_the_sweep_claims_its_day_and_records_a_run(self):
        from models.dashboard import ScheduledJobClaim, ScheduledJobRun
        self.scan([('npm', '', 'left-pad', '1.0.0')])
        self.advisory('GHSA-7001', CVE, 'npm', 'left-pad')
        self._switch(True)
        first = self.inv.run_sweep(self.app)
        second = self.inv.run_sweep(self.app)
        self.assertEqual(first['created']['created'], 1)
        self.assertIsNone(second, 'the day is claimed')
        self.db.session.expire_all()
        self.assertIsNotNone(self.db.session.get(ScheduledJobClaim, 'inventory_match_sweep'))
        self.assertEqual(self.db.session.query(ScheduledJobRun).filter_by(job_name='inventory_match_sweep').count(), 1)

    def test_the_import_check_starts_no_thread_when_idle_and_one_when_on(self):
        with patch('threading.Thread') as thread:
            self.inv.trigger_import_check(self.app, self.env1)
        thread.assert_not_called()
        self._switch(True)
        with patch('threading.Thread') as thread:
            self.inv.trigger_import_check(self.app, self.env1)
        thread.assert_called_once()
        self.assertEqual(thread.call_args.kwargs['name'], 'inventory-watch-check')

    def test_the_import_pass_opens_for_that_environment_only(self):
        self.scan([('npm', '', 'left-pad', '1.0.0')], env=self.env1)
        self.scan([('npm', '', 'left-pad', '1.0.0')], env=self.env2, tool=TRIVY)
        self.advisory('GHSA-7001', CVE, 'npm', 'left-pad')
        self._switch(True)
        result = self.inv.run_pass(self.db.session, settings=self.settings, environment_ids=[self.env2],
                                   trigger='import')
        self.assertEqual(result['created']['created'], 1)
        self.assertEqual([f.test.environment_id for f in self._findings(self.inv.KIND)], [self.env2])


if __name__ == '__main__':
    unittest.main()
