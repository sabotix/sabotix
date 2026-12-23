"""RPT-02 part 3: scan report file retention (K6-K8 all (a), user 2026-10-09).

PostgreSQL (`pg_support`), the real app and real grants, on the world of `tests/test_rpt_01_scan_report_routes.py`.
What is checked:
  * the setting: 0 (the default) removes nothing, takes no claim and records no Job Health run; a value the setting
    refuses reads as off; the registry accepts 0 and 30-3650 and refuses 1-29; the settings page's confirmation says
    how many files the next run removes, and only a confirmed change is saved;
  * the run: only the bytes of `ready` reports older than the cut-off go (`pdf_data`, `snapshot_data`,
    `snapshot_schema`), `pruned_at` is set, the row, number and both hashes stay, other statuses and younger reports are
    untouched, each batch commits with its audit row (`system_actor('scan_report_retention')`), the time budget stops a
    run, a second run the same day does nothing (`claim_date`), and two concurrent prunes remove each file once;
  * the pages: download and preview answer 410 with the sentence, the report page and the list say the file was
    removed, the verification page still answers match or mismatch by hash, and the page of an `unchanged` report whose
    current report lost its file says so;
  * `previous_ready` skips a removed report (`with_file=False` does not);
  * the job: in the timetable at 04:20, registered, conditional on Job Health, and the registered function prunes.

Plan: internal plan RPT-02, section 3.3 and Part 3.
"""
import datetime as dt
import hashlib
import os
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support  # noqa: E402
from tests.test_rpt_01_scan_report_routes import PDF, _Base  # noqa: E402

UTC = dt.timezone.utc
#: 04:20 Turkey time on 2026-11-01. The world's ready report (generated 2026-10-07 12:00) is 25 days old then.
NOW = dt.datetime(2026, 11, 1, 1, 20, tzinfo=UTC)
NOW_NAIVE = NOW.replace(tzinfo=None)
OLD = dt.datetime(2026, 10, 1, 9, 0)        # 31 days before NOW
YOUNG = dt.datetime(2026, 10, 3, 9, 0)      # 29 days before NOW
KEY = 'SCAN_REPORT_FILE_RETENTION_DAYS'
KEEP_KEY = 'SCAN_REPORT_KEEP_LATEST'
SNAPSHOT = b'\x1f\x8b gzip snapshot'


class _RetentionBase(_Base):
    """These tests are about the age rule: the floor of the latest files (default 3, `test_rpt_retention_keep_latest.py`)
    is switched off for them, through the environment, which the registry reads when no row is stored."""

    def setUp(self):
        super().setUp()
        patcher = patch.dict(os.environ, {KEEP_KEY: '0'})
        patcher.start()
        self.addCleanup(patcher.stop)

    def set_days(self, value):
        with self.app.app_context():
            self.app.config['SETTINGS_SERVICE'].set(KEY, str(value))

    def make(self, generated_at, status='ready', fmt='pdf', requester='rpt-admin', schedule_id=None, body=PDF):
        """A report row of E1 with a file and a stored snapshot (for `ready`), generated at `generated_at`."""
        from models import db
        with self.app.app_context():
            from models.native import NativeScanReport
            report_id = self.report(db, self.p1, self.e1, requester, status=status,
                                    pdf=body if status == 'ready' else None)
            row = db.session.get(NativeScanReport, report_id)
            row.generated_at = generated_at
            row.finished_at = generated_at
            row.format = fmt
            row.counts = {'High': {'open': 1}}
            row.snapshot_sha256 = 'b' * 64
            if status == 'ready':
                row.snapshot_data, row.snapshot_schema = SNAPSHOT, 3
            if schedule_id is not None:
                row.schedule_id, row.origin, row.requested_by_id = schedule_id, 'scheduled', None
            db.session.commit()
            return report_id

    def row(self, report_id):
        """(status, has file, has snapshot, snapshot_schema, pruned_at, pdf_sha256, snapshot_sha256, size, counts,
        report_no) as the database has it now."""
        from sqlalchemy.orm import undefer
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            r = (db.session.query(NativeScanReport)
                 .options(undefer(NativeScanReport.pdf_data), undefer(NativeScanReport.snapshot_data))
                 .filter(NativeScanReport.id == report_id).one())
            return {'status': r.status, 'file': r.pdf_data is not None, 'snapshot': r.snapshot_data is not None,
                    'schema': r.snapshot_schema, 'pruned_at': r.pruned_at, 'pdf_sha256': r.pdf_sha256,
                    'snapshot_sha256': r.snapshot_sha256, 'size': r.size_bytes, 'counts': r.counts,
                    'report_no': r.report_no}

    def run_daily(self, now=NOW):
        with self.app.app_context():
            from models import db
            from services import scan_report_retention
            return scan_report_retention.run_daily(db.session, now=now)

    def prune(self, **kwargs):
        with self.app.app_context():
            from models import db
            from services import scan_report_retention
            kwargs.setdefault('days', 30)
            kwargs.setdefault('now', NOW)
            return scan_report_retention.prune(db.session, **kwargs)

    def job_runs(self):
        with self.app.app_context():
            from models import db
            from models.dashboard import ScheduledJobRun
            return [(r.status, r.items_processed) for r in
                    db.session.query(ScheduledJobRun).filter_by(job_name='scan_report_retention')]

    def claims(self):
        with self.app.app_context():
            from models import db
            from models.dashboard import ScheduledJobClaim
            return [c.last_run_date for c in
                    db.session.query(ScheduledJobClaim).filter_by(job_name='scan_report_retention')]

    def pruned_audits(self):
        with self.app.app_context():
            from models import db
            from models.dashboard import AuditLog
            return [(a.actor_type, a.user_name, a.target_type, a.target_id, a.detail) for a in
                    db.session.query(AuditLog).filter(AuditLog.action == 'scan_report_files_pruned')
                    .order_by(AuditLog.id)]


class RetentionSettingTestCase(_RetentionBase):

    def test_the_default_is_90_days_and_0_removes_nothing_takes_no_claim_and_records_no_run(self):
        old = self.make(OLD)
        with self.app.app_context():
            from services import scan_report_retention, setting_registry
            self.assertEqual(setting_registry.default_of(KEY), 90)
            self.assertEqual(scan_report_retention.retention_days(), 90)
        self.set_days(0)
        with self.app.app_context():
            from services import scan_report_retention
            self.assertEqual(scan_report_retention.retention_days(), 0)
        self.assertIsNone(self.run_daily())
        self.assertTrue(self.row(old)['file'])
        self.assertIsNone(self.row(old)['pruned_at'])
        self.assertEqual((self.claims(), self.job_runs(), self.pruned_audits()), ([], [], []))

    def test_a_value_the_setting_refuses_reads_as_off(self):
        old = self.make(OLD)
        with self.app.app_context():
            from services import scan_report_retention
            for value in ('10', '29', '3651', '-30', 'thirty', ''):
                with self.subTest(value=value), patch.dict(os.environ, {KEY: value}):
                    self.assertEqual(scan_report_retention.retention_days(), 0)
            with patch.dict(os.environ, {KEY: '45'}):
                self.assertEqual(scan_report_retention.retention_days(), 45)
        with patch.dict(os.environ, {KEY: '10'}):
            self.assertIsNone(self.run_daily())
        self.assertTrue(self.row(old)['file'])
        self.set_days(30)
        with self.app.app_context():
            from services import scan_report_retention
            self.assertEqual(scan_report_retention.retention_days(), 30)

    def test_the_registry_takes_0_or_30_to_3650_admin_only_and_confirmed(self):
        from services import setting_registry as registry
        spec = registry.spec_for(KEY)
        self.assertEqual((spec.type, spec.default, spec.group, spec.edit_role, spec.effect, spec.confirm),
                         ('int', 90, ('mail', 'Scan reports'), 'admin', 'next_job', True))
        self.assertTrue(spec.warning)
        self.assertEqual(spec.confirm_text, 'services.scan_report_retention:confirm_text')
        (rule,) = [r for r in registry._RULES if r.error_key == KEY]
        for value in (0, 30, 365, 3650):
            with self.subTest(value=value):
                self.assertIsNone(rule.check(lambda key, v=value: v))
        with self.app.test_request_context():
            for value in (1, 29):
                with self.subTest(value=value):
                    self.assertIn('30', rule.check(lambda key, v=value: v))
            with self.assertRaises(registry.SettingValueError):
                registry.parse(spec, '3651')

    def test_prune_refuses_a_retention_that_is_off_or_out_of_range(self):
        for days in (0, None, 10, 4000):
            with self.subTest(days=days), self.assertRaises(ValueError):
                self.prune(days=days)

    def test_the_settings_page_confirms_with_the_count_and_saves_only_when_confirmed(self):
        old = self.make(dt.datetime.now(UTC).replace(tzinfo=None) - dt.timedelta(days=40))
        self.make(dt.datetime.now(UTC).replace(tzinfo=None) - dt.timedelta(days=20))
        admin = self.client_as('rpt-admin')
        page = admin.get('/config/settings/mail').get_data(as_text=True)
        self.assertIn('Scan reports', page)
        self.assertIn(f'name="{KEY}"', page)
        saved = admin.post('/config/settings/registry/save',
                           data={'group': 'mail|Scan reports', KEY: '30', f'original__{KEY}': '90'})
        self.assertEqual(saved.status_code, 302)
        with self.app.app_context():
            from models import SystemSetting, db
            self.assertIsNone(db.session.get(SystemSetting, KEY), 'not saved without its confirmation')
        page = admin.get('/config/settings/mail').get_data(as_text=True)
        self.assertIn(f'data-confirmation="{KEY}"', page)
        # One report is older than 30 days (the world's own ready report is from 2026-10-07 and the test runs later
        # than that only by days, so it is counted only when the clock is far past it: count what the service counts).
        with self.app.app_context():
            from models import db
            from services import scan_report_retention
            expected = scan_report_retention.count_candidates(db.session, scan_report_retention.cutoff_for(30))
        self.assertGreaterEqual(expected, 1)
        self.assertIn('removes the file' + ('' if expected == 1 else 's') + f' of {expected} report', page)
        self.assertIn('04:20', page)
        refused = admin.post('/config/settings/registry/save', data={
            'group': 'mail|Scan reports', KEY: '10', f'original__{KEY}': '90', f'confirm__{KEY}': 'yes'})
        self.assertEqual(refused.status_code, 302)
        with self.app.app_context():
            from models import SystemSetting, db
            self.assertIsNone(db.session.get(SystemSetting, KEY))
        confirmed = admin.post('/config/settings/registry/save', data={
            'group': 'mail|Scan reports', KEY: '30', f'original__{KEY}': '90', f'confirm__{KEY}': 'yes'})
        self.assertEqual(confirmed.status_code, 302)
        with self.app.app_context():
            from models import SystemSetting, db
            self.assertEqual(db.session.get(SystemSetting, KEY).value, '30')
        self.assertEqual([d for *_, d in self.audits('settings_update') if KEY in d],
                         [f'{KEY}: 90 (default) → 30 (database)'])
        self.assertTrue(self.row(old)['file'], 'saving the setting removes nothing; the nightly run does')

    def test_a_sec_admin_cannot_change_it(self):
        response = self.client_as('rpt-secadmin').post('/config/settings/registry/save', data={
            'group': 'mail|Scan reports', KEY: '30', f'original__{KEY}': '90', f'confirm__{KEY}': 'yes'})
        self.assertIn(response.status_code, (302, 403))
        with self.app.app_context():
            from models import SystemSetting, db
            self.assertIsNone(db.session.get(SystemSetting, KEY))

    def test_the_confirmation_text_for_off_and_for_a_refused_value(self):
        with self.app.test_request_context():
            from services import scan_report_retention
            self.assertIn('kept again', scan_report_retention.confirm_text('0'))
            self.assertIsNone(scan_report_retention.confirm_text('10'))
            self.assertIsNone(scan_report_retention.confirm_text('x'))


class RetentionRunTestCase(_RetentionBase):

    def test_only_old_ready_files_go_and_the_row_stays(self):
        self.set_days(30)
        old_pdf = self.make(OLD)
        old_csv = self.make(OLD - dt.timedelta(hours=1), fmt='csv', body=b'\xef\xbb\xbfReport no\r\n')
        young = self.make(YOUNG)
        others = {status: self.make(OLD, status=status) for status in ('queued', 'running', 'failed', 'unchanged')}
        before = {rid: self.row(rid) for rid in (old_pdf, old_csv, young, self.r3, *others.values())}

        stats = self.run_daily()
        self.assertEqual((stats['pruned'], stats['batches'], stats['remaining']), (2, 1, 0))
        self.assertEqual(stats['cutoff'], NOW_NAIVE - dt.timedelta(days=30))
        for rid in (old_pdf, old_csv):
            with self.subTest(report=rid):
                after = self.row(rid)
                self.assertEqual((after['file'], after['snapshot'], after['schema'], after['pruned_at']),
                                 (False, False, None, NOW_NAIVE))
                for kept in ('status', 'pdf_sha256', 'snapshot_sha256', 'size', 'counts', 'report_no'):
                    self.assertEqual(after[kept], before[rid][kept], kept)
        for rid in (young, self.r3, *others.values()):
            with self.subTest(untouched=rid):
                self.assertEqual(self.row(rid), before[rid])

        (audit,) = self.pruned_audits()
        actor_type, user_name, target_type, target_id, detail = audit
        self.assertEqual((actor_type, user_name, target_type), ('system', 'scan_report_retention', 'scan_report'))
        self.assertEqual(target_id, f"{before[old_csv]['report_no']}..{before[old_pdf]['report_no']}")
        self.assertIn('2 report files removed', detail)
        self.assertIn('30 days', detail)
        self.assertIn(before[old_pdf]['report_no'], detail)
        self.assertNotIn('%PDF', detail)
        self.assertEqual(self.job_runs(), [('success', 2)])
        self.assertEqual(self.claims(), [dt.date(2026, 11, 1)])

    def test_an_audit_evidence_pack_zip_is_removed_like_any_file_and_answers_410(self):
        """AUD-01 part 5, K5 (a): the pack is a `ready` row like the others, so the same setting and the same rows apply:
        bytes and snapshot go, the row, number and both hashes stay, and the download says 410 to who may open it."""
        self.set_days(30)
        pack = self.make(OLD, fmt='zip', body=b'PK\x03\x04 an evidence pack')
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            row = db.session.get(NativeScanReport, pack)
            row.kind, row.environment_id, row.project_id = 'evidence_pack', None, None
            row.scope_json = {'project_ids': [self.p1]}
            db.session.commit()
        before = self.row(pack)
        stats = self.run_daily()
        self.assertEqual((stats['pruned'], stats['batches']), (1, 1))
        after = self.row(pack)
        self.assertEqual((after['file'], after['snapshot'], after['schema'], after['pruned_at']),
                         (False, False, None, NOW_NAIVE))
        for kept in ('status', 'pdf_sha256', 'snapshot_sha256', 'size', 'report_no'):
            self.assertEqual(after[kept], before[kept], kept)
        response = self.client_as('rpt-owner').get(f'/reports/scan/{pack}/download')
        self.assertEqual((response.status_code, response.get_json()['error']), (410, 'file_removed'))
        self.assertHidden(self.client_as('rpt-owner2').get(f'/reports/scan/{pack}/download'))
        self.assertEqual(self.audits('audit_evidence_pack_downloaded'), [])

    def test_a_second_run_the_same_day_does_nothing_and_the_next_day_runs_again(self):
        self.set_days(30)
        self.make(OLD)
        self.assertEqual(self.run_daily()['pruned'], 1)
        self.make(OLD)
        self.assertIsNone(self.run_daily(NOW + dt.timedelta(minutes=50)), 'the catch-up after a restart')
        self.assertEqual(len(self.job_runs()), 1)
        nxt = self.run_daily(NOW + dt.timedelta(days=1))
        self.assertEqual(nxt['pruned'], 1)
        self.assertEqual(len(self.job_runs()), 2)

    def test_a_run_with_nothing_old_records_a_run_and_no_audit(self):
        self.set_days(30)
        self.make(YOUNG)
        stats = self.run_daily()
        self.assertEqual((stats['pruned'], stats['batches']), (0, 0))
        self.assertEqual(self.job_runs(), [('success', 0)])
        self.assertEqual(self.pruned_audits(), [])

    def test_batches_each_commit_with_their_own_audit_row(self):
        ids = [self.make(OLD + dt.timedelta(minutes=i)) for i in range(5)]
        stats = self.prune(batch=2)
        self.assertEqual((stats['pruned'], stats['batches'], stats['remaining']), (5, 3, 0))
        audits = self.pruned_audits()
        self.assertEqual([d.split(' ', 1)[0] for *_, d in audits], ['2', '2', '1'])
        numbers = [self.row(i)['report_no'] for i in ids]
        self.assertEqual([a[3] for a in audits],
                         [f'{numbers[0]}..{numbers[1]}', f'{numbers[2]}..{numbers[3]}', numbers[4]])
        self.assertEqual((stats['first'], stats['last']), (numbers[0], numbers[4]))

    def test_the_time_budget_stops_the_run_and_the_rest_waits(self):
        ids = [self.make(OLD + dt.timedelta(minutes=i)) for i in range(5)]
        ticks = iter([0.0, 10.0, 301.0])
        stats = self.prune(batch=2, max_seconds=300, monotonic=lambda: next(ticks))
        self.assertEqual((stats['pruned'], stats['batches'], stats['stopped_by_time'], stats['remaining']),
                         (2, 1, True, 3))
        self.assertEqual([self.row(i)['file'] for i in ids], [False, False, True, True, True])
        self.assertEqual(self.prune(batch=2)['pruned'], 3, 'the next run takes the rest')

    def test_a_failed_batch_rolls_back_whole_and_the_earlier_ones_stay(self):
        ids = [self.make(OLD + dt.timedelta(minutes=i)) for i in range(3)]
        from utils import audit as audit_module
        real = audit_module.commit_audited_transaction
        calls = []

        def second_fails(*args, **kwargs):
            calls.append(1)
            if len(calls) == 2:
                kwargs['session'].rollback()
                raise RuntimeError('audit down')
            return real(*args, **kwargs)
        with patch.object(audit_module, 'commit_audited_transaction', side_effect=second_fails):
            with self.assertRaises(RuntimeError):
                self.prune(batch=2)
        self.assertEqual([self.row(i)['file'] for i in ids], [False, False, True])
        self.assertEqual(len(self.pruned_audits()), 1)

    def test_two_concurrent_prunes_remove_each_file_once(self):
        from sqlalchemy import text
        from sqlalchemy.orm import Session
        ids = [self.make(OLD + dt.timedelta(minutes=i)) for i in range(12)]
        barrier = Barrier(2, timeout=10)
        with self.app.app_context():
            from models import db
            engine = db.engine

        def worker(_name):
            from services import scan_report_retention
            with self.app.app_context(), Session(engine) as session:
                session.execute(text("SET statement_timeout = '15s'"))
                session.commit()
                barrier.wait()
                return scan_report_retention.prune(session, days=30, now=NOW, batch=3)

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = [f.result(timeout=60) for f in [pool.submit(worker, n) for n in ('a', 'b')]]
        self.assertEqual(sum(r['pruned'] for r in results), 12, results)
        numbers = []
        for *_, detail in self.pruned_audits():
            numbers.extend(detail.rsplit(': ', 1)[1].split(', '))
        self.assertEqual(sorted(numbers), sorted(self.row(i)['report_no'] for i in ids))
        self.assertEqual(len(numbers), len(set(numbers)), 'no file is removed twice')
        self.assertTrue(all(self.row(i)['pruned_at'] == NOW_NAIVE for i in ids))

    def test_two_workers_at_0420_one_takes_the_day(self):
        self.set_days(30)
        for i in range(3):
            self.make(OLD + dt.timedelta(minutes=i))
        barrier = Barrier(2, timeout=10)

        def worker(_name):
            from sqlalchemy import text
            from models import db
            from services import scan_report_retention
            with self.app.app_context():
                try:
                    db.session.execute(text("SET statement_timeout = '15s'"))
                    db.session.commit()
                    barrier.wait()
                    return scan_report_retention.run_daily(db.session, now=NOW)
                finally:
                    db.session.remove()

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = [f.result(timeout=60) for f in [pool.submit(worker, n) for n in ('a', 'b')]]
        winners = [r for r in results if r is not None]
        self.assertEqual(len(winners), 1, results)
        self.assertEqual(winners[0]['pruned'], 3)
        self.assertEqual(len(self.job_runs()), 1)
        self.assertEqual(len(self.pruned_audits()), 1)


class RemovedFilePagesTestCase(_RetentionBase):

    def setUp(self):
        super().setUp()
        self.old = self.make(OLD)
        self.prune()
        self.sha = self.row(self.old)['pdf_sha256']
        self.no = self.row(self.old)['report_no']

    def test_download_and_preview_answer_410_with_the_sentence_and_send_nothing(self):
        for uid in ('rpt-admin', 'rpt-owner'):
            client = self.client_as(uid)
            for path in ('download', 'preview'):
                with self.subTest(uid=uid, path=path):
                    response = client.get(f'/reports/scan/{self.old}/{path}')
                    self.assertEqual(response.status_code, 410)
                    body = response.get_json()
                    self.assertEqual(body['error'], 'file_removed')
                    self.assertIn('removed on', body['detail'])
                    self.assertIn('verification page', body['detail'])
                    self.assertNotIn(b'%PDF', response.data)
        self.assertEqual(self.audits('scan_report_downloaded'), [])

    def test_access_is_checked_before_the_410(self):
        for uid in ('rpt-maint', 'rpt-viewer', 'rpt-owner2'):
            with self.subTest(uid=uid):
                self.assertHidden(self.client_as(uid).get(f'/reports/scan/{self.old}/download'))

    def test_a_file_still_held_downloads_as_before(self):
        response = self.client_as('rpt-admin').get(f'/reports/scan/{self.r3}/download')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, PDF)

    def test_the_report_page_says_the_file_was_removed_and_keeps_number_and_hashes(self):
        page = self.client_as('rpt-owner').get(f'/reports/scan/{self.old}/').get_data(as_text=True)
        self.assertIn('data-status-band="scan-report-removed"', page)
        self.assertIn('The report file was removed after the retention period.', page)
        self.assertIn(self.no, page)
        self.assertIn(self.sha, page)
        self.assertIn('b' * 64, page)
        self.assertIn('data-scan-report-pruned', page)
        self.assertNotIn('data-scan-report-download', page)
        self.assertNotIn(f'/reports/scan/{self.old}/preview', page)
        self.assertIn('/reports/scan/verify', page)
        held = self.client_as('rpt-admin').get(f'/reports/scan/{self.r3}/').get_data(as_text=True)
        self.assertIn('data-scan-report-download', held)
        self.assertNotIn('scan-report-removed', held)

    def test_the_list_says_file_removed_under_the_size(self):
        page = self.client_as('rpt-admin').get('/reports/scan/').get_data(as_text=True)
        self.assertEqual(page.count('data-scan-report-pruned'), 1)

    def test_verify_still_answers_by_hash_and_tells_who_may_open_it(self):
        admin = self.client_as('rpt-admin')
        match = admin.post('/reports/scan/verify', data={'report_no': self.no, 'sha256': self.sha})
        page = match.get_data(as_text=True)
        self.assertIn('scan-report-verify-match', page)
        self.assertIn('scan-report-verify-removed', page)
        mismatch = admin.post('/reports/scan/verify', data={'report_no': self.no, 'sha256': 'c' * 64})
        page = mismatch.get_data(as_text=True)
        self.assertIn('scan-report-verify-mismatch', page)
        self.assertIn('scan-report-verify-removed', page)
        stranger = self.client_as('rpt-stranger').post('/reports/scan/verify',
                                                       data={'report_no': self.no, 'sha256': self.sha})
        page = stranger.get_data(as_text=True)
        self.assertIn('scan-report-verify-match', page)
        self.assertNotIn('scan-report-verify-removed', page, 'only someone who may open the report is told')

    def test_the_comparison_form_marks_a_removed_report(self):
        page = self.client_as('rpt-owner').get(
            f'/reports/scan/project/{self.p1}/delta/new?environment_id={self.e1}').get_data(as_text=True)
        self.assertEqual(page.count('file removed; states are rebuilt from dates'), 2)   # baseline and target lists


class PreviousReadyTestCase(_RetentionBase):

    def schedule(self):
        from models import db
        with self.app.app_context():
            from models.native import NativeScanReportSchedule
            row = NativeScanReportSchedule(environment_id=self.e1, project_id=self.p1, enabled=True, cadence='weekly',
                                           weekday=0, options={'run': 'current', 'language': 'en'},
                                           next_run_at=dt.datetime(2026, 11, 2, 4, 45), created_by_id='rpt-owner')
            db.session.add(row)
            db.session.commit()
            return row.id

    def test_previous_ready_skips_a_removed_report_and_the_page_still_names_it(self):
        schedule_id = self.schedule()
        held = self.make(OLD - dt.timedelta(days=7), schedule_id=schedule_id)
        removed = self.make(OLD, schedule_id=schedule_id)
        unchanged = self.make(OLD + dt.timedelta(days=7), status='unchanged', schedule_id=schedule_id)
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            from services.scan_report_jobs import previous_ready
            row = db.session.get(NativeScanReport, unchanged)
            self.assertEqual(previous_ready(db.session, row).id, removed)
            # Prune only `removed`: the one before it is younger than nothing here, so mark it by hand.
            db.session.query(NativeScanReport).filter(NativeScanReport.id == removed).update(
                {'pdf_data': None, 'snapshot_data': None, 'pruned_at': NOW_NAIVE})
            db.session.commit()
            row = db.session.get(NativeScanReport, unchanged)
            self.assertEqual(previous_ready(db.session, row).id, held)
            self.assertEqual(previous_ready(db.session, row, with_file=False).id, removed)
            db.session.query(NativeScanReport).filter(NativeScanReport.id == held).update(
                {'pdf_data': None, 'snapshot_data': None, 'pruned_at': NOW_NAIVE})
            db.session.commit()
            self.assertIsNone(previous_ready(db.session, db.session.get(NativeScanReport, unchanged)))
        page = self.client_as('rpt-owner').get(f'/reports/scan/{unchanged}/').get_data(as_text=True)
        self.assertIn('data-status-band="scan-report-unchanged-removed"', page)
        self.assertIn(self.row(removed)['report_no'], page)
        self.assertIn(f'/reports/scan/{removed}/', page)


class RegisteredJobTestCase(unittest.TestCase):
    """The job as the scheduler calls it (`job.func()`), on an app with every job registered and none started."""

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from tests.test_ops_02_claims import scheduler_app
        cls.app, _startup = scheduler_app()

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        from models import db
        self.db = db
        self.addCleanup(db.session.remove)
        from models import ScheduledJobClaim, ScheduledJobRun, SystemSetting
        from models.dashboard import AuditLog
        from models.native import NativeScanReport
        db.session.query(ScheduledJobClaim).filter_by(job_name='scan_report_retention').delete()
        db.session.query(ScheduledJobRun).filter_by(job_name='scan_report_retention').delete()
        db.session.query(AuditLog).filter_by(action='scan_report_files_pruned').delete()
        db.session.query(NativeScanReport).delete()
        db.session.query(SystemSetting).filter(SystemSetting.key.in_([KEY, KEEP_KEY])).delete()
        db.session.commit()

    def add_report(self):
        from models.native import NativeScanReport
        row = NativeScanReport(report_no=NativeScanReport.next_report_no(self.db.session), revision=1, language='en',
                               options={'run': 'latest'}, status='ready', pdf_data=PDF,
                               pdf_sha256=hashlib.sha256(PDF).hexdigest(), size_bytes=len(PDF),
                               generated_at=OLD, finished_at=OLD)
        self.db.session.add(row)
        self.db.session.commit()
        return row.id

    def run_job(self, now=NOW):
        job = self.app.apscheduler.get_job('scan_report_maintenance_job')
        with patch('services.job_claim_service.utc_now', return_value=now):
            job.func()
        self.db.session.expire_all()

    def runs(self):
        from models import ScheduledJobRun
        return self.db.session.query(ScheduledJobRun).filter_by(job_name='scan_report_retention').count()

    def test_the_job_is_in_the_timetable_at_0420_and_conditional_on_job_health(self):
        from services import schedule
        from services import scan_report_retention as retention
        from services.job_health_service import (CONDITIONAL_JOBS, JOB_EXPECTED_INTERVAL_SECONDS,
                                                 JOB_MAX_RUNTIME_SECONDS, KNOWN_DAILY_JOBS)
        self.assertEqual(schedule.TIMETABLE[retention.JOB_ID], schedule.Cron('20', hour='4', runs=(retention.JOB_NAME,)))
        self.assertEqual(schedule.clock(retention.JOB_ID), '04:20')
        self.assertTrue(schedule.catches_up(retention.JOB_ID))
        self.assertIn(retention.JOB_NAME, KNOWN_DAILY_JOBS)
        self.assertIn(retention.JOB_NAME, CONDITIONAL_JOBS)
        self.assertNotIn(retention.JOB_NAME, JOB_EXPECTED_INTERVAL_SECONDS)
        self.assertEqual(JOB_MAX_RUNTIME_SECONDS[retention.JOB_NAME], 900)
        self.assertIsNotNone(self.app.apscheduler.get_job(retention.JOB_ID))

    def test_the_registered_job_does_nothing_while_off_and_prunes_once_a_day_when_on(self):
        from models.native import NativeScanReport
        report_id = self.add_report()
        self.app.config['SETTINGS_SERVICE'].set(KEY, '0')
        self.app.config['SETTINGS_SERVICE'].set(KEEP_KEY, '0')
        self.run_job()
        self.assertEqual(self.runs(), 0)
        self.assertIsNone(self.db.session.get(NativeScanReport, report_id).pruned_at)
        self.app.config['SETTINGS_SERVICE'].set(KEY, '30')
        self.run_job()
        self.run_job(NOW + dt.timedelta(minutes=1))
        self.assertEqual(self.runs(), 1)
        self.assertEqual(self.db.session.get(NativeScanReport, report_id).pruned_at, NOW_NAIVE)


if __name__ == '__main__':
    unittest.main()
