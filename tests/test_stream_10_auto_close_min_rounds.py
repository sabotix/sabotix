"""
tests/test_stream_10_auto_close_min_rounds.py

Stream-10 — one misdirected scan must not close a whole stream's findings.

On 2026-10-03 the daily sweep closed 493 findings of two streams that had been
silent since 2026-08-09. That was right, but nothing in the close path asked how
often the stream that replaced them had actually run: once the old stream was 30
days behind, a single `n_test` of a sibling -- a failed upload, a manual scan, a
branch job under another title -- was enough. Adoption already waited for three
runs (`SCAN_STREAM_AUTO_ADOPT_MIN_ROUNDS`); closing now waits for the same number
of VALID runs (latest import not `format_invalid`/`incomplete`).

Also here: the close no longer depends on the adoption switch (K6), each close
writes one stream-level audit row with the closed finding ids (K7), and the
operator digest announces the streams that are waiting (K5).
"""
import hashlib
import json
import os
import sys
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.test_stream_01_orphan_scan_streams import _StreamFixture


class _MinRoundsFixture(_StreamFixture):

    def _stream(self, *, title, service='backend', days_ago, components=(), active=True,
                branch_tag='dev', risk_level='high', status=None):
        """One run of a stream; `status` adds its import row (None leaves it a legacy test with none)."""
        from models.native import NativeFinding, NativeTestImport
        test = self._test_row(title=title, service=service, branch_tag=branch_tag,
                              created=self.now - timedelta(days=days_ago))
        if status is not None:
            self.db.session.add(NativeTestImport(test_id=test.id, status=status,
                                                 created=self.now - timedelta(days=days_ago)))
        for name in components:
            self.db.session.add(NativeFinding(test_id=test.id, title=f'{title} {name}', severity='High',
                                              date=date.today(), active=active, component_name=name,
                                              risk_level=risk_level))
        self.db.session.flush()
        return test

    def _orphan(self, **kw):
        return self._stream(title=None, days_ago=45, components=('spring-core', 'jackson'),
                            branch_tag='cutover', **kw)

    def _runs(self, title, days_ago, status='ok', service='backend'):
        for days in days_ago:
            self._stream(title=title, service=service, days_ago=days, status=status)

    def _close(self, **kw):
        from services.scan_stream_service import auto_close_orphan_streams
        return auto_close_orphan_streams(self.db.session, now=self.now, **kw)

    def _active(self, test):
        from models.native import NativeFinding
        return sorted(f.active for f in self.db.session.query(NativeFinding)
                      .filter(NativeFinding.test_id == test.id))


class MinRoundsCloseTestCase(_MinRoundsFixture):

    def test_one_broken_upload_under_a_new_title_does_not_close_anything(self):
        """Failure pattern 1b: the CI template changed the title and its report was broken."""
        orphan = self._orphan()
        self._runs('Trivy Container Scan', [1], status='format_invalid')
        self.db.session.commit()

        summary = self._close()

        self.assertEqual(summary['closed_findings'], 0, summary)
        self.assertEqual(self._active(orphan), [True, True])
        [(label, reason)] = summary['waiting']
        self.assertEqual(label, '(untitled) / backend / cutover')
        self.assertIn('0/3', reason)

    def test_invalid_and_incomplete_runs_are_not_rounds(self):
        orphan = self._orphan()
        self._runs('Trivy Container Scan', [5, 4])
        self._runs('Trivy Container Scan', [3], status='format_invalid')
        self._runs('Trivy Container Scan', [2], status='incomplete')
        self.db.session.commit()

        summary = self._close()

        self.assertEqual(summary['closed_findings'], 0, summary)
        self.assertEqual(self._active(orphan), [True, True])
        self.assertIn('2/3 valid runs of "Trivy Container Scan / backend"', summary['waiting'][0][1])

    def test_the_latest_import_of_a_run_decides(self):
        """A run re-imported after a broken first attempt counts; one whose last import broke does not."""
        from models.native import NativeTestImport
        orphan = self._orphan()
        self._runs('Trivy Container Scan', [3, 2])
        fixed = self._stream(title='Trivy Container Scan', days_ago=1, status='format_invalid')
        self.db.session.add(NativeTestImport(test_id=fixed.id, status='ok', created=self.now))
        self.db.session.commit()

        self.assertEqual(self._close()['closed_findings'], 2)
        self.assertEqual(self._active(orphan), [False, False])

    def test_one_valid_run_waits_and_the_third_closes(self):
        orphan = self._orphan()
        self._runs('Trivy Container Scan', [10])
        self.db.session.commit()

        first = self._close()
        self.assertEqual(first['closed_streams'], [], first)
        self.assertIn('1/3', first['waiting'][0][1])
        self.assertEqual(self._active(orphan), [True, True])

        self._runs('Trivy Container Scan', [5])
        self.db.session.commit()
        self.assertIn('2/3', self._close()['waiting'][0][1])
        self.assertEqual(self._active(orphan), [True, True])

        self._runs('Trivy Container Scan', [1])
        self.db.session.commit()
        third = self._close()
        self.assertEqual(third['closed_findings'], 2, third)
        self.assertEqual(third['waiting'], [])
        self.assertEqual(self._active(orphan), [False, False])

    def test_unknown_and_legacy_runs_count(self):
        """Some parsers cannot tell whether a scan finished ('unknown'); old tests have no import row at all."""
        orphan = self._orphan()
        self._runs('Trivy Container Scan', [3, 2], status='unknown')
        self._runs('Trivy Container Scan', [1], status=None)
        self.db.session.commit()

        self.assertEqual(self._close()['closed_findings'], 2)
        self.assertEqual(self._active(orphan), [False, False])

    def test_rounds_are_counted_per_successor_and_the_highest_wins(self):
        """Two streams with two runs each are not one stream with four."""
        orphan = self._orphan()
        self._runs('Trivy Container Scan', [6, 5])
        self._runs('Trivy Code Scan', [2, 1])
        self.db.session.commit()

        summary = self._close()
        self.assertEqual(summary['closed_findings'], 0, summary)
        self.assertIn('2/3', summary['waiting'][0][1])

        self._runs('Trivy Code Scan', [0.5])
        self.db.session.commit()
        self.assertEqual(self._close()['closed_findings'], 2)
        self.assertEqual(self._active(orphan), [False, False])

    def test_runs_before_the_stream_stopped_do_not_count(self):
        """Counted from the LOGICAL stream's last import: another branch of the orphan kept it alive until day 40."""
        orphan = self._orphan()
        self._stream(title=None, days_ago=40, branch_tag='main')     # same logical stream, later branch run
        self._runs('Trivy Container Scan', [44, 43, 42, 1])
        self.db.session.commit()

        summary = self._close()
        self.assertEqual(summary['closed_findings'], 0, summary)
        self.assertIn('1/3', summary['waiting'][0][1])
        self.assertEqual(self._active(orphan), [True, True])

    def test_the_urgent_guard_is_unchanged(self):
        from models.native import NativeFinding
        test = self._orphan()
        self.db.session.add(NativeFinding(test_id=test.id, title='kev', severity='Medium', date=date.today(),
                                          active=True, component_name='starlette', risk_level='urgent'))
        self._runs('Trivy Container Scan', [3, 2, 1])
        self.db.session.commit()

        summary = self._close()

        self.assertEqual(summary['closed_findings'], 2, summary)
        self.assertEqual(summary['left_urgent'], 1, summary)
        rows = {f.title: f.active for f in
                self.db.session.query(NativeFinding).filter(NativeFinding.test_id == test.id)}
        self.assertEqual(rows, {'None spring-core': False, 'None jackson': False, 'kev': True})

    def test_min_rounds_one_closes_after_a_single_valid_run(self):
        orphan = self._orphan()
        self._runs('Trivy Container Scan', [1])
        self.db.session.commit()

        self.assertEqual(self._close(min_rounds=1)['closed_findings'], 2)
        self.assertEqual(self._active(orphan), [False, False])


class StreamCloseAuditTestCase(_MinRoundsFixture):

    def test_one_audit_row_lists_every_closed_finding(self):
        from models.dashboard import AuditLog
        from models.native import NativeFinding, NativeFindingLifecycleEvent
        test = self._orphan()
        self.db.session.add(NativeFinding(test_id=test.id, title='kev', severity='Medium', date=date.today(),
                                          active=True, component_name='starlette', risk_level='urgent'))
        self._runs('Trivy Container Scan', [3, 2, 1])
        self.db.session.commit()
        ids = {f.title: f.id for f in self.db.session.query(NativeFinding).filter(NativeFinding.test_id == test.id)}

        self._close()

        entry = self.db.session.query(AuditLog).filter(AuditLog.action == 'close_scan_stream').one()
        self.assertEqual(entry.target_type, 'scan_stream')
        self.assertEqual(entry.target_id, f'env:{self.env.id}')
        self.assertEqual(entry.user_role, 'system')
        self.assertIsNone(entry.user_id, 'a system action must not borrow a dashboard user')
        detail = json.loads(entry.detail)
        self.assertEqual(detail['closed_finding_ids'], sorted([ids['None spring-core'], ids['None jackson']]))
        self.assertEqual(detail['left_urgent_finding_ids'], [ids['kev']])
        self.assertEqual(detail['closed_from'], {'environment_id': self.env.id, 'scan_tool_id': self.tool.id,
                                                 'test_title': None, 'service': 'backend',
                                                 'branch_tag': 'cutover'})
        self.assertEqual(detail['successor']['test_title'], 'Trivy Container Scan')
        self.assertEqual((detail['successor_valid_rounds'], detail['min_rounds']), (3, 3))

        reasons = {e.reason for e in self.db.session.query(NativeFindingLifecycleEvent).filter(
            NativeFindingLifecycleEvent.event_type == 'mitigated')}
        self.assertEqual(len(reasons), 1)
        reason = reasons.pop()
        self.assertTrue(reason.startswith('Scan stream retired: '), reason)
        self.assertIn('made 3 valid runs since (>= 3)', reason)

    def test_no_audit_row_when_nothing_closed(self):
        from models.dashboard import AuditLog
        self._orphan()
        self._runs('Trivy Container Scan', [1])
        self.db.session.commit()

        self._close()

        self.assertEqual(self.db.session.query(AuditLog).filter(AuditLog.action == 'close_scan_stream').count(), 0)


class DailySweepSwitchesTestCase(_MinRoundsFixture):
    """K6: the close runs on its own switch; until 2026-10-04 it only ran while adoption was on too."""

    def setUp(self):
        super().setUp()
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.sent = []

    def _send(self, recipients, streams, total):
        self.sent.append(streams)
        return True

    def _sweep(self, *, adopt, close, today=date(2026, 9, 10)):
        from services.scan_stream_service import run_daily_stream_sweep
        self.settings.set('SCAN_STREAM_AUTO_ADOPT_ENABLED', 'true' if adopt else 'false')
        self.settings.set('SCAN_STREAM_AUTO_CLOSE_ENABLED', 'true' if close else 'false')
        return run_daily_stream_sweep(self.db.session, self.settings, today=today, now=self.now, send=self._send)

    def _runs_recorded(self):
        from models.dashboard import ScheduledJobRun
        return {r.job_name: r for r in self.db.session.query(ScheduledJobRun).all()}

    def test_close_runs_with_adoption_switched_off(self):
        orphan = self._orphan()
        self._runs('Trivy Container Scan', [3, 2, 1])
        self.db.session.commit()

        result = self._sweep(adopt=False, close=True)

        self.assertTrue(result['claimed'])
        self.assertIsNone(result['adopt'])
        self.assertEqual(result['close']['closed_findings'], 2, result)
        self.assertEqual(self._active(orphan), [False, False])
        runs = self._runs_recorded()
        self.assertNotIn('scan_stream_auto_adopt', runs)
        self.assertEqual(runs['scan_stream_auto_close'].status, 'success')
        self.assertEqual(runs['scan_stream_auto_close'].items_processed, 2)

    def test_both_switches_off_claims_nothing_and_runs_nothing(self):
        from models import ScheduledJobClaim
        orphan = self._orphan()
        self._runs('Trivy Container Scan', [3, 2, 1])
        self.db.session.commit()

        result = self._sweep(adopt=False, close=False)

        self.assertEqual(result, {'claimed': False, 'adopt': None, 'close': None, 'digest': None})
        self.assertEqual(self._active(orphan), [True, True])
        self.assertEqual(self._runs_recorded(), {})
        self.assertEqual(self.db.session.query(ScheduledJobClaim).count(), 0)

    def test_close_off_leaves_findings_open_and_the_digest_quiet_about_closing(self):
        orphan = self._orphan()
        self._runs('Trivy Container Scan', [1])
        self.db.session.commit()

        result = self._sweep(adopt=True, close=False)

        self.assertIsNone(result['close'])
        self.assertEqual(self._active(orphan), [True, True])
        self.assertNotIn('scan_stream_auto_close', self._runs_recorded())
        self.assertIsNone(self.sent[0][0]['waiting'], 'no close is planned, so nothing is "waiting" for one')

    def test_one_claim_per_day(self):
        self._orphan()
        self._runs('Trivy Container Scan', [3, 2, 1])
        self.db.session.commit()

        self.assertTrue(self._sweep(adopt=False, close=True)['claimed'])
        self.assertFalse(self._sweep(adopt=False, close=True)['claimed'])

    def test_waiting_streams_are_reported_to_job_health_as_skipped(self):
        self._orphan()
        self._runs('Trivy Container Scan', [1])
        self.db.session.commit()

        result = self._sweep(adopt=False, close=True)

        self.assertEqual(len(result['close']['waiting']), 1)
        run = self._runs_recorded()['scan_stream_auto_close']
        self.assertEqual(run.status, 'success')
        self.assertEqual(run.items_processed, 0)


class WaitingDigestTestCase(_MinRoundsFixture):
    """K5: the digest announces what the daily job will close by itself, so a person can still stop it."""

    def setUp(self):
        super().setUp()
        from models import User
        admin = User(id='s10admin', name='Sec Admin', email='sec@example.com'); admin.role = 'sec_admin'
        self.db.session.add(admin)
        self.orphan = self._orphan()
        self.db.session.commit()
        self.sent = []

    def _send(self, recipients, streams, total):
        self.sent.append(streams)
        return True

    def _notify(self, **kw):
        from services.scan_stream_service import notify_operator_queue
        return notify_operator_queue(self.db.session, now=self.now, send=self._send, **kw)

    def test_waiting_streams_are_listed_with_their_rounds(self):
        self._runs('Trivy Container Scan', [6])
        self.db.session.commit()

        self.assertTrue(self._notify(min_rounds=3)['sent'])
        [stream] = self.sent[-1]
        self.assertEqual(stream['waiting'], {'rounds': 1, 'min_rounds': 3,
                                             'successor': 'Trivy Container Scan / backend',
                                             'estimated_close': None})

        self._runs('Trivy Container Scan', [2])
        self.db.session.commit()
        self.assertTrue(self._notify(min_rounds=3)['sent'], 'a new round is a change worth mailing')
        [stream] = self.sent[-1]
        self.assertEqual(stream['waiting']['rounds'], 2)
        # Two runs four days apart: the third is expected four days after the second.
        self.assertEqual(stream['waiting']['estimated_close'], (self.now + timedelta(days=2)).date())

        self.assertEqual(self._notify(min_rounds=3)['reason'], 'unchanged')

    def test_a_queue_with_nothing_waiting_keeps_its_old_fingerprint(self):
        """The round count joins the fingerprint only for waiting streams, so deploying this re-sends nothing."""
        from services.scan_stream_service import QUEUE_DIGEST_FINGERPRINT_KEY
        self._runs('Trivy Container Scan', [3, 2, 1])
        self.db.session.commit()

        self.assertTrue(self._notify(min_rounds=3)['sent'])
        self.assertIsNone(self.sent[-1][0]['waiting'])
        stored = self.app.config['SETTINGS_SERVICE'].get(QUEUE_DIGEST_FINGERPRINT_KEY)
        old_style = hashlib.sha256(json.dumps(sorted(
            [(self.orphan_key_token(), 2)])).encode()).hexdigest()
        self.assertEqual(stored, old_style)

    def orphan_key_token(self):
        return self._key(title=None, service='backend', branch_tag='cutover').to_token()

    def test_the_email_shows_the_waiting_column_only_when_something_waits(self):
        from flask import render_template
        row = {'product_name': 'driftwood-dataquality', 'environment_name': 'Development',
               'stream_label': 'Trivy Scan', 'active_findings': 474, 'suggested_target': None}
        with self.app.test_request_context():
            waiting = render_template('email/scan_stream_queue_digest.html', streams=[dict(row, waiting={
                'rounds': 1, 'min_rounds': 3, 'successor': 'Trivy Container Scan / backend',
                'estimated_close': date(2026, 10, 9)})], total_findings=474,
                dashboard_url='https://dash.example', site_name='Acme Sec')
            quiet = render_template('email/scan_stream_queue_digest.html', streams=[row], total_findings=474,
                                    dashboard_url='https://dash.example', site_name='Acme Sec')
        self.assertIn('Waiting: 1/3 runs of Trivy Container Scan / backend', waiting)
        self.assertIn('Expected around 2026-10-09', waiting)
        self.assertIn('Close orphaned streams', waiting)
        self.assertNotIn('Auto-close', quiet)
        self.assertNotIn('Waiting:', quiet)
