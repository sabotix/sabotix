import ast
import os
import unittest
from unittest import mock
from datetime import datetime, timezone, timedelta
from pathlib import Path
from app import create_app
from models import db, User, ScheduledJobRun, SystemSetting
from services import secret_seal
from services.job_health_service import (
    job_run, get_scheduled_jobs_health, KNOWN_DAILY_JOBS, BOOT_ONLY_JOBS, CONDITIONAL_JOBS,
    JOB_EXPECTED_INTERVAL_SECONDS, DOUBLE_FIRE_WINDOW_SECONDS)

ROOT = Path(__file__).resolve().parent.parent

class TestJobHealthPanel(unittest.TestCase):
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.client = self.app.test_client()

        db.create_all()

        self.admin = User(id="admin1", name="Admin User", email="admin@test.com")
        self.admin.role = "admin"
        db.session.add(self.admin)
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def login_admin(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.admin.id)
            sess['_fresh'] = True

    def test_job_run_context_manager_success(self):
        with job_run('vuln_intel_fetch'):
            pass  # clean exit

        record = ScheduledJobRun.query.filter_by(job_name='vuln_intel_fetch').first()
        self.assertIsNotNone(record)
        self.assertEqual(record.status, 'success')
        self.assertIsNotNone(record.finished_at)
        self.assertIsNone(record.error)

    def test_job_run_context_manager_failure(self):
        """SEC-10 (JH): the run stores the exception's class and a reference; its text stays in the log.

        Job Health shows `record.error` (tooltip and <pre>); like `AuditWriteFailure`, it must not carry the text.
        """
        from tests.leak_helpers import FAKE_SECRET, assert_hidden, captured_logs
        with captured_logs() as logs, self.assertRaises(ValueError):
            with job_run('sla_digest'):
                raise ValueError(f"Ingestion endpoint timeout: https://ci:{FAKE_SECRET}@feed.internal/")

        record = ScheduledJobRun.query.filter_by(job_name='sla_digest').first()
        self.assertIsNotNone(record)
        self.assertEqual(record.status, 'failed')
        reference = assert_hidden(self, record.error, logs, contains='ValueError')

        self.login_admin()
        page = self.client.get('/config/job-health').get_data(as_text=True)
        self.assertNotIn(FAKE_SECRET, page)
        self.assertIn(reference, page)

    NOTE = 'registry reads not ok: 3 HTTP 401, 1 version list unreadable'

    def _panel(self):
        self.login_admin()
        return self.client.get('/config/job-health').get_data(as_text=True)

    def test_a_success_run_keeps_its_note_and_shows_it_as_information(self):
        """A run that succeeded may still say something (a private registry answered 401). The note is stored and shown
        in a neutral style; it is not the run's error and does not get the red View Error button."""
        with job_run('cpe_check_sweep') as outcome:
            outcome.report(succeeded=5, skipped=3)
            outcome.note(self.NOTE)

        record = ScheduledJobRun.query.filter_by(job_name='cpe_check_sweep').one()
        self.assertEqual(record.status, 'success')
        self.assertEqual(record.info_note, self.NOTE)
        self.assertIsNone(record.failure_text)

        page = self._panel()
        self.assertIn(self.NOTE, page)
        self.assertIn('data-job-note', page)
        self.assertNotIn('View Error', page)
        self.assertNotIn('Last Error Output', page)

    def test_a_success_note_is_cut_at_2000_characters(self):
        with job_run('cpe_check_sweep') as outcome:
            outcome.report(succeeded=1)
            outcome.note('x' * 2500)
        record = ScheduledJobRun.query.filter_by(job_name='cpe_check_sweep').one()
        self.assertEqual(len(record.info_note), 2000)

    def test_a_success_run_without_a_note_shows_nothing_extra(self):
        with job_run('cpe_check_sweep') as outcome:
            outcome.report(succeeded=5)

        record = ScheduledJobRun.query.filter_by(job_name='cpe_check_sweep').one()
        self.assertEqual(record.status, 'success')
        self.assertIsNone(record.error)
        self.assertIsNone(record.info_note)
        self.assertIsNone(record.failure_text)

        page = self._panel()
        self.assertNotIn('data-job-note', page)
        self.assertNotIn('View Error', page)

    def test_a_partial_run_still_shows_its_error_and_no_note(self):
        with job_run('cpe_check_sweep') as outcome:
            outcome.report(succeeded=4, failed=1)
            outcome.note('failed ecosystems: npm (http_status)')

        record = ScheduledJobRun.query.filter_by(job_name='cpe_check_sweep').one()
        self.assertEqual(record.status, 'partial')
        self.assertEqual(record.failure_text, '4 succeeded, 1 failed, 0 skipped; failed ecosystems: npm (http_status)')
        self.assertIsNone(record.info_note)

        page = self._panel()
        self.assertIn('View Error', page)
        self.assertIn('failed ecosystems: npm (http_status)', page)
        self.assertNotIn('data-job-note', page)

    def test_a_failed_run_keeps_its_error_for_the_error_view(self):
        with self.assertRaises(RuntimeError):
            with job_run('cpe_check_sweep'):
                raise RuntimeError('boom')
        record = ScheduledJobRun.query.filter_by(job_name='cpe_check_sweep').one()
        self.assertEqual(record.status, 'failed')
        self.assertEqual(record.failure_text, record.error)
        self.assertIsNone(record.info_note)
        page = self._panel()
        self.assertIn('View Error', page)
        self.assertNotIn('data-job-note', page)

    def test_job_health_summary_overdue_and_double_fire(self):
        now = datetime.now(timezone.utc)
        
        # 1. Overdue job: last run 30 hours ago
        old_run = ScheduledJobRun(
            job_name='take_snapshot',
            started_at=now - timedelta(hours=30),
            finished_at=now - timedelta(hours=29, minutes=55),
            status='success'
        )
        # 2. Double-fire jobs: two runs starting 10s apart
        df_run1 = ScheduledJobRun(
            job_name='stale_scan_check',
            started_at=now - timedelta(minutes=5),
            finished_at=now - timedelta(minutes=4),
            status='success'
        )
        df_run2 = ScheduledJobRun(
            job_name='stale_scan_check',
            started_at=now - timedelta(minutes=5, seconds=10),
            finished_at=now - timedelta(minutes=4, seconds=10),
            status='success'
        )
        db.session.add_all([old_run, df_run1, df_run2])
        db.session.commit()

        summary = get_scheduled_jobs_health()
        snapshot_health = next(item for item in summary if item['job_name'] == 'take_snapshot')
        self.assertTrue(snapshot_health['is_overdue'])

        stale_health = next(item for item in summary if item['job_name'] == 'stale_scan_check')
        self.assertTrue(stale_health['possible_double_fire'])

    def test_advisory_intel_fetch_shows_as_overdue_like_vuln_intel_fetch(self):
        """advisory_intel_fetch wrote job_run rows but was in neither KNOWN_DAILY_JOBS nor
        JOB_EXPECTED_INTERVAL_SECONDS. The panel listed it only while a run was under 24 hours old and then dropped
        the row, so a fetch that stopped running could never show as overdue. It is registered the way
        vuln_intel_fetch is: the same daily cadence, listed before its first run, and overdue once a day's run is
        missing (OPS-05: the chain's last pass of the day, 06:15 Turkey time, plus the grace). Both steps are switched
        on here: with its switch off (the default) a step records no run and is not judged (OPS-05 follow-up,
        tests/test_ops_05_job_health_overdue.py)."""
        self.assertEqual(JOB_EXPECTED_INTERVAL_SECONDS['advisory_intel_fetch'],
                         JOB_EXPECTED_INTERVAL_SECONDS['vuln_intel_fetch'])
        self.app.config['SETTINGS_SERVICE'].set('VULN_INTEL_AUTO_FETCH_ENABLED', 'true')
        self.app.config['SETTINGS_SERVICE'].set('VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED', 'true')
        now = datetime(2026, 10, 7, 9, 0, tzinfo=timezone.utc)          # 12:00 Turkey time
        # An installation older than the slots judged here (ONBOARD-01 F1).
        started_before = mock.patch('services.job_health_service._installed_at',
                                    return_value=datetime(2025, 1, 1, tzinfo=timezone.utc))
        started_before.start()
        self.addCleanup(started_before.stop)
        this_morning = datetime(2026, 10, 7, 2, 17, tzinfo=timezone.utc)
        for name in ('vuln_intel_fetch', 'advisory_intel_fetch'):
            for started, overdue in (
                (None, True),                                # has never run: listed, and overdue
                (this_morning, False),                       # ran this morning
                (this_morning - timedelta(days=1), True),    # today's run is missing; outside the 24 h window, so
            ):                                               # only the registry keeps the row
                with self.subTest(job=name, last_success=started):
                    ScheduledJobRun.query.delete()
                    if started is not None:
                        db.session.add(ScheduledJobRun(job_name=name, started_at=started,
                                                       finished_at=started + timedelta(minutes=3), status='success'))
                    db.session.commit()
                    health = next(item for item in get_scheduled_jobs_health(now=now) if item['job_name'] == name)
                    self.assertEqual(health['is_overdue'], overdue)
                    self.assertEqual(health['last_run'] is None, started is None)

    def test_a_conditional_job_is_listed_with_its_last_run_and_never_overdue(self):
        """advisory_content_sweep, scan_stream_auto_adopt and scan_stream_auto_close record a run only when there is
        work to do or their switch is on (production, 2026-09-30: 1, 6 and 5 runs in 8 days). On a daily cadence
        they read Overdue on most days. As CONDITIONAL_JOBS they are listed with the last run they made and are
        never overdue, whatever its age or outcome."""
        self.assertLessEqual({'advisory_content_sweep', 'scan_stream_auto_adopt', 'scan_stream_auto_close'},
                             set(CONDITIONAL_JOBS))
        self.assertEqual(set(CONDITIONAL_JOBS) & set(JOB_EXPECTED_INTERVAL_SECONDS), set())
        now = datetime.now(timezone.utc)
        for name in CONDITIONAL_JOBS:
            for days_ago, status in ((None, None), (5, 'success'), (40, 'failed')):
                with self.subTest(job=name, last_run_days_ago=days_ago, status=status):
                    ScheduledJobRun.query.delete()
                    if days_ago is not None:
                        started = now - timedelta(days=days_ago)
                        db.session.add(ScheduledJobRun(job_name=name, started_at=started,
                                                       finished_at=started + timedelta(minutes=3), status=status))
                    db.session.commit()
                    health = next(item for item in get_scheduled_jobs_health() if item['job_name'] == name)
                    self.assertFalse(health['is_overdue'])
                    if days_ago is None:
                        self.assertIsNone(health['last_run'])
                    else:
                        self.assertEqual(health['last_run'].status, status)   # listed, with the run it made

        # The same history on a cadence is overdue: it is being conditional that spares the three above. (The step's
        # switch is on: with it off the step records nothing and is not judged either.)
        self.app.config['SETTINGS_SERVICE'].set('VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED', 'true')
        ScheduledJobRun.query.delete()
        started = now - timedelta(days=5)
        db.session.add(ScheduledJobRun(job_name='advisory_intel_fetch', started_at=started,
                                       finished_at=started + timedelta(minutes=3), status='success'))
        db.session.commit()
        health = next(item for item in get_scheduled_jobs_health() if item['job_name'] == 'advisory_intel_fetch')
        self.assertTrue(health['is_overdue'])

    def test_the_intel_feed_jobs_are_conditional_and_an_on_demand_job_keeps_its_own_double_fire_window(self):
        """INT-03 K18. The download (`intel_feed_fetch`) runs only while INTEL_FEED_ENABLED is on: on a cadence it
        would read Overdue every day in every installation whose feed is off, ours included. "Check now"
        (`intel_feed_check`) and the upload's apply (`intel_feed_apply`) are started by a person, never the
        scheduler (ON_DEMAND_JOBS, a subset of the conditional jobs): two runs minutes apart are two actions (a
        snapshot and its delta; two checks), which half the 3600-second fallback would flag as a double fire, so each
        has its own window, and only two runs inside it read as one action started twice."""
        from services.job_health_service import (JOB_MAX_RUNTIME_SECONDS, ON_DEMAND_DOUBLE_FIRE_SECONDS,
                                                 ON_DEMAND_JOBS)
        self.assertLessEqual({'intel_feed_fetch', 'intel_feed_check', 'intel_feed_apply'}, set(CONDITIONAL_JOBS))
        self.assertEqual(ON_DEMAND_JOBS, {'intel_feed_apply', 'intel_feed_check'})
        self.assertLessEqual(ON_DEMAND_JOBS, set(CONDITIONAL_JOBS))
        for name in ('intel_feed_fetch', 'intel_feed_check'):
            with self.subTest(name):
                self.assertIn(name, KNOWN_DAILY_JOBS)
                self.assertNotIn(name, JOB_EXPECTED_INTERVAL_SECONDS)
                self.assertEqual(JOB_MAX_RUNTIME_SECONDS[name], 2 * 3600)
        now = datetime.now(timezone.utc)
        for name in ON_DEMAND_JOBS:
            self.assertEqual(DOUBLE_FIRE_WINDOW_SECONDS[name], ON_DEMAND_DOUBLE_FIRE_SECONDS)
            for apart, flagged in ((timedelta(minutes=3), False), (timedelta(seconds=5), True)):
                with self.subTest(job=name, apart=apart):
                    ScheduledJobRun.query.delete()
                    for started in (now, now - apart):
                        db.session.add(ScheduledJobRun(job_name=name, started_at=started,
                                                       finished_at=started + timedelta(seconds=10),
                                                       status='success'))
                    db.session.commit()
                    health = next(item for item in get_scheduled_jobs_health() if item['job_name'] == name)
                    self.assertEqual(health['possible_double_fire'], flagged)
                    self.assertFalse(health['is_overdue'])

    def test_the_inventory_watch_step_is_a_conditional_daily_job(self):
        """SBOM-01 phase 2: `inventory_match_sweep` returns before its claim while its switch is off and no Inventory
        Watch finding is left, so it is conditional (with its reason), never on a cadence."""
        self.assertIn('inventory_match_sweep', KNOWN_DAILY_JOBS)
        self.assertIn('INVENTORY_MATCH_FINDINGS_ENABLED', CONDITIONAL_JOBS['inventory_match_sweep'])
        self.assertNotIn('inventory_match_sweep', JOB_EXPECTED_INTERVAL_SECONDS)
        self.assertNotIn('inventory_match_sweep', BOOT_ONLY_JOBS)

    def test_orphaned_running_job_is_marked_failed(self):
        """A worker can die after inserting the running row but before the
        job_run() finally block. The panel must not show that orphan forever."""
        now = datetime.now(timezone.utc)
        orphan = ScheduledJobRun(
            job_name='no_fix_auto_ra',
            started_at=now - timedelta(hours=3),
            status='running',
        )
        db.session.add(orphan)
        db.session.commit()

        summary = get_scheduled_jobs_health()
        health = next(item for item in summary if item['job_name'] == 'no_fix_auto_ra')

        self.assertEqual(health['last_run'].status, 'failed')
        self.assertIsNotNone(health['last_run'].finished_at)
        self.assertIn('marked stale', health['last_run'].error)

    def test_fast_job_normal_cadence_not_flagged_double_fire(self):
        """Regression: process_pending_notifications runs every 5s by design
        (app.py). A fixed 60s threshold flagged every single run pair as
        double-fire, permanently, for this job. Two runs 5s apart — its
        normal cadence — must not be flagged."""
        now = datetime.now(timezone.utc)
        for i in range(5):
            db.session.add(ScheduledJobRun(
                job_name='process_pending_notifications',
                started_at=now - timedelta(seconds=5 * i),
                finished_at=now - timedelta(seconds=5 * i) + timedelta(milliseconds=20),
                status='success'
            ))
        db.session.commit()

        summary = get_scheduled_jobs_health()
        health = next(item for item in summary if item['job_name'] == 'process_pending_notifications')
        self.assertFalse(health['possible_double_fire'])

    def test_fast_job_true_duplicate_still_flagged(self):
        """A genuine near-simultaneous duplicate of a fast job (well inside
        its own expected interval) must still be caught."""
        now = datetime.now(timezone.utc)
        db.session.add(ScheduledJobRun(
            job_name='process_pending_notifications', started_at=now, status='success'
        ))
        db.session.add(ScheduledJobRun(
            job_name='process_pending_notifications', started_at=now - timedelta(seconds=1), status='success'
        ))
        db.session.commit()

        summary = get_scheduled_jobs_health()
        health = next(item for item in summary if item['job_name'] == 'process_pending_notifications')
        self.assertTrue(health['possible_double_fire'])

    def test_daily_job_normal_cadence_not_flagged_double_fire(self):
        """Regression: sla_digest/auto_risk_acceptance run once/day. Two
        runs ~24h apart (a clean daily history) must not be flagged, even
        though 24h > the old fixed 60s threshold would have already passed —
        the real regression was the reverse (see summary_overdue test for the
        true-positive case); this guards the boundary isn't accidentally
        made too tight in the other direction."""
        now = datetime.now(timezone.utc)
        for i in range(3):
            db.session.add(ScheduledJobRun(
                job_name='sla_digest',
                started_at=now - timedelta(hours=24 * i),
                finished_at=now - timedelta(hours=24 * i) + timedelta(seconds=30),
                status='success'
            ))
        db.session.commit()

        summary = get_scheduled_jobs_health()
        health = next(item for item in summary if item['job_name'] == 'sla_digest')
        self.assertFalse(health['possible_double_fire'])

    def test_daily_job_close_duplicate_flagged(self):
        """A daily job firing twice a few hours apart (well inside its 24h
        expected interval) should still be flagged."""
        now = datetime.now(timezone.utc)
        db.session.add(ScheduledJobRun(job_name='auto_risk_acceptance', started_at=now, status='success'))
        db.session.add(ScheduledJobRun(
            job_name='auto_risk_acceptance', started_at=now - timedelta(hours=2), status='success'
        ))
        db.session.commit()

        summary = get_scheduled_jobs_health()
        health = next(item for item in summary if item['job_name'] == 'auto_risk_acceptance')
        self.assertTrue(health['possible_double_fire'])

    def test_high_frequency_job_double_fire_scan_is_not_quadratic(self):
        """Regression: the double-fire scan previously compared every pair
        of runs in the last 24h (O(n^2)). process_pending_notifications
        runs every 5s in production and accumulates ~17k rows/day, which
        made this page hang past the gunicorn worker timeout. Simulate a
        representative volume and assert the summary still computes
        quickly, with no double-fire falsely flagged for normal 5s cadence."""
        import time
        now = datetime.now(timezone.utc)
        runs = [
            ScheduledJobRun(
                job_name='process_pending_notifications',
                started_at=now - timedelta(seconds=5 * i),
                finished_at=now - timedelta(seconds=5 * i) + timedelta(milliseconds=20),
                status='success'
            )
            for i in range(3000)
        ]
        db.session.bulk_save_objects(runs)
        db.session.commit()

        started = time.monotonic()
        summary = get_scheduled_jobs_health()
        elapsed = time.monotonic() - started

        self.assertLess(elapsed, 5.0, "get_scheduled_jobs_health() took too long -- likely reintroduced an O(n^2) scan")
        health = next(item for item in summary if item['job_name'] == 'process_pending_notifications')
        self.assertFalse(health['possible_double_fire'])
        self.assertEqual(health['runs_count_7d'], 3000)

    def test_admin_ui_job_health_route(self):
        from datetime import datetime, timedelta, timezone
        from models.native import NativeLifecycleOutbox
        db.session.add(NativeLifecycleOutbox(
            event_type='reopened', event_key='jh-stale-1', destination='issue',
            payload_json='{}', status=NativeLifecycleOutbox.STATUS_PENDING,
            created_at=datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=25),
        ))
        db.session.commit()
        self.login_admin()
        res = self.client.get('/config/job-health')
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Real-time status, execution duration", res.data)
        self.assertIn(b"Background Scheduled Jobs", res.data)
        self.assertIn(b"data-delivery-queue", res.data)
        self.assertIn(b'data-outbox-destination="issue" data-outbox-attention="true"', res.data)


def registry_problems(known, cadence, conditional, boot_only, recorded):
    """What is wrong with a Job Health registry, by kind; every list is empty when it is sound.

    A listed job is exactly one of: on a cadence, conditional (and says why), or boot-only. In two of them it
    would be both checked for being overdue and exempt from it; in none, it would fall back to a one-hour
    cadence. `recorded` is the set of names some job_run() records."""
    kinds = {name: [kind for kind, names in (('cadence', cadence), ('conditional', conditional),
                                             ('boot only', boot_only)) if name in names]
             for name in known}
    return {
        'not exactly one of cadence, conditional, boot only': sorted(n for n, k in kinds.items() if len(k) != 1),
        'conditional without a reason': sorted(n for n, why in conditional.items() if not str(why or '').strip()),
        'entry for a job that is not listed': sorted((set(cadence) | set(conditional) | set(boot_only)) - set(known)),
        'listed, but no job_run() records it': sorted(set(known) - set(recorded)),
    }


class TestJobHealthRegistryFollowsTheCode(unittest.TestCase):
    """The registry is hand-kept, and it drifted: five names that schedules record (advisory_intel_fetch,
    advisory_content_sweep, scan_stream_auto_adopt, scan_stream_auto_close, db_connection_watch) were missing, so
    each dropped off the panel 24 hours after its last run and could never show as overdue. This reads the code.
    Every listed job then says how it behaves: a cadence, conditional with a reason, or boot-only."""

    SOURCES = ('app.py', 'routes', 'services', 'utils')

    @classmethod
    def recorded_job_names(cls):
        """({name: file} for every job_run(<literal or module-level string constant>), [calls it cannot read])."""
        found, unreadable = {}, []
        for source in cls.SOURCES:
            path = ROOT / source
            for file in ([path] if path.is_file() else sorted(path.rglob('*.py'))):
                tree = ast.parse(file.read_text(encoding='utf-8'))
                constants = {target.id: node.value.value
                             for node in tree.body
                             if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant)
                             and isinstance(node.value.value, str)
                             for target in node.targets if isinstance(target, ast.Name)}
                for node in ast.walk(tree):
                    if not (isinstance(node, ast.Call) and node.args
                            and getattr(node.func, 'id', getattr(node.func, 'attr', None)) == 'job_run'):
                        continue
                    name = node.args[0]
                    if isinstance(name, ast.Constant) and isinstance(name.value, str):
                        found.setdefault(name.value, file.name)
                    elif isinstance(name, ast.Name) and name.id in constants:
                        found.setdefault(constants[name.id], file.name)
                    elif not isinstance(name, ast.JoinedStr):
                        # An f-string is a name built per run (services/retro_service.py: retro_<kind>), not a
                        # schedule. Anything else cannot be read here.
                        unreadable.append(f'{file.name}:{node.lineno}')
        return found, unreadable

    def test_every_recorded_job_is_registered(self):
        found, unreadable = self.recorded_job_names()
        self.assertEqual(unreadable, [], 'job_run() names this check cannot read: pass a string literal or a '
                                         'module-level string constant from the same file')
        missing = {name: file for name, file in found.items() if name not in KNOWN_DAILY_JOBS}
        self.assertEqual(missing, {}, 'job_run names missing from KNOWN_DAILY_JOBS in '
                                      'services/job_health_service.py (add them there, and a cadence in '
                                      'JOB_EXPECTED_INTERVAL_SECONDS or an entry in CONDITIONAL_JOBS)')

    def test_every_listed_job_has_a_cadence_or_is_conditional_with_a_reason(self):
        found, _ = self.recorded_job_names()
        problems = {kind: names for kind, names in registry_problems(
            KNOWN_DAILY_JOBS, JOB_EXPECTED_INTERVAL_SECONDS, CONDITIONAL_JOBS, BOOT_ONLY_JOBS, found).items()
            if names}
        self.assertEqual(problems, {}, 'see the comments above KNOWN_DAILY_JOBS in services/job_health_service.py')

    def test_every_double_fire_window_belongs_to_a_listed_job(self):
        self.assertEqual(set(DOUBLE_FIRE_WINDOW_SECONDS) - set(KNOWN_DAILY_JOBS), set())

    def test_the_intel_feed_run_names_are_read_from_the_client_module(self):
        """INT-03 K17: `job_run(FETCH_JOB_NAME)` and `job_run(CHECK_JOB_NAME)`, one `with` each, constants of
        services/intel_feed_client.py: this check reads them there, and the registry lists both."""
        found, unreadable = self.recorded_job_names()
        self.assertEqual(unreadable, [])
        self.assertEqual({name: found.get(name) for name in ('intel_feed_fetch', 'intel_feed_check')},
                         {'intel_feed_fetch': 'intel_feed_client.py', 'intel_feed_check': 'intel_feed_client.py'})

    def test_the_check_goes_red_on_both_on_neither_and_on_a_missing_reason(self):
        sound = registry_problems(['cron', 'quiet', 'boot'], {'cron': 60}, {'quiet': 'runs only when there is work'},
                                  {'boot'}, {'cron', 'quiet', 'boot'})
        self.assertEqual({kind: names for kind, names in sound.items() if names}, {})
        broken = registry_problems(
            ['both', 'neither', 'quiet', 'cold', 'ok'],
            {'both': 60, 'ok': 60, 'cold': 60, 'stray': 60},
            {'both': 'two answers', 'quiet': '  ', 'orphan': 'not listed'},
            set(),
            {'both', 'neither', 'quiet', 'ok'})
        self.assertEqual(broken, {
            'not exactly one of cadence, conditional, boot only': ['both', 'neither'],
            'conditional without a reason': ['quiet'],
            'entry for a job that is not listed': ['orphan', 'stray'],
            'listed, but no job_run() records it': ['cold'],
        })


class TestSettingsEncryptionCard(unittest.TestCase):
    """SEC-24 part A3: the settings encryption card of Job Health (services/job_health_service.py
    get_settings_encryption_health): `admin` only, names and counts, never a value. Keys and values are made up."""

    KEY = '0123456789abcdef' * 4
    OTHER_KEY = 'fedcba9876543210' * 4
    PLAIN = 'made-up-token-5555-not-real'

    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.client = self.app.test_client()
        db.create_all()
        for uid, role in (('se-admin', 'admin'), ('se-secadmin', 'sec_admin')):
            user = User(id=uid, name=uid, email=f'{uid}@test.com')
            user.role = role
            db.session.add(user)
        db.session.commit()
        # Cleanups run last-registered first: the keys are loaded again AFTER the environment is back, so the suite's key
        # is what the next test on this worker finds loaded (the other order left this class's key loaded).
        self.addCleanup(secret_seal.load_keys)
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.use_keys(self.KEY)

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def use_keys(self, current=None, previous=None):
        os.environ.pop(secret_seal.KEY_ENV, None)
        os.environ.pop(secret_seal.PREVIOUS_KEY_ENV, None)
        if current is not None:
            os.environ[secret_seal.KEY_ENV] = current
        if previous is not None:
            os.environ[secret_seal.PREVIOUS_KEY_ENV] = previous
        secret_seal.load_keys()

    def put(self, name, value, is_secret=True):
        db.session.add(SystemSetting(key=name, value=value, is_secret=is_secret))
        db.session.commit()

    def page(self, uid='se-admin'):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return self.client.get('/config/job-health')

    def test_admin_sees_the_key_and_the_counts_and_no_value(self):
        self.put('INTEGRATION_CONNECTION_1_SECRET', secret_seal.seal('INTEGRATION_CONNECTION_1_SECRET', self.PLAIN))
        self.put('INTEGRATION_CONNECTION_2_SECRET', self.PLAIN)
        self.put('INTEGRATION_CONNECTION_3_SECRET', 'sealed:v1:deadbeef:' + 'A' * 40)
        response = self.page()
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('data-settings-encryption="present"', html)
        self.assertIn(f'(key ID {secret_seal.key_status().current_kid})', html)
        for kind in ('sealed', 'pending', 'unreadable', 'previous_key'):
            self.assertIn(f'data-settings-encryption-count="{kind}"', html)
        self.assertRegex(html, r'data-settings-encryption-count="sealed"><span>[^<]*</span> <strong>1</strong>')
        self.assertRegex(html, r'data-settings-encryption-count="pending"><span>[^<]*</span> <strong>1</strong>')
        self.assertRegex(html, r'data-settings-encryption-count="unreadable"><span>[^<]*</span> <strong>1</strong>')
        self.assertIn('INTEGRATION_CONNECTION_2_SECRET', html)
        self.assertIn('INTEGRATION_CONNECTION_3_SECRET (unknown_key)', html)
        self.assertIn('data-settings-encryption-note="unreadable"', html)
        for hidden in (self.PLAIN, self.KEY, 'sealed:v1:'):
            self.assertNotIn(hidden, html)

    def test_no_key_and_a_malformed_key_are_named(self):
        self.use_keys(None)
        html = self.page().get_data(as_text=True)
        self.assertIn('data-settings-encryption="absent"', html)
        self.assertIn('data-settings-encryption-note="absent"', html)
        self.use_keys('not-a-key')
        html = self.page().get_data(as_text=True)
        self.assertIn('data-settings-encryption="malformed"', html)
        self.assertNotIn('not-a-key', html)

    def test_a_previous_key_no_row_needs_is_called_removable(self):
        self.use_keys(self.KEY, previous=self.OTHER_KEY)
        html = self.page().get_data(as_text=True)
        self.assertIn('data-settings-encryption-note="previous-removable"', html)

    def test_sec_admin_opens_the_page_and_sees_no_card(self):
        self.put('INTEGRATION_CONNECTION_2_SECRET', self.PLAIN)
        response = self.page('se-secadmin')
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn('data-settings-encryption', html)
        self.assertNotIn('INTEGRATION_CONNECTION_2_SECRET', html)

    def test_a_card_that_cannot_be_read_leaves_the_rest_of_the_page(self):
        with mock.patch('services.settings_secrets_service.inventory', side_effect=RuntimeError('boom text')):
            response = self.page()
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn('data-settings-encryption', html)
        self.assertNotIn('boom text', html)
        self.assertIn('Background Scheduled Jobs', html)

    def test_the_card_is_not_a_job_and_is_not_in_the_job_registry(self):
        from services.job_health_service import get_settings_encryption_health
        card = get_settings_encryption_health()
        self.assertEqual(card['state'], 'present')
        self.assertNotIn('settings_encryption', KNOWN_DAILY_JOBS)
        self.assertNotIn('settings_encryption', JOB_EXPECTED_INTERVAL_SECONDS)


if __name__ == '__main__':
    unittest.main()
