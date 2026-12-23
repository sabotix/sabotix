"""OPS-03 parts 1 and 3: the factory's scheduler modes, the watchdog tick, and the scheduler card on Job Health.

Plan: internal plan OPS-03, sections 3.2, 3.6 and 3.9; decisions K7 (the existing
`DISABLE_SCHEDULER` flag turns the embedded scheduler off), K11 (the leader card; the `scheduled_job_run.host` column is
migration 200, tests/test_migration_200_job_run_host.py) and K13 (the watchdog tick).

The first release changes nothing in production: the web pods set no flag, so `create_app()` competes for the same
lock, with the same key, lease and client, starts the scheduler through flask_apscheduler as before, and registers the
same jobs with the same triggers. The one new job is the watchdog, which touches only memory and the cache.
`EmbeddedModeUnchangedTest` holds the code to that.
"""
import os
import signal
import sys
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import scheduler_runtime as runtime
from tests.test_scheduler_lock import _track_created_apps

#: The jobs the scheduler registered before OPS-03 (next-train 8782b71d, services/schedule.py TIMETABLE).
JOBS_BEFORE_OPS_03 = {
    'pending_notifications_job', 'ai_review_jobs_job', 'ai_review_catchup_job', 'scan_schedule_dispatch_job',
    'manual_scan_reconcile_job', 'issue_delivery_job', 'db_connection_watch_job', 'take_snapshot_job',
    'refresh_renovate_job', 'stale_scan_check_job', 'keycloak_sync_job', 'issue_sync_job', 'weekly_reports_job',
    'ra_expiration_check_job', 'sla_outcome_freeze_job', 'prune_snapshots_job', 'intel_chain_job',
    'parser_health_job', 'review_case_sweep_job', 'scan_stream_auto_adopt_job', 'stream_upload_health_job',
    'sla_breach_digest_job',
}

#: Jobs added after OPS-03: INTG-09 part A1's tracker poll and part D's webhook dispatch, LOGIN-05's probe,
#: RPT-01's scan report queue, RPT-04's scheduled scan reports, RPT-02's report file retention and its scan metadata
#: backfill, INTG-12 part A's issue rules, ISSUE-EVENTS-01 part C's rule hints and PROD-05-C2's licence lock
#: notice, PERF-2c's snapshot rollup and TOK-SELF-01's token expiry notice.
JOBS_ADDED_AFTER_OPS_03 = {'issue_rules_job', 'issue_rule_hints_job', 'tracker_poll_job', 'webhook_dispatch_job', 'login_probe_job',
                           'scan_report_jobs_job',
                           'scan_report_schedule_job', 'scan_report_maintenance_job', 'scan_metadata_backfill_job',
                           'licence_lock_mail_job', 'snapshot_rollup_job',
                           'api_token_expiry_notice_job'}


def _fake_redis(acquire_result):
    # spec: a plain MagicMock also has `close`, and the exit hook would take it for the file lock.
    lock = MagicMock(spec=['acquire', 'extend', 'release'])
    lock.acquire.return_value = acquire_result
    client = MagicMock()
    client.lock.return_value = lock
    return client, lock


class _FactoryCase(unittest.TestCase):
    """create_app() with a fake Valkey, recorded threads and flask_apscheduler's start() recorded, not run."""

    ENV = {'DISABLE_SCHEDULER': '', 'VALKEY_URL': 'redis://fake-host:6379/0', 'CACHE_REDIS_URL': '', 'REDIS_URL': ''}

    def setUp(self):
        runtime.reset()
        self.addCleanup(runtime.reset)
        env = patch.dict(os.environ, self.ENV)
        env.start()
        self.addCleanup(env.stop)
        _track_created_apps(self)

    def create(self, acquire_result=True, env=None, **factory_kwargs):
        client, lock = _fake_redis(acquire_result)
        self.client, self.lock = client, lock
        self.thread_cls = MagicMock(name='Thread')
        patches = [patch('redis.Redis.from_url', return_value=client),
                   patch('services.rate_limiter.init_rate_limiter'),
                   patch('app.threading.Thread', self.thread_cls),
                   patch('flask_apscheduler.APScheduler.start'),
                   patch('fcntl.lockf'),
                   patch('signal.signal')]
        if env:
            patches.append(patch.dict(os.environ, env))
        started = [p.start() for p in patches]
        for p in patches:
            self.addCleanup(p.stop)
        self.flask_start, self.lockf, self.set_signal = started[3], started[4], started[5]
        from app import create_app
        return create_app(**factory_kwargs)

    def thread_targets(self):
        return [getattr(c.kwargs.get('target'), '__name__', None) for c in self.thread_cls.call_args_list]

    def scheduler_file_lock_calls(self):
        return [c for c in self.lockf.call_args_list if getattr(c.args[0], 'name', '') == '/tmp/scheduler.lock']

    def assert_nothing_competed_or_started(self, app):
        self.client.lock.assert_not_called()
        self.lock.acquire.assert_not_called()
        self.assertEqual(self.scheduler_file_lock_calls(), [])
        self.flask_start.assert_not_called()
        self.assertEqual(self.thread_cls.call_args_list, [])
        self.assertEqual([c for c in self.set_signal.call_args_list if c.args[0] == signal.SIGTERM], [])
        self.assertFalse(app.apscheduler.running)
        self.assertEqual(app.apscheduler.get_jobs(), [])
        self.assertFalse(runtime.is_leader())
        self.assertTrue(callable(app.extensions['secops_scheduler']), 'the process still gets its start hook')


class SchedulerModeTest(_FactoryCase):
    """Part 1 and K7."""

    def test_disable_scheduler_competes_for_no_lock_and_starts_nothing(self):
        app = self.create(env={'DISABLE_SCHEDULER': '1'})
        self.assert_nothing_competed_or_started(app)

    def test_embedded_false_turns_it_off_without_the_variable(self):
        app = self.create(embedded_scheduler=False)
        self.assert_nothing_competed_or_started(app)

    def test_embedded_true_turns_it_on_despite_the_variable(self):
        self.create(env={'DISABLE_SCHEDULER': '1'}, embedded_scheduler=True)
        self.lock.acquire.assert_called_once_with(blocking=False)
        self.flask_start.assert_called_once_with()

    def test_the_hook_registers_every_job_and_starts_the_scheduler_it_is_given(self):
        """What the scheduler process calls: the same jobs, started through the `start` it passes."""
        app = self.create(embedded_scheduler=False)
        start = MagicMock(name='BackgroundScheduler.start')
        app.extensions['secops_scheduler'](start=start)
        start.assert_called_once_with()
        self.flask_start.assert_not_called()
        from services.schedule import TIMETABLE
        self.assertEqual({job.id for job in app.apscheduler.get_jobs()}, set(TIMETABLE))
        self.assertTrue(runtime.is_leader())
        # The embedded mode's lock, heartbeat and SIGTERM hook are not part of it.
        self.lock.acquire.assert_not_called()
        self.assertNotIn('lock_heartbeat', self.thread_targets())
        self.assertEqual([c for c in self.set_signal.call_args_list if c.args[0] == signal.SIGTERM], [])


class EmbeddedModeUnchangedTest(_FactoryCase):
    """Why production is unchanged by this release: its web pods set no flag, and this is what they do."""

    def test_same_lock_same_start_same_jobs(self):
        app = self.create(acquire_result=True)
        # The lock: same key, lease and client options as before.
        self.client.lock.assert_called_once_with('secops_scheduler_lock', timeout=60, thread_local=False)
        self.lock.acquire.assert_called_once_with(blocking=False)
        self.assertIn('lock_heartbeat', self.thread_targets())
        self.assertEqual(len([c for c in self.set_signal.call_args_list if c.args[0] == signal.SIGTERM]), 1)
        # Started through flask_apscheduler, as before (the process alone uses BackgroundScheduler.start).
        self.flask_start.assert_called_once_with()
        # The jobs: the ones before OPS-03, with their triggers, plus the watchdog.
        from apscheduler.triggers.cron import CronTrigger
        from apscheduler.triggers.interval import IntervalTrigger
        from services import schedule
        jobs = {job.id: job for job in app.apscheduler.get_jobs()}
        self.assertEqual(set(jobs) - {'scheduler_watchdog_job'}, JOBS_BEFORE_OPS_03 | JOBS_ADDED_AFTER_OPS_03)
        for job_id in JOBS_BEFORE_OPS_03:
            with self.subTest(job_id):
                kind, fields = schedule.trigger_of(job_id)
                if kind == 'interval':
                    self.assertIsInstance(jobs[job_id].trigger, IntervalTrigger)
                    self.assertEqual(jobs[job_id].trigger.interval.total_seconds(), fields['seconds'])
                else:
                    self.assertIsInstance(jobs[job_id].trigger, CronTrigger)
                    self.assertEqual(jobs[job_id].misfire_grace_time, schedule.MISFIRE_GRACE_SECONDS)
        watchdog = jobs['scheduler_watchdog_job']
        self.assertIsInstance(watchdog.trigger, IntervalTrigger)
        self.assertEqual(watchdog.trigger.interval.total_seconds(), 30)
        self.assertEqual(runtime.mode(), runtime.MODE_EMBEDDED)

    def test_a_worker_that_loses_the_lock_still_waits_for_it_and_never_tries_the_file_lock(self):
        self.create(acquire_result=False)
        self.assertIn('_reclaim_lock_in_background', self.thread_targets())
        self.assertEqual(self.scheduler_file_lock_calls(), [])
        self.flask_start.assert_not_called()

    def test_without_valkey_the_file_lock_is_still_the_fallback(self):
        self.create(env={'VALKEY_URL': ''})
        self.assertEqual(len(self.scheduler_file_lock_calls()), 1)
        self.flask_start.assert_called_once_with()


class WatchdogTest(_FactoryCase):
    """K13 and the source of the Job Health card: the tick writes the leader record, nothing else."""

    def test_the_tick_updates_the_watchdog_and_the_leader_record(self):
        # Without Valkey (file lock, SimpleCache): the fake Valkey client of the other tests cannot hold a value.
        app = self.create(env={'VALKEY_URL': ''})
        cache = app.config['CACHE']
        cache.delete(runtime.LEADER_CACHE_KEY)
        self.assertIsNone(cache.get(runtime.LEADER_CACHE_KEY))
        with patch('models.db.session') as session:
            app.apscheduler.get_job('scheduler_watchdog_job').func()
        self.assertEqual(session.mock_calls, [], 'the tick writes no database row')
        record = cache.get(runtime.LEADER_CACHE_KEY)
        self.assertEqual(record['mode'], runtime.MODE_EMBEDDED)
        self.assertEqual(record['pid'], os.getpid())
        self.assertIsNotNone(record['since'])
        self.assertIsNotNone(record['heartbeat_at'])
        self.assertLess(runtime.tick_age(), 5)
        self.assertEqual(set(record), {'host', 'pid', 'mode', 'since', 'heartbeat_at', 'version'})


class JobHealthCardTest(unittest.TestCase):
    """Part 3, K11: which process runs the scheduler, or that none does."""

    @classmethod
    def setUpClass(cls):
        from app import create_app
        from models import db, User
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        with cls.app.app_context():
            if not db.session.get(User, 'ops03-admin'):
                admin = User(id='ops03-admin', name='Admin', email='ops03-admin@test.com')
                admin.role = 'admin'
                db.session.add(admin)
                db.session.commit()
            db.session.remove()

    def setUp(self):
        self.cache = self.app.config['CACHE']
        self.cache.delete(runtime.LEADER_CACHE_KEY)
        self.cache.delete(runtime.CANDIDATE_CACHE_KEY)
        self.addCleanup(self.cache.delete, runtime.LEADER_CACHE_KEY)
        self.addCleanup(self.cache.delete, runtime.CANDIDATE_CACHE_KEY)
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'ops03-admin'
            sess['_fresh'] = True

    def page(self):
        response = self.client.get('/config/job-health')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_leader(self):
        now = datetime(2026, 10, 4, 9, 30, tzinfo=timezone.utc)
        self.cache.set(runtime.LEADER_CACHE_KEY, {
            'host': 'example-dashboard-scheduler-abc', 'pid': 7, 'mode': 'process',
            'since': now - timedelta(hours=2), 'heartbeat_at': now, 'version': '0.8.1'}, timeout=90)
        page = self.page()
        self.assertIn('data-scheduler-status="leader"', page)
        self.assertIn('data-scheduler-leader="example-dashboard-scheduler-abc:7"', page)
        self.assertIn('Running in its own process', page)
        self.assertIn('2026-10-04 07:30:00 UTC', page)
        self.assertIn('2026-10-04 09:30:00 UTC', page)

    def test_embedded_leader(self):
        self.cache.set(runtime.LEADER_CACHE_KEY, {'host': 'web-1', 'pid': 9, 'mode': 'embedded', 'since': None,
                                                  'heartbeat_at': None, 'version': None}, timeout=90)
        self.assertIn('Running in a web worker', self.page())

    def test_no_scheduler_when_the_cache_is_shared(self):
        with patch.dict(self.app.config, {'CACHE_TYPE': 'redis'}):
            page = self.page()
        self.assertIn('data-scheduler-status="none"', page)
        self.assertIn('No scheduler is running', page)

    def test_not_known_with_a_cache_per_process(self):
        page = self.page()
        self.assertIn('data-scheduler-status="unknown"', page)
        self.assertIn('every process has its own cache', page)

    def test_a_process_waiting_for_the_schema_names_the_missing_migrations(self):
        self.cache.set(runtime.CANDIDATE_CACHE_KEY, {'host': 'sched-1', 'pid': 1, 'state': 'waiting_for_schema',
                                                     'pending': ['200_new', '201_newer'], 'at': None}, timeout=90)
        with patch.dict(self.app.config, {'CACHE_TYPE': 'redis'}):
            page = self.page()
        self.assertIn('data-scheduler-candidate="waiting_for_schema"', page)
        self.assertIn('200_new, 201_newer', page)

    def test_a_standby_process(self):
        self.cache.set(runtime.LEADER_CACHE_KEY, {'host': 'web-1', 'pid': 9, 'mode': 'embedded', 'since': None,
                                                  'heartbeat_at': None, 'version': None}, timeout=90)
        self.cache.set(runtime.CANDIDATE_CACHE_KEY, {'host': 'sched-1', 'pid': 1, 'state': 'standby',
                                                     'pending': [], 'at': None}, timeout=90)
        page = self.page()
        self.assertIn('data-scheduler-candidate="standby"', page)
        self.assertIn('is on standby', page)


class UnderlyingStartTest(unittest.TestCase):
    """Section 1.3.7 and risk 11: flask_apscheduler's start() does nothing under FLASK_DEBUG outside the reloader's
    child; the process starts APScheduler itself, so it runs there too. Threads the hook starts (the startup runs) are
    recorded, not run; the scheduler is shut down by the test."""

    def setUp(self):
        runtime.reset()
        self.addCleanup(runtime.reset)

    def test_the_process_starts_the_scheduler_under_flask_debug(self):
        from services import scheduler_process as sp
        with patch.dict(os.environ, {'FLASK_DEBUG': '1', 'WERKZEUG_RUN_MAIN': '', 'VALKEY_URL': '',
                                     'CACHE_REDIS_URL': '', 'REDIS_URL': ''}):
            import app as app_module
            self.assertFalse(app_module._scheduler_starts_in_this_process(),
                             "flask_apscheduler's own start() would return without starting here")
            from app import create_app
            app = create_app(embedded_scheduler=False)
            health = sp.Health()
            process = sp.build_process(app, health, threading.Event())
            self.assertIsNone(process.lock, 'no Valkey URL: no lock')
            underlying = app.apscheduler.scheduler
            self.addCleanup(lambda: underlying.running and underlying.shutdown(wait=False))
            with patch('app.threading.Thread'):
                self.assertTrue(process._wait_for_schema(), 'the test schema is migrated')
                process._become_leader()
        self.assertTrue(underlying.running)
        self.assertEqual(health.state, sp.LEADER)
        self.assertEqual(runtime.mode(), runtime.MODE_EMBEDDED, 'only main() switches the mode')
        self.assertIsNotNone(underlying.get_job('scheduler_watchdog_job'))
        process.stop.set()
        self.assertEqual(process._shutdown(), 0)
        self.assertFalse(underlying.running)


if __name__ == '__main__':
    unittest.main()
