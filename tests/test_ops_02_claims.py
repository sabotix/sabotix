"""OPS-02 part A: per-run claims for the scheduled jobs that had none, the time-window claim's tolerance (R8), and the
cron jobs' misfire grace (R9). Plan: internal plan OPS-02.

The scheduler rule: the boot-time scheduler lock is not a per-run guard, so every periodic job claims its slot on
each run. The weekly reports, the weekly prune, the snapshot, the Keycloak sync, the issue sync and the Renovate
refresh did not: a second scheduler (a boot race, or two pods during a rollover) e-mailed every manager and developer
twice and ran the rest twice. The scheduled jobs are called the way the scheduler calls them: `create_app()` with the
lock taken and the scheduler never started (the pattern of test_bug_07_ra_revalidation_producer).
"""
import os
import sys
import threading
import unittest
from datetime import date, datetime, time, timedelta, timezone
from unittest.mock import patch
from zoneinfo import ZoneInfo

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

T0 = datetime(2026, 9, 30, 12, 0, 0, tzinfo=timezone.utc)
#: When the two weekly reports are due by default (part B, S4: Mail settings), Monday, Turkey time.
MANAGER_DUE, DEVELOPER_DUE = 5, 8


def report_due(hour, weeks_ahead=3):
    """A second past `hour`:00 on a Monday weeks ahead of the real clock, in UTC: runs are stamped with the real
    time, and a run recorded after a report's time counts as that week's report."""
    ist = ZoneInfo('Europe/Istanbul')
    today = datetime.now(ist).date()
    monday = today - timedelta(days=today.weekday()) + timedelta(weeks=weeks_ahead)
    return datetime.combine(monday, time(hour, 0, 1), tzinfo=ist).astimezone(timezone.utc)


class _DbCase(unittest.TestCase):
    """The module's schema (reset once per module by conftest) and an app without a scheduler. No per-test schema
    reset: the scheduled-job classes below keep one app for the whole class."""

    def setUp(self):
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db, ScheduledJobClaim, StaleNotification
        self.db = db
        db.create_all()
        db.session.query(ScheduledJobClaim).delete()
        db.session.query(StaleNotification).delete()
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()


class TimeWindowToleranceTest(_DbCase):
    """R8. The window was compared with a strict `<` against a length equal to the job's interval, measured from the
    claiming run's start: a tick that started a moment earlier than the previous one lost its own slot and waited a
    whole tick more (production: reconcile once per 154 s against a 120 s setting)."""

    def test_the_reconcile_tick_a_moment_early_still_wins(self):
        from services.scan_runner_service import _claim_reconcile_slot
        self.assertTrue(_claim_reconcile_slot(self.db.session, T0, 120))
        # The next on-time tick, two 60-second ticks later, started 50 ms earlier after its own start than this one.
        self.assertTrue(_claim_reconcile_slot(self.db.session, T0 + timedelta(seconds=119.95), 120))

    def test_a_second_worker_in_the_same_window_still_loses(self):
        from services.scan_runner_service import _claim_reconcile_slot
        self.assertTrue(_claim_reconcile_slot(self.db.session, T0, 120))
        for seconds in (0, 1, 30, 60, 100):     # the same moment, and every tick of a 60-second loop in the window
            with self.subTest(seconds=seconds):
                self.assertFalse(_claim_reconcile_slot(self.db.session, T0 + timedelta(seconds=seconds), 120))

    def test_the_db_connection_watch_tick_a_moment_early_still_wins(self):
        """OPS-01's 5-minute watch on a 5-minute tick: it ran every 5 or 10 minutes, about every 7.5 on average."""
        from services.db_connection_service import run_connection_watch
        self.assertIsNotNone(run_connection_watch(self.app, now=T0))
        self.assertIsNone(run_connection_watch(self.app, now=T0 + timedelta(seconds=30)))       # same window
        self.assertIsNotNone(run_connection_watch(self.app, now=T0 + timedelta(seconds=299.9)))  # next tick, early

    def test_the_dry_run_window_keeps_its_length(self):
        from services.advisory_content_service import claim_dry_run_slot
        self.assertTrue(claim_dry_run_slot(self.db.session, now=T0))
        self.assertFalse(claim_dry_run_slot(self.db.session, now=T0 + timedelta(minutes=9)))
        self.assertTrue(claim_dry_run_slot(self.db.session, now=T0 + timedelta(minutes=9, seconds=45)))

    def test_the_tolerance_is_small(self):
        from services.job_claim_service import window_tolerance_seconds
        self.assertEqual(window_tolerance_seconds(120), 12)       # reconcile: 10% of the window
        self.assertEqual(window_tolerance_seconds(300), 30)       # db watch
        self.assertEqual(window_tolerance_seconds(86400), 30)     # the stale warning's day: never more than 30 s

    def test_the_stale_warning_does_not_slide_an_hour_later(self):
        """The hourly stale check claims a 24-hour window per product from the run's own start; a run a moment
        earlier than yesterday's lost its day and the warning moved an hour later (plan section 2.7.1)."""
        from models.native import NativeProject
        from services.analytics import _claim_stale_notification_slot
        project = NativeProject(name='ops02-stale')
        self.db.session.add(project)
        self.db.session.commit()
        self.assertTrue(_claim_stale_notification_slot(project.id, T0))
        self.assertFalse(_claim_stale_notification_slot(project.id, T0 + timedelta(hours=23)))
        self.assertTrue(_claim_stale_notification_slot(project.id, T0 + timedelta(hours=24, seconds=-2)))


class DateClaimTest(_DbCase):

    def test_one_run_per_date_and_the_next_date_runs(self):
        from services.job_claim_service import claim_date
        day = date(2026, 9, 28)
        self.assertTrue(claim_date(self.db.session, 'ops02-date', day))
        self.assertFalse(claim_date(self.db.session, 'ops02-date', day))
        self.assertTrue(claim_date(self.db.session, 'ops02-date', day + timedelta(days=1)))

    def test_a_week_is_keyed_by_its_monday(self):
        from services.job_claim_service import week_start
        self.assertEqual({week_start(date(2026, 9, 28) + timedelta(days=n)) for n in range(7)}, {date(2026, 9, 28)})
        self.assertEqual(week_start(date(2026, 10, 5)), date(2026, 10, 5))



def scheduler_app():
    """`create_app()` with the scheduler lock taken and the scheduler never started, so every job is registered and
    none runs (test_bug_07's pattern). The startup threads are recorded, not started: they would claim the Keycloak,
    Renovate and issue sync windows in the background, in the middle of whichever test was running."""
    recorded = []
    with patch.dict(os.environ, {'DISABLE_SCHEDULER': '', 'VALKEY_URL': '', 'CACHE_REDIS_URL': '', 'REDIS_URL': ''}), \
            patch('fcntl.lockf'), patch('flask_apscheduler.APScheduler.start'), \
            patch.object(threading.Thread, 'start', lambda thread: recorded.append(thread)):
        from app import create_app
        app = create_app()
    app.config['TESTING'] = True
    startup = {thread._target.__name__: thread._target for thread in recorded if thread._target is not None}
    return app, startup


class _ScheduledJobCase(unittest.TestCase):
    """Calls the registered job the way the scheduler does: `job.func()`."""

    CLAIMS = ('weekly_manager_report', 'weekly_developer_report', 'prune_job_runs', 'take_snapshot',
              'keycloak_sync_job', 'issue_sync', 'renovate_refresh')

    @classmethod
    def setUpClass(cls):
        cls.app, cls.startup = scheduler_app()

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db
        self.clean()

    def clean(self):
        from models import ScheduledJobClaim, ScheduledJobRun
        self.db.session.query(ScheduledJobClaim).filter(ScheduledJobClaim.job_name.in_(self.CLAIMS)).delete(
            synchronize_session=False)
        self.db.session.query(ScheduledJobRun).delete()
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def run_job(self, job_id):
        job = self.app.apscheduler.get_job(job_id)
        self.assertIsNotNone(job, f'{job_id} is registered')
        job.func()

    def runs(self, name):
        from models import ScheduledJobRun
        self.db.session.expire_all()
        return (self.db.session.query(ScheduledJobRun).filter_by(job_name=name)
                .order_by(ScheduledJobRun.id).all())


class WeeklyJobClaimTest(_ScheduledJobCase):
    """R11: the weekly reports and the prune had no per-run claim. Since part B (S4) the two reports are one job that
    checks every five minutes whether a report's day and time (Mail settings) have come, and claims the week first
    (tests/test_ops_02_weekly_reports.py)."""

    def run_reports(self, hour, weeks_ahead=3):
        """The reports' check, run at `hour`:00:01 of a Monday."""
        with patch('services.job_claim_service.utc_now', return_value=report_due(hour, weeks_ahead)):
            self.run_job('weekly_reports_job')

    def test_the_manager_report_goes_out_once_a_week(self):
        from services.report_service import ReportService
        with patch.object(ReportService, 'send_weekly_report', autospec=True, return_value=True) as send:
            self.run_reports(MANAGER_DUE)
            self.run_reports(MANAGER_DUE)    # a second scheduler, the same Monday
            self.assertEqual(send.call_count, 1, 'every manager was e-mailed twice')
            self.run_reports(MANAGER_DUE, weeks_ahead=4)   # next week
            self.assertEqual(send.call_count, 2)
        self.assertEqual(len(self.runs('weekly_manager_report')), 2, 'the process that lost the claim records no run')

    def test_the_developer_report_goes_out_once_a_week(self):
        from services.report_service import ReportService
        with patch.object(ReportService, 'send_all_developer_reports', autospec=True, return_value=True) as send:
            self.run_reports(DEVELOPER_DUE)
            self.run_reports(DEVELOPER_DUE)
        self.assertEqual(send.call_count, 1, 'every developer got two reports')
        self.assertEqual(len(self.runs('weekly_developer_report')), 1)

    def test_a_report_whose_every_send_failed_is_a_failed_run_and_some_is_partial(self):
        """The senders catch their own failures, so job_run saw no exception and recorded success even when every
        send failed. They now report per send into the run's outcome."""
        from services.report_service import ReportService

        def sends(succeeded, failed):
            def fake(service, *args, outcome=None, **kwargs):
                outcome.report(succeeded=succeeded, failed=failed)
                return not failed
            return fake

        for method, hour, name in (('send_weekly_report', MANAGER_DUE, 'weekly_manager_report'),
                                   ('send_all_developer_reports', DEVELOPER_DUE, 'weekly_developer_report')):
            for (succeeded, failed), status in (((0, 3), 'failed'), ((2, 1), 'partial'), ((3, 0), 'success')):
                with self.subTest(job=name, succeeded=succeeded, failed=failed):
                    self.clean()
                    with patch.object(ReportService, method, autospec=True, side_effect=sends(succeeded, failed)):
                        self.run_reports(hour)
                    (run,) = self.runs(name)
                    self.assertEqual(run.status, status)

    def test_the_prune_runs_once_a_week(self):
        with patch('services.analytics.prune_old_snapshots') as snapshots, \
                patch('services.job_health_service.prune_old_job_runs') as job_runs, \
                patch('services.ai_budget_service.prune_expired_cache', return_value=0):
            self.run_job('prune_snapshots_job')
            self.run_job('prune_snapshots_job')
        self.assertEqual((snapshots.call_count, job_runs.call_count), (1, 1))
        self.assertEqual(len(self.runs('prune_job_runs')), 1)


class IntervalJobClaimTest(_ScheduledJobCase):
    """R11: the snapshot and the Keycloak sync had job_run but no claim; the issue sync and the Renovate refresh had
    neither. Each claims its own interval now, and their startup runs claim the same window."""

    def test_one_snapshot_per_window(self):
        with patch('app.take_snapshot') as snapshot:
            self.run_job('take_snapshot_job')
            self.run_job('take_snapshot_job')
        self.assertEqual(snapshot.call_count, 1)
        self.assertEqual(len(self.runs('take_snapshot')), 1)

    def test_one_keycloak_sync_per_window_and_the_startup_run_is_one_of_them(self):
        with patch('services.keycloak_service.KeycloakService.sync_local_users') as sync, patch('time.sleep'):
            self.startup['delayed_keycloak_sync']()
            self.run_job('keycloak_sync_job')     # another scheduler, the same window
        self.assertEqual(sync.call_count, 1)
        self.assertEqual(len(self.runs('keycloak_sync_job')), 1, 'the startup run is recorded, and only once')

    def test_the_issue_sync_is_recorded_and_runs_once_per_window(self):
        with patch('app.STARTUP_ISSUE_SYNC_DELAY_SECONDS', 0):
            self.startup['delayed_issue_sync']()
        self.run_job('issue_sync_job')
        (run,) = self.runs('issue_sync')
        self.assertEqual((run.status, run.items_processed), ('success', 0))

    def test_a_failed_issue_sweep_is_a_failed_run(self):
        with patch('services.issue_sync_service.IssueLink') as links:
            # The sweep reads the linked rows through `query.filter(...).all()` (INTG-02, part A).
            links.query.filter.return_value.all.side_effect = RuntimeError('database went away')
            links.query.all.side_effect = RuntimeError('database went away')
            self.run_job('issue_sync_job')
        (run,) = self.runs('issue_sync')
        self.assertEqual(run.status, 'failed')

    def _renovate(self, enabled, token='app-token'):
        self.app.config['SETTINGS_SERVICE'].set('RENOVATE_REFRESH_ENABLED', '1' if enabled else '0')
        gitlab = self.app.config['GITLAB_SERVICE']
        return (patch.object(gitlab, 'get_app_token', return_value=token),
                patch.object(gitlab, 'get_renovate_mrs', return_value=[]))

    def test_renovate_off_claims_nothing_and_records_nothing(self):
        from models import ScheduledJobClaim
        token, mrs = self._renovate(enabled=False)
        with token as get_token, mrs:
            self.run_job('refresh_renovate_job')
        get_token.assert_not_called()
        self.assertEqual(self.runs('renovate_refresh'), [])
        self.assertIsNone(self.db.session.get(ScheduledJobClaim, 'renovate_refresh'))

    def test_renovate_on_refreshes_once_per_window_and_records_it(self):
        token, mrs = self._renovate(enabled=True)
        with token, mrs as get_mrs, patch('time.sleep'):
            self.startup['delayed_renovate_refresh']()
            self.run_job('refresh_renovate_job')
        self.assertEqual(get_mrs.call_count, 1)
        (run,) = self.runs('renovate_refresh')
        self.assertEqual(run.status, 'success')

    def test_a_refresh_that_could_not_run_is_a_failed_run(self):
        token, mrs = self._renovate(enabled=True, token=None)
        with token, mrs:
            self.run_job('refresh_renovate_job')
        (run,) = self.runs('renovate_refresh')
        self.assertEqual(run.status, 'failed')


class QuietLoopTest(_ScheduledJobCase):
    """R6: an idle tick of the four loops writes no Job Health run (a heartbeat does, every few minutes)."""

    def test_an_idle_tick_of_each_loop_writes_nothing(self):
        from services import job_health_service
        job_health_service._heartbeat_clock.clear()
        idle = {'claimed': 0, 'succeeded': 0, 'failed': 0, 'skipped': 0}
        with patch('services.ai_review_service.process_ai_review_jobs', return_value=idle), \
                patch('services.ai_review_jobs.escalate_stale_jobs', return_value=0):
            for job_id in ('pending_notifications_job', 'ai_review_jobs_job', 'ai_review_catchup_job',
                           'scan_schedule_dispatch_job'):
                self.run_job(job_id)
                self.run_job(job_id)
        for name in ('process_pending_notifications', 'ai_review_jobs', 'ai_review_catchup',
                     'scan_schedule_dispatch'):
            with self.subTest(job=name):
                self.assertEqual(self.runs(name), [])

    def test_a_tick_with_work_is_recorded(self):
        from services import job_health_service
        job_health_service._heartbeat_clock.clear()
        with patch('services.ai_review_service.process_ai_review_jobs',
                   return_value={'claimed': 2, 'succeeded': 1, 'failed': 1, 'skipped': 0}), \
                patch('services.ai_review_jobs.escalate_stale_jobs', return_value=0):
            self.run_job('ai_review_jobs_job')
        (run,) = self.runs('ai_review_jobs')
        self.assertEqual((run.status, run.items_processed), ('partial', 2))


class CronMisfireGraceTest(_ScheduledJobCase):
    """R9: APScheduler's default misfire grace is 1 second. A cron run whose thread started later than that was dropped
    with a "was missed by" warning, and a daily job did not run that day."""

    def test_every_cron_job_may_start_an_hour_late_and_coalesces(self):
        from apscheduler.triggers.cron import CronTrigger
        cron = [job for job in self.app.apscheduler.get_jobs() if isinstance(job.trigger, CronTrigger)]
        self.assertGreaterEqual(len(cron), 15)
        for job in cron:
            with self.subTest(job=job.id):
                self.assertEqual(getattr(job, 'misfire_grace_time', None), 3600)
                self.assertIs(getattr(job, 'coalesce', None), True)

    def test_a_late_run_is_still_one_run(self):
        """The grace lets a delayed run through; the claim still stops a second one the same week."""
        from services.report_service import ReportService
        with patch.object(ReportService, 'send_weekly_report', autospec=True, return_value=True) as send, \
                patch('services.job_claim_service.utc_now', return_value=report_due(MANAGER_DUE)):
            self.run_job('weekly_reports_job')     # the on-time run
            self.run_job('weekly_reports_job')     # the same fire time, delivered late by another scheduler
        self.assertEqual(send.call_count, 1)


if __name__ == '__main__':
    unittest.main()
