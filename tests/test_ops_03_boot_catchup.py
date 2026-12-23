"""OPS-03 part 4 (decision K12 a): the startup catch-up.

A daily job whose slot passed at most MISFIRE_GRACE_SECONDS (an hour) before the scheduler started runs once, a minute
after the start (services/schedule.py: catch_up_time; app.py: `_task`). Before this a restart or a deploy at 05:40 lost
the day's 05:15 run: the new scheduler's first fire was the next slot. The run is an ordinary run: the job's per-run
claim (OPS-02) is still the only thing that stops a second one, so a slot the old scheduler did run does no work twice,
and the 06:15 pass of the intel chain after a catch-up does nothing.

Plan: internal plan OPS-03, section 4, part 4.
"""
import os
import sys
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch
from zoneinfo import ZoneInfo

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import schedule

IST = ZoneInfo('Europe/Istanbul')
UTC = timezone.utc
#: A Wednesday.
DAY = (2026, 10, 7)


def at(hour, minute, second=0, day=DAY):
    return datetime(*day, hour, minute, second, tzinfo=IST)


#: The jobs that catch up: fixed hours, at most once a day.
CATCHING_UP = {
    'ra_expiration_check_job', 'sla_outcome_freeze_job', 'prune_snapshots_job', 'intel_chain_job',
    'parser_health_job', 'review_case_sweep_job', 'scan_stream_auto_adopt_job', 'stream_upload_health_job',
    'sla_breach_digest_job', 'scan_report_schedule_job',
    'scan_report_maintenance_job',      # RPT-02 part 3: report file retention, 04:20, its own day claim
    'scan_metadata_backfill_job',
    'licence_lock_mail_job',            # PROD-05-C2: the lock notice, 08:30, its own day claim
    'snapshot_rollup_job',              # PERF-2c: closed-week snapshot rollup, 04:10, its own day claim
    'api_token_expiry_notice_job',      # TOK-SELF-01: the token expiry e-mail, 08:40, its own day claim and per-token UPDATE
}


class CatchUpRuleTest(unittest.TestCase):

    def test_which_jobs_catch_up(self):
        self.assertEqual({job_id for job_id in schedule.TIMETABLE if schedule.catches_up(job_id)}, CATCHING_UP)

    def test_the_intel_chain(self):
        delay = timedelta(seconds=schedule.CATCH_UP_DELAY_SECONDS)
        self.assertEqual(schedule.CATCH_UP_DELAY_SECONDS, 60)
        # 05:40: the 05:15 slot passed 25 minutes ago.
        self.assertEqual(schedule.catch_up_time('intel_chain_job', at(5, 40)), at(5, 40) + delay)
        # 05:14: the last slot is yesterday's 06:15, long gone; the 05:15 trigger is a minute away.
        self.assertIsNone(schedule.catch_up_time('intel_chain_job', at(5, 14)))
        # 06:20: the 06:15 pass passed five minutes ago.
        self.assertEqual(schedule.catch_up_time('intel_chain_job', at(6, 20)), at(6, 20) + delay)
        # The grace is an hour, its end included.
        self.assertEqual(schedule.catch_up_time('intel_chain_job', at(7, 15)), at(7, 15) + delay)
        self.assertIsNone(schedule.catch_up_time('intel_chain_job', at(7, 15, 1)))
        # 07:20 (the plan's example): the last slot, 06:15, is more than an hour old.
        self.assertIsNone(schedule.catch_up_time('intel_chain_job', at(7, 20)))

    def test_other_jobs(self):
        self.assertIsNotNone(schedule.catch_up_time('ra_expiration_check_job', at(3, 30)))
        self.assertIsNotNone(schedule.catch_up_time('sla_breach_digest_job', at(9, 30)))
        self.assertIsNone(schedule.catch_up_time('sla_breach_digest_job', at(10, 30)))
        # Weekly: Sunday 05:00.
        self.assertIsNotNone(schedule.catch_up_time('prune_snapshots_job', at(5, 30, day=(2026, 10, 11))))
        self.assertIsNone(schedule.catch_up_time('prune_snapshots_job', at(5, 30, day=(2026, 10, 12))))
        # Hourly, the weekly report check and the loops never catch up.
        for job_id in ('stale_scan_check_job', 'weekly_reports_job', 'pending_notifications_job', 'take_snapshot_job'):
            with self.subTest(job_id):
                self.assertIsNone(schedule.catch_up_time(job_id, at(8, 30)))

    def test_a_catch_up_stays_on_the_utc_date_of_its_slot(self):
        """The claims are keyed by the UTC date (job_claim_service.utc_today)."""
        for job_id in CATCHING_UP:
            with self.subTest(job_id):
                for slot in schedule.fire_times(job_id, at(0, 0), at(0, 0) + timedelta(days=7)):
                    latest = slot + timedelta(seconds=schedule.MISFIRE_GRACE_SECONDS)
                    catch_up = schedule.catch_up_time(job_id, latest)
                    self.assertIsNotNone(catch_up)
                    self.assertEqual(catch_up.astimezone(UTC).date(), slot.astimezone(UTC).date())


def _build(moment, **factory_kwargs):
    """create_app() with the scheduler's clock at `moment`, the lock taken, the scheduler never started (its jobs stay
    pending, so only a job given a `next_run_time` has one) and the startup threads recorded, not run."""
    recorded = []
    with patch.dict(os.environ, {'DISABLE_SCHEDULER': '', 'VALKEY_URL': '', 'CACHE_REDIS_URL': '', 'REDIS_URL': ''}), \
            patch('fcntl.lockf'), patch('flask_apscheduler.APScheduler.start'), \
            patch.object(threading.Thread, 'start', lambda thread: recorded.append(thread)), \
            patch('services.schedule.now', return_value=moment):
        from app import create_app
        app = create_app(**factory_kwargs)
        if factory_kwargs.get('embedded_scheduler') is False:
            app.extensions['secops_scheduler'](start=MagicMock(name='BackgroundScheduler.start'))
    app.config['TESTING'] = True
    return app


class RegistrationTest(unittest.TestCase):
    """Both modes register through `_task`: the embedded worker and the scheduler process."""

    def setUp(self):
        from services import scheduler_runtime
        self.addCleanup(scheduler_runtime.reset)

    def next_runs(self, app):
        return {job.id: getattr(job, 'next_run_time', None) for job in app.apscheduler.get_jobs()}

    def test_embedded_at_0540_the_chain_catches_up_at_0541_and_nothing_else_moves(self):
        app = _build(at(5, 40))
        runs = self.next_runs(app)
        self.assertEqual(runs['intel_chain_job'], at(5, 41))
        self.assertEqual({job_id for job_id, run in runs.items() if run is not None}, {'intel_chain_job'})
        # After the catch-up the trigger goes on as usual: the 06:15 pass is still there (and finds its claims taken).
        trigger = app.apscheduler.get_job('intel_chain_job').trigger
        self.assertEqual(trigger.get_next_fire_time(at(5, 41), at(5, 41)), at(6, 15))

    def test_embedded_at_0720_the_chain_does_not_catch_up(self):
        """The plan's example: the chain's last slot, 06:15, is more than an hour old. The jobs of 06:20-07:15 are
        within their hour and do."""
        runs = self.next_runs(_build(at(7, 20)))
        self.assertIsNone(runs['intel_chain_job'])
        self.assertEqual({job_id for job_id, run in runs.items() if run is not None},
                         {'parser_health_job', 'review_case_sweep_job', 'scan_stream_auto_adopt_job',
                          'stream_upload_health_job'})

    def test_at_noon_nothing_catches_up(self):
        runs = self.next_runs(_build(at(12, 0)))
        self.assertEqual({job_id for job_id, run in runs.items() if run is not None}, set())

    def test_the_scheduler_process_catches_up_the_same_way(self):
        app = _build(at(6, 50), embedded_scheduler=False)
        runs = self.next_runs(app)
        # 06:50: the chain's 06:15 pass, parser health (06:20), the review case sweep (06:30) and auto-adopt (06:45).
        self.assertEqual({job_id for job_id, run in runs.items() if run is not None},
                         {'intel_chain_job', 'parser_health_job', 'review_case_sweep_job',
                          'scan_stream_auto_adopt_job'})
        self.assertEqual(set(runs.values()) - {None}, {at(6, 51)})

    def test_every_cron_job_gets_its_misfire_grace_at_registration(self):
        from apscheduler.triggers.cron import CronTrigger
        app = _build(at(12, 0))
        for job in app.apscheduler.get_jobs():
            if isinstance(job.trigger, CronTrigger):
                with self.subTest(job.id):
                    self.assertEqual(job.misfire_grace_time, schedule.MISFIRE_GRACE_SECONDS)
                    self.assertTrue(job.coalesce)


class OneRunPerDayTest(unittest.TestCase):
    """The claims, not the catch-up, decide: the old scheduler's 05:15 run, a catch-up at 05:41 and the 06:15 pass do
    each step's work once and record one run of it."""

    SWITCHES = ('VULN_INTEL_AUTO_FETCH_ENABLED', 'VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED', 'NO_FIX_AUTO_RA_ENABLED')

    @classmethod
    def setUpClass(cls):
        cls.app = _build(at(5, 40))

    def setUp(self):
        from models import db, ScheduledJobClaim, ScheduledJobRun
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        db.session.query(ScheduledJobClaim).delete()
        db.session.query(ScheduledJobRun).delete()
        db.session.commit()
        settings = self.app.config['SETTINGS_SERVICE']
        for key in self.SWITCHES:
            settings.set(key, 'true')
            self.addCleanup(settings.delete, key)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def run_job(self, job_id, moment):
        with patch('services.job_claim_service.utc_now', return_value=moment.astimezone(UTC)):
            self.app.apscheduler.get_job(job_id).func()

    def runs_of(self):
        from models import ScheduledJobRun
        counts = {}
        for (name,) in self.db.session.query(ScheduledJobRun.job_name):
            counts[name] = counts.get(name, 0) + 1
        return counts

    def test_the_intel_chain_runs_each_step_once(self):
        work = {
            'epss': patch('services.vuln_intel_service.fetch_and_ingest_epss'),
            'kev': patch('services.vuln_intel_service.fetch_and_ingest_kev'),
            'advisories': patch('services.vuln_intel_service.fetch_and_ingest_advisories',
                                return_value={'processed': 2}),
            'verdict_sweep': patch('services.advisory_verdict_service.run_advisory_verdict_sweep'),
            'content_sweep': patch('services.advisory_content_service.run_advisory_content_sweep'),
            'no_fix': patch('services.no_fix_auto_ra_service.run_no_fix_daily_job'),
            'auto_ra': patch('services.risk_approval_service.run_auto_risk_acceptance_rules', return_value={}),
        }
        mocks = {name: p.start() for name, p in work.items()}
        for p in work.values():
            self.addCleanup(p.stop)
        # The old scheduler's 05:15 run, then the new one's catch-up and its 06:15 pass.
        for moment in (at(5, 15), at(5, 41), at(6, 15)):
            self.run_job('intel_chain_job', moment)
        self.assertEqual({name: mock.call_count for name, mock in mocks.items()},
                         {name: 1 for name in work})
        self.assertEqual(self.runs_of(), {'vuln_intel_fetch': 1, 'advisory_intel_fetch': 1, 'no_fix_auto_ra': 1,
                                          'auto_risk_acceptance': 1})

    def test_a_catch_up_after_a_missed_slot_does_the_work(self):
        """The case the catch-up is for: the 05:15 run never happened (the pod was down)."""
        with patch('services.vuln_intel_service.fetch_and_ingest_epss') as epss, \
                patch('services.vuln_intel_service.fetch_and_ingest_kev'), \
                patch('services.vuln_intel_service.fetch_and_ingest_advisories', return_value={'processed': 0}), \
                patch('services.advisory_verdict_service.run_advisory_verdict_sweep'), \
                patch('services.advisory_content_service.run_advisory_content_sweep'), \
                patch('services.no_fix_auto_ra_service.run_no_fix_daily_job') as no_fix, \
                patch('services.risk_approval_service.run_auto_risk_acceptance_rules', return_value={}):
            self.run_job('intel_chain_job', at(5, 41))
            self.run_job('intel_chain_job', at(6, 15))
        self.assertEqual((epss.call_count, no_fix.call_count), (1, 1))

    def test_the_sla_digest_runs_once_and_records_one_run(self):
        """The digest had per-project claims only, so a second run of the day sent nothing but recorded a second
        `sla_digest` run, a double fire on Job Health. It takes the day's claim first now."""
        with patch('services.analytics.check_sla_breaches') as digest:
            self.run_job('sla_breach_digest_job', at(9, 0))
            self.run_job('sla_breach_digest_job', at(9, 31))
        self.assertEqual(digest.call_count, 1)
        self.assertEqual(self.runs_of(), {'sla_digest': 1})
        with patch('services.analytics.check_sla_breaches') as next_day:
            self.run_job('sla_breach_digest_job', at(9, 0, day=(2026, 10, 8)))
        self.assertEqual(next_day.call_count, 1)


if __name__ == '__main__':
    unittest.main()
