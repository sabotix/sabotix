"""OPS-02 R6: the loops that tick every few seconds or every minute write a Job Health run only when a tick did work,
plus a heartbeat every few minutes.

Production, 7 days to 2026-09-30: the 5-second notification loop wrote 120,829 runs, 77% of all of them, nearly all
for ticks that found nothing (about 4 statements and 2 commits each). A day's runs (~22,354) passed the panel's
24-hour read limit of 20,000, so the panel could miss other jobs' runs. Plan: internal plan OPS-02
timing-review.md, section 2.4.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

LOOP = 'process_pending_notifications'


class HeartbeatJobRunTest(unittest.TestCase):

    def setUp(self):
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db, ScheduledJobRun
        from services import job_health_service
        self.db = db
        self.health = job_health_service
        db.create_all()
        db.session.query(ScheduledJobRun).delete()
        db.session.commit()
        job_health_service._heartbeat_clock.clear()
        self.clock = 1000.0
        patcher = patch.object(job_health_service, '_monotonic', side_effect=lambda: self.clock)
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        self.health._heartbeat_clock.clear()
        self.db.session.remove()
        self.ctx.pop()

    def runs(self, name=LOOP):
        from models import ScheduledJobRun
        self.db.session.expire_all()
        return self.db.session.query(ScheduledJobRun).filter_by(job_name=name).order_by(ScheduledJobRun.id).all()

    def tick(self, name=LOOP, processed=0, at=None):
        if at is not None:
            self.clock = at
        with self.health.job_run(name) as outcome:
            outcome.report(processed=processed)

    def test_an_idle_tick_writes_nothing(self):
        for _ in range(3):
            self.tick()
        self.assertEqual(self.runs(), [], 'an idle tick wrote a run: 77% of all runs in production')

    def test_a_tick_that_did_work_writes_its_run(self):
        self.tick()
        self.tick(processed=2)
        (run,) = self.runs()
        self.assertEqual((run.status, run.items_processed), ('success', 2))
        self.assertIsNotNone(run.finished_at)
        self.assertLessEqual(run.started_at, run.finished_at)

    def test_a_tick_that_raised_writes_a_failed_run(self):
        with self.assertRaises(RuntimeError):
            with self.health.job_run(LOOP):
                raise RuntimeError('boom')
        (run,) = self.runs()
        self.assertEqual(run.status, 'failed')
        # SEC-10, as for every other run: the class and a reference, not the text.
        self.assertRegex(run.error or '', r'^RuntimeError \(reference [0-9a-f]{12}\)$')

    def test_partial_work_is_still_partial(self):
        with self.health.job_run('ai_review_jobs') as outcome:
            outcome.report(succeeded=2, failed=1, processed=3)
        (run,) = self.runs('ai_review_jobs')
        self.assertEqual(run.status, 'partial')
        self.assertIn('2 succeeded, 1 failed', run.error)

    def test_a_heartbeat_every_few_minutes_while_idle(self):
        beat = self.health.HEARTBEAT_SECONDS
        self.tick(at=1000)                      # a process's first tick only starts the clock
        self.tick(at=1000 + beat - 5)
        self.assertEqual(self.runs(), [])
        self.tick(at=1000 + beat)               # due
        self.tick(at=1000 + beat + 5)           # not again for another heartbeat
        runs = self.runs()
        self.assertEqual([run.status for run in runs], ['idle'])

        self.tick(processed=1, at=1000 + beat + 100)   # work counts as a sign of life
        self.tick(at=1000 + 2 * beat + 50)             # so the next heartbeat is a heartbeat after it
        self.assertEqual([run.status for run in self.runs()], ['idle', 'success'])
        self.tick(at=1000 + 2 * beat + 100)
        self.assertEqual([run.status for run in self.runs()], ['idle', 'success', 'idle'])

    def test_a_job_outside_the_list_is_recorded_as_before(self):
        with self.health.job_run('take_snapshot'):
            pass
        (run,) = self.runs('take_snapshot')
        self.assertEqual(run.status, 'success')


class HeartbeatRegistryTest(unittest.TestCase):

    def test_the_loops_are_heartbeat_jobs_with_the_heartbeat_as_cadence(self):
        """The four loops of OPS-02, the issue delivery (INTG-02 part B), the issue rules' hints (ISSUE-EVENTS-01 part
        C) and the webhook dispatch (INTG-09 part D), which tick every minute too."""
        from services.job_health_service import (HEARTBEAT_JOBS, HEARTBEAT_SECONDS, JOB_EXPECTED_INTERVAL_SECONDS,
                                                 KNOWN_DAILY_JOBS)
        self.assertEqual(set(HEARTBEAT_JOBS), {'process_pending_notifications', 'ai_review_jobs',
                                               'ai_review_catchup', 'scan_schedule_dispatch', 'issue_delivery',
                                               'issue_rule_hints', 'webhook_dispatch'})
        for name in HEARTBEAT_JOBS:
            with self.subTest(job=name):
                self.assertIn(name, KNOWN_DAILY_JOBS)
                self.assertEqual(JOB_EXPECTED_INTERVAL_SECONDS[name], HEARTBEAT_SECONDS)
        self.assertLessEqual(HEARTBEAT_SECONDS, 15 * 60, 'a heartbeat every few minutes')

    def test_each_tick_is_the_one_app_py_registers(self):
        """Part B (R15): app.py registers each loop with the timetable's trigger (services/schedule.py), and the
        ticks here are read from the same timetable; tests/test_ops_02_timetable.py checks the registrations."""
        from services import schedule
        from services.job_health_service import HEARTBEAT_JOBS
        source = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'app.py')).read()
        registrations = {
            'process_pending_notifications': 'pending_notifications_job',
            'ai_review_jobs': 'ai_review_jobs_job',
            'ai_review_catchup': 'ai_review_catchup_job',
            'scan_schedule_dispatch': 'scan_schedule_dispatch_job',
            'issue_delivery': 'issue_delivery_job',
        }
        ticks = {'process_pending_notifications': 5, 'ai_review_jobs': 60, 'ai_review_catchup': 60,
                 'scan_schedule_dispatch': 60, 'issue_delivery': 60}
        for name, job_id in registrations.items():
            with self.subTest(job=name):
                self.assertIn(f"@_task('{job_id}')", source)
                self.assertEqual(schedule.TIMETABLE[job_id].runs, (name,))
                self.assertEqual(schedule.TIMETABLE[job_id].seconds, ticks[name])
                self.assertEqual(HEARTBEAT_JOBS[name], ticks[name])


class HeartbeatPanelTest(unittest.TestCase):
    """What the panel makes of work runs and heartbeats."""

    def setUp(self):
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db, ScheduledJobRun
        self.db = db
        db.create_all()
        db.session.query(ScheduledJobRun).delete()
        db.session.commit()
        self.now = datetime.now(timezone.utc)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def add(self, seconds_ago, status='success', name=LOOP):
        from models import ScheduledJobRun
        started = self.now - timedelta(seconds=seconds_ago)
        self.db.session.add(ScheduledJobRun(job_name=name, started_at=started, status=status,
                                            finished_at=started + timedelta(milliseconds=20)))
        self.db.session.commit()

    def health(self, name=LOOP):
        from services.job_health_service import get_scheduled_jobs_health
        return next(item for item in get_scheduled_jobs_health() if item['job_name'] == name)

    def test_work_runs_seconds_apart_are_not_a_double_fire(self):
        """Work comes in bursts: a batch on each of a few consecutive 5-second ticks. With the heartbeat as the
        cadence, half of it (150 s) would call that a double fire."""
        for seconds_ago in (5, 10, 15, 60):
            self.add(seconds_ago)
        self.add(400, status='idle')
        self.add(700, status='idle')
        self.assertFalse(self.health()['possible_double_fire'])

    def test_a_second_scheduler_shows_in_its_heartbeats(self):
        """Two schedulers keep a heartbeat each, a fixed offset apart: two heartbeats closer than half of one."""
        for seconds_ago in (100, 400, 700):
            self.add(seconds_ago, status='idle')
        for seconds_ago in (160, 460):
            self.add(seconds_ago, status='idle')
        self.assertTrue(self.health()['possible_double_fire'])

    def test_two_runs_within_half_a_tick_are_still_a_double_fire(self):
        self.add(10)
        self.add(11)
        self.assertTrue(self.health()['possible_double_fire'])

    def test_a_heartbeat_is_a_sign_of_life(self):
        # Inside the loop's three heartbeats (OPS-05); an hour was inside the 26 hours of the rule before.
        self.add(600, status='idle')
        item = self.health()
        self.assertFalse(item['is_overdue'])
        self.assertEqual(item['last_success'].status, 'idle')

    def test_the_panel_shows_a_heartbeat_as_success(self):
        from models import User
        self.add(30, status='idle')
        admin = self.db.session.get(User, 'ops02-admin') or User(id='ops02-admin', name='Admin',
                                                                  email='ops02-admin@test.com')
        admin.role = 'admin'
        self.db.session.add(admin)
        self.db.session.commit()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 'ops02-admin'
            sess['_fresh'] = True
        body = client.get('/config/job-health').get_data(as_text=True)
        row = body[body.index(LOOP):body.index(LOOP) + 800]
        self.assertIn('Success', row)
        self.assertNotIn('Idle', row)


if __name__ == '__main__':
    unittest.main()
