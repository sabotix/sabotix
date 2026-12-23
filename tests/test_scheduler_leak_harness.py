"""The conftest's `schedulers_end_with_their_test` stops an APScheduler a test
left running.

2026-09-28: a scheduler started by a scheduler-lock test kept firing its jobs
in the worker for the rest of the run, and the 5-second pending-notifications
job deadlocked later tests' `DROP SCHEMA`. These tests leave schedulers
running on purpose; each following test checks that nothing survived. They
depend on running in order in one process (`--dist loadfile` keeps a file on
one worker); run alone, the checking tests skip.
"""
import os
import threading
import time
import unittest
from unittest.mock import patch

from tests import pg_support

#: What the leaving tests left, for the checking tests to inspect.
_left_running = {}


def _live_scheduler_threads():
    return [t for t in threading.enumerate() if t.name == 'APScheduler' and t.is_alive()]


class LeftRunningSchedulerTest(unittest.TestCase):

    def test_1_leaves_a_bare_scheduler_running(self):
        from flask import Flask
        from flask_apscheduler import APScheduler
        scheduler = APScheduler()
        scheduler.init_app(Flask('scheduler-leak-probe'))
        scheduler.add_job(id='noop', func=print, trigger='interval', seconds=3600)
        scheduler.start()
        self.assertTrue(scheduler.running)
        _left_running['bare'] = scheduler

    def test_2_the_next_test_finds_it_stopped(self):
        scheduler = _left_running.get('bare')
        if scheduler is None:
            self.skipTest('checks what test_1 left; run the whole file')
        self.assertFalse(scheduler.running)

    def test_3_leaves_the_apps_scheduler_running(self):
        """The real path: `create_app()` with the scheduler enabled and its
        file lock acquired starts a scheduler with every registered job."""
        pg_support.reset_schema()
        with patch.dict(os.environ, {'DISABLE_SCHEDULER': '', 'VALKEY_URL': '', 'CACHE_REDIS_URL': '',
                                     'REDIS_URL': ''}), patch('fcntl.lockf'):
            from app import create_app
            app = create_app()
        self.assertTrue(app.apscheduler.running)
        self.assertIsNotNone(app.apscheduler.get_job('pending_notifications_job'))
        _left_running['app'] = app.apscheduler

    def test_4_no_scheduler_thread_survives_into_the_next_test(self):
        scheduler = _left_running.get('app')
        if scheduler is None:
            self.skipTest('checks what test_3 left; run the whole file')
        self.assertFalse(scheduler.running)
        # shutdown(wait=False) returns before the scheduler's thread has exited.
        deadline = time.monotonic() + 5
        while _live_scheduler_threads() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(_live_scheduler_threads(), [])


if __name__ == '__main__':
    unittest.main()
