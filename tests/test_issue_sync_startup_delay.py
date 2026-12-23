"""The boot-time issue sync's 10-second delay can be stopped (rush-issue-sync-interruptible).

`delayed_issue_sync` (app.py) used to `time.sleep(10)`: nothing could end it, it outlived the harness's join budget
(`TEST_THREAD_JOIN_TIMEOUT`) and a test that registers the scheduler jobs left a `LingeringThreadWarning` and a thread
that could touch the next test's schema. It now waits on an Event kept on `app.extensions['issue_sync_startup_stop']`
and on the thread's `stop_event`; a stop ends it at once, without running the sweep. Not stopped, it waits and then
does what it always did.

The startup threads are recorded, not started, while `create_app()` runs (the pattern of test_ops_02_claims), and the
test starts the one it is about itself, with the delay injected.
"""
import os
import sys
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def build_app_with_recorded_threads():
    """`create_app()` with the scheduler lock taken and the scheduler never started; the startup threads are recorded,
    not started (the pattern of test_ops_02_claims.scheduler_app, which keeps only their targets)."""
    recorded = []
    with patch.dict(os.environ, {'DISABLE_SCHEDULER': '', 'VALKEY_URL': '', 'CACHE_REDIS_URL': '', 'REDIS_URL': ''}), \
            patch('fcntl.lockf'), patch('flask_apscheduler.APScheduler.start'), \
            patch.object(threading.Thread, 'start', lambda thread: recorded.append(thread)):
        from app import create_app
        app = create_app()
    app.config['TESTING'] = True
    return app, recorded


class IssueSyncStartupDelayTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app, recorded = build_app_with_recorded_threads()
        # The recording can hold the thread of another app built while this one booted; this app's is the one that
        # carries its own event.
        own = cls.app.extensions['issue_sync_startup_stop']
        (cls.recorded,) = [t for t in recorded if getattr(t, 'stop_event', None) is own]

    def setUp(self):
        # A Thread starts once; the recorded one is the app's own, this is a fresh one with the same target.
        self.stop = self.app.extensions['issue_sync_startup_stop']
        self.stop.clear()
        self.thread = threading.Thread(target=self.recorded._target, daemon=True)

    def tearDown(self):
        self.stop.set()
        if self.thread.is_alive():
            self.thread.join(5)
        self.stop.clear()

    def test_the_thread_carries_the_event_the_app_and_the_harness_use(self):
        self.assertIs(self.recorded.stop_event, self.stop)

    def test_a_stop_ends_the_wait_at_once_and_the_sweep_does_not_run(self):
        with patch('app.STARTUP_ISSUE_SYNC_DELAY_SECONDS', 60), \
                patch('services.job_claim_service.claim_time_window') as claim:
            started = time.monotonic()
            self.thread.start()
            time.sleep(0.05)
            self.assertTrue(self.thread.is_alive(), 'the thread is waiting out its delay')
            self.stop.set()
            self.thread.join(5)
            self.assertFalse(self.thread.is_alive(), 'a stop must end the delayed issue sync')
            self.assertLess(time.monotonic() - started, 5)
        claim.assert_not_called()

    def test_shutdown_stops_it(self):
        from app import _stop_scheduler_for_shutdown
        with patch('app._release_scheduler_lock'):
            _stop_scheduler_for_shutdown(self.app, None)
        self.assertTrue(self.stop.is_set())

    def test_not_stopped_it_waits_the_delay_and_then_runs_the_sweep(self):
        with patch('app.STARTUP_ISSUE_SYNC_DELAY_SECONDS', 0.3), \
                patch('services.job_claim_service.claim_time_window', return_value=False) as claim:
            started = time.monotonic()
            self.thread.start()
            time.sleep(0.05)
            self.assertEqual(claim.call_count, 0, 'the sweep must not start before the delay is over')
            self.thread.join(10)
            elapsed = time.monotonic() - started
        self.assertFalse(self.thread.is_alive())
        self.assertGreaterEqual(elapsed, 0.25)
        self.assertEqual(claim.call_count, 1)
