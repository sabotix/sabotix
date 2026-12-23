"""TEST-HARNESS: the MIG-01 background migration retry ends with the test whose `create_app()` started it.

`create_app()` starts `LockTimeoutRetry` on a daemon thread when its boot migration hits a lock timeout: a loop of up to
30 minutes that wakes every 30 s and runs the pending migrations. The conftest's thread join could not end it (it
sleeps in `stop_event.wait`), so it lived on into later tests of the worker, where, after a `reset_schema()`, it
migrated the same schema as the test's own `run_migrations()` (VM run of train 0.8.2: duplicate `migration_history`
row, then `relation "dashboard_user" does not exist` in `test_adv_12_ghsa_only_findings`).

test_1 starts the retry with the product's default interval and returns; test_2 is the next test and looks for it. The
two depend on running in order in one process (as test_thread_leak_harness does); run alone, test_2 skips.
"""
import os
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_left = {}

THREAD_NAME = 'migration-lock-retry'


def _retry_threads():
    return [t for t in threading.enumerate() if t.name == THREAD_NAME and t.is_alive()]


class MigrationRetryThreadLeakTest(unittest.TestCase):

    def test_1_a_started_retry_is_left_waiting_for_its_next_round(self):
        from flask import Flask
        from services.migration_service import LOCK_RETRY_INTERVAL_SECONDS, start_lock_timeout_retry
        # No stop_event of our own and the default 30 s interval, as `create_app()` starts it.
        thread = start_lock_timeout_retry(Flask('retry-leak'))
        self.assertTrue(thread.is_alive())
        self.assertEqual(LOCK_RETRY_INTERVAL_SECONDS, 30)
        _left['thread'] = thread

    def test_2_the_next_test_finds_it_stopped(self):
        if not _left:
            self.skipTest('checks what test_1 left; run the whole file in one process')
        self.assertEqual({'still alive': _left['thread'].is_alive(), 'migration-lock-retry threads': _retry_threads()},
                         {'still alive': False, 'migration-lock-retry threads': []})


if __name__ == '__main__':
    unittest.main()
