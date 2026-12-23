"""INT-03 part 4: the races of the download run that only mean anything on PostgreSQL (plan, section 12).

- Two downloads at once (two threads, two sessions, one feed server): one takes the download lock and applies the
  package; the other is skipped as busy with nothing recorded. One row, one apply.
- Two workers claim the same day's scheduled run (`claim_daily_fetch_slot`, `ScheduledJobClaim`): one wins, the
  other loses; a third claim that day loses too, and the next day's is free again.

The rest of the run is tests/test_int_03_fetch.py.
"""
import os
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta
from threading import Barrier

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy.orm import Session

from services import intel_feed_client as client_module, licence_service as ls
from services.intel_feed_client import _run_fetch, claim_daily_fetch_slot
from tests import test_int_03_fetch as fetch_tests


class ConcurrencyTestCase(fetch_tests._FetchCase):

    def _in_thread(self, work, *args):
        """`work(session, *args)` in a session of its own, under an app context of its own."""
        app, engine = self.app, self.db.engine

        def run():
            with app.app_context():
                from models import db
                try:
                    with Session(engine) as session:
                        return work(session, *args)
                finally:
                    db.session.remove()
        return run

    def test_two_downloads_at_once_one_takes_the_lock(self):
        self.publish(fetch_tests._snapshot(1))
        self.server.rule('licence', delay=1.5)              # the winner is held here, inside the lock
        barrier = Barrier(2, timeout=10)
        sleeps = []

        def download(session):
            barrier.wait()
            return _run_fetch(session, sleep=sleeps.append, jitter=lambda: 1.0)

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = [future.result(timeout=60) for future in [pool.submit(self._in_thread(download)),
                                                                 pool.submit(self._in_thread(download))]]
        outcomes = sorted((result.status, result.reason, result.row_id is None) for result in results)
        self.assertEqual(outcomes, [('applied', None, False), ('skipped', 'busy', True)])
        [row] = self.rows()
        self.assertEqual((row.status, row.reason), ('applied', None))
        self.assertEqual([(r.sequence, r.status) for r in self.apply_rows()], [(1, 'success')])
        self.assertEqual(self.server.paths().count('licence'), 1)
        self.assertEqual(sleeps, [])

    def test_the_download_lock_and_the_apply_lock_are_two_locks(self):
        """A run holding the download lock still takes the apply lock for each package, and an upload's apply lock
        does not stop a run from starting: they are keyed by name."""
        self.assertNotEqual(client_module.FETCH_LOCK_NAME, fetch_tests.feed.LOCK_NAME)

    def test_a_failed_runs_read_never_rolls_back_the_callers_session(self):
        """`licence_status()` / `allows()` read the verdict from the runs by default, in the middle of a caller's
        transaction (part 6: imports and reviews). When that read fails (here the table is gone, as in the window
        of a rolling update before migration 185 ran) the caller's pending work must survive and commit: on
        PostgreSQL a failed statement aborts the whole transaction unless it ran under a savepoint."""
        from sqlalchemy import text
        from models import SystemSetting, db
        from services.migration_service import _migrate_185_create_intel_feed_fetch
        self.install()
        ls.invalidate_cache()
        client_module.invalidate_client_cache()
        with self.db.engine.connect().execution_options(isolation_level='AUTOCOMMIT') as other:
            other.execute(text('DROP TABLE n_intel_feed_fetch'))
        self.addCleanup(_migrate_185_create_intel_feed_fetch, self.app)
        pending = SystemSetting(key='INT03_PENDING_WORK', value='kept', description='pending work of a caller')
        db.session.add(pending)
        db.session.flush()                                   # in the transaction, not committed
        with self.assertLogs('services.licence_service', level='WARNING') as logs:
            self.assertTrue(ls.allows('ai_review'))
            self.assertEqual(ls.licence_status()['status'], 'active')
        self.assertEqual([record.getMessage() for record in logs.records],
                         ['[LICENCE] could not read the feed service verdict from the download runs'] * 2)
        self.assertTrue(all('UndefinedTable' in (record.exc_text or '') for record in logs.records))
        db.session.commit()                                  # not "current transaction is aborted"
        db.session.expire_all()
        self.assertEqual(db.session.get(SystemSetting, 'INT03_PENDING_WORK').value, 'kept')
        db.session.delete(db.session.get(SystemSetting, 'INT03_PENDING_WORK'))
        db.session.commit()
        with self.assertRaises(Exception):                   # the card's own read does not hide the failure
            fetch_tests.feed_client_status()
        db.session.rollback()

    def test_two_workers_claim_the_same_day_one_wins(self):
        today = date(2026, 10, 1)
        barrier = Barrier(2, timeout=10)

        def claim(session):
            barrier.wait()
            return claim_daily_fetch_slot(session, today)

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = [future.result(timeout=30) for future in [pool.submit(self._in_thread(claim)),
                                                                  pool.submit(self._in_thread(claim))]]
        self.assertEqual(sorted(outcomes), [False, True])
        self.assertFalse(claim_daily_fetch_slot(self.db.session, today))
        self.assertTrue(claim_daily_fetch_slot(self.db.session, today + timedelta(days=1)))
        from models import ScheduledJobClaim
        [row] = self.db.session.query(ScheduledJobClaim).filter_by(job_name=client_module.FETCH_CLAIM_NAME).all()
        self.assertEqual(row.last_run_date, today + timedelta(days=1))


if __name__ == '__main__':
    unittest.main()
