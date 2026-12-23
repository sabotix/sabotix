"""MIG-02: a migration that is the victim of a deadlock (SQLSTATE 40P01) is retried like a lock timeout (MIG-01).

PostgreSQL resolves a deadlock by aborting one transaction with `DeadlockDetected`, which SQLAlchemy wraps as
`OperationalError`, the class the runner read as "the database is gone". The aborted migration's transaction is
rolled back and every migration is idempotent, so it is safe to run again; the deadlock is a collision with another
transaction (an import, a report during a rolling deploy), not a lost connection.

The deadlocks here are REAL. A probe migration locks table A and then wants B; a counterpart connection on its own
thread already holds B and is queued for A. The probe's session has a 100 ms `deadlock_timeout` and the counterpart's
has 10 s, so the probe is always the one PostgreSQL aborts (the first check to run sees the cycle). The retry budget,
pauses and intervals are injected, so nothing waits for the production values.
"""
import os
import sys
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

from sqlalchemy import create_engine, text
from sqlalchemy.exc import OperationalError

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support

PROBE = '990_deadlock_probe'
AFTER = '991_after_the_probe'


def _connection_lost(*_args, **_kwargs):
    raise OperationalError('SELECT 1', {}, Exception('server closed the connection unexpectedly'))


class _DeadlockCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from services import migration_service as ms

        self.ms = ms
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db
        with db.engine.begin() as conn:
            conn.execute(text('CREATE TABLE dl_a (id integer)'))
            conn.execute(text('CREATE TABLE dl_b (id integer)'))
        self.holder_engine = create_engine(pg_support.schema_url())
        self.attempts = 0
        self.deadlocks = 0
        self.after = MagicMock()

    def tearDown(self):
        self.holder_engine.dispose()
        self.db.session.remove()
        self.ctx.pop()

    def counterpart(self):
        """Hold B, then queue for A (held by the probe). Returns the thread and the event set when it holds B."""
        holds_b = threading.Event()
        pid = []

        def run():
            with self.holder_engine.connect() as conn:
                conn.execute(text("SET LOCAL deadlock_timeout = '10s'"))
                pid.append(conn.execute(text('SELECT pg_backend_pid()')).scalar())
                conn.execute(text('LOCK TABLE dl_b IN ACCESS EXCLUSIVE MODE'))
                holds_b.set()
                conn.execute(text('LOCK TABLE dl_a IN ACCESS EXCLUSIVE MODE'))  # waits for the probe, then gets it
                conn.rollback()

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        return thread, holds_b, pid

    def wait_until_queued(self, conn, pid):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if pid and conn.execute(text('SELECT count(*) FROM pg_locks WHERE NOT granted AND pid = :pid'),
                                    {'pid': pid[0]}).scalar():
                return
            time.sleep(0.02)
        raise AssertionError('the counterpart never queued for the lock')

    def probe(self, deadlock_attempts=None):
        """The probe migration. Deadlocks on its first `deadlock_attempts` attempts (every one when None), then
        takes both locks without a rival and records one row in dl_a."""
        def migrate(app):
            self.attempts += 1
            deadlock = deadlock_attempts is None or self.attempts <= deadlock_attempts
            thread = None
            try:
                with self.db.engine.begin() as conn:
                    conn.execute(text("SET LOCAL deadlock_timeout = '100ms'"))
                    conn.execute(text('LOCK TABLE dl_a IN ACCESS EXCLUSIVE MODE'))
                    if deadlock:
                        thread, holds_b, pid = self.counterpart()
                        self.assertTrue(holds_b.wait(5))
                        self.wait_until_queued(conn, pid)
                        self.deadlocks += 1
                    conn.execute(text('LOCK TABLE dl_b IN ACCESS EXCLUSIVE MODE'))  # the other half of the cycle
                    conn.execute(text('INSERT INTO dl_a VALUES (1)'))
            finally:
                if thread is not None:
                    thread.join(10)
        return migrate

    def rows(self):
        with self.db.engine.connect() as conn:
            return conn.execute(text('SELECT count(*) FROM dl_a')).scalar()

    def recorded(self):
        with self.db.engine.connect() as conn:
            return [name for (name,) in conn.execute(text(
                'SELECT name FROM migration_history WHERE name = ANY(:names) ORDER BY id'),
                {'names': [PROBE, AFTER]})]

    def migration_list(self, probe):
        return [(PROBE, probe), (AFTER, self.after)]


class DeadlockRetryTest(_DeadlockCase):

    def test_a_real_deadlock_is_classified_as_a_deadlock_and_not_as_a_lost_connection(self):
        caught = []

        def migrate(app):
            try:
                self.probe(1)(app)
            except Exception as exc:
                caught.append(exc)
                raise

        with self.assertRaises(OperationalError):
            migrate(self.app)
        self.assertEqual(len(caught), 1)
        self.assertEqual(caught[0].orig.pgcode, '40P01', 'a real DeadlockDetected, wrapped by SQLAlchemy')
        self.assertTrue(self.ms._is_deadlock(caught[0]))
        self.assertFalse(self.ms._is_lock_timeout(caught[0]), 'a deadlock is not a lock timeout')
        self.assertFalse(self.ms._is_connection_failure(caught[0]))
        self.assertEqual(self.rows(), 0, 'the aborted attempt was rolled back')

    def test_a_deadlock_is_retried_and_the_migration_applies_once(self):
        probe = self.probe(deadlock_attempts=1)
        with patch.object(self.ms, '_migration_list', return_value=self.migration_list(probe)), \
                self.assertLogs('services.migration_service', level='INFO') as logs:
            outcome = self.ms.run_migrations(self.app, lock_retry_budget=10, lock_retry_pause=0.1)

        self.assertEqual(outcome, self.ms.RUN_FINISHED)
        self.assertEqual((self.attempts, self.deadlocks), (2, 1))
        self.assertEqual(self.recorded(), [PROBE, AFTER], 'recorded once, in order')
        self.assertEqual(self.rows(), 1, 'the first attempt rolled back; the second wrote one row')
        self.after.assert_called_once()
        retries = [line for line in logs.output if PROBE in line and 'deadlock' in line and 'retrying' in line]
        self.assertEqual(len(retries), 1, logs.output)
        self.assertTrue(retries[0].startswith('INFO:'), retries)
        self.assertNotIn('lock timeout', retries[0], 'the line says which one happened')
        self.assertIsNone(self.ms.lock_retry_state(self.app))

    def test_a_persistent_deadlock_stops_the_run_and_records_the_kind(self):
        probe = self.probe()
        started = time.monotonic()
        with patch.object(self.ms, '_migration_list', return_value=self.migration_list(probe)), \
                self.assertLogs('services.migration_service', level='INFO') as logs:
            outcome = self.ms.run_migrations(self.app, lock_retry_budget=1.0, lock_retry_pause=0.1)
        elapsed = time.monotonic() - started

        self.assertEqual(outcome, self.ms.RUN_LOCK_TIMEOUT)
        self.assertGreaterEqual(self.attempts, 2)
        self.assertLess(elapsed, 8, 'the budget bounds the retries')
        self.assertEqual(self.recorded(), [], 'nothing recorded, and the next migration did not run out of order')
        self.after.assert_not_called()
        self.assertEqual(self.rows(), 0)
        stopped = [line for line in logs.output if PROBE in line and 'still blocked' in line]
        self.assertEqual(len(stopped), 1, logs.output)
        self.assertTrue(stopped[0].startswith('WARNING:'), 'the background retry is still to come')
        self.assertIn('deadlock', stopped[0])
        self.assertIn('retries it in the background', stopped[0])
        state = self.ms.lock_retry_state(self.app)
        self.assertEqual((state['migration'], state['status'], state['kind']), (PROBE, 'blocked', 'deadlock'))
        self.assertEqual(state['attempts'], self.attempts)
        note = self.ms.SchemaGate(self.app)._lock_retry_note()
        self.assertIn('deadlock', note)
        self.assertIn(PROBE, note)

    def test_the_background_retry_applies_a_migration_the_boot_could_not(self):
        probe = self.probe(deadlock_attempts=2)
        with patch.object(self.ms, '_migration_list', return_value=self.migration_list(probe)):
            self.assertEqual(self.ms.run_migrations(self.app, lock_retry_budget=0, lock_retry_pause=0),
                             self.ms.RUN_LOCK_TIMEOUT)
            self.assertEqual(self.ms.lock_retry_state(self.app)['kind'], 'deadlock')

            stop = threading.Event()
            self.addCleanup(stop.set)
            with self.assertLogs('services.migration_service', level='INFO') as logs:
                thread = self.ms.start_lock_timeout_retry(self.app, interval_seconds=0.1, max_seconds=30,
                                                          stop_event=stop)
                thread.join(20)
            self.assertFalse(thread.is_alive())

        self.assertEqual(self.recorded(), [PROBE, AFTER])
        self.assertEqual(self.attempts, 3, 'one at boot, a second deadlock and then the third in the background')
        self.assertEqual(self.rows(), 1)
        self.assertIsNone(self.ms.lock_retry_state(self.app), 'a current schema clears the state')
        self.assertTrue(any('Background retry' in line and 'deadlock' in line for line in logs.output), logs.output)

    def test_a_lost_connection_still_stops_without_a_retry(self):
        probe = MagicMock(side_effect=_connection_lost)
        with patch.object(self.ms, '_migration_list', return_value=self.migration_list(probe)):
            outcome = self.ms.run_migrations(self.app, lock_retry_budget=10, lock_retry_pause=0.01)

        self.assertEqual(outcome, self.ms.RUN_STOPPED)
        self.assertEqual(probe.call_count, 1)
        self.after.assert_not_called()
        self.assertIsNone(self.ms.lock_retry_state(self.app))


class ClassificationTest(unittest.TestCase):
    """No database: the codes alone."""

    def setUp(self):
        from services import migration_service as ms
        self.ms = ms

    def _wrapped(self, pgcode):
        class _Error(Exception):
            pass

        error = _Error('boom')
        error.pgcode = pgcode
        return OperationalError('ALTER TABLE n_finding', {}, error)

    def test_each_code_is_its_own_kind_and_neither_is_a_connection_failure(self):
        deadlock, lock_timeout = self._wrapped('40P01'), self._wrapped('55P03')
        lost = OperationalError('SELECT 1', {}, Exception('server closed the connection unexpectedly'))
        self.assertTrue(self.ms._is_deadlock(deadlock))
        self.assertFalse(self.ms._is_lock_timeout(deadlock))
        self.assertFalse(self.ms._is_connection_failure(deadlock))
        self.assertTrue(self.ms._is_lock_timeout(lock_timeout))
        self.assertFalse(self.ms._is_deadlock(lock_timeout))
        self.assertFalse(self.ms._is_connection_failure(lock_timeout))
        self.assertFalse(self.ms._is_deadlock(lost))
        self.assertTrue(self.ms._is_connection_failure(lost))
        self.assertEqual(self.ms._lock_conflict(deadlock), 'deadlock')
        self.assertEqual(self.ms._lock_conflict(lock_timeout), 'lock_timeout')
        self.assertIsNone(self.ms._lock_conflict(lost))

    def test_the_psycopg2_classes_are_recognised_without_a_pgcode(self):
        from psycopg2.errors import DeadlockDetected
        self.assertTrue(self.ms._is_deadlock(OperationalError('x', {}, DeadlockDetected('deadlock detected'))))
        self.assertTrue(self.ms._is_deadlock(DeadlockDetected('deadlock detected')))


if __name__ == '__main__':
    unittest.main()
