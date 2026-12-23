"""MIG-01: a migration that hits its lock_timeout is retried, in the boot and then in the background.

0.8.2 release review: the runner took every `OperationalError` for a lost connection. A migration's 5 s
`SET LOCAL lock_timeout` raises `LockNotAvailable` (SQLSTATE 55P03), which SQLAlchemy wraps as `OperationalError`, so
one open transaction on `n_finding` during a rolling deploy stopped every later migration until some process
restarted. Meanwhile the schema gate gave up after 180 s and the new code served on the old schema, where every ORM
load of `NativeFinding` selects a column that is not there.

These tests hold real locks on a second connection. Timeouts, pauses and intervals are injected, so nothing waits
for the production values.
"""
import os
import sys
import threading
import time
import unittest
from unittest.mock import patch

from sqlalchemy import create_engine, text
from sqlalchemy.exc import OperationalError

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support

M198 = '198_add_finding_derived_columns'
M199 = '199_derived_finding_unique_index'
M200 = '200_scheduled_job_run_host'
LATER = (M198, M199, M200)


def _connection_lost(*_args, **_kwargs):
    raise OperationalError('SELECT 1', {}, Exception('server closed the connection unexpectedly'))


class _FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class _LockCase(unittest.TestCase):
    """An app on a migrated schema, and a second connection that can hold a lock on it."""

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
        # A short lock_timeout for 198, so a blocked attempt costs 200 ms rather than 5 s.
        lock = patch.object(ms, 'M198_LOCK_TIMEOUT', '200ms', create=True)
        lock.start()
        self.addCleanup(lock.stop)
        self.holder_engine = create_engine(pg_support.schema_url())
        self.holder = None
        self._holder_guard = threading.Lock()

    def tearDown(self):
        self.release()
        self.holder_engine.dispose()
        self.db.session.remove()
        self.ctx.pop()

    def hold(self, statement='SELECT count(*) FROM n_finding'):
        """Open a transaction on the second connection and leave it open: its lock stays held until release()."""
        self.holder = self.holder_engine.connect()
        self.holder.execute(text(statement))

    def release(self):
        with self._holder_guard:
            if self.holder is not None:
                self.holder.rollback()
                self.holder.close()
                self.holder = None

    def release_after(self, seconds):
        timer = threading.Timer(seconds, self.release)
        timer.start()
        self.addCleanup(timer.join)
        return timer

    def unapply_198_to_200(self):
        """Take 198-200 back out of the schema and the history, as on a database the release has not reached."""
        with self.db.engine.begin() as conn:
            conn.execute(text('ALTER TABLE n_finding DROP COLUMN derived_kind, DROP COLUMN derived_from_finding_ids'))
            conn.execute(text('ALTER TABLE scheduled_job_run DROP COLUMN host'))
            conn.execute(text('DELETE FROM migration_history WHERE name = ANY(:names)'), {'names': list(LATER)})

    def recorded(self):
        with self.db.engine.connect() as conn:
            rows = conn.execute(text('SELECT name FROM migration_history WHERE name = ANY(:names) ORDER BY id'),
                                {'names': list(LATER)}).all()
        return [name for (name,) in rows]

    def columns(self, table):
        with self.db.engine.connect() as conn:
            return {name for (name,) in conn.execute(text(
                "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass(:table) "
                "AND attnum > 0 AND NOT attisdropped"), {'table': table})}


class InBootRetryTest(_LockCase):

    def test_a_lock_timeout_is_retried_and_applies_once_the_holder_commits(self):
        self.unapply_198_to_200()
        self.hold()
        self.release_after(1.0)
        with self.assertLogs('services.migration_service', level='INFO') as logs:
            outcome = self.ms.run_migrations(self.app, lock_retry_budget=10, lock_retry_pause=0.3)

        self.assertEqual(outcome, self.ms.RUN_FINISHED)
        self.assertEqual(self.recorded(), list(LATER), 'all three, in order')
        self.assertIn('derived_kind', self.columns('n_finding'))
        retries = [line for line in logs.output if 'lock timeout' in line and M198 in line and 'retrying' in line]
        self.assertGreaterEqual(len(retries), 1, logs.output)
        self.assertTrue(all(line.startswith('INFO:') for line in retries), retries)

    def test_a_holder_past_the_budget_stops_the_run_and_records_nothing_out_of_order(self):
        self.unapply_198_to_200()
        self.hold()
        started = time.monotonic()
        with self.assertLogs('services.migration_service', level='INFO') as logs:
            outcome = self.ms.run_migrations(self.app, lock_retry_budget=1.0, lock_retry_pause=0.2)
        elapsed = time.monotonic() - started

        self.assertEqual(outcome, self.ms.RUN_LOCK_TIMEOUT)
        self.assertEqual(self.recorded(), [], '199 and 200 must not run while 198 is blocked')
        self.assertNotIn('host', self.columns('scheduled_job_run'))
        self.assertLess(elapsed, 5, 'the budget bounds the retries')
        stopped = [line for line in logs.output if M198 in line and 'still blocked' in line]
        self.assertEqual(len(stopped), 1, logs.output)
        self.assertTrue(stopped[0].startswith('WARNING:'), 'the background retry is still to come')
        self.assertIn('retries it in the background', stopped[0])
        state = self.ms.lock_retry_state(self.app)
        self.assertEqual((state['migration'], state['status']), (M198, 'blocked'))
        self.assertGreaterEqual(state['attempts'], 2)

    def test_a_lost_connection_still_stops_without_a_retry(self):
        self.unapply_198_to_200()
        with patch.object(self.ms, '_migrate_198_add_finding_derived_columns', side_effect=_connection_lost) as m198, \
                patch.object(self.ms, '_migrate_199_derived_finding_unique_index') as m199:
            outcome = self.ms.run_migrations(self.app, lock_retry_budget=10, lock_retry_pause=0.01)

        self.assertEqual(outcome, self.ms.RUN_STOPPED)
        self.assertEqual(m198.call_count, 1)
        m199.assert_not_called()
        self.assertIsNone(self.ms.lock_retry_state(self.app))

    def test_lock_timeout_and_connection_loss_are_told_apart(self):
        class _LockNotAvailable(Exception):
            pgcode = '55P03'

        lock_timeout = OperationalError('ALTER TABLE n_finding', {}, _LockNotAvailable('canceling statement'))
        lost = OperationalError('SELECT 1', {}, Exception('server closed the connection unexpectedly'))
        self.assertTrue(self.ms._is_lock_timeout(lock_timeout))
        self.assertFalse(self.ms._is_connection_failure(lock_timeout))
        self.assertFalse(self.ms._is_lock_timeout(lost))
        self.assertTrue(self.ms._is_connection_failure(lost))


class BackgroundRetryTest(_LockCase):

    def test_the_background_retry_applies_the_rest_once_the_holder_ends_and_the_gate_says_why_it_waited(self):
        self.unapply_198_to_200()
        self.hold()
        self.assertEqual(self.ms.run_migrations(self.app, lock_retry_budget=0.5, lock_retry_pause=0.2),
                         self.ms.RUN_LOCK_TIMEOUT)

        stop = threading.Event()
        self.addCleanup(stop.set)
        with self.assertLogs('services.migration_service', level='INFO') as logs:
            thread = self.ms.start_lock_timeout_retry(self.app, interval_seconds=0.2, max_seconds=30,
                                                      stop_event=stop)

            # The gate of a worker that did not migrate gives up while the retry is pending, and says so.
            clock = _FakeClock()
            gate = self.ms.SchemaGate(self.app, wait_seconds=180, clock=clock)
            clock.advance(180)
            self.assertTrue(gate.refresh())
            self.assertTrue(gate.gave_up)

            self.release_after(0.5)
            thread.join(10)
        self.assertFalse(thread.is_alive())

        gave_up = [line for line in logs.output if line.startswith('ERROR:') and 'Continuing on the schema' in line]
        self.assertEqual(len(gave_up), 1, logs.output)
        self.assertIn('lock timeout', gave_up[0])
        self.assertIn(M198, gave_up[0])
        self.assertIn('retried in the background', gave_up[0])
        self.assertTrue(any(line.startswith('INFO:') and 'background retry' in line.lower() for line in logs.output),
                        logs.output)

        self.assertEqual(self.recorded(), list(LATER))
        self.assertIn('host', self.columns('scheduled_job_run'))
        self.assertIsNone(self.ms.lock_retry_state(self.app), 'a current schema clears the state')
        self.assertTrue(gate.refresh())
        self.assertTrue(gate.is_current, 'the gate heals once the retry has applied the rest')

    def test_the_background_retry_gives_up_at_its_bound(self):
        self.unapply_198_to_200()
        self.hold()
        self.assertEqual(self.ms.run_migrations(self.app, lock_retry_budget=0, lock_retry_pause=0),
                         self.ms.RUN_LOCK_TIMEOUT)
        with self.assertLogs('services.migration_service', level='INFO') as logs:
            thread = self.ms.start_lock_timeout_retry(self.app, interval_seconds=0.1, max_seconds=0.8)
            thread.join(10)
        self.assertFalse(thread.is_alive())
        self.assertEqual(self.recorded(), [])
        self.assertTrue(any(line.startswith('ERROR:') and 'gave up' in line and M198 in line for line in logs.output),
                        logs.output)
        self.assertEqual(self.ms.lock_retry_state(self.app)['status'], 'gave_up')

    def test_a_round_skips_while_another_process_holds_the_migration_lock(self):
        """The retry takes the runner's own advisory lock; a second migrator is never started beside it."""
        self.unapply_198_to_200()
        self.hold('SELECT pg_advisory_lock(987654321)')
        self.app.config['TESTING'] = False
        env = {k: v for k, v in os.environ.items() if k != 'TESTING'}
        with patch.dict(os.environ, env, clear=True):
            outcome = self.ms.run_migrations(self.app, lock_retry_budget=0, lock_retry_pause=0)
        self.assertEqual(outcome, self.ms.RUN_BUSY)
        self.assertEqual(self.recorded(), [])

    def test_the_loop_keeps_going_through_busy_and_blocked_rounds_and_stops_when_current(self):
        ms = self.ms
        outcomes = iter([ms.RUN_BUSY, ms.RUN_LOCK_TIMEOUT, ms.RUN_FINISHED])
        pending = iter([[M198], [M198], [M198], []])
        with patch.object(ms, 'run_migrations', side_effect=lambda *a, **k: next(outcomes)) as runner, \
                patch.object(ms, 'pending_migrations', side_effect=lambda: next(pending)):
            retry = ms.LockTimeoutRetry(self.app, interval_seconds=0, max_seconds=30)
            self.assertTrue(retry.run())
        self.assertEqual(runner.call_count, 3)
        for call in runner.call_args_list:
            self.assertEqual(call.kwargs.get('lock_retry_budget'), 0, 'one attempt per round; the interval paces')


class Migration198CatalogCheckTest(_LockCase):

    def test_a_rerun_with_a_writer_open_returns_at_once(self):
        self.assertIn('derived_kind', self.columns('n_finding'))
        self.hold('LOCK TABLE n_finding IN ROW EXCLUSIVE MODE')
        started = time.monotonic()
        self.ms._migrate_198_add_finding_derived_columns(self.app)
        self.assertLess(time.monotonic() - started, 1.0)


class AppStartsTheRetryTest(unittest.TestCase):

    def _create_app(self, env):
        from services import migration_service as ms
        with patch.dict(os.environ, env), \
                patch.object(ms, 'run_migrations', return_value=ms.RUN_LOCK_TIMEOUT) as runner, \
                patch.object(ms, 'start_lock_timeout_retry') as starter:
            from app import create_app
            app = create_app()
        from models import db
        with app.app_context():
            db.session.remove()
        return runner, starter

    def test_a_boot_stopped_by_a_lock_timeout_starts_the_background_retry(self):
        runner, starter = self._create_app({'SKIP_MIGRATIONS': '0'})
        runner.assert_called_once()
        starter.assert_called_once()

    def test_a_process_that_does_not_migrate_starts_no_retry(self):
        """The scheduler process of OPS-03 sets SKIP_MIGRATIONS=1 and must stay migration-free."""
        runner, starter = self._create_app({'SKIP_MIGRATIONS': '1'})
        runner.assert_not_called()
        starter.assert_not_called()


if __name__ == '__main__':
    unittest.main()
