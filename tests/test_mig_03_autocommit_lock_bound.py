"""MIG-03: every migration that builds an index CONCURRENTLY on an AUTOCOMMIT connection carries the MIG-01 lock bound.

`SET LOCAL lock_timeout` does nothing outside a transaction, so 045, 190, 194, 199, 211, 212, 221, 229, 233, 234 and 236 open
their AUTOCOMMIT connection through `migration_service._bounded_autocommit()`: a session-level `SET lock_timeout` right
after connect, `RESET` (or invalidating the connection) in a `finally` before it returns to the pool.

For each of them this file proves:
  (a) with a writer's transaction open on the table, the build ends as LockNotAvailable (what the runner retries as a
      lock timeout, MIG-01) instead of waiting without limit;
  (b) the setting is taken off the pooled connection afterwards, when the migration fails and when it succeeds;
  (c) the INVALID index the cut-short build leaves is rebuilt by the next run (the existing leftover check).
"""
import inspect
import threading
import unittest
from unittest.mock import patch

from sqlalchemy import text

from tests import pg_support

BOUND = '300ms'


def _cases():
    """(label, migration function name, [(index name, table)])."""
    from services import migration_service as ms
    return (
        ('045', '_migrate_045_add_snapshot_performance_indexes', [
            ('idx_sync_snapshot_timestamp', 'sync_snapshot'),
            ('idx_product_snapshot_snapshot_id', 'product_snapshot'),
            ('idx_product_snapshot_product_id', 'product_snapshot')]),
        ('190', '_migrate_190_perf02_job_run_and_finding_created_indexes',
         [(name, table) for name, table, _columns in ms.M190_INDEXES]),
        ('194', '_migrate_194_cpe_check_columns', [(ms.M194_INDEX, 'n_finding_advisory_verdict')]),
        ('199', '_migrate_199_derived_finding_unique_index', [(ms.M199_INDEX, 'n_finding')]),
        ('211', '_migrate_211_tracker_poll_columns_and_index', [(ms.M211_INDEX[0], ms.M211_INDEX[1])]),
        ('212', '_migrate_212_webhook_columns', [(name, 'n_integration_connection') for name, _c in ms.M212_INDEXES]),
        ('221', '_migrate_221_ai_review_pending_index', [(ms.M221_INDEX_NAME, 'ai_review')]),
        ('229', '_migrate_229_issue_groups_and_issue_link_group_id', [(ms.M229_INDEX_NAME, 'issue_link')]),
        ('233', '_migrate_233_finding_cwe_open_index', [(ms.M233_INDEX_NAME, 'n_finding')]),
        ('234', '_migrate_234_perf_workbench_sort_and_ai_review_indexes',
         [(name, table) for name, table, _columns, _where in ms.M234_INDEXES]),
        ('240', '_migrate_240_ai_review_flagged_pending_index', [(ms.M240_INDEX_NAME, 'ai_review')]),
    )


class AutocommitLockBoundTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()          # runs the migrations: every index below exists and is valid
        cls.app.config['TESTING'] = True

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            from models import db
            db.session.remove()
            db.drop_all()

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        self.db = db
        self.addCleanup(self.db.session.remove)

    # -- helpers -------------------------------------------------------------------------------------------------

    def own_value(self):
        with self.db.engine.connect() as connection:
            value = connection.execute(text('SHOW lock_timeout')).scalar()
        self.assertNotEqual(value, BOUND)
        return value

    def drop(self, indexes):
        self.db.session.rollback()
        with self.db.engine.begin() as connection:
            for name, _table in indexes:
                connection.execute(text(f'DROP INDEX IF EXISTS {name}'))

    def validity(self, indexes):
        """{index name: indisvalid or None when absent}."""
        self.db.session.rollback()
        with self.db.engine.connect() as connection:
            return {name: connection.execute(
                text('SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass(:name)'),
                {'name': name}).scalar() for name, _table in indexes}

    def recording_reset(self, seen):
        from services import migration_service
        real_reset = migration_service._reset_session_lock_timeout

        def recording_reset(conn):
            real_reset(conn)
            seen.append(conn.execute(text('SHOW lock_timeout')).scalar())
        return recording_reset

    def run_behind_a_writer(self, migrate, indexes):
        """Run `migrate` in a thread while a transaction holds ROW EXCLUSIVE on the indexes' tables.

        Returns (outcome, values `SHOW lock_timeout` gave after each reset). The thread is joined with a limit, so a
        build that waits without a bound fails the test instead of hanging it.
        """
        from services import migration_service
        seen = []
        outcome = {}
        writer = self.db.engine.connect()
        transaction = writer.begin()
        try:
            for table in sorted({table for _name, table in indexes}):
                writer.execute(text(f'LOCK TABLE {table} IN ROW EXCLUSIVE MODE'))

            def build():
                try:
                    migrate(self.app)
                except Exception as exc:          # noqa: BLE001 - the test reads it below
                    outcome['error'] = exc
                outcome['finished'] = True
            with patch.object(migration_service, 'M202_LOCK_TIMEOUT', BOUND), \
                    patch.object(migration_service, '_reset_session_lock_timeout', self.recording_reset(seen)):
                worker = threading.Thread(target=build)
                worker.start()
                worker.join(20)
        finally:
            transaction.rollback()
            writer.close()
        return outcome, seen

    def check(self, label, name, indexes):
        from services import migration_service
        migrate = getattr(migration_service, name)
        own = self.own_value()
        self.drop(indexes)

        # (a) + (b, failure): behind an open writer the build times out, and the bound does not leak.
        outcome, seen = self.run_behind_a_writer(migrate, indexes)
        self.assertTrue(outcome.get('finished'), f'{label}: the concurrent build waited without a bound')
        self.assertIn('error', outcome, f'{label}: the build finished although a writer held the table')
        self.assertTrue(migration_service._is_lock_timeout(outcome['error']), f'{label}: {outcome["error"]!r}')
        self.assertEqual(migration_service._lock_conflict(outcome['error']), migration_service.LOCK_CONFLICT_TIMEOUT)
        self.assertEqual(seen, [own], f'{label}: the session bound followed the connection into the pool')

        # (c): the cut-short build left no valid index; the next run (no writer) finishes it.
        state = self.validity(indexes)
        self.assertNotIn(True, state.values(), f'{label}: {state}')
        seen = []
        with patch.object(migration_service, '_reset_session_lock_timeout', self.recording_reset(seen)):
            migrate(self.app)
        self.assertEqual(self.validity(indexes), {name: True for name, _table in indexes}, label)
        # (b, success): the bound is off again after a run that works.
        self.assertEqual(seen, [own], label)
        # and a re-run changes nothing
        migrate(self.app)
        self.assertEqual(self.validity(indexes), {name: True for name, _table in indexes}, label)

    # -- migration 045 no longer swallows errors (MIG-03) ------------------------------------------------------

    def test_045_a_non_lock_error_fails_the_migration(self):
        """The per-index `except Exception` is gone: a missing table fails the migration (it stays unrecorded and
        runs again) instead of being logged and skipped."""
        from services import migration_service
        indexes = [('idx_sync_snapshot_timestamp', 'sync_snapshot')]
        self.drop(indexes)
        real_execute_target = 'sync_snapshot'
        with self.db.engine.begin() as connection:
            connection.execute(text(f'ALTER TABLE {real_execute_target} RENAME TO sync_snapshot_mig03'))
        try:
            with self.assertRaises(Exception) as caught:
                migration_service._migrate_045_add_snapshot_performance_indexes(self.app)
            self.assertFalse(migration_service._is_lock_timeout(caught.exception))
        finally:
            self.db.session.rollback()
            with self.db.engine.begin() as connection:
                connection.execute(text(f'ALTER TABLE sync_snapshot_mig03 RENAME TO {real_execute_target}'))
        migration_service._migrate_045_add_snapshot_performance_indexes(self.app)
        self.assertEqual(self.validity(indexes), {'idx_sync_snapshot_timestamp': True})

    def test_045_a_valid_index_is_skipped_without_a_build(self):
        from services import migration_service
        indexes = [('idx_sync_snapshot_timestamp', 'sync_snapshot')]
        self.assertEqual(self.validity(indexes), {'idx_sync_snapshot_timestamp': True})
        writer = self.db.engine.connect()
        transaction = writer.begin()
        done = threading.Event()
        try:
            writer.execute(text('LOCK TABLE sync_snapshot, product_snapshot IN ROW EXCLUSIVE MODE'))

            def again():
                migration_service._migrate_045_add_snapshot_performance_indexes(self.app)
                done.set()
            worker = threading.Thread(target=again)
            worker.start()
            worker.join(10)
            self.assertTrue(done.is_set(), 'a re-run with the indexes in place waited for a lock')
        finally:
            transaction.rollback()
            writer.close()

    # -- migration 236 drops instead of building (latency report fix 14) --------------------------------------------

    def test_236_a_drop_behind_an_open_writer_times_out_and_the_bound_is_reset(self):
        """Same bound, other direction: DROP INDEX CONCURRENTLY waits for writers of the table too. Cut short, it
        leaves the duplicate INVALID (no reader uses it); the next run, with no writer, finishes the drop."""
        from services import migration_service
        migrate = migration_service._migrate_236_drop_duplicate_indexes
        duplicate = [('idx_finding_test_id', 'n_finding')]
        own = self.own_value()
        self.db.session.rollback()
        with self.db.engine.begin() as connection:
            connection.execute(text('CREATE INDEX IF NOT EXISTS idx_finding_test_id ON n_finding (test_id)'))
        self.assertEqual(self.validity(duplicate), {'idx_finding_test_id': True})

        outcome, seen = self.run_behind_a_writer(migrate, duplicate)
        self.assertTrue(outcome.get('finished'), '236: the concurrent drop waited without a bound')
        self.assertIn('error', outcome, '236: the drop finished although a writer held the table')
        self.assertTrue(migration_service._is_lock_timeout(outcome['error']), repr(outcome['error']))
        self.assertEqual(seen, [own], '236: the session bound followed the connection into the pool')
        self.assertNotEqual(self.validity(duplicate)['idx_finding_test_id'], True)  # INVALID or already gone

        seen = []
        with patch.object(migration_service, '_reset_session_lock_timeout', self.recording_reset(seen)):
            migrate(self.app)
        self.assertEqual(self.validity(duplicate), {'idx_finding_test_id': None})
        self.assertEqual(seen, [own])
        self.assertEqual(self.validity([('ix_n_finding_test_id', 'n_finding')]), {'ix_n_finding_test_id': True})
        migrate(self.app)  # a re-run changes nothing

    # -- the helper on its own: the bound is on inside the block and off after it, on both ways out ---------------

    def test_the_bound_holds_inside_and_is_off_after_a_normal_exit(self):
        from services import migration_service
        own = self.own_value()
        with patch.object(migration_service, 'M202_LOCK_TIMEOUT', BOUND):
            with migration_service._bounded_autocommit() as conn:
                inside = conn.execute(text('SHOW lock_timeout')).scalar()
        self.assertEqual(inside, BOUND)
        self.assertEqual(self.own_value(), own)

    def test_the_bound_is_off_after_an_exception(self):
        from services import migration_service
        own = self.own_value()
        seen = []
        with patch.object(migration_service, 'M202_LOCK_TIMEOUT', BOUND), \
                patch.object(migration_service, '_reset_session_lock_timeout', self.recording_reset(seen)):
            with self.assertRaises(RuntimeError):
                with migration_service._bounded_autocommit():
                    raise RuntimeError('the migration failed')
        self.assertEqual(seen, [own])

    def test_a_failed_reset_invalidates_the_connection(self):
        from services import migration_service

        class LostConnection:
            invalidated = False

            def execute(self, *_args, **_kwargs):
                raise RuntimeError('connection lost')

            def invalidate(self):
                self.invalidated = True
        lost = LostConnection()
        migration_service._reset_session_lock_timeout(lost)
        self.assertTrue(lost.invalidated)


def _add_case(label, name, indexes):
    def test(self):
        self.check(label, name, indexes)
    test.__name__ = f'test_{label}_build_behind_an_open_writer_times_out_and_the_bound_is_reset'
    test.__doc__ = f'Migration {label}: ({name}).'
    setattr(AutocommitLockBoundTest, test.__name__, test)


class SourceTest(unittest.TestCase):

    def test_none_of_the_eight_opens_its_own_autocommit_connection(self):
        """A migration that connects with AUTOCOMMIT by hand is unbounded again; the helper is the one way."""
        from services import migration_service
        for label, name, _indexes in _cases() + (('236', '_migrate_236_drop_duplicate_indexes', None),):
            source = inspect.getsource(getattr(migration_service, name))
            self.assertIn('_bounded_autocommit()', source, label)
            self.assertNotIn('isolation_level', source, label)

    def test_the_helper_sets_the_bound_before_the_first_statement_and_resets_in_a_finally(self):
        from services import migration_service
        source = inspect.getsource(migration_service._bounded_autocommit)
        self.assertLess(source.index('SET lock_timeout'), source.index('yield'))
        self.assertLess(source.index('finally'), source.index('_reset_session_lock_timeout'))


for _label, _name, _indexes in _cases():
    _add_case(_label, _name, _indexes)


if __name__ == '__main__':
    unittest.main()
