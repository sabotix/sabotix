"""PROFILE-02 part 1: migration 266, the `audit_log (user_id, timestamp DESC, id DESC)` index.

PostgreSQL (`pg_support`), the real runner. What is pinned:

* the runner builds `ix_audit_log_user_timestamp`, partial on `user_id IS NOT NULL`, and records the migration under
  its own number, listed once, after 265;
* migration 123's three indexes are untouched;
* a re-run is a no-op that takes no lock (the catalogue is read first: no `SET LOCAL`, no `CREATE INDEX`);
* after the index is dropped the migration builds it again with the same definition;
* it fails closed: with the table locked by another transaction the migration raises the lock timeout (nothing is
  swallowed, so the runner leaves it unrecorded and the next boot retries) and leaves no index behind;
* it adds nothing but the index, and backfills nothing;
* the profile page's own queries read through it (the planner is told not to scan the small table).
"""
import inspect
import os
import sys
import threading
import unittest

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support, sql_counter  # noqa: E402

NAME = '266_audit_log_user_timestamp_index'
INDEX = 'ix_audit_log_user_timestamp'


class Migration266TestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db
        db.create_all()
        from services.migration_service import run_migrations
        run_migrations(self.app)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _definitions(self):
        with self.db.engine.connect() as conn:
            return pg_support.index_definitions(conn, 'audit_log')

    def _migrate(self):
        from services.migration_service import _migrate_266_audit_log_user_timestamp_index
        return _migrate_266_audit_log_user_timestamp_index(self.app)

    def test_the_runner_builds_the_partial_index_and_records_the_migration(self):
        from services import migration_service
        definition = self._definitions()[INDEX]
        self.assertIn('(user_id, "timestamp" DESC, id DESC)', definition)
        self.assertIn('WHERE (user_id IS NOT NULL)', definition)
        self.assertNotIn('UNIQUE', definition)
        names = [name for name, _ in migration_service._migration_list()]
        self.assertEqual(names.count(NAME), 1)
        self.assertEqual([name for name in names if name.startswith('266_')], [NAME])
        self.assertEqual(names.index(NAME), names.index('265_dast_scan_definition') + 1)
        self.assertIn(NAME, migration_service._applied_migrations())

    def test_migration_123_indexes_are_untouched(self):
        defs = self._definitions()
        self.assertIn('("timestamp" DESC, id DESC)', defs['ix_audit_log_timestamp_id'])
        self.assertIn('WHERE (api_token_id IS NOT NULL)', defs['ix_audit_log_api_token_id'])
        self.assertIn('(target_type, target_id)', defs['ix_audit_log_target'])

    def test_a_rerun_is_a_no_op_and_takes_no_lock(self):
        before = self._definitions()
        with sql_counter.statements(self.db.engine) as seen:
            built = self._migrate()
        self.assertFalse(built)
        lowered = [statement.lower() for statement in seen]
        self.assertFalse([s for s in lowered if 'create index' in s or 'lock_timeout' in s], seen)
        self.assertEqual(self._definitions(), before)

    def test_after_a_drop_it_builds_the_same_index_again(self):
        before = self._definitions()[INDEX]
        with self.db.engine.begin() as conn:
            conn.execute(text(f'DROP INDEX {INDEX}'))
        self.assertNotIn(INDEX, self._definitions())
        self.assertTrue(self._migrate())
        self.assertEqual(self._definitions()[INDEX], before)
        self.assertFalse(self._migrate())

    def test_it_fails_closed_when_the_table_is_locked_and_leaves_nothing_behind(self):
        from sqlalchemy.exc import OperationalError
        from services.migration_service import _is_lock_timeout
        with self.db.engine.begin() as conn:
            conn.execute(text(f'DROP INDEX {INDEX}'))
        holder_ready, release = threading.Event(), threading.Event()
        engine = self.db.engine          # read here: the thread has no application context

        def hold_the_table():
            with engine.connect() as conn:
                with conn.begin():
                    conn.execute(text('LOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE'))
                    holder_ready.set()
                    release.wait(30)

        holder = threading.Thread(target=hold_the_table, daemon=True)
        holder.start()
        self.assertTrue(holder_ready.wait(10))
        try:
            with self.assertRaises(OperationalError) as caught:
                self._migrate()
            self.assertTrue(_is_lock_timeout(caught.exception))
        finally:
            release.set()
            holder.join(10)
        self.assertNotIn(INDEX, self._definitions())
        self.assertTrue(self._migrate())
        self.assertIn(INDEX, self._definitions())

    def test_it_adds_only_the_index_and_writes_no_data(self):
        from services import migration_service
        source = inspect.getsource(migration_service._migrate_266_audit_log_user_timestamp_index)
        code = source.split('"""')[2]                     # the body, not the docstring
        for forbidden in ('UPDATE ', 'INSERT ', 'DELETE ', 'ALTER TABLE', 'DROP ', 'CONCURRENTLY', 'dialect'):
            self.assertNotIn(forbidden, code)
        self.assertIn('IF NOT EXISTS', code)
        self.assertIn("lock_timeout = '5s'", code)

    def test_the_profile_queries_read_through_the_index(self):
        from models.dashboard import AuditLog
        from sqlalchemy import func
        from sqlalchemy.dialects import postgresql
        from services.profile_metrics_service import NOISE_ACTIONS
        from datetime import datetime
        feed = (self.db.session.query(AuditLog.id, AuditLog.action)
                .filter(AuditLog.user_id == 'someone', AuditLog.action.notin_(NOISE_ACTIONS))
                .order_by(AuditLog.timestamp.desc(), AuditLog.id.desc()).limit(20))
        first = self.db.session.query(func.min(AuditLog.timestamp)).filter(
            AuditLog.user_id == 'someone', AuditLog.action == 'login')
        window = (self.db.session.query(AuditLog.action, func.count())
                  .filter(AuditLog.user_id == 'someone', AuditLog.timestamp >= datetime(2026, 1, 1))
                  .group_by(AuditLog.action))
        with self.db.engine.connect() as conn:
            trans = conn.begin()
            try:
                # Only this index may answer: migration 123's timestamp index is dropped inside a transaction that
                # is rolled back, and a scan of the (empty) table is ruled out.
                conn.execute(text('DROP INDEX ix_audit_log_timestamp_id'))
                conn.execute(text('SET LOCAL enable_seqscan = off'))
                for name, query in (('feed', feed), ('first sign-in', first), ('window', window)):
                    compiled = query.statement.compile(dialect=postgresql.dialect(),
                                                       compile_kwargs={'literal_binds': True})
                    plan = '\n'.join(row[0] for row in conn.execute(text(f'EXPLAIN {compiled}')))
                    self.assertIn(INDEX, plan, name)
            finally:
                trans.rollback()
        self.assertIn('ix_audit_log_timestamp_id', self._definitions())


if __name__ == '__main__':
    unittest.main()
