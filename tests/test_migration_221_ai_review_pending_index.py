"""Migration 221 (PERF-04): the partial index behind the one-minute orphaned-pending watchdog.

The index exists, is valid, is partial on `verdict = 'pending'`, the migration can run again (also after a dropped or
an INVALID leftover index), and the watchdog's own query can use it. The watchdog's results are pinned by
tests/test_ai_review_orphan_recovery.py; the query itself is unchanged.
"""
import unittest
from datetime import datetime, timedelta, timezone

from sqlalchemy import text

from tests import pg_support

NAME = 'idx_ai_review_pending_created'
MIGRATION = '221_ai_review_pending_index'


class Migration221AiReviewPendingIndexTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()  # runs the migrations, 221 included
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

    def _row(self):
        return self.db.session.execute(text(
            "SELECT c.relname, i.indisvalid, pg_get_indexdef(i.indexrelid) FROM pg_index i "
            "JOIN pg_class c ON c.oid = i.indrelid WHERE i.indexrelid = to_regclass(:name)"),
            {'name': NAME}).first()

    def _count_named(self):
        return self.db.session.execute(text(
            "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE c.relkind = 'i' AND c.relname = :name AND n.nspname = current_schema()"), {'name': NAME}).scalar()

    def _recorded(self):
        return self.db.session.execute(text("SELECT count(*) FROM migration_history WHERE name = :n"),
                                       {'n': MIGRATION}).scalar()

    def test_the_index_exists_valid_and_partial(self):
        row = self._row()
        self.assertEqual(row[:2], ('ai_review', True))
        self.assertIn('(created_at)', row[2])
        self.assertIn("verdict", row[2])
        self.assertIn("'pending'", row[2])

    def test_it_is_recorded_once_and_after_220(self):
        from services.migration_service import _migration_list
        names = [name for name, _ in _migration_list()]
        self.assertGreater(names.index(MIGRATION), names.index('220_scan_report_notify_claimed_at'))
        self.assertEqual(self._recorded(), 1)

    def test_running_it_again_changes_nothing(self):
        from services.migration_service import _migrate_221_ai_review_pending_index, run_migrations
        before = self._row()
        _migrate_221_ai_review_pending_index(self.app)  # directly, twice, lock not held
        _migrate_221_ai_review_pending_index(self.app)
        run_migrations(self.app)  # through the runner, which skips it as applied
        self.assertEqual(self._row(), before)
        self.assertEqual(self._count_named(), 1)
        self.assertEqual(self._recorded(), 1)

    def test_a_dropped_index_comes_back(self):
        from services.migration_service import _migrate_221_ai_review_pending_index
        self.db.session.execute(text(f'DROP INDEX {NAME}'))
        self.db.session.commit()
        self.assertIsNone(self._row())
        _migrate_221_ai_review_pending_index(self.app)
        self.assertEqual(self._row()[:2], ('ai_review', True))

    def test_an_invalid_leftover_is_rebuilt(self):
        from services.migration_service import _migrate_221_ai_review_pending_index
        # An interrupted CONCURRENTLY build leaves an invalid index: make one by a unique build over duplicates.
        from models.dashboard import AIReview
        self.db.session.execute(text(f'DROP INDEX {NAME}'))
        now = datetime.now(timezone.utc)
        for i in range(2):
            self.db.session.add(AIReview(finding_id=1, status_type='AUTO_TRIAGE', user_email='x@test', verdict='pending',
                                         created_at=now.replace(tzinfo=None)))
        self.db.session.commit()
        self.addCleanup(lambda: (self.db.session.query(AIReview).delete(), self.db.session.commit()))
        with self.db.engine.connect().execution_options(isolation_level='AUTOCOMMIT') as conn:
            with self.assertRaises(Exception):
                conn.execute(text(f"CREATE UNIQUE INDEX CONCURRENTLY {NAME} ON ai_review (created_at) "
                                  f"WHERE verdict = 'pending'"))
        self.assertEqual(self._row()[1], False)
        _migrate_221_ai_review_pending_index(self.app)
        row = self._row()
        self.assertEqual(row[:2], ('ai_review', True))
        self.assertNotIn('UNIQUE', row[2])

    def test_the_watchdog_query_can_use_it(self):
        """The watchdog's exact filter, planned with seq scans discouraged, reads the partial index."""
        from models.dashboard import AIReview
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=1800)
        statement = (self.db.session.query(AIReview)
                     .filter(AIReview.verdict == 'pending', AIReview.created_at <= cutoff))
        sql = str(statement.statement.compile(dialect=self.db.engine.dialect,
                                              compile_kwargs={'literal_binds': True}))
        self.db.session.execute(text('SET LOCAL enable_seqscan = off'))
        plan = '\n'.join(r[0] for r in self.db.session.execute(text('EXPLAIN ' + sql)))
        self.db.session.rollback()
        self.assertIn(NAME, plan)


if __name__ == '__main__':
    unittest.main()
