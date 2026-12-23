"""Migration 190 (PERF-02): the three CONCURRENTLY-built indexes exist, are valid, and the migration can run again.

The migration runs through `run_migrations()` here, with the runner's advisory-lock connection open, which is the
situation a concurrent build must not wait on. It is then run a second time directly and a third time through the
runner: still one index per name, still valid, recorded once.
"""
import unittest

from sqlalchemy import text

from tests import pg_support


class Migration190IndexesTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()  # runs the migrations, 190 included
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
        self.db = db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _index_rows(self):
        """{name: (table, valid, definition)} for the three names, resolved through the session's search_path."""
        from services.migration_service import M190_INDEXES
        rows = {}
        for name, table, _ in M190_INDEXES:
            row = self.db.session.execute(text(
                "SELECT c.relname, i.indisvalid, pg_get_indexdef(i.indexrelid) "
                "FROM pg_index i JOIN pg_class c ON c.oid = i.indrelid "
                "WHERE i.indexrelid = to_regclass(:name)"), {'name': name}).first()
            rows[name] = row and (row[0], row[1], row[2])
        return rows

    def _count_named(self, name):
        return self.db.session.execute(text(
            "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE c.relkind = 'i' AND c.relname = :name AND n.nspname = current_schema()"), {'name': name}).scalar()

    def test_the_indexes_exist_valid_and_as_specified(self):
        rows = self._index_rows()
        self.assertEqual(rows['ix_scheduled_job_run_job_started'][:2], ('scheduled_job_run', True))
        self.assertIn('(job_name, started_at DESC)', rows['ix_scheduled_job_run_job_started'][2])
        self.assertEqual(rows['ix_scheduled_job_run_started_at'][:2], ('scheduled_job_run', True))
        self.assertIn('(started_at)', rows['ix_scheduled_job_run_started_at'][2])
        self.assertEqual(rows['ix_n_finding_created'][:2], ('n_finding', True))
        self.assertIn('(created)', rows['ix_n_finding_created'][2])

    def test_it_is_recorded_once_and_after_189(self):
        from services.migration_service import _migration_list
        names = [name for name, _ in _migration_list()]
        self.assertIn('190_perf02_job_run_and_finding_created_indexes', names)
        self.assertGreater(names.index('190_perf02_job_run_and_finding_created_indexes'),
                           names.index('189_outbox_destination_index'))
        recorded = self.db.session.execute(text(
            "SELECT count(*) FROM migration_history WHERE name = :n"),
            {'n': '190_perf02_job_run_and_finding_created_indexes'}).scalar()
        self.assertEqual(recorded, 1)

    def test_running_it_again_changes_nothing(self):
        from services.migration_service import (
            M190_INDEXES, _migrate_190_perf02_job_run_and_finding_created_indexes, run_migrations)
        before = self._index_rows()
        _migrate_190_perf02_job_run_and_finding_created_indexes(self.app)  # directly, lock not held
        run_migrations(self.app)  # through the runner, which skips it as applied
        self.assertEqual(self._index_rows(), before)
        for name, _, _ in M190_INDEXES:
            self.assertEqual(self._count_named(name), 1, name)
        recorded = self.db.session.execute(text(
            "SELECT count(*) FROM migration_history WHERE name = :n"),
            {'n': '190_perf02_job_run_and_finding_created_indexes'}).scalar()
        self.assertEqual(recorded, 1)

    def test_a_dropped_index_comes_back(self):
        """A re-run rebuilds what is missing (the state after a rollback, or after an interrupted build's cleanup)."""
        from services.migration_service import _migrate_190_perf02_job_run_and_finding_created_indexes
        self.db.session.execute(text('DROP INDEX ix_n_finding_created'))
        self.db.session.commit()
        self.assertIsNone(self._index_rows()['ix_n_finding_created'])
        _migrate_190_perf02_job_run_and_finding_created_indexes(self.app)
        row = self._index_rows()['ix_n_finding_created']
        self.assertEqual(row[:2], ('n_finding', True))


if __name__ == '__main__':
    unittest.main()
