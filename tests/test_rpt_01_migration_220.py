"""RPT-01-F1: migration 220 (`n_scan_report.notify_claimed_at`) on PostgreSQL.

Schema only, additive, nullable, no backfill, safe to run again: a re-run with the column present changes nothing,
and an existing row keeps NULL (a claim made before 220 has no time, and the queue never takes it over). Runs against
the disposable test database `pg_support` points at.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text  # noqa: E402

from tests import pg_support  # noqa: E402

MIGRATION = '220_scan_report_notify_claimed_at'
TABLE = 'n_scan_report'
COLUMN = 'notify_claimed_at'


class Migration220TestCase(unittest.TestCase):

    def setUp(self):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db
        from services.migration_service import run_migrations
        run_migrations(self.app)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _column(self):
        with self.db.engine.connect() as conn:
            return conn.execute(text(
                "SELECT data_type, is_nullable, column_default FROM information_schema.columns "
                "WHERE table_name = :t AND column_name = :c AND table_schema = current_schema()"),
                {'t': TABLE, 'c': COLUMN}).first()

    def _history(self):
        from models import Migration
        return {m.name for m in self.db.session.query(Migration).all()}

    def _forget(self):
        self.db.session.rollback()
        with self.db.engine.begin() as conn:
            conn.execute(text('DELETE FROM migration_history WHERE name = :name'), {'name': MIGRATION})

    def test_the_migration_is_registered_after_218_and_applied_at_boot(self):
        from services.migration_service import _migration_list
        names = [name for name, _fn in _migration_list()]
        self.assertEqual(names.count(MIGRATION), 1)
        self.assertGreater(names.index(MIGRATION), names.index('218_scan_report_portfolio_scope'))
        self.assertIn(MIGRATION, self._history())
        self.assertEqual(tuple(self._column()), ('timestamp without time zone', 'YES', None))

    def test_it_adds_the_missing_column_keeps_old_rows_null_and_runs_again(self):
        from services.migration_service import run_migrations
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanReport
        portfolio = NativeProduct(name='m220-portfolio')
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name='m220-project', prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.flush()
        environment = NativeEnvironment(name='Release', product_id=project.id)
        self.db.session.add(environment)
        self.db.session.flush()
        report = NativeScanReport(report_no=NativeScanReport.next_report_no(self.db.session),
                                  environment_id=environment.id, project_id=project.id)
        self.db.session.add(report)
        self.db.session.commit()
        report_id = report.id
        self.db.session.expunge_all()

        self._forget()
        with self.db.engine.begin() as conn:
            conn.execute(text(f'ALTER TABLE {TABLE} DROP COLUMN {COLUMN}'))
        self.assertIsNone(self._column())
        run_migrations(self.app)
        self.assertIsNotNone(self._column())
        self.assertIn(MIGRATION, self._history())
        with self.db.engine.connect() as conn:
            stored = conn.execute(text(f'SELECT {COLUMN}, notify_attempts FROM {TABLE} WHERE id = :id'),
                                  {'id': report_id}).one()
        self.assertEqual(tuple(stored), (None, 0))

        # Again, with the history entry removed: nothing is added twice, nothing fails.
        self._forget()
        run_migrations(self.app)
        self.assertIsNotNone(self._column())
        self.assertIn(MIGRATION, self._history())


if __name__ == '__main__':
    unittest.main()
