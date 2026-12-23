"""RPT-03 part 1: migration 223 (`n_scan_report.signature_info`) on PostgreSQL.

Schema only, additive, safe to run again: a re-run with the column present changes nothing; a row that exists before
the migration has no signature (NULL: it was not sealed). Runs against the disposable test database `pg_support`
points at.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text  # noqa: E402

from tests import pg_support  # noqa: E402

MIGRATION = '223_scan_report_signature_info'
TABLE = 'n_scan_report'


class Migration223TestCase(unittest.TestCase):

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
                "WHERE table_name = :t AND column_name = 'signature_info' AND table_schema = current_schema()"),
                {'t': TABLE}).first()

    def _history(self):
        from models import Migration
        return {m.name for m in self.db.session.query(Migration).all()}

    def _forget(self):
        self.db.session.rollback()
        with self.db.engine.begin() as conn:
            conn.execute(text('DELETE FROM migration_history WHERE name = :name'), {'name': MIGRATION})

    def test_the_migration_is_registered_after_222_and_applied_at_boot(self):
        from services.migration_service import _migration_list
        names = [name for name, _fn in _migration_list()]
        self.assertEqual(names.count(MIGRATION), 1)
        self.assertGreater(names.index(MIGRATION), names.index('222_scan_report_format_and_pruned_at'))
        self.assertEqual(sum(1 for name in names if name.startswith('223_')), 1)
        self.assertIn(MIGRATION, self._history())
        self.assertEqual(tuple(self._column()), ('json', 'YES', None))

    def test_it_adds_the_column_keeps_old_rows_unsealed_and_runs_again(self):
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanReport
        from services.migration_service import run_migrations
        portfolio = NativeProduct(name='m223-portfolio')
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name='m223-project', prod_type_id=portfolio.id)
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
            conn.execute(text(f'ALTER TABLE {TABLE} DROP COLUMN signature_info'))
        self.assertIsNone(self._column())
        run_migrations(self.app)
        self.assertIsNotNone(self._column())
        self.assertIn(MIGRATION, self._history())
        with self.db.engine.connect() as conn:
            stored = conn.execute(text(f'SELECT signature_info FROM {TABLE} WHERE id = :id'),
                                  {'id': report_id}).scalar()
        self.assertIsNone(stored)

        # Again, with the history entry removed: nothing is added twice, nothing fails.
        self._forget()
        run_migrations(self.app)
        self.assertIn(MIGRATION, self._history())
        self.assertIsNotNone(self._column())

    def test_the_model_reads_and_writes_the_column(self):
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanReport
        portfolio = NativeProduct(name='m223-model')
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name='m223-model-project', prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.flush()
        environment = NativeEnvironment(name='Release', product_id=project.id)
        self.db.session.add(environment)
        self.db.session.flush()
        report = NativeScanReport(report_no=NativeScanReport.next_report_no(self.db.session),
                                  environment_id=environment.id, project_id=project.id,
                                  signature_info={'level': 'B-B', 'subject_cn': 'Kurum'})
        self.db.session.add(report)
        self.db.session.commit()
        report_id = report.id
        self.db.session.expunge_all()
        self.assertEqual(self.db.session.get(NativeScanReport, report_id).signature_info['subject_cn'], 'Kurum')


if __name__ == '__main__':
    unittest.main()
