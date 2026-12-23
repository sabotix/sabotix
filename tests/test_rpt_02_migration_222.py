"""RPT-02 part 1: migration 222 (`n_scan_report.format`, `pruned_at` and the retention index) on PostgreSQL.

Schema only, additive, safe to run again: a re-run with everything present changes nothing and takes no lock; a row
that exists before the migration reads `pdf`, with no `pruned_at`. Runs against the disposable test database
`pg_support` points at.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text  # noqa: E402

from tests import pg_support  # noqa: E402

MIGRATION = '222_scan_report_format_and_pruned_at'
TABLE = 'n_scan_report'
INDEX = 'ix_n_scan_report_retention'


class Migration222TestCase(unittest.TestCase):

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

    def _column(self, name):
        with self.db.engine.connect() as conn:
            return conn.execute(text(
                "SELECT data_type, character_maximum_length, is_nullable, column_default "
                "FROM information_schema.columns WHERE table_name = :t AND column_name = :c "
                "AND table_schema = current_schema()"), {'t': TABLE, 'c': name}).first()

    def _index(self):
        with self.db.engine.connect() as conn:
            return pg_support.index_definitions(conn, TABLE).get(INDEX)

    def _history(self):
        from models import Migration
        return {m.name for m in self.db.session.query(Migration).all()}

    def _forget(self):
        self.db.session.rollback()
        with self.db.engine.begin() as conn:
            conn.execute(text('DELETE FROM migration_history WHERE name = :name'), {'name': MIGRATION})

    def test_the_migration_is_registered_after_221_and_applied_at_boot(self):
        from services.migration_service import _migration_list
        names = [name for name, _fn in _migration_list()]
        self.assertEqual(names.count(MIGRATION), 1)
        self.assertGreater(names.index(MIGRATION), names.index('221_ai_review_pending_index'))
        self.assertIn(MIGRATION, self._history())
        fmt = self._column('format')
        self.assertEqual((fmt[0], fmt[1], fmt[2]), ('character varying', 8, 'NO'))
        self.assertIn("'pdf'", fmt[3])
        self.assertEqual(tuple(self._column('pruned_at')[:3]), ('timestamp without time zone', None, 'YES'))
        definition = self._index()
        self.assertIsNotNone(definition)
        self.assertIn('generated_at', definition)
        self.assertIn("status", definition)
        self.assertIn('pruned_at IS NULL', definition)

    def test_it_adds_what_is_missing_keeps_old_rows_pdf_and_runs_again(self):
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanReport
        from services.migration_service import run_migrations
        portfolio = NativeProduct(name='m222-portfolio')
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name='m222-project', prod_type_id=portfolio.id)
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

        # Back to the schema before 222: the index and both columns gone.
        self._forget()
        with self.db.engine.begin() as conn:
            conn.execute(text(f'DROP INDEX {INDEX}'))
            conn.execute(text(f'ALTER TABLE {TABLE} DROP COLUMN format'))
            conn.execute(text(f'ALTER TABLE {TABLE} DROP COLUMN pruned_at'))
        self.assertIsNone(self._column('format'))
        self.assertIsNone(self._index())
        run_migrations(self.app)
        self.assertIsNotNone(self._column('format'))
        self.assertIsNotNone(self._column('pruned_at'))
        self.assertIsNotNone(self._index())
        self.assertIn(MIGRATION, self._history())
        with self.db.engine.connect() as conn:
            stored = conn.execute(text(f'SELECT format, pruned_at FROM {TABLE} WHERE id = :id'),
                                  {'id': report_id}).one()
        self.assertEqual(tuple(stored), ('pdf', None))

        # Again, with the history entry removed: nothing is added twice, nothing fails.
        self._forget()
        run_migrations(self.app)
        self.assertIsNotNone(self._index())
        self.assertIn(MIGRATION, self._history())

    def test_a_row_made_by_the_model_defaults_to_pdf(self):
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanReport
        portfolio = NativeProduct(name='m222-model')
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name='m222-model-project', prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.flush()
        environment = NativeEnvironment(name='Release', product_id=project.id)
        self.db.session.add(environment)
        self.db.session.flush()
        report = NativeScanReport(report_no=NativeScanReport.next_report_no(self.db.session),
                                  environment_id=environment.id, project_id=project.id)
        self.db.session.add(report)
        self.db.session.commit()
        self.assertEqual(report.format, NativeScanReport.FORMAT_PDF)
        self.assertEqual(NativeScanReport.FORMATS, ('pdf', 'docx', 'csv'))
        self.assertEqual(report.file_sha256, report.pdf_sha256)     # the synonyms name the same columns
        report.file_data = b'x'
        self.assertEqual(report.pdf_data, b'x')


if __name__ == '__main__':
    unittest.main()
