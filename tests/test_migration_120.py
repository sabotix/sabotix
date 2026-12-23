"""Migration 120 — nullable, restart-safe import provenance columns."""
import os
import sys
import unittest

from sqlalchemy import inspect, text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support


class Migration120TestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations

        self.app = create_app()
        self.ctx = self.app.app_context()
        self.ctx.push()
        run_migrations(self.app)
        from models import db
        self.db = db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def test_migration_adds_nullable_columns_without_backfilling_identity(self):
        from models.native import NativeEnvironment, NativeProject, NativeTest, NativeTestImport
        from services.migration_service import _migrate_120_add_import_actor_provenance

        project = NativeProject(name='legacy-project')
        self.db.session.add(project)
        self.db.session.flush()
        environment = NativeEnvironment(product_id=project.id, name='legacy-env')
        self.db.session.add(environment)
        self.db.session.flush()
        test = NativeTest(environment_id=environment.id, title='legacy-test')
        self.db.session.add(test)
        self.db.session.flush()
        legacy = NativeTestImport(test_id=test.id, status='legacy')
        self.db.session.add(legacy)
        self.db.session.commit()
        legacy_id = legacy.id

        drop_columns = {
            'audit_log': ('api_token_id', 'api_token_prefix'),
            'n_test_import': (
                'import_channel', 'initiator_type', 'initiator_user_id',
                'initiator_name', 'initiator_email', 'api_token_id',
                'api_token_prefix', 'executor_name'),
            'manual_scan_job': (
                'requested_by_role', 'requested_by_actor_type',
                'requested_by_token_id', 'requested_by_token_prefix'),
        }
        self.db.session.remove()
        with self.db.engine.begin() as conn:
            for table, columns in drop_columns.items():
                for column in columns:
                    conn.execute(text(
                        f'ALTER TABLE {table} DROP COLUMN IF EXISTS {column}'))

        _migrate_120_add_import_actor_provenance(self.app)
        _migrate_120_add_import_actor_provenance(self.app)

        inspector = inspect(self.db.engine)
        for table, columns in drop_columns.items():
            actual = {column['name'] for column in inspector.get_columns(table)}
            self.assertTrue(set(columns) <= actual)

        row = self.db.session.execute(text(
            'SELECT initiator_type, api_token_id, api_token_prefix '
            'FROM n_test_import WHERE id = :id'), {'id': legacy_id}).one()
        self.assertEqual(tuple(row), (None, None, None))


if __name__ == '__main__':
    unittest.main()
