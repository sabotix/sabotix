"""Migration 121 — restart-safe audit write failure telemetry."""
import os
import sys
import unittest

from sqlalchemy import inspect, text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support


class Migration121TestCase(unittest.TestCase):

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

    def test_migration_recreates_table_and_index_idempotently(self):
        from services.migration_service import _migrate_121_add_audit_write_failure_health

        self.db.session.remove()
        with self.db.engine.begin() as conn:
            conn.execute(text('DROP TABLE audit_write_failure'))

        _migrate_121_add_audit_write_failure_health(self.app)
        _migrate_121_add_audit_write_failure_health(self.app)

        inspector = inspect(self.db.engine)
        columns = {column['name'] for column in inspector.get_columns('audit_write_failure')}
        self.assertEqual(
            columns,
            {'id', 'occurred_at', 'action', 'target_type', 'target_id', 'actor_type', 'error'},
        )
        indexes = {index['name'] for index in inspector.get_indexes('audit_write_failure')}
        self.assertIn('ix_audit_write_failure_occurred_at', indexes)


if __name__ == '__main__':
    unittest.main()
