"""
tests/test_migration_123.py — Verification of audit log query indexes migration.
"""
import os
import unittest
from sqlalchemy import inspect, text

from tests import pg_support


class Migration123TestCase(unittest.TestCase):
    """Verify migration 123 creates audit_log query indexes idempotently."""

    def setUp(self):
        pg_support.reset_schema()
        os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db
        self.db = db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _audit_log_indexes(self):
        """indexname -> indexdef for this schema's audit_log only (see the test below)."""
        with self.db.engine.connect() as conn:
            return pg_support.index_definitions(conn, 'audit_log')

    def test_migration_123_indexes_exist(self):
        defs = self._audit_log_indexes()

        self.assertIn('("timestamp" DESC, id DESC)', defs['ix_audit_log_timestamp_id'])
        self.assertIn('WHERE (api_token_id IS NOT NULL)', defs['ix_audit_log_api_token_id'])
        self.assertIn('(target_type, target_id)', defs['ix_audit_log_target'])
        # The planner never chose these in the AUDIT-06 measurement; they would
        # only add write cost to every audit insert.
        self.assertNotIn('ix_audit_log_action', defs)
        self.assertNotIn('ix_audit_log_actor_type', defs)

    def test_index_check_reads_only_this_schema(self):
        """Under xdist every worker has its own schema, each with its own audit_log
        and the same index names. a catalogue read by name sees them all: the check must read
        this worker's, or it passes or fails on another worker's state."""
        decoy = f'{pg_support.worker_schema()}_decoy123'
        pg_support.reset_schema(decoy)
        self.addCleanup(pg_support.drop_schema, decoy)
        with self.db.engine.begin() as conn:
            conn.execute(text(f'CREATE TABLE "{decoy}".audit_log (id int, action text, "timestamp" int)'))
            conn.execute(text(f'CREATE INDEX ix_audit_log_timestamp_id ON "{decoy}".audit_log (id)'))
            conn.execute(text(f'CREATE INDEX ix_audit_log_action ON "{decoy}".audit_log (action)'))

        defs = self._audit_log_indexes()
        self.assertNotIn('ix_audit_log_action', defs, "another schema's index was read")
        self.assertIn('("timestamp" DESC, id DESC)', defs['ix_audit_log_timestamp_id'])
        self.assertNotIn(decoy, defs['ix_audit_log_timestamp_id'])

    def test_migration_123_is_idempotent(self):
        from services.migration_service import _migrate_123_add_audit_log_query_indexes
        # Running the migration again must succeed without error
        _migrate_123_add_audit_log_query_indexes(self.app)


if __name__ == '__main__':
    unittest.main()
