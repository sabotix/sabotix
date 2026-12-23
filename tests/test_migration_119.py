"""Migration 119 — audit principal type is explicit and conservatively backfilled."""
import os
import sys
import unittest

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support


class AuditActorTypeMigrationTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations

        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        run_migrations(self.app)

        from models import db
        self.db = db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def test_legacy_rows_are_backfilled_without_guessing_unknown_people(self):
        from services.migration_service import _migrate_119_add_audit_actor_type

        self.db.session.execute(text('ALTER TABLE audit_log DROP COLUMN actor_type'))
        self.db.session.execute(text("""
            INSERT INTO dashboard_user (id, name, email, role)
            VALUES ('human-1', 'Historical Human', 'human@example.com', 'admin')
        """))
        self.db.session.execute(text("""
            INSERT INTO audit_log
                (user_id, user_name, user_email, user_role, action, timestamp)
            VALUES
                ('human-1', 'Historical Human', 'human@example.com', 'admin', 'human_event', now()),
                (NULL, 'CI token', '', 'api_token', 'token_event', now()),
                (NULL, 'Nightly job', '', 'system', 'system_event', now()),
                (NULL, 'anonymous', '', 'unknown', 'unknown_event', now())
        """))
        self.db.session.commit()

        _migrate_119_add_audit_actor_type(self.app)
        _migrate_119_add_audit_actor_type(self.app)  # restart-safe / idempotent

        rows = dict(self.db.session.execute(text(
            'SELECT action, actor_type FROM audit_log ORDER BY action')).all())
        self.assertEqual(rows['human_event'], 'human')
        self.assertEqual(rows['token_event'], 'api_token')
        self.assertEqual(rows['system_event'], 'system')
        self.assertEqual(rows['unknown_event'], 'anonymous')

        unknown = self.db.session.execute(text("""
            SELECT user_name, user_email, user_role
              FROM audit_log WHERE action = 'unknown_event'
        """)).one()
        self.assertEqual(tuple(unknown), ('anonymous', '', 'unknown'))


if __name__ == '__main__':
    unittest.main()
