import os
import sys
import unittest
from sqlalchemy import text, inspect

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("TESTING", "1")

from app import create_app
from models import db
from services.migration_service import _migrate_101_rename_project_mapping_dojo_name_to_product_name

from tests import pg_support


class TestMigration101(unittest.TestCase):

    def setUp(self):
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

    def tearDown(self):
        db.session.remove()
        self.ctx.pop()

    def test_migration_101_renames_dojo_name_to_product_name(self):
        with db.engine.begin() as conn:
            conn.execute(text("DROP TABLE IF EXISTS project_mapping"))
            conn.execute(text("""
                CREATE TABLE project_mapping (
                    id SERIAL PRIMARY KEY,
                    dojo_name VARCHAR(255) UNIQUE NOT NULL,
                    gitlab_path VARCHAR(255) NOT NULL,
                    tracker_type VARCHAR(20) NOT NULL DEFAULT 'gitlab',
                    project_ref VARCHAR(255),
                    created_at TIMESTAMP
                )
            """))
            conn.execute(text("""
                INSERT INTO project_mapping (dojo_name, gitlab_path)
                VALUES ('test-product', 'group/test-product')
            """))

        inspector = inspect(db.engine)
        cols_before = [c['name'] for c in inspector.get_columns('project_mapping')]
        self.assertIn('dojo_name', cols_before)
        self.assertNotIn('product_name', cols_before)

        # Run migration 101
        _migrate_101_rename_project_mapping_dojo_name_to_product_name(self.app)

        inspector = inspect(db.engine)
        cols_after = [c['name'] for c in inspector.get_columns('project_mapping')]
        self.assertIn('product_name', cols_after)

        # Check existing row
        with db.engine.connect() as conn:
            row = conn.execute(text("SELECT product_name, gitlab_path FROM project_mapping")).fetchone()
            self.assertEqual(row[0], 'test-product')
            self.assertEqual(row[1], 'group/test-product')

        # Idempotence: run again and verify no errors
        _migrate_101_rename_project_mapping_dojo_name_to_product_name(self.app)
        cols_idempotent = [c['name'] for c in inspector.get_columns('project_mapping')]
        self.assertIn('product_name', cols_idempotent)


if __name__ == '__main__':
    unittest.main()
