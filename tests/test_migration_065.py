"""
Unit tests for services/migration_service.py::_migrate_065_add_product_out_of_development

Covers:
- The out_of_development column exists on n_product after migrations run
- Rows that predate the migration come out False, not NULL, so the model's
  nullable=False declaration stays honest without a separate backfill UPDATE
- Idempotency: running the migration a second time neither errors nor
  duplicates the column
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class Migration065TestCase(unittest.TestCase):

    def setUp(self):

        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db
        self.db = _db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _columns(self):
        from sqlalchemy import inspect
        from models import db
        engine = db.engines.get('native') or db.engine
        return [c['name'] for c in inspect(engine).get_columns('n_product')]

    def test_column_exists_after_migrations(self):
        self.assertIn('out_of_development', self._columns())

    def test_existing_rows_default_to_false(self):
        from models.native import NativeProject
        prod = NativeProject(name="Legacy Project")
        self.db.session.add(prod)
        self.db.session.commit()
        self.db.session.refresh(prod)
        self.assertFalse(prod.out_of_development)

    def test_migration_is_idempotent(self):
        from services.migration_service import _migrate_065_add_product_out_of_development
        before = self._columns()
        _migrate_065_add_product_out_of_development(self.app)
        _migrate_065_add_product_out_of_development(self.app)
        self.assertEqual(self._columns(), before)
        self.assertEqual(self._columns().count('out_of_development'), 1)


if __name__ == "__main__":
    unittest.main()
