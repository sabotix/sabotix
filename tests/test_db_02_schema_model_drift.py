"""DB-02: every table the migrations create has a model, and every model has a table.

Tools that take the models as the truth are wrong about the schema otherwise: `db.drop_all()` could not see two
modelless tables, and their foreign keys made PostgreSQL refuse the whole teardown (DB-01). Migration 225 dropped
those two (DB-02) and 028 and 059 no longer create them. The check runs on a freshly migrated schema, in both
directions. A table without a model is allowed only by name, with its reason; an exception whose table is gone must
be removed, so the list only shrinks.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support

#: Tables migrations create that no model maps, and why they are tolerated. Empty since migration 225 dropped the last
#: two (`n_project_prioritization_engine`, `n_project_team`); a new entry needs its reason and an end date.
MODELLESS_TABLES = {}


class SchemaModelDriftTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ["DISABLE_SCHEDULER"] = "1"
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()

    def tearDown(self):
        from models import db
        db.session.remove()
        self.ctx.pop()

    @staticmethod
    def _schema_tables():
        from sqlalchemy import inspect, text
        from models import db
        schema = db.session.execute(text('SELECT current_schema()')).scalar()
        return set(inspect(db.engine).get_table_names(schema=schema))

    def test_every_table_has_a_model_or_a_named_reason(self):
        from models import db
        unmodelled = self._schema_tables() - set(db.metadata.tables)
        self.assertEqual(unmodelled - set(MODELLESS_TABLES), set(),
                         'a migration created a table no model maps: add the model, or name it here with its reason')

    def test_every_model_has_a_table(self):
        from models import db
        self.assertEqual(set(db.metadata.tables) - self._schema_tables(), set(),
                         'a model maps a table no migration creates')

    def test_an_exception_whose_table_is_gone_is_removed(self):
        self.assertEqual(set(MODELLESS_TABLES) - self._schema_tables(), set(),
                         'this table no longer exists: remove its exception')

    def test_the_check_sees_a_new_modelless_table(self):
        from sqlalchemy import text
        from models import db
        db.session.execute(text('CREATE TABLE db02_probe_unmodelled (id INTEGER PRIMARY KEY)'))
        db.session.commit()
        try:
            self.assertIn('db02_probe_unmodelled', self._schema_tables() - set(db.metadata.tables))
        finally:
            db.session.execute(text('DROP TABLE db02_probe_unmodelled'))
            db.session.commit()


if __name__ == '__main__':
    unittest.main()
