"""LOG-NOISE-01: booting the app on a freshly reset test schema logs no settings-read ERROR.

`create_app()` reads its boot settings before `create_all()` and the migrations; an installed database has the
`system_setting` table by then, and `pg_support.reset_schema()` now leaves one too, so the test boot is the production boot.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import create_engine, inspect  # noqa: E402

from tests import pg_support  # noqa: E402


class BootOnAResetSchemaTestCase(unittest.TestCase):

    def test_a_reset_schema_has_the_settings_table_and_nothing_else_the_app_creates(self):
        pg_support.reset_schema()
        engine = create_engine(pg_support.schema_url())
        try:
            self.assertEqual(inspect(engine).get_table_names(), ['system_setting'])
        finally:
            engine.dispose()

    def test_create_app_on_a_reset_schema_logs_no_settings_error_and_migrates(self):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        from models import db
        with self.assertNoLogs('services.settings_service', level='ERROR'), \
                self.assertNoLogs('services.app_mode', level='WARNING'):
            app = create_app()
        with app.app_context():
            self.assertIn('n_finding', inspect(db.engine).get_table_names())
            db.session.remove()


if __name__ == '__main__':
    unittest.main()
