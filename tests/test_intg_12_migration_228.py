"""Migration 228 (INTG-12 part A): the issue rule tables.

Created from their models, recorded once, after 225; it can run again (also with one table missing); a run that finds
all three takes no lock behind a reader of the tables it would reference; the data of a first run survives a second.
"""
import threading
import unittest

from sqlalchemy import text

from tests import pg_support

NAME = '228_create_issue_rule_tables'
TABLES = ('n_issue_rule', 'n_issue_rule_decision', 'n_issue_rule_exclusion')


class Migration228Test(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            from models import db
            db.session.remove()
            db.drop_all()

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        self.db = db
        self.addCleanup(self.db.session.remove)
        from services.migration_service import _migrate_228_create_issue_rule_tables
        self.migrate = _migrate_228_create_issue_rule_tables

    def schema(self):
        self.db.session.rollback()
        with self.db.engine.connect() as connection:
            present = {t for t in TABLES if connection.execute(text('SELECT to_regclass(:t)'), {'t': t}).scalar()}
            constraints = {row[0] for row in connection.execute(text(
                "SELECT conname FROM pg_constraint WHERE conrelid = ANY (ARRAY[to_regclass('n_issue_rule'), "
                "to_regclass('n_issue_rule_decision'), to_regclass('n_issue_rule_exclusion')]::regclass[])")).all()}
            indexes = set()
            for table in TABLES:
                indexes |= pg_support.index_names(connection, table)
        return present, constraints, indexes

    def test_the_boot_created_the_three_tables_and_recorded_the_migration_once_after_225(self):
        from services.migration_service import _migration_list
        names = [name for name, _ in _migration_list()]
        self.assertGreater(names.index(NAME), names.index('225_drop_modelless_project_tables'))
        present, constraints, indexes = self.schema()
        self.assertEqual(present, set(TABLES))
        self.assertTrue({'uq_issue_rule_decision_rule_finding', 'ck_issue_rule_mode', 'ck_issue_rule_scope_type',
                         'ck_issue_rule_grouping'} <= constraints)
        self.assertTrue({'idx_issue_rule_scope', 'idx_issue_rule_decision_finding',
                         'idx_issue_rule_decision_rule_time'} <= indexes)
        self.assertEqual(self.db.session.execute(text("SELECT count(*) FROM migration_history WHERE name = :n"),
                                                 {'n': NAME}).scalar(), 1)

    def test_it_runs_twice_and_with_one_table_missing_and_keeps_the_data(self):
        self.db.session.execute(text(
            "INSERT INTO n_issue_rule (name, scope_type, scope_id, created_at, updated_at) "
            "VALUES ('keep', 'project', 1, now(), now())"))
        self.db.session.commit()
        before = self.schema()
        self.migrate(self.app)
        self.migrate(self.app)
        self.assertEqual(self.schema(), before)
        self.assertEqual(self.db.session.execute(text("SELECT mode, enabled, daily_cap, min_age_days, grouping "
                                                      "FROM n_issue_rule WHERE name = 'keep'")).one(),
                         ('dry_run', True, 20, 1, 'none'), 'the defaults are the safe ones, in the database')
        with self.db.engine.begin() as connection:
            connection.execute(text('DROP TABLE n_issue_rule_exclusion'))
        self.assertNotIn('n_issue_rule_exclusion', self.schema()[0])
        self.migrate(self.app)
        self.assertEqual(self.schema(), before)
        self.assertEqual(self.db.session.execute(text("SELECT count(*) FROM n_issue_rule")).scalar(), 1)
        self.db.session.execute(text("DELETE FROM n_issue_rule"))
        self.db.session.commit()

    def test_the_checks_refuse_a_bad_scope_mode_or_grouping(self):
        from sqlalchemy.exc import IntegrityError
        for column, value in (('scope_type', 'team'), ('mode', 'auto'), ('grouping', 'x')):
            values = {'scope_type': 'project', 'mode': 'live', 'grouping': 'none'}
            values[column] = value
            with self.subTest(column), self.assertRaises(IntegrityError):
                self.db.session.execute(text(
                    "INSERT INTO n_issue_rule (name, scope_type, scope_id, mode, grouping, created_at, updated_at) "
                    "VALUES ('x', :scope_type, 1, :mode, :grouping, now(), now())"), values)
            self.db.session.rollback()

    def test_a_rerun_behind_a_reader_of_every_table_does_not_wait(self):
        reader = self.db.engine.connect()
        transaction = reader.begin()
        try:
            for table in TABLES + ('n_finding', 'dashboard_user'):
                reader.execute(text(f'LOCK TABLE {table} IN ACCESS SHARE MODE'))
            done = threading.Event()

            def again():
                with self.app.app_context():
                    self.migrate(self.app)
                done.set()
            worker = threading.Thread(target=again)
            worker.start()
            worker.join(4)
            self.assertTrue(done.is_set(), 'a re-run waited for a lock')
        finally:
            transaction.rollback()
            reader.close()


if __name__ == '__main__':
    unittest.main()
