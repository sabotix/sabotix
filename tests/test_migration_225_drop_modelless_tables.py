"""Migration 225 (DB-02): drops `n_project_prioritization_engine` and `n_project_team`, only when empty.

Both tables were created by migrations 028 and 059 without a model; production held 0 rows in both. 028 and 059 no
longer create them, so a fresh database never has them. Migration 225 handles an upgraded database: absent means
nothing happens, rows mean one WARNING and the table stays, empty means DROP. Running it again changes nothing.
"""
import threading
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from sqlalchemy import create_engine, text

from tests import pg_support

NAME = '225_drop_modelless_project_tables'
ENGINE_TABLE = 'n_project_prioritization_engine'
TEAM_TABLE = 'n_project_team'

# The DDL migrations 028 and 059 used to hold.
CREATE_ENGINE = f"""
    CREATE TABLE {ENGINE_TABLE} (
        project_id INTEGER NOT NULL,
        engine_id INTEGER NOT NULL,
        PRIMARY KEY (project_id),
        FOREIGN KEY(engine_id) REFERENCES n_prioritization_engine(id) ON DELETE CASCADE
    )"""
CREATE_TEAM = f"""
    CREATE TABLE {TEAM_TABLE} (
        project_id INTEGER NOT NULL REFERENCES n_project(id),
        team_id INTEGER NOT NULL REFERENCES n_team(id),
        access_level VARCHAR(20) NOT NULL,
        granted_by VARCHAR(100),
        granted_at TIMESTAMP DEFAULT NOW(),
        PRIMARY KEY (project_id, team_id)
    )"""


class Migration225Test(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()  # runs the migrations, 225 included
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
        self.db = db
        self.db.session.remove()
        self._drop_both()

    def tearDown(self):
        self.db.session.rollback()
        self._drop_both()
        self.db.session.remove()
        self.ctx.pop()

    def _drop_both(self):
        for table in (TEAM_TABLE, ENGINE_TABLE):
            self.db.session.execute(text(f'DROP TABLE IF EXISTS {table}'))
        self.db.session.commit()

    def exists(self, table):
        return self.db.session.execute(text('SELECT to_regclass(:t)'), {'t': table}).scalar() is not None

    def create_both(self):
        self.db.session.execute(text(CREATE_ENGINE))
        self.db.session.execute(text(CREATE_TEAM))
        self.db.session.commit()

    def run_225(self):
        from services.migration_service import _migrate_225_drop_modelless_project_tables
        self.db.session.remove()
        _migrate_225_drop_modelless_project_tables(self.app)

    def add_engine_row(self):
        self.db.session.execute(text(
            "INSERT INTO n_prioritization_engine (name, is_default) VALUES ('db02-probe', false)"))
        engine_id = self.db.session.execute(text(
            "SELECT id FROM n_prioritization_engine WHERE name = 'db02-probe'")).scalar()
        self.db.session.execute(text(f'INSERT INTO {ENGINE_TABLE} (project_id, engine_id) VALUES (1, :e)'),
                                {'e': engine_id})
        self.db.session.commit()

    def add_team_row(self):
        from models.native import NativeEngagement, NativeProject, NativeTeam
        project = NativeProject(name='db02-project')
        team = NativeTeam(name='db02-team')
        self.db.session.add_all([project, team])
        self.db.session.flush()
        engagement = NativeEngagement(product_id=project.id, name='db02-engagement')
        self.db.session.add(engagement)
        self.db.session.flush()
        self.db.session.execute(text(
            f"INSERT INTO {TEAM_TABLE} (project_id, team_id, access_level) VALUES (:p, :t, 'read')"),
            {'p': engagement.id, 't': team.id})
        self.db.session.commit()

    def remove_team_parents(self):
        from models.native import NativeEngagement, NativeProject, NativeTeam
        self.db.session.query(NativeEngagement).filter_by(name='db02-engagement').delete()
        self.db.session.query(NativeTeam).filter_by(name='db02-team').delete()
        self.db.session.query(NativeProject).filter_by(name='db02-project').delete()
        self.db.session.commit()

    # -- the list and the fresh database ---------------------------------------------------------------------------

    def test_it_is_in_the_list_once_after_222(self):
        from services.migration_service import _migration_list
        names = [name for name, _ in _migration_list()]
        self.assertEqual(names.count(NAME), 1)
        self.assertGreater(names.index(NAME), names.index('222_scan_report_format_and_pruned_at'))

    def test_028_and_059_no_longer_create_the_tables_and_225_is_recorded(self):
        from services.migration_service import (_migrate_028_add_project_prioritization_engine,
                                                _migrate_059_create_project_team_table)
        # setUp dropped both; running the old creators must not bring them back.
        _migrate_028_add_project_prioritization_engine(self.app)
        _migrate_059_create_project_team_table(self.app)
        self.assertFalse(self.exists(ENGINE_TABLE))
        self.assertFalse(self.exists(TEAM_TABLE))
        recorded = self.db.session.execute(text('SELECT count(*) FROM migration_history WHERE name = :n'),
                                           {'n': NAME}).scalar()
        self.assertEqual(recorded, 1)

    # -- absent, empty, non-empty ----------------------------------------------------------------------------------

    def test_absent_tables_are_left_alone(self):
        self.run_225()
        self.run_225()
        self.assertFalse(self.exists(ENGINE_TABLE))
        self.assertFalse(self.exists(TEAM_TABLE))

    def test_empty_tables_are_dropped_and_a_rerun_changes_nothing(self):
        self.create_both()
        self.run_225()
        self.assertFalse(self.exists(ENGINE_TABLE))
        self.assertFalse(self.exists(TEAM_TABLE))
        self.run_225()  # absent now
        self.assertFalse(self.exists(ENGINE_TABLE))
        self.assertFalse(self.exists(TEAM_TABLE))

    def test_a_table_with_rows_is_kept_with_its_rows_and_one_warning(self):
        self.create_both()
        self.add_team_row()
        with self.assertLogs('services.migration_service', level='WARNING') as logs:
            self.run_225()
        warnings = [r for r in logs.records if r.levelname == 'WARNING' and '225' in r.getMessage()]
        self.assertEqual(len(warnings), 1)
        self.assertIn(TEAM_TABLE, warnings[0].getMessage())
        self.assertTrue(self.exists(TEAM_TABLE))
        self.assertEqual(self.db.session.execute(text(f'SELECT count(*) FROM {TEAM_TABLE}')).scalar(), 1)
        self.assertFalse(self.exists(ENGINE_TABLE), 'the empty one still goes')
        # Re-run: still kept, still one row.
        with self.assertLogs('services.migration_service', level='WARNING'):
            self.run_225()
        self.assertEqual(self.db.session.execute(text(f'SELECT count(*) FROM {TEAM_TABLE}')).scalar(), 1)
        # cleanup rows that FK-reference model tables
        self.db.session.execute(text(f'DROP TABLE {TEAM_TABLE}'))
        self.db.session.commit()
        self.remove_team_parents()

    def test_the_engine_table_with_a_row_is_kept_too(self):
        self.create_both()
        self.add_engine_row()
        with self.assertLogs('services.migration_service', level='WARNING') as logs:
            self.run_225()
        self.assertTrue(any(ENGINE_TABLE in r.getMessage() for r in logs.records))
        self.assertTrue(self.exists(ENGINE_TABLE))
        self.assertFalse(self.exists(TEAM_TABLE))
        self.db.session.execute(text(f'DROP TABLE {ENGINE_TABLE}'))
        self.db.session.execute(text("DELETE FROM n_prioritization_engine WHERE name = 'db02-probe'"))
        self.db.session.commit()

    # -- locks -----------------------------------------------------------------------------------------------------

    def test_a_held_table_gives_up_after_the_lock_timeout_and_the_migration_goes_on(self):
        """F-02: a lock timeout on a table is caught: one WARNING names the table, it stays, the other is dropped, and
        the function returns (so the runner records 225 and runs the migrations after it)."""
        from services.migration_service import M202_LOCK_TIMEOUT
        self.assertEqual(M202_LOCK_TIMEOUT, '5s')
        self.create_both()
        self.db.session.remove()
        engine = create_engine(pg_support.schema_url())
        self.addCleanup(engine.dispose)
        conn = engine.connect()
        trans = conn.begin()
        conn.execute(text(f'SELECT count(*) FROM {TEAM_TABLE}'))  # ACCESS SHARE until released
        try:
            started = datetime.now(timezone.utc)
            with patch('services.migration_service.M202_LOCK_TIMEOUT', '300ms'):
                with self.assertLogs('services.migration_service', level='WARNING') as logs:
                    self.run_225()
            self.assertLess((datetime.now(timezone.utc) - started).total_seconds(), 30)
        finally:
            trans.rollback()
            conn.close()
        warnings = [r.getMessage() for r in logs.records if r.levelname == 'WARNING' and '225' in r.getMessage()]
        self.assertEqual(len(warnings), 1)
        self.assertIn(TEAM_TABLE, warnings[0])
        self.assertIn('later run', warnings[0])
        self.assertTrue(self.exists(TEAM_TABLE))
        self.assertFalse(self.exists(ENGINE_TABLE), 'the table before it was dropped and committed on its own')

    def test_the_first_table_is_committed_before_the_second_is_started(self):
        """F-01: each table has its own transaction. While the second step runs, the first one's drop is already
        visible to another connection (committed), so its locks on the FK parents are gone."""
        import services.migration_service as ms
        self.create_both()
        self.db.session.remove()
        real = ms._m225_drop_table
        seen = {}

        def spy(table):
            if table == TEAM_TABLE:
                with self.db.engine.connect() as other:
                    seen['engine_table_visible'] = other.execute(
                        text('SELECT to_regclass(:t)'), {'t': ENGINE_TABLE}).scalar() is not None
            return real(table)

        with patch.object(ms, '_m225_drop_table', spy):
            self.run_225()
        self.assertEqual(seen, {'engine_table_visible': False})
        self.assertFalse(self.exists(TEAM_TABLE))

    def test_a_deadlock_on_a_table_is_caught_like_a_lock_timeout(self):
        import services.migration_service as ms
        from psycopg2.errors import DeadlockDetected
        from sqlalchemy.exc import OperationalError
        self.create_both()
        self.db.session.remove()
        real = ms._m225_drop_table

        def deadlock_on_engine(table):
            if table == ENGINE_TABLE:
                raise OperationalError('DROP TABLE', {}, DeadlockDetected('deadlock detected'))
            return real(table)

        with patch.object(ms, '_m225_drop_table', deadlock_on_engine):
            with self.assertLogs('services.migration_service', level='WARNING') as logs:
                self.run_225()
        self.assertTrue(any(ENGINE_TABLE in r.getMessage() and 'later run' in r.getMessage() for r in logs.records))
        self.assertTrue(self.exists(ENGINE_TABLE))
        self.assertFalse(self.exists(TEAM_TABLE))

    def test_any_other_error_still_propagates(self):
        import services.migration_service as ms
        from sqlalchemy.exc import ProgrammingError
        self.create_both()
        self.db.session.remove()

        def boom(table):
            raise ProgrammingError('DROP TABLE', {}, Exception('insufficient privilege'))

        with patch.object(ms, '_m225_drop_table', boom):
            with self.assertRaises(ProgrammingError):
                self.run_225()
        self.assertTrue(self.exists(ENGINE_TABLE))
        self.assertTrue(self.exists(TEAM_TABLE))

    def test_absent_tables_take_no_lock(self):
        """Once the tables are gone a re-run must not queue behind anything."""
        engine = create_engine(pg_support.schema_url())
        self.addCleanup(engine.dispose)
        from services.migration_service import _migrate_225_drop_modelless_project_tables
        self.db.session.remove()
        conn = engine.connect()
        trans = conn.begin()
        conn.execute(text('LOCK TABLE n_project IN ACCESS EXCLUSIVE MODE'))
        try:
            done = threading.Event()
            worker = threading.Thread(
                target=lambda: (_migrate_225_drop_modelless_project_tables(self.app), done.set()))
            worker.start()
            worker.join(3)
            self.assertTrue(done.is_set(), 'returned at once, without waiting for a lock')
        finally:
            trans.rollback()
            conn.close()


if __name__ == '__main__':
    unittest.main()
