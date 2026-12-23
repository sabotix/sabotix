"""Review of DB-02 (migration 225), moved from the cloud review (cloud/review-db02): F-01 to F-03 are fixed and pinned
here, the controls pin what the review checked and found sound.

F-01: one transaction per table, so the first table's ACCESS EXCLUSIVE locks on its FK parents are released before the
migration waits for the second. F-02: a lock timeout or deadlock on a table is caught, so a cosmetic cleanup never holds
up the migrations after it. F-03: the docstring names the three parents.
"""
import threading
import time
import unittest
from unittest.mock import patch

from sqlalchemy import create_engine, text
from sqlalchemy.exc import OperationalError

from tests import pg_support

NAME = '225_drop_modelless_project_tables'
ENGINE_TABLE = 'n_project_prioritization_engine'
TEAM_TABLE = 'n_project_team'

# The DDL migrations 028 and 059 used to hold (copied from the removed code).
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

LOCK_NOT_AVAILABLE = '55P03'


def _is_lock_timeout(exc):
    return getattr(getattr(exc, 'orig', None), 'pgcode', None) == LOCK_NOT_AVAILABLE


class _UpgradedDatabase(unittest.TestCase):
    """A migrated schema that still has the two tables, as a production database does before 225 runs."""

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from services import migration_service as ms
        self.ms = ms
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db
        self.db.session.remove()
        with self.db.engine.begin() as conn:
            for table in (TEAM_TABLE, ENGINE_TABLE):
                conn.execute(text(f'DROP TABLE IF EXISTS {table}'))
            conn.execute(text(CREATE_ENGINE))
            conn.execute(text(CREATE_TEAM))
            conn.execute(text('DELETE FROM migration_history WHERE name = :n'), {'n': NAME})
        self.holder_engine = create_engine(pg_support.schema_url())
        self.probe_engine = create_engine(pg_support.schema_url())
        self.holder = None

    def tearDown(self):
        self.release()
        self.holder_engine.dispose()
        self.probe_engine.dispose()
        self.db.session.remove()
        self.ctx.pop()

    def hold(self, parent):
        """A long reader: an open transaction with ACCESS SHARE on `parent`."""
        self.holder = self.holder_engine.connect()
        self.holder.execute(text(f'SELECT 1 FROM {parent} LIMIT 1'))

    def release(self):
        if self.holder is not None:
            self.holder.rollback()
            self.holder.close()
            self.holder = None

    def exists(self, table):
        with self.db.engine.connect() as conn:
            return conn.execute(text('SELECT to_regclass(:t)'), {'t': table}).scalar() is not None

    def recorded(self):
        with self.db.engine.connect() as conn:
            return conn.execute(text('SELECT count(*) FROM migration_history WHERE name = :n'),
                                {'n': NAME}).scalar() == 1

    def readers_blocked_on(self, table, wait_ms=500):
        """True when a fresh reader of `table` cannot get its lock within `wait_ms`."""
        with self.probe_engine.connect() as conn:
            conn.execute(text(f"SET lock_timeout = '{wait_ms}ms'"))
            try:
                conn.execute(text(f'SELECT 1 FROM {table} LIMIT 1'))
                return False
            except OperationalError as exc:
                if _is_lock_timeout(exc):
                    return True
                raise
            finally:
                conn.rollback()

    def wait_until_migration_waits(self, table, seconds=3.0):
        """Poll pg_locks until some session waits for ACCESS EXCLUSIVE on `table`; False when none does."""
        deadline = time.monotonic() + seconds
        with self.probe_engine.connect() as conn:
            while time.monotonic() < deadline:
                waiting = conn.execute(text(
                    "SELECT count(*) FROM pg_locks WHERE NOT granted AND mode = 'AccessExclusiveLock' "
                    "AND relation = to_regclass(:t)"), {'t': table}).scalar()
                conn.rollback()
                if waiting:
                    return True
                time.sleep(0.05)
        return False

    def run_225_in_thread(self, lock_timeout):
        outcome = {}

        def target():
            with self.app.app_context():
                try:
                    self.ms._migrate_225_drop_modelless_project_tables(self.app)
                    outcome['result'] = 'done'
                except Exception as exc:  # the thread reports, the test judges
                    outcome['result'] = 'lock timeout' if _is_lock_timeout(exc) else repr(exc)
                finally:
                    self.db.session.remove()

        patcher = patch.object(self.ms, 'M202_LOCK_TIMEOUT', lock_timeout)
        patcher.start()
        self.addCleanup(patcher.stop)
        thread = threading.Thread(target=target)
        thread.start()
        return thread, outcome


class FixedFindingsTest(_UpgradedDatabase):

    def test_f01_a_blocked_drop_does_not_black_out_tables_it_is_not_waiting_for(self):
        """F-01: while the DROP of the team table waits for `n_team`, the engine table is already dropped and
        committed, so its FK parent `n_prioritization_engine` is not locked and its readers do not queue."""
        self.hold('n_team')
        thread, outcome = self.run_225_in_thread('4s')
        try:
            waited = self.wait_until_migration_waits('n_team')
            blocked = self.readers_blocked_on('n_prioritization_engine')
        finally:
            thread.join(15)
        self.assertTrue(self.exists(TEAM_TABLE), f'the held reader must stop the team table going ({outcome})')
        self.assertTrue(waited, 'the migration must have been waiting for the team table\'s lock')
        self.assertFalse(blocked, 'a reader of n_prioritization_engine waited behind a migration that was waiting '
                                  'for n_team: the first table\'s locks are held for the whole wait on the second')
        self.assertFalse(self.exists(ENGINE_TABLE), 'the engine table\'s drop was committed before the wait')
        self.assertEqual(outcome.get('result'), 'done', 'the lock timeout is caught, not raised')

    def test_f02_a_cosmetic_cleanup_that_loses_its_lock_must_not_stop_the_migrations_after_it(self):
        """F-02: 225 only removes two unused tables, so a lock timeout on it must not end the run (RUN_LOCK_TIMEOUT:
        nothing after it would run) or keep the schema gate of every other worker and pod at "behind"."""
        base = list(self.ms._migration_list())
        ran = []

        # A name beyond every real migration (226 is CPE-02-F4's, 227 INTG-10's): the probe must run after 225.
        def probe_228(app):
            ran.append('228')

        patched = patch.object(self.ms, '_migration_list', lambda: base + [('228_review_probe', probe_228)])
        patched.start()
        self.addCleanup(patched.stop)
        lock = patch.object(self.ms, 'M202_LOCK_TIMEOUT', '200ms')
        lock.start()
        self.addCleanup(lock.stop)
        self.hold('n_team')
        outcome = self.ms.run_migrations(self.app, lock_retry_budget=0)
        self.release()
        with self.app.app_context():
            pending = self.ms.pending_migrations()
        self.assertEqual(ran, ['228'], f'run_migrations returned {outcome!r}: a migration appended after 225 never ran '
                                       f'because 225 was blocked by a reader of n_team')
        self.assertNotIn('228_review_probe', pending)
        self.assertNotIn(NAME, pending, '225 is recorded; the table it could not drop stays for a later run')
        self.assertTrue(self.exists(TEAM_TABLE))

    def test_f03_the_docstring_names_every_parent_the_drop_locks(self):
        """F-03: the DROP takes ACCESS EXCLUSIVE, held until that table's commit, on three tables."""
        doc = self.ms._migrate_225_drop_modelless_project_tables.__doc__
        lock_text = doc.split('Safe under RollingUpdate')[0]
        for parent in ('n_project', 'n_team', 'n_prioritization_engine'):
            self.assertIn(parent, lock_text)
        self.assertIn('ACCESS EXCLUSIVE', lock_text)
        self.assertNotIn('short lock', doc, 'it is ACCESS EXCLUSIVE, held until commit')


class ControlTest(_UpgradedDatabase):
    """What was checked and holds. These pass."""

    def test_c1_the_real_runner_drops_empty_tables_and_records_225(self):
        outcome = self.ms.run_migrations(self.app, lock_retry_budget=0)
        self.assertEqual(outcome, self.ms.RUN_FINISHED)
        self.assertFalse(self.exists(ENGINE_TABLE))
        self.assertFalse(self.exists(TEAM_TABLE))
        self.assertTrue(self.recorded())
        # A second run skips it (already applied) and a direct re-run finds nothing to do.
        self.assertEqual(self.ms.run_migrations(self.app, lock_retry_budget=0), self.ms.RUN_FINISHED)
        self.ms._migrate_225_drop_modelless_project_tables(self.app)

    def test_c2_a_table_with_rows_is_kept_but_225_is_still_recorded(self):
        with self.db.engine.begin() as conn:
            conn.execute(text("INSERT INTO n_prioritization_engine (name, is_default) VALUES ('c2', false)"))
            engine_id = conn.execute(text("SELECT id FROM n_prioritization_engine WHERE name = 'c2'")).scalar()
            conn.execute(text(f'INSERT INTO {ENGINE_TABLE} (project_id, engine_id) VALUES (1, :e)'), {'e': engine_id})
        self.assertEqual(self.ms.run_migrations(self.app, lock_retry_budget=0), self.ms.RUN_FINISHED)
        self.assertTrue(self.exists(ENGINE_TABLE), 'the row is never deleted')
        self.assertFalse(self.exists(TEAM_TABLE), 'the empty one still goes')
        self.assertTrue(self.recorded(), 'recorded: it will not be looked at again; one WARNING is all the log says')

    def test_c3_lock_timeout_bounds_the_wait_on_every_fk_parent_and_only_that_table_stays(self):
        # parent held -> (table that cannot be dropped, table that still goes)
        cases = {'n_prioritization_engine': (ENGINE_TABLE, TEAM_TABLE),
                 'n_team': (TEAM_TABLE, ENGINE_TABLE),
                 'n_project': (TEAM_TABLE, ENGINE_TABLE)}
        for parent, (stays, goes) in cases.items():
            with self.subTest(parent=parent):
                self.hold(parent)
                started = time.monotonic()
                with patch.object(self.ms, 'M202_LOCK_TIMEOUT', '300ms'):
                    with self.assertLogs('services.migration_service', level='WARNING') as logs:
                        self.ms._migrate_225_drop_modelless_project_tables(self.app)
                self.assertLess(time.monotonic() - started, 5)
                warnings = [r.getMessage() for r in logs.records if '225' in r.getMessage()]
                self.assertEqual(len(warnings), 1)
                self.assertIn(stays, warnings[0])
                self.assertIn('later run', warnings[0])
                self.release()
                self.assertTrue(self.exists(stays), 'a timeout on one table leaves exactly that table')
                self.assertFalse(self.exists(goes), 'the other table does not wait for it')
                with self.db.engine.begin() as conn:  # next case starts from both tables again
                    for table in (TEAM_TABLE, ENGINE_TABLE):
                        conn.execute(text(f'DROP TABLE IF EXISTS {table}'))
                    conn.execute(text(CREATE_ENGINE))
                    conn.execute(text(CREATE_TEAM))

    def test_c4_the_drop_takes_access_exclusive_on_the_fk_parents(self):
        """The fact behind F-01 and F-03, measured in pg_locks (all of it in one transaction, which is what the
        migration no longer does)."""
        with self.db.engine.connect() as conn:
            conn.execute(text(f'DROP TABLE {TEAM_TABLE}'))
            conn.execute(text(f'DROP TABLE {ENGINE_TABLE}'))
            held = {row[0] for row in conn.execute(text(
                "SELECT c.relname FROM pg_locks l JOIN pg_class c ON c.oid = l.relation "
                "WHERE l.pid = pg_backend_pid() AND l.mode = 'AccessExclusiveLock' "
                "AND c.relname IN ('n_project', 'n_team', 'n_prioritization_engine')"))}
            conn.rollback()
        self.assertEqual(held, {'n_project', 'n_team', 'n_prioritization_engine'})

    def test_c5_to_regclass_follows_search_path_a_same_named_table_elsewhere_is_never_touched(self):
        other = 'review_db02_other'
        with self.db.engine.begin() as conn:
            for table in (TEAM_TABLE, ENGINE_TABLE):
                conn.execute(text(f'DROP TABLE {table}'))
            conn.execute(text(f'DROP SCHEMA IF EXISTS {other} CASCADE'))
            conn.execute(text(f'CREATE SCHEMA {other}'))
            conn.execute(text(f'CREATE TABLE {other}.{TEAM_TABLE} (id INTEGER)'))
            conn.execute(text(f'INSERT INTO {other}.{TEAM_TABLE} VALUES (1)'))
        try:
            self.ms._migrate_225_drop_modelless_project_tables(self.app)
            with self.db.engine.connect() as conn:
                self.assertEqual(conn.execute(text(f'SELECT count(*) FROM {other}.{TEAM_TABLE}')).scalar(), 1)
        finally:
            with self.db.engine.begin() as conn:
                conn.execute(text(f'DROP SCHEMA IF EXISTS {other} CASCADE'))

    def test_c6_the_real_drop_all_empties_a_migrated_schema_now(self):
        """The premise of the new conftest docstring: with the two tables gone, SQLAlchemy's own drop_all works."""
        with self.db.engine.begin() as conn:
            for table in (TEAM_TABLE, ENGINE_TABLE):
                conn.execute(text(f'DROP TABLE {table}'))
        self.db.session.remove()
        type(self.db).drop_all(self.db)  # the class method: db.drop_all is replaced by the conftest fixture
        with self.db.engine.connect() as conn:
            left = conn.execute(text(
                "SELECT count(*) FROM pg_tables WHERE schemaname = current_schema()")).scalar()
        self.assertEqual(left, 0)


if __name__ == '__main__':
    unittest.main()
