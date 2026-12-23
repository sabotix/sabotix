"""OSS-01 G12: the first start on an empty database is quiet, and nothing else became quiet with it.

A rehearsal of a clean Docker Compose installation counted, on a healthy first start, 24 ERROR lines of
`relation "system_setting" does not exist` in the web log (six boot settings read before `create_all()`, in each of
four gunicorn workers) and three "column add skipped or failed" warnings (migration 041 adding columns `create_all()`
had just built). The fix asks before it reads:

* `create_app()` sends one catalogue read (`SettingsService.note_table_presence`, `to_regclass`). When the table is
  not there, the settings service answers from the environment without a statement until `create_all()` has run.
* Migration 041 reads `pg_attribute` and adds only a missing column.

`pg_support.reset_schema()` leaves a `system_setting` table (LOG-NOISE-01), so the tests of the empty database drop it
first: that is the state a new installation's PostgreSQL is in. The boots here run the real `create_all()` and the real
migrations (the worker template steps aside for a schema it did not reset, and for a changed environment).
"""
import logging
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import create_engine, inspect, text  # noqa: E402
from sqlalchemy.engine import Engine  # noqa: E402
from sqlalchemy.exc import DBAPIError  # noqa: E402

from tests import pg_support, sql_counter  # noqa: E402

#: SQLSTATEs the tests produce in the real database (none of them is the quiet case of a first start).
DIVISION_BY_ZERO = '22012'
IN_FAILED_SQL_TRANSACTION = '25P02'

M041_COLUMNS = ('slack_webhook_url', 'teams_webhook_url', 'channels_enabled')
M041_NAME = '041_add_chat_notification_channels'


class _Capture(logging.Handler):
    """Every WARNING and above that reaches the root logger while it is attached."""

    def __init__(self):
        super().__init__(level=logging.WARNING)
        self.records = []

    def emit(self, record):
        self.records.append(record)


def _rendered(record):
    """The line as a log file shows it, traceback included."""
    return logging.Formatter('%(levelname)s %(name)s: %(message)s').format(record)


def _own_engine():
    """An engine of the test's own on the worker schema; the caller disposes it."""
    return create_engine(pg_support.schema_url())


def _run(statement, **parameters):
    engine = _own_engine()
    try:
        with engine.begin() as connection:
            connection.execute(text(statement), parameters)
    finally:
        engine.dispose()


def _tables():
    engine = _own_engine()
    try:
        return sorted(inspect(engine).get_table_names())
    finally:
        engine.dispose()


def _columns(table):
    engine = _own_engine()
    try:
        return {column['name'] for column in inspect(engine).get_columns(table)}
    finally:
        engine.dispose()


def _empty_database():
    """The worker schema as a new installation's database is: no table at all, not even `system_setting`."""
    pg_support.reset_schema()
    _run('DROP TABLE IF EXISTS system_setting')


def _boot():
    """`create_app()` with the real `create_all()` and migrations: (app, WARNING+ records, this thread's statements)."""
    from app import create_app
    capture = _Capture()
    root = logging.getLogger()
    root.addHandler(capture)
    try:
        # An environment variable the worker did not start with: the schema template never replays the migrations.
        with patch.dict(os.environ, {'OSS01_G12_REAL_BOOT': '1'}), sql_counter.statements(Engine) as seen:
            app = create_app()
    finally:
        root.removeHandler(capture)
    with app.app_context():
        from models import db
        db.session.remove()
    return app, capture.records, seen


def _errors(records):
    return [_rendered(r) for r in records if r.levelno >= logging.ERROR]


def _skipped_or_failed(records):
    return [_rendered(r) for r in records if 'skipped or failed' in r.getMessage()]


def _about_the_settings_table(records):
    """Lines of the kind the rehearsal counted: a failed settings read, or the boot's failed APP_MODE read."""
    marks = ('system_setting', 'Error fetching setting', 'could not be read at boot')
    return [_rendered(r) for r in records if any(mark in _rendered(r) for mark in marks)]


def _presence_checks(seen):
    return [statement for statement, parameters in seen.records
            if 'to_regclass' in statement and 'system_setting' in f'{statement} {parameters!r}']


def _settings_reads(seen):
    return [statement for statement in seen
            if statement.lstrip().upper().startswith('SELECT') and 'FROM system_setting' in statement]


class _LoggingOn(unittest.TestCase):

    def setUp(self):
        # A test earlier on this worker may have left logging switched off; these tests are about what is logged.
        previous = logging.root.manager.disable
        logging.disable(logging.NOTSET)
        self.addCleanup(logging.disable, previous)


class FirstStartOnAnEmptyDatabaseTest(_LoggingOn):

    def test_the_first_start_and_the_one_after_it_log_no_error(self):
        _empty_database()
        self.assertEqual(_tables(), [], 'the test must start from a database without any table')

        app, records, seen = _boot()

        self.assertEqual(_about_the_settings_table(records), [])
        self.assertEqual(_skipped_or_failed(records), [])
        self.assertEqual(_errors(records), [])
        # PostgreSQL's own log: nothing named the table before it was created, so nothing failed on it.
        created_at = next((i for i, s in enumerate(seen) if 'CREATE TABLE system_setting' in s), None)
        self.assertIsNotNone(created_at, 'create_all() did not create system_setting in this boot')
        self.assertEqual([s for s in seen[:created_at] if 'system_setting' in s], [])
        # ... and migration 041 did not try to add a column create_all() had built.
        self.assertEqual([s for s in seen if 'ALTER TABLE n_notification_config ADD COLUMN' in s
                          and any(f'ADD COLUMN {column} ' in s for column in M041_COLUMNS)], [])
        self.assertFalse(app.config['SETTINGS_SERVICE'].table_absent)
        self.assertIn('n_finding', _tables())
        self.assertTrue(set(M041_COLUMNS) <= _columns('n_notification_config'))
        with app.app_context():
            from models import db, Migration
            applied = {name for (name,) in db.session.query(Migration.name)}
            db.session.remove()
        self.assertIn(M041_NAME, applied)
        from services.migration_service import _migration_list
        self.assertEqual({name for name, _ in _migration_list()} - applied, set(),
                         'the first start left migrations unapplied')

        # The second start, over the schema the first one built: as quiet, one catalogue read, and the settings are
        # read from the database again.
        app, records, seen = _boot()

        self.assertEqual(_about_the_settings_table(records), [])
        self.assertEqual(_skipped_or_failed(records), [])
        self.assertEqual(_errors(records), [])
        self.assertEqual(len(_presence_checks(seen)), 1, _presence_checks(seen))
        self.assertGreaterEqual(len(_settings_reads(seen)), 1)
        self.assertFalse(app.config['SETTINGS_SERVICE'].table_absent)


class OnlyTheMissingTableIsQuietTest(_LoggingOn):
    """Every other database error at the same places is as loud as before."""

    def setUp(self):
        super().setUp()
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.addCleanup(self._release)

    def _release(self):
        with self.app.app_context():
            from models import db
            db.session.remove()
        self.app = None

    def _abort_the_transaction(self, db):
        """Leave the session's transaction aborted, so that the next statement gets a real 25P02 from PostgreSQL."""
        with self.assertRaises(DBAPIError) as raised:
            db.session.execute(text('SELECT 1 / 0'))
        self.assertEqual(raised.exception.orig.pgcode, DIVISION_BY_ZERO)

    def test_a_failed_read_is_logged_as_an_error_and_answers_from_the_environment(self):
        from models import db
        settings = self.app.config['SETTINGS_SERVICE']
        self.assertFalse(settings.table_absent)
        with self.app.app_context(), patch.dict(os.environ, {'G12_PROBE_KEY': 'from-the-environment'}):
            self._abort_the_transaction(db)
            with self.assertLogs('services.settings_service', level='ERROR') as logs:
                value = settings.get('G12_PROBE_KEY', 'default')
            self.assertEqual(value, 'from-the-environment')
            self.assertEqual(len(logs.records), 1)
            self.assertIn('Error fetching setting G12_PROBE_KEY', logs.output[0])
            self.assertIn('InFailedSqlTransaction', logs.output[0])

            self._abort_the_transaction(db)
            with self.assertLogs('services.settings_service', level='ERROR') as logs:
                values = settings.get_many(['G12_PROBE_KEY', 'G12_OTHER_KEY'], {'G12_OTHER_KEY': 'default'})
            self.assertEqual(values, {'G12_PROBE_KEY': 'from-the-environment', 'G12_OTHER_KEY': 'default'})
            self.assertIn('Error fetching settings', logs.output[0])

            # The read rolled its failed transaction back, so the next one is answered by the database.
            with self.assertNoLogs('services.settings_service', level='WARNING'):
                self.assertEqual(settings.get('G12_PROBE_KEY', 'default'), 'from-the-environment')
            db.session.remove()

    def test_a_failed_strict_read_still_raises(self):
        from models import db
        from services.settings_service import SettingUnreadable
        settings = self.app.config['SETTINGS_SERVICE']
        with self.app.app_context():
            self._abort_the_transaction(db)
            with self.assertLogs('services.settings_service', level='ERROR') as logs, \
                    self.assertRaises(SettingUnreadable):
                settings.get_strict('G12_PROBE_KEY', 'default')
            self.assertIn('strict read', logs.output[0])
            db.session.remove()

    def test_the_boot_posture_read_still_warns_when_it_fails(self):
        from models import db
        from services import app_mode
        with self.app.app_context(), patch.dict(os.environ, {'APP_MODE': 'development'}):
            self._abort_the_transaction(db)
            with self.assertLogs('services.app_mode', level='WARNING') as logs:
                self.assertFalse(app_mode.security_strict())
            self.assertIn('could not be read at boot', logs.output[0])
            self.assertEqual(logs.records[0].exc_info[1].orig.pgcode, IN_FAILED_SQL_TRANSACTION)
            db.session.remove()

    def test_the_posture_without_a_table_is_the_environments_and_sends_nothing(self):
        from models import db
        from services import app_mode
        with self.app.app_context():
            with patch.dict(os.environ, {'APP_MODE': 'development'}), \
                    sql_counter.statements(db.engine) as seen, \
                    self.assertNoLogs('services.app_mode', level='WARNING'):
                self.assertFalse(app_mode.security_strict(read_database=False))
            self.assertEqual(len(seen), 0, list(seen))
            with patch.dict(os.environ, {'APP_MODE': 'production'}):
                self.assertTrue(app_mode.security_strict(read_database=False))
            db.session.remove()

    def test_a_table_that_goes_missing_later_is_an_error_as_before(self):
        """The quiet case is the boot's own check, never the SQLSTATE of a read: 42P01 at any other time is loud."""
        from models import db
        settings = self.app.config['SETTINGS_SERVICE']
        with self.app.app_context():
            db.session.remove()
        _run('ALTER TABLE system_setting RENAME TO system_setting_g12')
        self.addCleanup(_run, 'ALTER TABLE IF EXISTS system_setting_g12 RENAME TO system_setting')
        with self.app.app_context():
            with self.assertLogs('services.settings_service', level='ERROR') as logs:
                self.assertEqual(settings.get('G12_PROBE_KEY', 'default'), 'default')
            self.assertIn('UndefinedTable', logs.output[0])
            db.session.remove()

    def test_while_the_table_is_absent_reads_answer_from_the_environment_without_a_statement(self):
        from models import db
        from services.settings_service import SECRET_UNSET
        settings = self.app.config['SETTINGS_SERVICE']
        with self.app.app_context():
            settings.set('G12_STORED_KEY', 'from-the-database')
            self.assertEqual(settings.get('G12_STORED_KEY'), 'from-the-database')
            settings.table_absent = True
            self.addCleanup(setattr, settings, 'table_absent', False)
            with patch.dict(os.environ, {'G12_PROBE_KEY': 'from-the-environment'}), \
                    sql_counter.statements(db.engine) as seen, \
                    self.assertNoLogs('services.settings_service', level='WARNING'):
                self.assertEqual(settings.get('G12_PROBE_KEY', 'default'), 'from-the-environment')
                self.assertEqual(settings.get('G12_STORED_KEY', 'default'), 'default')
                self.assertEqual(settings.get_secret('G12_STORED_KEY', 'default'), 'default')
                self.assertEqual(settings.secret_state('G12_STORED_KEY'), SECRET_UNSET)
                self.assertEqual(settings.get_list('G12_STORED_KEY', ['default']), ['default'])
                self.assertEqual(settings.get_many(['G12_PROBE_KEY', 'G12_STORED_KEY'], {'G12_STORED_KEY': 'default'}),
                                 {'G12_PROBE_KEY': 'from-the-environment', 'G12_STORED_KEY': 'default'})
            self.assertEqual(len(seen), 0, list(seen))
            # A strict read is a decision that fails closed: it is sent whatever the boot saw.
            self.assertEqual(settings.get_strict('G12_STORED_KEY', 'default'), 'from-the-database')
            settings.table_absent = False
            self.assertEqual(settings.get('G12_STORED_KEY', 'default'), 'from-the-database')
            db.session.remove()

    def test_the_check_says_absent_only_for_a_missing_table(self):
        from models import db
        from services.settings_service import SettingsService
        with self.app.app_context():
            service = SettingsService(self.app)
            with sql_counter.statements(db.engine) as seen:
                self.assertTrue(service.note_table_presence())
            self.assertEqual(len(seen), 1, list(seen))
            self.assertFalse(service.table_absent)
            db.session.remove()
        _run('ALTER TABLE system_setting RENAME TO system_setting_g12')
        self.addCleanup(_run, 'ALTER TABLE IF EXISTS system_setting_g12 RENAME TO system_setting')
        with self.app.app_context():
            service = SettingsService(self.app)
            with self.assertNoLogs('services.settings_service', level='WARNING'):
                self.assertFalse(service.note_table_presence())
            self.assertTrue(service.table_absent)
            db.session.remove()

    def test_a_check_that_fails_is_logged_and_the_boot_reads_its_settings_as_before(self):
        """The check's statement is swapped for one PostgreSQL really refuses (22012, not a missing table)."""
        def refused(_statement):
            return text('SELECT 1 / (length(:name) - length(:name))')

        with patch('services.settings_service.sql_text', refused):
            app, records, seen = _boot()

        warned = [r for r in records if 'Could not ask whether the settings table exists' in r.getMessage()]
        self.assertEqual(len(warned), 1, [_rendered(r) for r in records])
        self.assertEqual(warned[0].levelno, logging.WARNING)
        self.assertEqual(warned[0].exc_info[1].orig.pgcode, DIVISION_BY_ZERO)
        self.assertFalse(app.config['SETTINGS_SERVICE'].table_absent)
        # The failed check was rolled back and every boot setting was then read from the database, so nothing else
        # is logged on a database that is in fact fine.
        self.assertGreaterEqual(len(_settings_reads(seen)), 1)
        self.assertEqual(_errors(records), [])
        self.assertEqual(_about_the_settings_table([r for r in records if r is not warned[0]]), [])


class Migration041Test(_LoggingOn):

    def setUp(self):
        super().setUp()
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.addCleanup(self._release)

    def _release(self):
        with self.app.app_context():
            from models import db
            db.session.remove()
        self.app = None

    def _migrate(self):
        from models import db
        from services.migration_service import _migrate_041_add_chat_notification_channels
        with self.app.app_context():
            db.session.remove()
            with sql_counter.statements(db.engine, kinds=('alter',)) as seen:
                _migrate_041_add_chat_notification_channels(self.app)
            db.session.remove()
        return list(seen)

    def test_a_rerun_over_the_full_table_sends_no_alter_and_warns_about_nothing(self):
        with self.assertNoLogs('services.migration_service', level='WARNING'):
            altered = self._migrate()
        self.assertEqual(altered, [])
        self.assertTrue(set(M041_COLUMNS) <= _columns('n_notification_config'))

    def test_only_a_missing_column_is_added(self):
        _run('ALTER TABLE n_notification_config DROP COLUMN teams_webhook_url')
        self.assertNotIn('teams_webhook_url', _columns('n_notification_config'))
        with self.assertNoLogs('services.migration_service', level='WARNING'):
            altered = self._migrate()
        self.assertEqual(len(altered), 1, altered)
        self.assertIn('ADD COLUMN teams_webhook_url ', altered[0])
        self.assertIn('teams_webhook_url', _columns('n_notification_config'))

    def test_an_alter_that_really_fails_still_warns(self):
        """Without the table every ALTER fails (42P01 here): three warnings, as before the catalogue was read first."""
        _run('ALTER TABLE n_notification_config RENAME TO n_notification_config_g12')
        self.addCleanup(_run, 'ALTER TABLE IF EXISTS n_notification_config_g12 RENAME TO n_notification_config')
        with self.assertLogs('services.migration_service', level='WARNING') as logs:
            altered = self._migrate()
        self.assertEqual(len(altered), 3, altered)
        warnings = [line for line in logs.output if 'skipped or failed' in line]
        self.assertEqual(len(warnings), 3, logs.output)
        for column, line in zip(M041_COLUMNS, warnings):
            self.assertIn(f'Migration 041 column add ({column})', line)
            self.assertIn('UndefinedTable', line)


if __name__ == '__main__':
    unittest.main()
