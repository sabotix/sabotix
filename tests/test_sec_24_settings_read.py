"""SEC-24 part A2: `SettingsService` opens a sealed `system_setting` value (services/settings_service.py).

Release A only reads. What is pinned here (plan sections 2.3 and 2.6, acceptance of part A2):

- a row sealed by hand is read as its clear value by `get`, `get_strict`, `get_secret`, `get_many`, `get_bool`,
  `get_list` and `secret_state`, inside and outside a request; a clear row is read as before;
- a value that cannot be opened (no key, another key, a damaged value, a value moved to another row) reads as "not
  set" from `get` and `get_many`: None, or the caller's default when one was given (the review of release A: a reader
  that passes a default calls a method on the answer), never the environment variable of the same name and never the
  stored text; `get_bool` and `get_list` answer their default; `get_strict` and `get_secret` raise `SecretUnreadable`
  (a `SettingUnreadable`), `secret_state` says `unreadable`;
- the second read in the same request answers the same and issues no statement; the fact is logged once per request,
  with the row's name and the reason, never the value or the stored text;
- a database error still answers from the environment (`get`, `get_secret`) and raises from `get_strict`, as before;
- release A writes no sealed value: `set()`, `stage()` and the settings page leave a clear row.

Keys and values here are made up.
"""
import logging
import os
import re
import sys
import unittest
from contextlib import nullcontext
from unittest import mock


sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support, sql_counter

KEY_OTHER = 'fedcba9876543210' * 4          # a made-up key that is not the suite's test key
PLAIN = 'made-up-secret-0000-not-real'
FROM_ENVIRONMENT = 'made-up-value-from-the-environment'
STORED_FORMAT = re.compile(r'^sealed:v1:[0-9a-f]{8}:[A-Za-z0-9_-]+$')
SECRET_KEY = 'MAIL_PASSWORD'
FAMILY_KEY = 'INTEGRATION_CONNECTION_4107_SECRET'
PLAIN_KEY = 'SEC24_READ_PLAIN_SETTING'
KEYS = (SECRET_KEY, FAMILY_KEY, PLAIN_KEY, 'SEC24_READ_SWITCH', 'SEC24_READ_LIST', 'SEC24_READ_ABSENT',
        'SEC24_READ_OTHER_ROW', 'SEC24_READ_UNRELATED')
ADMIN = 'admin_sec24_read'


class _Records(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(record)

    def lines(self):
        return [record.getMessage() for record in self.records]


class _Case(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        with cls.app.app_context():
            from models import User, db
            db.create_all()
            admin = User(id=ADMIN, name='Admin SEC24 read', email=f'{ADMIN}@test.example')
            admin.role = 'admin'
            db.session.add(admin)
            db.session.commit()
            db.session.remove()

    def setUp(self):
        from models import db
        from services import settings_service
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self._leave)
        self._clean()
        settings_service._unreadable_logged_at.clear()
        environment = mock.patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        for key in KEYS:
            os.environ.pop(key, None)

    def _leave(self):
        self.db.session.rollback()
        self._clean()
        self.db.session.remove()
        self.ctx.pop()

    def _clean(self):
        from models import SystemSetting
        self.db.session.query(SystemSetting).filter(SystemSetting.key.in_(KEYS)).delete(synchronize_session=False)
        self.db.session.commit()

    # -- rows written by hand ------------------------------------------------------------------------------------------
    def put(self, key, value, secret=True):
        from models import SystemSetting
        row = self.db.session.get(SystemSetting, key)
        if row is None:
            self.db.session.add(SystemSetting(key=key, value=value, is_secret=secret))
        else:
            row.value, row.is_secret = value, secret
        self.db.session.commit()
        return value

    def put_sealed(self, key, plain=PLAIN, secret=True):
        from services import secret_seal
        stored = secret_seal.seal(key, plain)
        self.assertRegex(stored, STORED_FORMAT)
        self.assertNotIn(plain, stored)
        return self.put(key, stored, secret=secret)

    def stored(self, key):
        from models import SystemSetting
        self.db.session.expire_all()
        row = self.db.session.get(SystemSetting, key)
        return row.value if row is not None else None

    def use_keys(self, current=None):
        """Replace the installation's key (None: no key at all); the suite's key comes back after the test."""
        from services import secret_seal
        self.addCleanup(secret_seal.load_keys)          # runs after the environment is back
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop(secret_seal.KEY_ENV, None)
        os.environ.pop(secret_seal.PREVIOUS_KEY_ENV, None)
        if current is not None:
            os.environ[secret_seal.KEY_ENV] = current
        return secret_seal.load_keys()

    def service(self):
        from services.settings_service import SettingsService
        return SettingsService()

    def capture_logs(self):
        logger = logging.getLogger('services.settings_service')
        handler = _Records()
        logger.addHandler(handler)
        self.addCleanup(logger.removeHandler, handler)
        return handler

    def statements(self):
        """A list that collects every SQL statement this thread runs on the engine from now on."""
        collecting = sql_counter.statements(self.db.engine)
        seen = collecting.__enter__()
        self.addCleanup(collecting.__exit__, None, None, None)
        return seen

    def unreadable_rows(self):
        """Every way a stored value does not open: `{reason label: key}`, with the rows written and the keys set."""
        from services import secret_seal
        sealed = self.put_sealed(FAMILY_KEY)
        # Moved to another row: the associated data names the row it was sealed for.
        self.put('SEC24_READ_OTHER_ROW', sealed)
        # Damaged: one character in the middle of the body changed (the last one may hold only padding bits).
        at = sealed.rindex(':') + 12
        self.put(SECRET_KEY, sealed[:at] + ('A' if sealed[at] != 'A' else 'B') + sealed[at + 1:])
        return {secret_seal.DAMAGED: (SECRET_KEY, 'SEC24_READ_OTHER_ROW')}


class SealedRowIsOpenedTest(_Case):

    def test_a_row_sealed_by_hand_is_read_as_its_clear_value(self):
        from services.settings_service import SECRET_SET
        stored = self.put_sealed(SECRET_KEY)
        self.put_sealed(FAMILY_KEY, 'made-up-family-value')
        os.environ[SECRET_KEY] = FROM_ENVIRONMENT            # the row wins, as it always did
        service = self.service()
        for where in ('outside a request', 'inside a request'):
            with self.subTest(where=where):
                context = self.app.test_request_context('/') if where == 'inside a request' else nullcontext()
                with context:
                    self.assertEqual(service.get(SECRET_KEY), PLAIN)
                    self.assertEqual(service.get(SECRET_KEY, 'a default'), PLAIN)       # the memo, inside a request
                    self.assertEqual(service.get_strict(SECRET_KEY), PLAIN)
                    self.assertEqual(service.get_secret(SECRET_KEY), PLAIN)
                    self.assertEqual(service.get_many([SECRET_KEY, FAMILY_KEY, 'SEC24_READ_ABSENT']),
                                     {SECRET_KEY: PLAIN, FAMILY_KEY: 'made-up-family-value',
                                      'SEC24_READ_ABSENT': None})
                    self.assertEqual(service.secret_state(SECRET_KEY), SECRET_SET)
        # The row itself is untouched by reading: still the sealed text.
        self.assertEqual(self.stored(SECRET_KEY), stored)

    def test_a_sealed_value_is_opened_whatever_the_row_is_called(self):
        """The read rule looks at the marker, not at the name: a plain setting whose `is_secret` column an old guess
        set is sealed by release B and still read through the service."""
        self.put_sealed('SEC24_READ_SWITCH', 'true')
        self.put_sealed('SEC24_READ_LIST', 'one, two,three')
        service = self.service()
        self.assertIs(service.get_bool('SEC24_READ_SWITCH', False), True)
        self.assertEqual(service.get_list('SEC24_READ_LIST'), ['one', 'two', 'three'])

    def test_a_value_sealed_with_the_previous_key_is_read(self):
        from services import secret_seal
        self.put_sealed(SECRET_KEY)
        suite_key = os.environ[secret_seal.KEY_ENV]
        self.use_keys(KEY_OTHER)
        os.environ[secret_seal.PREVIOUS_KEY_ENV] = suite_key
        secret_seal.load_keys()
        self.assertEqual(self.service().get(SECRET_KEY), PLAIN)

    def test_a_clear_row_is_read_as_before(self):
        from services.settings_service import SECRET_SET, SECRET_UNSET
        service = self.service()
        self.put(SECRET_KEY, 'made-up-clear-value')
        self.put(PLAIN_KEY, '', secret=False)
        os.environ[PLAIN_KEY] = FROM_ENVIRONMENT
        os.environ['SEC24_READ_ABSENT'] = FROM_ENVIRONMENT
        with self.app.test_request_context('/'):
            self.assertEqual(service.get(SECRET_KEY), 'made-up-clear-value')
            self.assertEqual(service.get_secret(SECRET_KEY), 'made-up-clear-value')
            self.assertEqual(service.secret_state(SECRET_KEY), SECRET_SET)
            # An empty row means "cleared": it is not the environment's value.
            self.assertEqual(service.get(PLAIN_KEY, 'a default'), '')
            self.assertEqual(service.secret_state(PLAIN_KEY), SECRET_UNSET)
            # No row: the environment, then the default.
            self.assertEqual(service.get('SEC24_READ_ABSENT', 'a default'), FROM_ENVIRONMENT)
            self.assertEqual(service.get_secret('SEC24_READ_ABSENT'), FROM_ENVIRONMENT)
            self.assertEqual(service.secret_state('SEC24_READ_ABSENT'), SECRET_SET)
            del os.environ['SEC24_READ_ABSENT']
            self.assertEqual(service.get('SEC24_READ_ABSENT', 'a default'), 'a default')
            self.assertEqual(service.secret_state('SEC24_READ_ABSENT'), SECRET_UNSET)
            self.assertEqual(service.get_many([SECRET_KEY, 'SEC24_READ_ABSENT'], {'SEC24_READ_ABSENT': 'a default'}),
                             {SECRET_KEY: 'made-up-clear-value', 'SEC24_READ_ABSENT': 'a default'})

    def test_the_helpers_for_readers_that_hold_a_row_themselves(self):
        from services import secret_seal
        from services.settings_service import (SECRET_SET, SECRET_UNREADABLE, SECRET_UNSET, open_stored,
                                               stored_state)
        sealed = secret_seal.seal(FAMILY_KEY, PLAIN)
        self.assertEqual(open_stored(FAMILY_KEY, sealed), PLAIN)
        self.assertEqual(open_stored(FAMILY_KEY, 'made-up-clear-value'), 'made-up-clear-value')
        self.assertEqual(open_stored(FAMILY_KEY, ''), '')
        self.assertIsNone(open_stored(FAMILY_KEY, None))
        self.assertEqual([stored_state(FAMILY_KEY, value) for value in (None, '', '  ', 'clear', sealed)],
                         [SECRET_UNSET, SECRET_UNSET, SECRET_UNSET, SECRET_SET, SECRET_SET])
        with self.assertRaises(secret_seal.SecretUnreadable) as raised:
            open_stored('SEC24_READ_OTHER_ROW', sealed)
        self.assertEqual((raised.exception.name, raised.exception.reason),
                         ('SEC24_READ_OTHER_ROW', secret_seal.DAMAGED))
        self.assertEqual(stored_state('SEC24_READ_OTHER_ROW', sealed), SECRET_UNREADABLE)


class UnreadableValueTest(_Case):

    def assert_reads_as_not_set(self, key, reason, stored):
        """`key`'s stored value does not open: the lenient reads answer None, or the caller's default when it gave
        one; the environment and the stored text never; the strict reads raise with the row's name and `reason`, and
        nothing of the value travels with the error."""
        from services import secret_seal
        from services.settings_service import SECRET_UNREADABLE, SettingUnreadable
        os.environ[key] = FROM_ENVIRONMENT
        service = self.service()
        for where in ('outside a request', 'inside a request'):
            with self.subTest(key=key, reason=reason, where=where):
                context = self.app.test_request_context('/') if where == 'inside a request' else nullcontext()
                with context:
                    self.assertIsNone(service.get(key))
                    self.assertEqual(service.get(key, 'a default'), 'a default')
                    self.assertEqual(service.get(key, 587), 587)
                    self.assertEqual(service.get_many([key]), {key: None})
                    self.assertEqual(service.get_many([key], {key: 'a default'}), {key: 'a default'})
                    self.assertEqual(service.get_list(key), [])
                    self.assertEqual(service.get_list(key, ['a default']), ['a default'])
                    self.assertIs(service.get_bool(key, True), True)
                    self.assertIs(service.get_bool(key, False), False)
                    self.assertEqual(service.secret_state(key), SECRET_UNREADABLE)
                    for strict in (service.get_strict, service.get_secret):
                        with self.assertRaises(secret_seal.SecretUnreadable) as raised:
                            strict(key, 'a default')
                        error = raised.exception
                        self.assertIsInstance(error, SettingUnreadable)
                        self.assertEqual((error.name, error.reason), (key, reason))
                        for text in (str(error), repr(error), repr(error.args)):
                            self.assertNotIn(stored, text)
                            self.assertNotIn(PLAIN, text)
                            self.assertNotIn(FROM_ENVIRONMENT, text)
                        self.assertIsNone(error.__cause__)

    def test_without_a_key_the_value_is_not_set_and_never_the_environment(self):
        from services import secret_seal
        stored = self.put_sealed(SECRET_KEY)
        self.use_keys(None)
        self.assert_reads_as_not_set(SECRET_KEY, secret_seal.NO_KEY, stored)

    def test_with_another_key_the_value_is_not_set_and_never_the_environment(self):
        from services import secret_seal
        stored = self.put_sealed(SECRET_KEY)
        family = self.put_sealed(FAMILY_KEY)
        self.use_keys(KEY_OTHER)
        self.assert_reads_as_not_set(SECRET_KEY, secret_seal.UNKNOWN_KEY, stored)
        self.assert_reads_as_not_set(FAMILY_KEY, secret_seal.UNKNOWN_KEY, family)

    def test_a_damaged_or_moved_value_is_not_set_and_never_read_as_clear_text(self):
        from services import secret_seal
        for key in self.unreadable_rows()[secret_seal.DAMAGED]:
            self.assert_reads_as_not_set(key, secret_seal.DAMAGED, self.stored(key))
        # A value with the marker that is not in the format at all is damaged too: never handed out as it is.
        self.put(PLAIN_KEY, 'sealed:v9:made-up', secret=False)
        self.assert_reads_as_not_set(PLAIN_KEY, secret_seal.DAMAGED, 'sealed:v9:made-up')

    def test_the_second_read_in_a_request_answers_the_same_and_issues_no_statement(self):
        from services.settings_service import SECRET_UNREADABLE
        self.put_sealed(SECRET_KEY)
        self.use_keys(KEY_OTHER)
        os.environ[SECRET_KEY] = FROM_ENVIRONMENT
        service = self.service()
        with self.app.test_request_context('/'):
            self.assertEqual(service.get(SECRET_KEY, 'a default'), 'a default')
            seen = self.statements()
            self.assertEqual(service.get(SECRET_KEY, 'a default'), 'a default')
            self.assertIsNone(service.get(SECRET_KEY))
            self.assertEqual(service.get_many([SECRET_KEY], {SECRET_KEY: 'a default'}), {SECRET_KEY: 'a default'})
            self.assertEqual(service.secret_state(SECRET_KEY), SECRET_UNREADABLE)
            self.assertEqual(seen, [])

    def test_a_sealed_value_is_opened_once_per_request(self):
        from services import secret_seal
        self.put_sealed(SECRET_KEY)
        service = self.service()
        real_open = secret_seal.open_value                  # taken before it is patched
        with self.app.test_request_context('/'), \
                mock.patch.object(secret_seal, 'open_value', side_effect=real_open) as opened:
            self.assertEqual(service.get(SECRET_KEY), PLAIN)
            seen = self.statements()
            self.assertEqual(service.get(SECRET_KEY), PLAIN)
            self.assertEqual(service.get_many([SECRET_KEY]), {SECRET_KEY: PLAIN})
            self.assertEqual(seen, [])
            self.assertEqual(opened.call_count, 1)

    def test_it_is_logged_once_per_request_by_name_and_reason_only(self):
        from models import SystemSetting
        from services import secret_seal
        stored = self.put_sealed(SECRET_KEY)
        self.use_keys(KEY_OTHER)
        service = self.service()
        logs = self.capture_logs()
        with self.app.test_request_context('/'):
            for _ in range(3):
                self.assertIsNone(service.get(SECRET_KEY))
            service.get_many([SECRET_KEY])
            service.secret_state(SECRET_KEY)
            with self.assertRaises(secret_seal.SecretUnreadable):
                service.get_secret(SECRET_KEY)
            # A flush of any setting empties the request's memo; the next read opens again and does not log again.
            self.db.session.add(SystemSetting(key='SEC24_READ_UNRELATED', value='x', is_secret=False))
            self.db.session.commit()
            self.assertIsNone(service.get(SECRET_KEY))
        lines = [line for line in logs.lines() if SECRET_KEY in line]
        self.assertEqual(len(lines), 1, lines)
        self.assertIn(secret_seal.UNKNOWN_KEY, lines[0])
        for record in logs.records:
            text = record.getMessage() + repr(record.args)
            self.assertNotIn(stored, text)
            self.assertNotIn(stored.rsplit(':', 1)[1], text)
            self.assertNotIn(PLAIN, text)
            self.assertIsNone(record.exc_info)
        # The next request says it again, once.
        with self.app.test_request_context('/'):
            service.get(SECRET_KEY)
            service.get(SECRET_KEY)
        self.assertEqual(len([line for line in logs.lines() if SECRET_KEY in line]), 2)

    def test_outside_a_request_the_log_line_is_not_repeated_on_every_read(self):
        from services import settings_service
        self.put_sealed(SECRET_KEY)
        self.use_keys(None)
        service = self.service()
        logs = self.capture_logs()
        for _ in range(5):
            self.assertIsNone(service.get(SECRET_KEY))
        self.assertEqual(len([line for line in logs.lines() if SECRET_KEY in line]), 1)
        settings_service._unreadable_logged_at.clear()         # the interval has passed
        self.assertIsNone(service.get(SECRET_KEY))
        self.assertEqual(len([line for line in logs.lines() if SECRET_KEY in line]), 2)

    def test_a_value_entered_again_is_read_in_the_same_request(self):
        from services.settings_service import SECRET_SET
        self.put_sealed(SECRET_KEY)
        self.put_sealed(FAMILY_KEY)
        self.use_keys(KEY_OTHER)
        service = self.service()
        with self.app.test_request_context('/'):
            self.assertIsNone(service.get(SECRET_KEY))
            self.assertTrue(service.set(SECRET_KEY, 'made-up-entered-again', is_secret=True))
            self.assertEqual(service.get(SECRET_KEY), 'made-up-entered-again')
            self.assertEqual(service.secret_state(SECRET_KEY), SECRET_SET)
            # And an unreadable value can always be removed: deleting reads nothing.
            self.assertIsNone(service.get(FAMILY_KEY))
            self.assertTrue(service.delete(FAMILY_KEY))
            self.assertIsNone(self.stored(FAMILY_KEY))


class DatabaseErrorTest(_Case):
    """The old rule is unchanged: a database error is "not set" for the lenient read (the environment answers) and an
    error for `get_strict`. Only a value that does not open is refused the environment."""

    def test_a_database_error_still_falls_back_and_the_strict_read_still_raises(self):
        from services import secret_seal, settings_service

        class _Broken:
            class query:
                @staticmethod
                def get(key):
                    raise RuntimeError('made-up database failure')

                @staticmethod
                def filter(*args, **kwargs):
                    raise RuntimeError('made-up database failure')

            key = mock.MagicMock()

        os.environ[SECRET_KEY] = FROM_ENVIRONMENT
        service = self.service()
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        with mock.patch.object(settings_service, 'SystemSetting', _Broken):
            self.assertEqual(service.get(SECRET_KEY, 'a default'), FROM_ENVIRONMENT)
            self.assertEqual(service.get_secret(SECRET_KEY, 'a default'), FROM_ENVIRONMENT)
            self.assertEqual(service.get_many([SECRET_KEY]), {SECRET_KEY: FROM_ENVIRONMENT})
            with self.assertRaises(settings_service.SettingUnreadable) as raised:
                service.get_strict(SECRET_KEY, 'a default')
            self.assertNotIsInstance(raised.exception, secret_seal.SecretUnreadable)


class ReleaseAWritesClearTest(_Case):
    """Release A only reads: no write path seals. (Release B connects the write listener and turns these around.)"""

    def test_the_service_writes_a_secret_in_clear(self):
        from services import secret_seal
        self.assertTrue(secret_seal.key_status().can_seal)          # a key is there, and it is still not used to write
        service = self.service()
        self.assertTrue(service.set(SECRET_KEY, 'made-up-saved-secret', is_secret=True))
        self.assertEqual(self.stored(SECRET_KEY), 'made-up-saved-secret')
        service.stage(FAMILY_KEY, 'made-up-staged-secret', is_secret=True)
        self.db.session.commit()
        self.assertEqual(self.stored(FAMILY_KEY), 'made-up-staged-secret')
        for key in (SECRET_KEY, FAMILY_KEY):
            self.assertFalse(secret_seal.is_sealed(self.stored(key)), key)
        self.assertEqual(service.get(SECRET_KEY), 'made-up-saved-secret')

    def test_saving_a_secret_on_the_settings_page_leaves_a_clear_row(self):
        from services import secret_seal
        client = self.app.test_client()
        with client.session_transaction() as session:
            session['_user_id'] = ADMIN
            session['_fresh'] = True
        response = client.post('/config/settings/update', data={
            'active_category': 'mail', SECRET_KEY: 'made-up-page-secret'})
        self.assertIn(response.status_code, (200, 302))
        self.assertEqual(self.stored(SECRET_KEY), 'made-up-page-secret')
        self.assertFalse(secret_seal.is_sealed(self.stored(SECRET_KEY)))

    def test_replacing_a_sealed_secret_on_the_settings_page_leaves_a_clear_row(self):
        """A row release B sealed and release A (after a rollback) writes again: the new value is clear, and it is
        the one that is read."""
        from services import secret_seal
        self.put_sealed(SECRET_KEY)
        client = self.app.test_client()
        with client.session_transaction() as session:
            session['_user_id'] = ADMIN
            session['_fresh'] = True
        response = client.post('/config/settings/update', data={
            'active_category': 'mail', SECRET_KEY: 'made-up-replacement'})
        self.assertIn(response.status_code, (200, 302))
        self.assertEqual(self.stored(SECRET_KEY), 'made-up-replacement')
        self.assertFalse(secret_seal.is_sealed(self.stored(SECRET_KEY)))
        self.assertEqual(self.service().get(SECRET_KEY), 'made-up-replacement')


if __name__ == '__main__':
    unittest.main()
