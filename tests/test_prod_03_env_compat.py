"""PROD-03 task E: `utils.env_compat.read_env` reads a variable under its new name, with the old name as fallback.

Not wired to any name yet. What is pinned here is the contract the later call sites rely on:
- the new name wins; the old name is read when the new one holds nothing;
- an empty or white-space value is "not set", in both names (what every reader it replaces already did);
- the old name warns once per process, names only, never a value;
- both set and different: the new name wins and the warning says so;
- with the licence flag as the worked example the plan names, a deployment that sets only the old name gets the same
  answer from `parse_bool` as it does today (the failure the plan fears is "required" silently falling to "not required").
"""
import logging
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from utils import env_compat
from utils.env_compat import read_env

NEW, OLD = 'EXAMPLE_NEW_FLAG', 'EXAMPLE_OLD_FLAG'
SECRET_LOOKING = 'sfk_do-not-log-this-value'


class ReadEnvTestCase(unittest.TestCase):

    def setUp(self):
        env_compat.reset_warnings()
        self.addCleanup(env_compat.reset_warnings)

    def test_the_new_name_wins(self):
        self.assertEqual(read_env(NEW, OLD, environ={NEW: 'a'}), 'a')
        self.assertEqual(read_env(NEW, OLD, environ={NEW: 'a', OLD: 'a'}), 'a')

    def test_the_old_name_is_read_when_the_new_one_is_absent(self):
        self.assertEqual(read_env(NEW, OLD, environ={OLD: 'b'}), 'b')

    def test_neither_name_gives_the_default(self):
        self.assertIsNone(read_env(NEW, OLD, environ={}))
        self.assertEqual(read_env(NEW, OLD, 'fallback', environ={}), 'fallback')

    def test_an_empty_or_blank_value_is_not_set_in_either_name(self):
        for blank in ('', ' ', '\t\n'):
            with self.subTest(blank=blank):
                self.assertEqual(read_env(NEW, OLD, 'd', environ={NEW: blank}), 'd')
                self.assertEqual(read_env(NEW, OLD, 'd', environ={NEW: blank, OLD: 'b'}), 'b')
                self.assertEqual(read_env(NEW, OLD, 'd', environ={OLD: blank}), 'd')
                self.assertEqual(read_env(NEW, OLD, 'd', environ={NEW: 'a', OLD: blank}), 'a')

    def test_the_value_is_returned_exactly_as_set(self):
        self.assertEqual(read_env(NEW, OLD, environ={NEW: ' x y '}), ' x y ')

    def test_without_an_old_name_it_is_a_plain_read(self):
        self.assertEqual(read_env(NEW, environ={NEW: 'a'}), 'a')
        self.assertEqual(read_env(NEW, None, 'd', environ={}), 'd')

    def test_it_reads_os_environ_by_default(self):
        with patch.dict(os.environ, {OLD: 'from-os'}, clear=False):
            os.environ.pop(NEW, None)
            self.assertEqual(read_env(NEW, OLD), 'from-os')

    def test_it_does_not_mutate_the_mapping(self):
        env = {OLD: 'b'}
        read_env(NEW, OLD, environ=env)
        self.assertEqual(env, {OLD: 'b'})


class WarningTestCase(unittest.TestCase):

    def setUp(self):
        env_compat.reset_warnings()
        self.addCleanup(env_compat.reset_warnings)

    def test_the_old_name_warns_once_with_both_names(self):
        with self.assertLogs('utils.env_compat', level='WARNING') as logs:
            for _ in range(3):
                read_env(NEW, OLD, environ={OLD: 'b'})
        self.assertEqual(len(logs.records), 1)
        message = logs.records[0].getMessage()
        self.assertIn(OLD, message)
        self.assertIn(NEW, message)

    def test_each_old_name_warns_for_itself(self):
        with self.assertLogs('utils.env_compat', level='WARNING') as logs:
            read_env(NEW, OLD, environ={OLD: 'b'})
            read_env('EXAMPLE_NEW_OTHER', 'EXAMPLE_OLD_OTHER', environ={'EXAMPLE_OLD_OTHER': 'c'})
        self.assertEqual(len(logs.records), 2)

    def test_the_new_name_alone_logs_nothing(self):
        logger = logging.getLogger('utils.env_compat')
        with patch.object(logger, 'warning') as warning:
            read_env(NEW, OLD, environ={NEW: 'a'})
            read_env(NEW, OLD, environ={})
        warning.assert_not_called()

    def test_both_set_to_different_values_warns_once_and_the_new_one_wins(self):
        with self.assertLogs('utils.env_compat', level='WARNING') as logs:
            for _ in range(2):
                self.assertEqual(read_env(NEW, OLD, environ={NEW: 'a', OLD: 'b'}), 'a')
        self.assertEqual(len(logs.records), 1)
        self.assertIn('different values', logs.records[0].getMessage())

    def test_both_set_to_the_same_value_is_quiet(self):
        logger = logging.getLogger('utils.env_compat')
        with patch.object(logger, 'warning') as warning:
            read_env(NEW, OLD, environ={NEW: 'a', OLD: 'a'})
        warning.assert_not_called()

    def test_a_value_never_reaches_the_log(self):
        with self.assertLogs('utils.env_compat', level='WARNING') as logs:
            read_env(NEW, OLD, environ={OLD: SECRET_LOOKING})
            read_env('EXAMPLE_NEW_B', 'EXAMPLE_OLD_B', environ={'EXAMPLE_NEW_B': SECRET_LOOKING,
                                                                 'EXAMPLE_OLD_B': SECRET_LOOKING + 'x'})
        for record in logs.records:
            self.assertNotIn(SECRET_LOOKING, record.getMessage())
            self.assertNotIn(SECRET_LOOKING, str(record.args))


class LicenceFlagExampleTestCase(unittest.TestCase):
    """The plan's risk: production sets only the old name, and a rename must not turn "required" into "not required"."""

    NEW_FLAG = 'EXAMPLE_LICENCE_REQUIRED'

    def setUp(self):
        env_compat.reset_warnings()

    def _required(self, environ):
        from services import licence_service
        from services.settings_service import parse_bool
        value = read_env(self.NEW_FLAG, licence_service.REQUIRED_ENV, environ=environ)
        return parse_bool(value, False, key=licence_service.REQUIRED_ENV)

    def test_only_the_old_name_set_gives_the_answer_it_gives_today(self):
        from services import licence_service
        for raw, expected in (('1', True), ('true', True), ('on', True), ('0', False), ('false', False), ('', False)):
            with self.subTest(raw=raw), patch.dict(os.environ, {licence_service.REQUIRED_ENV: raw}, clear=False):
                os.environ.pop(self.NEW_FLAG, None)
                self.assertEqual(licence_service.licence_required(), expected)
                self.assertEqual(self._required(dict(os.environ)), expected)

    def test_only_the_new_name_set_is_read(self):
        self.assertTrue(self._required({self.NEW_FLAG: 'true'}))
        self.assertFalse(self._required({self.NEW_FLAG: 'false'}))

    def test_neither_name_set_means_not_required(self):
        self.assertFalse(self._required({}))


if __name__ == '__main__':
    unittest.main()
