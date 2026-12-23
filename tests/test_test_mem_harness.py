"""TEST-HARNESS-07: what keeps a test worker's memory flat (measurements on the cloud branch cloud/test-mem-growth-2)."""
import gc
import threading
import unittest
import weakref
from unittest.mock import MagicMock, patch

from flask import Flask

from tests import conftest


class ReleaseClassReferencesTest(unittest.TestCase):
    def test_an_app_a_finished_class_added_is_dropped_and_other_attributes_stay(self):
        class Case:
            kept_at_collection = Flask('kept')
        conftest._class_attributes_at_collection[Case] = frozenset(vars(Case))
        Case.app = Flask('added')
        Case.clients = [Flask('in a list')]
        Case.label = 'plain value'
        ref = weakref.ref(Case.app)
        try:
            self.assertEqual(sorted(conftest.release_class_references(Case)), ['app', 'clients'])
            gc.collect()
            self.assertIsNone(ref())
            self.assertEqual(Case.label, 'plain value')
            self.assertTrue(hasattr(Case, 'kept_at_collection'), 'an attribute that existed at collection stays')
        finally:
            conftest._class_attributes_at_collection.pop(Case, None)

    def test_a_class_never_collected_is_left_alone(self):
        class Case:
            pass
        Case.app = Flask('x')
        self.assertEqual(conftest.release_class_references(Case), [])
        self.assertTrue(hasattr(Case, 'app'))


class SchedulerShutdownHookTest(unittest.TestCase):
    def test_the_exit_hook_does_not_keep_the_app_alive(self):
        import app as app_module

        class FakeApp:
            logger = MagicMock()
        fake = FakeApp()
        ref = weakref.ref(fake)
        registered = []
        with patch('atexit.register', side_effect=registered.append):
            # Off the main thread no SIGTERM handler is installed, which keeps this test from touching signals.
            worker = threading.Thread(target=app_module._install_scheduler_shutdown_hooks, args=(fake, None))
            worker.start()
            worker.join(5)
        self.assertEqual(len(registered), 1)
        del fake, worker
        gc.collect()
        self.assertIsNone(ref(), 'the atexit callback must hold the app weakly')
        with patch.object(app_module, '_stop_scheduler_for_shutdown') as stop:
            registered[0]()  # the app is gone: nothing left to release
        stop.assert_not_called()

    def test_the_exit_hook_still_stops_a_live_app(self):
        import app as app_module
        fake = MagicMock()
        registered = []
        with patch('atexit.register', side_effect=registered.append):
            worker = threading.Thread(target=app_module._install_scheduler_shutdown_hooks, args=(fake, None))
            worker.start()
            worker.join(5)
        with patch.object(app_module, '_stop_scheduler_for_shutdown') as stop:
            registered[0]()
        stop.assert_called_once_with(fake, None)


class DialectCacheTest(unittest.TestCase):
    def test_the_dialect_lru_caches_forget_the_dialect_instances(self):
        from sqlalchemy.dialects.postgresql.base import PGDialect
        dialect = PGDialect()
        ref = weakref.ref(dialect)
        PGDialect._has_table_query(dialect, 'public')
        self.assertGreater(PGDialect._has_table_query.cache_info().currsize, 0)
        conftest._forget_dialect_instances()
        self.assertEqual(PGDialect._has_table_query.cache_info().currsize, 0)
        del dialect
        gc.collect()
        self.assertIsNone(ref(), 'a dead engine dialect must not stay reachable from the class')


class LegacyWarningFilterTest(unittest.TestCase):
    def test_legacy_api_warnings_are_not_kept_unless_asked_for(self):
        import os
        added = []

        class FakeConfig:
            def addinivalue_line(self, name, line):
                added.append((name, line))

        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop('TEST_KEEP_LEGACY_WARNINGS', None)
            conftest.pytest_configure(FakeConfig())
            filters = [entry for entry in added if entry[0] == 'filterwarnings']
            self.assertEqual(filters, [('filterwarnings', 'ignore::sqlalchemy.exc.LegacyAPIWarning')])
            # One pytest_configure registers both: a second definition in conftest replaced the first in the 0.8.8
            # train, and the filter was lost for the whole suite.
            self.assertIn('markers', [name for name, _line in added])
            added.clear()
            os.environ['TEST_KEEP_LEGACY_WARNINGS'] = '1'
            conftest.pytest_configure(FakeConfig())
            self.assertEqual([entry for entry in added if entry[0] == 'filterwarnings'], [])
