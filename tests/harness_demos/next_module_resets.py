"""The innocent module that follows: the conftest resets the schema before it (isolate_module_schema), and it
resets once more itself. Before TEST-HARNESS-01 this failed with TestDatabaseBusy for what the modules before it
left open."""
import unittest

from tests import pg_support


class NextModuleResets(unittest.TestCase):

    def test_the_schema_can_be_reset(self):
        pg_support.reset_schema()

    def test_a_fresh_app_is_not_inside_an_old_context(self):
        from flask import has_app_context
        self.assertFalse(has_app_context(), 'an app context from an earlier module is still pushed')
