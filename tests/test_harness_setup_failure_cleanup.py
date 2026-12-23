"""TEST-HARNESS-01: a test whose setUp or setUpClass fails must not wedge the rest of its worker.

2026-09-29, multitenancy merged-tree run: a setUp pushed an app context, ran a query and raised. unittest skips
tearDown then, so the session stayed idle in a transaction and the context stayed pushed; every test in the class
left one more. The next module's schema reset waited out its lock timeout, and the 22 files after it on that worker
failed with TestDatabaseBusy (189 failures and errors) for one real error.

The demonstration modules in tests/harness_demos/ reproduce both shapes (per test and per class) and are followed by
an innocent module that resets the schema. They are not collected by the normal suite; this test runs them in a
subprocess, in order, on a schema of their own, so the demos' deliberate errors never appear in a normal run and the
suite itself has no xfail. Before the fix the innocent module failed with TestDatabaseBusy; now it passes.
"""
import os
import subprocess
import sys
import unittest

from tests import pg_support

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO_WORKER = 'harness_demo'
DEMOS = ('tests/harness_demos/leak_in_setup.py', 'tests/harness_demos/leak_in_setupclass.py',
         'tests/harness_demos/next_module_resets.py')
NEXT = 'tests/harness_demos/next_module_resets.py::NextModuleResets::'


class SetupFailureDoesNotWedgeTheWorker(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        # Its own schema, so the demos never touch this worker's (or another run's) schema.
        env = dict(os.environ, PYTEST_XDIST_WORKER=DEMO_WORKER)
        try:
            proc = subprocess.run(
                [sys.executable, '-m', 'pytest', '-p', 'no:cacheprovider', '-p', 'no:xdist', '-q', '-rA',
                 '--no-header', *DEMOS],
                cwd=ROOT, env=env, capture_output=True, text=True, timeout=300)
        finally:
            env_schema = pg_support.TEST_SCHEMA_PREFIX + DEMO_WORKER
            pg_support.drop_schema(env_schema)
        cls.output = proc.stdout + proc.stderr

    def _fail_with_output(self, message):
        self.fail(f'{message}\n\n--- demo run ---\n{self.output[-6000:]}')

    def test_the_demos_fail_for_their_own_reasons(self):
        for reason in ('demo: setUp failed after opening a transaction',
                       'demo: setUpClass failed after opening a transaction',
                       'demo: setUpClass failed inside a with block'):
            if reason not in self.output:
                self._fail_with_output(f'expected the demo error {reason!r}')

    def test_the_next_module_resets_the_schema(self):
        if 'TestDatabaseBusy' in self.output:
            self._fail_with_output('a module after the failed setUp could not reset the schema')
        for test in ('test_the_schema_can_be_reset', 'test_a_fresh_app_is_not_inside_an_old_context'):
            if f'PASSED {NEXT}{test}' not in self.output:
                self._fail_with_output(f'{test} did not pass')


if __name__ == '__main__':
    unittest.main()
