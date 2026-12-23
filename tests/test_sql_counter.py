"""TEST-SQL-THREAD: the statement counter follows one thread, and nothing in tests/ listens on the engine by hand.

A raw `before_cursor_execute` listener sits on the engine every thread of the process shares. A background thread the
app started can land a statement inside a test's measuring window and break an exact SELECT ceiling now and then.
`tests/sql_counter.py` counts only the calling thread's statements; the guard below fails on a new raw listener.
"""
import os
import re
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from sqlalchemy import create_engine, text

from tests import pg_support
from tests import sql_counter

TESTS = Path(__file__).resolve().parent

# The names are assembled so that this file does not match its own pattern.
LISTENER = re.compile(r'''['"](?:before|after)_cursor_''' + '''execute['"]''')

#: Files that may name the engine hook, each with the reason. Add a line here only when the listener does something
#: a thread-filtered counter cannot; a test that counts or captures statements uses `sql_counter.statements`.
ALLOWED = {
    'sql_counter.py': 'the helper itself: the one place the hook is registered',
    'test_sql_counter.py': 'this guard (it names the hook to forbid it)',
    'test_rpt_03_signing_key.py': 'the hook acts, it does not count: it rotates the signing key in another connection '
                                  'right after the first settings read (a race the test stages)',
}


class SqlCounterTest(unittest.TestCase):

    def setUp(self):
        self.engine = create_engine(pg_support.schema_url())     # this worker's schema; disposed below
        self.addCleanup(self.engine.dispose)

    def _run(self, sql):
        with self.engine.connect() as conn:
            conn.execute(text(sql))

    def test_another_threads_statements_are_not_counted(self):
        with sql_counter.statements(self.engine) as seen:
            self._run('SELECT 1')
            worker = threading.Thread(target=self._run, args=('SELECT 2',))
            worker.start()
            worker.join()
        self.assertEqual([s for s in seen if s in ('SELECT 1', 'SELECT 2')], ['SELECT 1'])

    def test_kinds_where_and_parameters(self):
        with sql_counter.statements(self.engine, kinds=('select', 'with')) as selects, \
                sql_counter.statements(self.engine, where=lambda s, p: '42' in s) as marked, \
                sql_counter.statements(self.engine, include_parameters=True) as texts:
            self._run('SELECT 41')
            self._run('WITH x AS (SELECT 42) SELECT * FROM x')
            self._run('SHOW search_path')
        mine = ('SELECT 41', 'WITH x AS (SELECT 42) SELECT * FROM x', 'SHOW search_path')
        self.assertEqual([s for s in selects if s in mine], list(mine[:2]))
        self.assertEqual([s for s in marked if s in mine], [mine[1]])
        self.assertIn('SHOW search_path', [s for s in texts if s.startswith('SHOW')][0])
        self.assertTrue(all(isinstance(s, str) for s in texts))
        self.assertEqual(len(selects.records), len(selects))

    def test_the_listener_is_removed_on_exit(self):
        with sql_counter.statements(self.engine) as seen:
            self._run('SELECT 1')
        count = len(seen)
        self._run('SELECT 2')
        self.assertEqual(len(seen), count)

    def test_no_test_registers_a_raw_cursor_listener(self):
        offenders = []
        for path in sorted(TESTS.rglob('*.py')):
            if path.name in ALLOWED:
                continue
            for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
                if LISTENER.search(line):
                    offenders.append(f'{path.relative_to(TESTS)}:{number}')
        self.assertEqual(offenders, [], 'use tests/sql_counter.py (thread-filtered) instead of a raw engine listener; '
                                        'or list the file in ALLOWED here with the reason')


if __name__ == '__main__':
    unittest.main()
