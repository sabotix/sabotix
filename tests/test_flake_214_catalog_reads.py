"""FLAKE-214: tests read an index through `pg_support.index_details`, never through the `pg_indexes` view.

`pg_indexes` deparses (`pg_get_indexdef`) the indexes of every schema of the shared test database, and a predicate on its
`indexdef` can run before the schema filter. Under xdist another worker's `DROP SCHEMA` then fails the read with
"could not open relation with OID" (seen in two full runs of `test_parse_14_migration_214.py`). The helper resolves the table
with `to_regclass()`, which follows this worker's `search_path`, and deparses only those rows. No real concurrency is
needed to pin it: a decoy schema holds a same-named table with its own indexes, and a source scan keeps the view out.
"""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import text  # noqa: E402

from tests import pg_support  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TESTS = os.path.join(ROOT, 'tests')
ME = os.path.abspath(__file__)
#: a predicate (not a selected column) on the deparsed definition of an index
DEFINITION_PREDICATE = re.compile(r"(?:\bWHERE|\bAND|\bOR)\s+(?:pg_get_indexdef\(|indexdef\b)", re.IGNORECASE)


def _python_files(base):
    for name in sorted(os.listdir(base)):
        if name.endswith('.py'):
            yield os.path.join(base, name)


class CatalogReadsTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def test_the_helper_reads_this_schemas_table_and_ignores_a_decoy_schema(self):
        decoy = f'{pg_support.worker_schema()}_decoy214'
        pg_support.reset_schema(decoy)
        self.addCleanup(pg_support.drop_schema, decoy)
        with self.db.engine.begin() as conn:
            conn.execute(text(f'CREATE TABLE "{decoy}".audit_log (id int, action text)'))
            conn.execute(text(f'CREATE UNIQUE INDEX ix_decoy_only ON "{decoy}".audit_log (action)'))
        with self.db.engine.connect() as conn:
            details = pg_support.index_details(conn, 'audit_log')
            whole_schema = pg_support.index_names(conn)
            missing = pg_support.index_details(conn, 'no_such_table_214')
        self.assertIn('ix_audit_log_timestamp_id', details)
        self.assertNotIn('ix_decoy_only', details)
        self.assertNotIn('ix_decoy_only', whole_schema)
        self.assertTrue(set(details) <= whole_schema)
        self.assertFalse(details['ix_audit_log_timestamp_id'].unique)
        self.assertTrue(details['ix_audit_log_timestamp_id'].valid)
        self.assertIn('audit_log', details['ix_audit_log_timestamp_id'].definition)
        self.assertEqual(missing, {})
        self.assertEqual(pg_support.index_definitions(self.db.session, 'audit_log')['ix_audit_log_target'],
                         details['ix_audit_log_target'].definition)

    def test_the_unique_flag_comes_from_pg_index(self):
        with self.db.engine.connect() as conn:
            details = pg_support.index_details(conn, 'audit_log')
        self.assertTrue(details['audit_log_pkey'].unique)

    def test_no_test_queries_the_pg_indexes_view(self):
        offenders = []
        for path in _python_files(TESTS):
            if path in (ME, os.path.join(TESTS, 'pg_support.py')):
                continue
            with open(path, encoding='utf-8') as handle:
                for number, line in enumerate(handle, 1):
                    if 'pg_indexes' in line:
                        offenders.append(f'tests/{os.path.basename(path)}:{number}')
        self.assertEqual(offenders, [], 'read indexes with tests.pg_support.index_details()')

    def test_nothing_filters_on_a_deparsed_index_definition(self):
        offenders = []
        for base in (TESTS, os.path.join(ROOT, 'services')):
            for path in _python_files(base):
                if path == ME:
                    continue
                with open(path, encoding='utf-8') as handle:
                    for number, line in enumerate(handle, 1):
                        if DEFINITION_PREDICATE.search(line):
                            offenders.append(f'{os.path.relpath(path, ROOT)}:{number}')
        self.assertEqual(offenders, [])


if __name__ == '__main__':
    unittest.main()
