"""TEST-HARNESS: advisory locks of one worker's schema are not the locks of another worker's schema.

PostgreSQL advisory locks belong to the database, and every worker schema starts its ids at 1, so
`stream:2:2:OWASP Dependency Check:platform` was one lock in all workers; a slow transaction of one made another's
`pg_advisory_xact_lock` wait out the 30 s lock_timeout (VM run of train 0.8.2, test_stream_03_repair_plan).
`pg_support` gives each schema its own `pg_advisory_*lock` functions that fold the schema's number into the key.
"""
import os
import sys
import unittest

from sqlalchemy import create_engine, make_url, text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support

# Named after the worker's own schema: under xdist two workers must not reset one another's pair.
SCHEMA_A = f'{pg_support.worker_schema()}_nsa'
SCHEMA_B = f'{pg_support.worker_schema()}_nsb'
KEY = 342408429          # the lock id of the failed run
ONE = 'SELECT pg_try_advisory_lock(:key)'
TWO = 'SELECT pg_try_advisory_lock(:k1, :k2)'


class AdvisoryLockNamespaceTest(unittest.TestCase):

    def setUp(self):
        for schema in (SCHEMA_A, SCHEMA_B):
            pg_support.reset_schema(schema)
            self.addCleanup(pg_support.drop_schema, schema)
        self.engines = {schema: create_engine(pg_support.schema_url(schema)) for schema in (SCHEMA_A, SCHEMA_B)}
        for engine in self.engines.values():
            self.addCleanup(engine.dispose)

    def _try(self, schema, sql, **params):
        """Take the lock on a connection that stays open (the lock is the connection's) and say whether it was free."""
        connection = self.engines[schema].connect()
        self.addCleanup(connection.close)
        return connection.execute(text(sql), params).scalar()

    def test_the_two_schemas_have_different_namespaces(self):
        self.assertNotEqual(pg_support.lock_namespace(SCHEMA_A), pg_support.lock_namespace(SCHEMA_B))

    def test_the_same_one_integer_key_is_two_locks_in_two_schemas(self):
        self.assertTrue(self._try(SCHEMA_A, ONE, key=KEY))
        self.assertTrue(self._try(SCHEMA_B, ONE, key=KEY), 'another worker\'s schema must not wait on this lock')

    def test_the_same_two_integer_key_is_two_locks_in_two_schemas(self):
        self.assertTrue(self._try(SCHEMA_A, TWO, k1=0x73656E76, k2=KEY))
        self.assertTrue(self._try(SCHEMA_B, TWO, k1=0x73656E76, k2=KEY))

    def test_inside_one_schema_the_lock_still_excludes(self):
        """The namespace separates schemas; it must not weaken the lock of a schema against its own connections."""
        self.assertTrue(self._try(SCHEMA_A, ONE, key=KEY))
        self.assertFalse(self._try(SCHEMA_A, ONE, key=KEY))
        self.assertTrue(self._try(SCHEMA_A, TWO, k1=1, k2=KEY))
        self.assertFalse(self._try(SCHEMA_A, TWO, k1=1, k2=KEY))

    def test_pg_locks_shows_the_application_key_in_objid(self):
        """The one-integer form keeps the lower half as passed, and the two-integer form is read through
        `lock_objid`: the two tests that read pg_locks depend on it."""
        connection = self.engines[SCHEMA_A].connect()
        self.addCleanup(connection.close)
        connection.execute(text(ONE), {'key': KEY}).scalar()
        connection.execute(text(TWO), {'k1': 0x73656E76, 'k2': -5}).scalar()
        rows = connection.execute(text(
            "SELECT objsubid, classid::bigint, objid::bigint FROM pg_locks "
            "WHERE locktype = 'advisory' AND pid = pg_backend_pid() ORDER BY objsubid")).all()
        self.assertEqual([row[0] for row in rows], [1, 2])
        self.assertEqual(rows[0][2], KEY)
        self.assertEqual(rows[1][1], 0x73656E76)
        self.assertEqual(rows[1][2], pg_support.lock_objid(-5, SCHEMA_A))

    def test_a_connection_without_the_schema_path_gets_the_builtin(self):
        """Production, and any connection that does not name the schema first, calls the built-in unchanged."""
        url = make_url(pg_support.schema_url(SCHEMA_A)).update_query_dict({'options': '-csearch_path=public'})
        engine = create_engine(url.render_as_string(hide_password=False))
        self.addCleanup(engine.dispose)
        with engine.connect() as connection:
            self.assertTrue(connection.execute(text(ONE), {'key': KEY}).scalar())
            row = connection.execute(text(
                "SELECT classid::bigint, objid::bigint FROM pg_locks "
                "WHERE locktype = 'advisory' AND pid = pg_backend_pid()")).one()
        self.assertEqual(tuple(row), (0, KEY))


if __name__ == '__main__':
    unittest.main()
