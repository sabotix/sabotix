"""DB-01: the application refuses to start on anything but PostgreSQL.

These assert the *refusal*, which is the point of the change. A fallback here
used to turn a missing or misspelled DATABASE_URL into a successful boot
against a fresh empty file, so the failure only showed up later as missing
data. Each case below is one way that mistake can be made.
"""
import unittest

from app import UnsupportedDatabase, _require_postgresql_uri
from tests import pg_support


class RequirePostgresqlUriTestCase(unittest.TestCase):

    def test_a_postgresql_url_is_accepted(self):
        accepted = _require_postgresql_uri(
            'postgresql://user:secret@localhost:5432/secops')
        self.assertTrue(accepted.startswith('postgresql://'))
        self.assertIn('/secops', accepted)

    def test_the_psycopg2_driver_spelling_is_accepted(self):
        """`postgresql+psycopg2://` is the same backend, spelled with a driver."""
        accepted = _require_postgresql_uri(
            'postgresql+psycopg2://user:secret@db.internal:5432/secops')
        self.assertIn('psycopg2', accepted)

    def test_a_sqlite_url_is_refused(self):
        with self.assertRaises(UnsupportedDatabase) as caught:
            _require_postgresql_uri('sqlite:///dashboard.db')
        self.assertIn('sqlite', str(caught.exception))

    def test_an_absent_url_is_refused(self):
        for empty in (None, '', '   '):
            with self.subTest(value=empty):
                with self.assertRaises(UnsupportedDatabase):
                    _require_postgresql_uri(empty)

    def test_an_unparseable_url_is_refused(self):
        with self.assertRaises(UnsupportedDatabase):
            _require_postgresql_uri('this is not a url')

    def test_another_backend_is_refused(self):
        with self.assertRaises(UnsupportedDatabase):
            _require_postgresql_uri('mysql://user:secret@localhost/secops')

    def test_the_refusal_does_not_echo_the_password(self):
        """A configuration error gets logged and pasted into tickets."""
        with self.assertRaises(UnsupportedDatabase) as caught:
            _require_postgresql_uri('mysql://user:hunter2@localhost/secops')
        self.assertNotIn('hunter2', str(caught.exception))


class TestTargetSafetyTestCase(unittest.TestCase):
    """`pg_support` must not be pointable at anything but the disposable DB."""

    def test_a_cluster_host_is_refused(self):
        with self.assertRaises(pg_support.UnsafeTestDatabase):
            pg_support._assert_disposable(
                'postgresql://lifecycle_test:x@db.prod.internal:5432/'
                'lifecycle_release_test')

    def test_another_database_on_localhost_is_refused(self):
        with self.assertRaises(pg_support.UnsafeTestDatabase):
            pg_support._assert_disposable(
                'postgresql://lifecycle_test:x@localhost:5432/secops_native')

    def test_another_role_is_refused(self):
        with self.assertRaises(pg_support.UnsafeTestDatabase):
            pg_support._assert_disposable(
                'postgresql://pgadevops:x@localhost:5432/lifecycle_release_test')

    def test_the_disposable_target_is_accepted(self):
        url = ('postgresql://lifecycle_test:x@localhost:5432/'
               'lifecycle_release_test')
        self.assertEqual(pg_support._assert_disposable(url), url)

    def test_a_schema_outside_the_test_prefix_is_never_dropped(self):
        """The reset helpers must not be able to empty `public`."""
        for schema in ('public', 'secops', 'information_schema'):
            with self.subTest(schema=schema):
                with self.assertRaises(pg_support.UnsafeTestDatabase):
                    pg_support._guard_schema(schema)

    def test_the_worker_schema_carries_the_test_prefix(self):
        self.assertTrue(
            pg_support.worker_schema().startswith(pg_support.TEST_SCHEMA_PREFIX))

    def test_the_schema_url_pins_the_search_path(self):
        """Without this, every worker would share the default search_path.

        Asserted as one option among several rather than as the whole string:
        the helper also sets the lock and idle-transaction timeouts, and an
        equality check on the full `options` value turned every later addition
        into a failure of this test instead of a decision to review.
        """
        from sqlalchemy import make_url

        url = pg_support.schema_url(
            'dbtest_example',
            'postgresql://lifecycle_test:x@localhost:5432/lifecycle_release_test')
        options = make_url(url).query.get('options').split()
        self.assertIn('-csearch_path=dbtest_example,pg_catalog', options)

    def test_the_schema_url_bounds_locks_and_idle_transactions(self):
        """The timeouts are a separate promise from the search_path.

        They are what stops a test that abandons a transaction from wedging the
        whole run with no output; a run once hung overnight on exactly that.
        """
        from sqlalchemy import make_url

        url = pg_support.schema_url(
            'dbtest_example',
            'postgresql://lifecycle_test:x@localhost:5432/lifecycle_release_test')
        options = make_url(url).query.get('options').split()
        self.assertIn(f'-clock_timeout={pg_support.STATEMENT_LOCK_TIMEOUT_MS}', options)
        self.assertIn(
            f'-cidle_in_transaction_session_timeout={pg_support.IDLE_IN_TRANSACTION_TIMEOUT_MS}',
            options)

    def test_a_url_may_not_redirect_itself_through_query_parameters(self):
        """R1: libpq reads `host`/`dbname`/`user` from the query string too.

        The authority can therefore read as the disposable localhost database
        while the driver connects elsewhere as another role -- which would put
        the schema resets outside the database this module is allowed to touch.
        """
        for hostile in (
            'postgresql://lifecycle_test:x@localhost:5432/lifecycle_release_test'
            '?host=remote.invalid',
            'postgresql://lifecycle_test:x@localhost:5432/lifecycle_release_test'
            '?dbname=other_db',
            'postgresql://lifecycle_test:x@localhost:5432/lifecycle_release_test'
            '?user=other_role',
        ):
            with self.subTest(url=hostile):
                with self.assertRaises(pg_support.UnsafeTestDatabase):
                    pg_support._assert_disposable(hostile)

    def test_an_explicit_url_is_validated_like_any_other(self):
        """R1: reset/drop used to hand a caller's URL straight to the engine."""
        remote = 'postgresql://lifecycle_test:x@evil.example:5432/lifecycle_release_test'
        with self.assertRaises(pg_support.UnsafeTestDatabase):
            pg_support.reset_schema('dbtest_example', url=remote)
        with self.assertRaises(pg_support.UnsafeTestDatabase):
            pg_support.drop_schema('dbtest_example', url=remote)

    def test_a_schema_name_must_be_an_identifier_not_merely_prefixed(self):
        """R2: the name is interpolated into DDL, so the prefix is not a guard.

        `dbtest_x"; DROP SCHEMA public CASCADE; --` satisfies `startswith` and
        closes the quoted identifier, appending a second statement.
        """
        for hostile in ('dbtest_x"; DROP SCHEMA public CASCADE; --',
                        'dbtest_a b', 'dbtest_a;b', 'dbtest_', 'public', ''):
            with self.subTest(schema=hostile):
                with self.assertRaises(pg_support.UnsafeTestDatabase):
                    pg_support._guard_schema(hostile)

        # The names the suite actually uses keep working.
        self.assertEqual(pg_support._guard_schema('dbtest_main'), 'dbtest_main')
        self.assertEqual(pg_support._guard_schema(pg_support.worker_schema()),
                         pg_support.worker_schema())


if __name__ == '__main__':
    unittest.main()
