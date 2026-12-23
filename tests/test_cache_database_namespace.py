"""Two databases behind one Valkey/Redis never share a cache entry (TEST-FLAKY-01).

The project notes used to record that `test_project_page_finding_project_name.py` failed (404) whenever the environment's
`REDIS_URL` pointed at a warm Redis, because a product list was cached under a key that named the filter and not the
database. That cache is gone from `get_cached_products()`, but the hazard was never fixed where it lives: every other
key built from ids that repeat in each database (`my_queue_count:v1:<user id>`, `search:v2:...`, the branding
context, the licence snapshot) still went to the shared cache unscoped. `CACHE_KEY_PREFIX` now carries the database,
so the guarantee holds for every key, present and future.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class FakeRedis:
    """The few commands cachelib's RedisCache sends, over a dict shared by every cache built on it."""

    def __init__(self):
        self.data = {}

    def get(self, name):
        return self.data.get(name)

    def mget(self, names):
        return [self.data.get(name) for name in names]

    def set(self, name, value):
        self.data[name] = value
        return True

    def setex(self, name, value, time):
        self.data[name] = value
        return True

    def setnx(self, name, value):
        return self.data.setdefault(name, value) is value

    def expire(self, name, time):
        return True

    def delete(self, *names):
        return sum(1 for name in names if self.data.pop(name, None) is not None)

    def keys(self, pattern):
        prefix = pattern[:-1] if pattern.endswith('*') else pattern
        return [name for name in self.data if name.startswith(prefix)]

    def flushdb(self):
        self.data.clear()
        return True


def _url(schema):
    return pg_support.schema_url(schema, pg_support.base_url())


class DatabaseIdentityTestCase(unittest.TestCase):

    def test_two_schemas_of_one_database_have_two_prefixes(self):
        from services.cache_scope_service import cache_key_prefix
        self.assertNotEqual(cache_key_prefix(_url('dbtest_nsa')), cache_key_prefix(_url('dbtest_nsb')))

    def test_the_same_database_has_one_prefix_whatever_else_the_url_says(self):
        """The web pods and the scheduler process share entries (the sign-in probe result), so a changed password,
        sslmode or timeout in one URL must not split the cache."""
        from services.cache_scope_service import cache_key_prefix
        base = 'postgresql://app:one@db.internal:5432/secops'
        same = [
            'postgresql://app:two@db.internal:5432/secops',
            'postgresql://other:one@DB.INTERNAL:5432/secops?sslmode=require&application_name=scheduler',
            'postgresql+psycopg2://app:one@db.internal:5432/secops',
        ]
        for other in same:
            with self.subTest(other=other):
                self.assertEqual(cache_key_prefix(base), cache_key_prefix(other))

    def test_another_server_port_or_database_has_another_prefix(self):
        from services.cache_scope_service import cache_key_prefix
        base = 'postgresql://app:x@db.internal:5432/secops'
        different = [
            'postgresql://app:x@db2.internal:5432/secops',
            'postgresql://app:x@db.internal:5433/secops',
            'postgresql://app:x@db.internal:5432/secops_copy',
        ]
        for other in different:
            with self.subTest(other=other):
                self.assertNotEqual(cache_key_prefix(base), cache_key_prefix(other))

    def test_the_prefix_holds_no_credential(self):
        from services.cache_scope_service import cache_key_prefix
        prefix = cache_key_prefix('postgresql://app:hunter2@db.internal:5432/secops')
        self.assertNotIn('hunter2', prefix)
        self.assertNotIn('db.internal', prefix)
        self.assertTrue(prefix.startswith('flask_cache_'))
        # Only a short hash follows the base: no part of the URL (user, password, host, database, schema) is readable.
        self.assertRegex(prefix, r'^flask_cache_[0-9a-f]{12}:$')

    def test_the_identity_holds_no_password_even_with_options_in_the_url(self):
        from services.cache_scope_service import database_identity
        identity = database_identity(
            'postgresql://app:hunter2@db.internal:5432/secops?options=-csearch_path%3Ddbtest_x&sslpassword=hunter3')
        self.assertEqual(identity, 'db.internal:5432/secops#dbtest_x')
        self.assertNotIn('hunter', identity)


class SharedCacheTestCase(unittest.TestCase):
    """The production path: `app.py` hands `CACHE_KEY_PREFIX` to Flask-Caching's Redis factory."""

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.client = FakeRedis()

    def _cache_for(self, prefix):
        from flask_caching.backends.rediscache import RedisCache
        config = {'CACHE_REDIS_URL': 'redis://shared', 'CACHE_KEY_PREFIX': prefix}
        with patch('redis.from_url', return_value=self.client):
            return RedisCache.factory(self.app, config, [], {})

    def test_the_app_prefixes_its_cache_with_its_own_database(self):
        from services.cache_scope_service import cache_key_prefix
        self.assertEqual(self.app.config['CACHE_KEY_PREFIX'], cache_key_prefix(os.environ['DATABASE_URL']))

    def test_two_schemas_on_one_cache_do_not_see_each_others_entries(self):
        """The shape of the old 404: the key names a user or a filter, both databases have the same one."""
        from services.cache_scope_service import cache_key_prefix
        first = self._cache_for(cache_key_prefix(_url('dbtest_nsa')))
        second = self._cache_for(cache_key_prefix(_url('dbtest_nsb')))
        key = 'my_queue_count:v1:admin'
        first.set(key, 7)
        self.assertEqual(first.get(key), 7)
        self.assertIsNone(second.get(key))
        second.set(key, 1)
        self.assertEqual((first.get(key), second.get(key)), (7, 1))

    def test_clear_in_one_database_leaves_the_other_alone(self):
        from services.cache_scope_service import cache_key_prefix
        first = self._cache_for(cache_key_prefix(_url('dbtest_nsa')))
        second = self._cache_for(cache_key_prefix(_url('dbtest_nsb')))
        first.set('search:v2:standard:pillow', ['a'])
        second.set('search:v2:standard:pillow', ['b'])
        first.clear()
        self.assertIsNone(first.get('search:v2:standard:pillow'))
        self.assertEqual(second.get('search:v2:standard:pillow'), ['b'])

    def test_two_pods_of_one_database_share_entries(self):
        from services.cache_scope_service import cache_key_prefix
        url = _url('dbtest_nsa')
        web = self._cache_for(cache_key_prefix(url))
        scheduler = self._cache_for(cache_key_prefix(url.replace(':lifecycle_test@', ':other@')))
        scheduler.set('login_probe:last', {'ok': True})
        self.assertEqual(web.get('login_probe:last'), {'ok': True})


if __name__ == '__main__':
    unittest.main()
