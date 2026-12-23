"""A session store that is down, has restarted or holds an unreadable record is "not signed in", never a 500.

The real Flask-Session Redis interface runs against a fake client (a `redis.Redis` subclass whose `get`, `set` and
`delete` are a dict, or raise `redis.exceptions.ConnectionError` while `down` is set). No Valkey is involved. The
mechanism (utils/session_store_guard.py): the store read in `open_session` raised, `ctx.session` stayed `None`, and
Flask-Login's after-request hook then failed on `"_remember" in session` with a TypeError.
"""
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

import redis
from redis.exceptions import ConnectionError as RedisConnectionError

from tests import pg_support


class FakeStore(redis.Redis):
    """The Redis calls Flask-Session makes (`get`, `set`, `delete`), on a dict; `down` makes each one fail."""

    def __init__(self):
        super().__init__()
        self.data = {}
        self.down = False

    def _check(self):
        if self.down:
            raise RedisConnectionError('fake store is down')

    def get(self, name):
        self._check()
        return self.data.get(name)

    def set(self, name, value, ex=None, **kwargs):
        self._check()
        self.data[name] = value
        return True

    def delete(self, *names):
        self._check()
        for name in names:
            self.data.pop(name, None)
        return len(names)


class SessionStoreOutageTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"
        from app import create_app, _build_markup_safe_serializer
        from flask_session.redis import RedisSessionInterface
        from utils.session_store_guard import guard_session_store
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.store = FakeStore()
        interface = RedisSessionInterface(
            self.app, client=self.store, key_prefix='outage_test:', use_signer=True, permanent=True)
        interface.serializer = _build_markup_safe_serializer(self.app, {'app': self.app, 'format': 'msgpack'})
        guard_session_store(interface)
        self.app.session_interface = interface
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db, User
        self.db = db
        user = User(id='outage1', name='Outage User', email='outage@test.com')
        user.role = 'admin'
        db.session.add(user)
        db.session.commit()
        self.user_id = user.id

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _sign_in(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.user_id
            sess['_fresh'] = True
        self.assertEqual(len(self.store.data), 1, 'the session is in the (fake) store')

    def _assert_sign_in_redirect(self, response):
        self.assertEqual(response.status_code, 302)
        self.assertIn('/auth/login', response.headers['Location'])

    def _session_cookies_set(self, response):
        return [c for c in response.headers.getlist('Set-Cookie') if c.startswith('session=')]

    # -- a healthy session --------------------------------------------------------------------------------------

    def test_a_healthy_session_still_signs_the_person_in(self):
        self._sign_in()
        page = self.client.get('/project/999999')
        self.assertNotIn(page.status_code, (302, 401, 500), 'a signed-in request reaches the route')
        api = self.client.get('/api/v1/products')
        self.assertNotIn(api.status_code, (401, 500))

    # -- the session vanished from the store --------------------------------------------------------------------

    def test_a_vanished_session_redirects_a_page_to_sign_in(self):
        self._sign_in()
        self.store.data.clear()   # a restarted Valkey without persistence
        self._assert_sign_in_redirect(self.client.get('/project/1'))

    def test_a_vanished_session_answers_an_api_route_with_401(self):
        self._sign_in()
        self.store.data.clear()
        response = self.client.get('/api/v1/products')
        self.assertEqual(response.status_code, 401)
        self.assertIn('Authentication required', response.get_json()['error'])

    # -- the store is unreachable -------------------------------------------------------------------------------

    def test_an_unreachable_store_redirects_a_page_to_sign_in(self):
        self._sign_in()
        self.store.down = True
        with self.assertLogs('utils.session_store_guard', level='WARNING') as logs:
            response = self.client.get('/project/1')
        self._assert_sign_in_redirect(response)
        self.assertEqual(self._session_cookies_set(response), [], 'no session cookie is set for a store that is down')
        joined = '\n'.join(logs.output)
        self.assertIn('ConnectionError', joined)
        cookie = self.client.get_cookie('session')
        self.assertIsNotNone(cookie)
        self.assertNotIn(cookie.value, joined, 'the cookie value is not logged')

    def test_an_unreachable_store_answers_an_api_route_with_401(self):
        self._sign_in()
        self.store.down = True
        response = self.client.get('/api/v1/products')
        self.assertEqual(response.status_code, 401)

    def test_a_visitor_without_a_cookie_is_redirected_while_the_store_is_down(self):
        self.store.down = True
        self._assert_sign_in_redirect(self.client.get('/project/1'))

    def test_the_session_comes_back_when_the_store_does(self):
        self._sign_in()
        self.store.down = True
        self._assert_sign_in_redirect(self.client.get('/project/1'))
        self.store.down = False
        page = self.client.get('/project/999999')
        self.assertNotIn(page.status_code, (302, 401, 500), 'the cookie still names the stored session')

    def test_a_down_store_does_not_authenticate_anyone(self):
        """Whatever the cookie carries, nothing is read from the store, and every route sees an anonymous request."""
        self._sign_in()
        self.store.down = True
        cookie = self.client.get_cookie('session')
        from flask import session
        from flask_login import current_user
        with self.app.test_request_context('/project/1', headers={'Cookie': f'{cookie.key}={cookie.value}'}):
            # The library's own marker of a permanent session is all a new session holds.
            self.assertEqual(dict(session), {'_permanent': True})
            self.assertNotIn('_user_id', session)
            self.assertFalse(current_user.is_authenticated)

    # -- an unreadable record -----------------------------------------------------------------------------------

    def test_an_unreadable_record_is_a_signed_out_request(self):
        self._sign_in()
        (key,) = list(self.store.data)
        self.store.data[key] = b'\xc1\xc1not a session\xff'
        with self.assertLogs('utils.session_store_guard', level='WARNING') as logs:
            response = self.client.get('/project/1')
        self._assert_sign_in_redirect(response)
        self.assertIn('unreadable', '\n'.join(logs.output))

    # -- what is not swallowed ----------------------------------------------------------------------------------

    def test_a_sign_in_while_the_store_is_down_is_not_swallowed(self):
        """A session that gains `_user_id` has to be stored; a store that cannot take it is an error, not a login."""
        self.store.down = True
        from flask import Response, request
        interface = self.app.session_interface
        with self.app.test_request_context('/'):
            session = interface.open_session(self.app, request)
            session['_user_id'] = self.user_id
            with self.assertRaises(RedisConnectionError):
                interface.save_session(self.app, session, Response())

    def test_other_exceptions_from_the_store_are_not_caught(self):
        self._sign_in()
        with patch.object(self.store, 'get', side_effect=ValueError('not a store outage')):
            with self.assertRaises(ValueError):   # TESTING propagates what the 500 page would otherwise hide
                self.client.get('/project/1')

    def test_the_guard_is_installed_once(self):
        from utils.session_store_guard import guard_session_store
        interface = self.app.session_interface
        opener = interface.open_session
        guard_session_store(interface)
        self.assertIs(interface.open_session, opener)


class CreateAppInstallsTheGuardTest(unittest.TestCase):

    def tearDown(self):
        os.environ["VALKEY_URL"] = ""
        os.environ["CACHE_REDIS_URL"] = ""
        os.environ["REDIS_URL"] = ""
        os.environ["DISABLE_SCHEDULER"] = "1"

    def test_the_redis_session_interface_is_guarded(self):
        os.environ["VALKEY_URL"] = "redis://fake-host:6379/0"
        os.environ["DISABLE_SCHEDULER"] = "1"
        fake_client = MagicMock(spec=redis.Redis)
        with patch('redis.Redis.from_url', return_value=fake_client):
            from app import create_app
            app = create_app()
        self.assertEqual(app.config.get('SESSION_TYPE'), 'redis')
        self.assertTrue(getattr(app.session_interface, '_store_outage_guard', False))


if __name__ == '__main__':
    unittest.main()
