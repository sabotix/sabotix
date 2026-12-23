"""
Tests for server-side (Redis-backed) sessions.

Regression: the default Flask session is a signed client-side cookie,
capped at ~4KB by browsers. session['id_token'] (routes/auth.py, needed for
Keycloak RP-initiated logout's id_token_hint) is a raw OIDC JWT that grows
with a user's group/role claims — for users in many Keycloak groups this
pushed the cookie past the browser limit, the browser silently dropped it,
and the next request came in unauthenticated: a random, unexplained logout.
Confirmed live via werkzeug's "The 'session' cookie is too large" warning
immediately followed by a forced re-login.
"""
import os
import sys
import unittest
from unittest.mock import call, patch, MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class ServerSideSessionTestCase(unittest.TestCase):

    def setUp(self):
        os.environ["DISABLE_SCHEDULER"] = "1"

    def tearDown(self):
        os.environ["VALKEY_URL"] = ""
        os.environ["CACHE_REDIS_URL"] = ""
        os.environ["REDIS_URL"] = ""
        os.environ["DISABLE_SCHEDULER"] = "1"

    def test_uses_redis_backed_sessions_when_redis_configured(self):
        """When VALKEY_URL (or CACHE_REDIS_URL/REDIS_URL) is set — as it is
        in every real deployment — sessions must move server-side."""
        os.environ["VALKEY_URL"] = "redis://fake-host:6379/0"

        import redis as redis_lib
        fake_client = MagicMock(spec=redis_lib.Redis)
        with patch('redis.Redis.from_url', return_value=fake_client) as from_url:
            from app import create_app
            app = create_app()

        # The session client has socket timeouts: a store that never answers must not hold a worker.
        self.assertIn(call('redis://fake-host:6379/0', socket_connect_timeout=2, socket_timeout=3),
                      from_url.call_args_list)
        self.assertEqual(app.config.get('SESSION_TYPE'), 'redis')
        self.assertIs(app.config.get('SESSION_REDIS'), fake_client)
        # Session cookie itself must not be able to grow with session
        # content — flask-session's signer-based cookie only carries a
        # short session id, not the payload.
        self.assertTrue(app.config.get('SESSION_USE_SIGNER'))

    def test_markup_flash_message_survives_redis_round_trip(self):
        """Regression: flask-session's default MsgSpecSerializer raises
        'Encoding objects of type Markup is unsupported' the moment any
        flash(Markup(...)) call fires with Redis-backed sessions active —
        and this app intentionally uses that pattern (routes/config.py's
        API token creation message, routes/projects.py's issue-link
        messages) for flash messages carrying a pre-escaped HTML fragment.
        Confirmed live via test_api_tokens.py's token-creation flow, which
        crashed the whole request once server-side sessions were enabled."""
        from markupsafe import Markup
        from app import (
            _build_markup_safe_serializer, _tag_markup_for_session, _untag_markup_from_session,
        )

        serializer = _build_markup_safe_serializer(None, {'app': None, 'format': 'msgpack'})

        session_data = {
            '_flashes': [('success', Markup("<strong>rich</strong> message")), ('danger', 'plain message')],
            '_user_id': 'abc123',
        }
        encoded = serializer.encode(session_data)
        decoded = serializer.decode(encoded)

        rich_msg = decoded['_flashes'][0][1]
        self.assertIsInstance(rich_msg, Markup)
        self.assertEqual(str(rich_msg), "<strong>rich</strong> message")
        self.assertEqual(decoded['_flashes'][1][1], 'plain message')
        self.assertEqual(decoded['_user_id'], 'abc123')

    def test_falls_back_to_default_cookie_session_without_redis(self):
        """Local dev / any environment without Redis configured keeps
        Flask's default client-side cookie session — no behavior change
        there, and no hard dependency on Redis being reachable."""
        # Empty string, not pop() -- app.py's load_dotenv() runs at import
        # time and would otherwise refill these from a local .env (dotenv's
        # default only sets a var that's entirely absent from os.environ).
        os.environ["VALKEY_URL"] = ""
        os.environ["CACHE_REDIS_URL"] = ""
        os.environ["REDIS_URL"] = ""

        from app import create_app
        app = create_app()

        self.assertIsNone(app.config.get('SESSION_TYPE'))


if __name__ == '__main__':
    unittest.main()
