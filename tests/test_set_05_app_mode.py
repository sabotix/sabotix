"""SET-05 (1): APP_MODE has one reader, database first; the security posture never relaxes.

Before: boot checks read the environment, email and AI review read the database,
and chat notifications imported a name that does not exist and so always read
the environment. An admin who set Application Mode on the settings page got
emails and chat that disagreed.

Now behaviour follows the database (then the environment). The security side --
required FLASK_SECRET_KEY, Secure session cookie, HSTS -- is strict when either
the environment or the database says production, and the environment decides
alone when the database cannot be read.
"""
import os
import socket
import sys
import unittest
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support


@pytest.fixture(autouse=True)
def public_dns(monkeypatch):
    """The chat post checks the webhook's host first (CHAT-WEBHOOK-SSRF); answer it without asking real DNS."""
    from services.integrations import netcheck

    def resolve(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', ('52.0.0.10', port))]
    monkeypatch.setattr(netcheck.socket, 'getaddrinfo', resolve)


def _set_db_mode(app, value):
    from models import SystemSetting, db
    with app.app_context():
        row = db.session.get(SystemSetting, 'APP_MODE')
        if value is None:
            if row is not None:
                db.session.delete(row)
        elif row is None:
            db.session.add(SystemSetting(key='APP_MODE', value=value))
        else:
            row.value = value
        db.session.commit()
        db.session.remove()


def _without_secret_key():
    env = dict(os.environ)
    env.pop('FLASK_SECRET_KEY', None)
    return env


class BehaviourReadersTest(unittest.TestCase):
    """Every behaviour reader answers the same, database first."""

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        with cls.app.app_context():
            from models import db
            db.create_all()
            db.session.remove()

    def tearDown(self):
        _set_db_mode(self.app, None)

    def _chat(self):
        from services.chat_notification_service import is_production_mode
        with self.app.app_context():
            return is_production_mode()

    def _email_mode(self):
        from services.app_mode import current_mode
        with self.app.app_context():
            return current_mode(self.app.config['SETTINGS_SERVICE'])

    def test_database_decides_for_chat_and_email(self):
        cases = [
            # (environment, database row, expected production?)
            ('development', 'production', True),
            ('production', 'development', False),
            ('development', None, False),
            ('production', None, True),
            ('development', 'Production ', True),   # normalised
        ]
        for env_mode, db_mode, expected in cases:
            with self.subTest(env=env_mode, db=db_mode), patch.dict(os.environ, {'APP_MODE': env_mode}):
                _set_db_mode(self.app, db_mode)
                self.assertEqual(self._chat(), expected)
                self.assertEqual(self._email_mode() == 'production', expected)

    def test_an_unknown_value_falls_back_to_the_environment(self):
        with patch.dict(os.environ, {'APP_MODE': 'production'}):
            _set_db_mode(self.app, 'staging')
            self.assertTrue(self._chat())
        with patch.dict(os.environ, {'APP_MODE': 'development'}):
            self.assertFalse(self._chat())

    def test_chat_suppression_follows_the_database(self):
        from services.chat_notification_service import send_slack_notification
        with patch.dict(os.environ, {'APP_MODE': 'development'}):
            _set_db_mode(self.app, 'production')
            with self.app.app_context(), patch('requests.post') as post:
                post.return_value.status_code = 200
                self.assertTrue(send_slack_notification('https://hooks.slack.com/services/t', 'T', 'M'))
            post.assert_called_once()


class BootSecurityTest(unittest.TestCase):
    """The boot checks read the database too, and the database never relaxes them."""

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.create_app = create_app
        self.seed_app = create_app()   # builds the schema so the row can be written
        with self.seed_app.app_context():
            from models import db
            db.create_all()
            db.session.remove()

    def _boot(self, env):
        with patch.dict(os.environ, env, clear=True):
            return self.create_app()

    def test_database_production_requires_the_secret_key(self):
        _set_db_mode(self.seed_app, 'production')
        env = _without_secret_key()
        env['APP_MODE'] = 'development'
        with self.assertRaises(RuntimeError):
            self._boot(env)

    def test_database_production_sends_hsts_and_secure_cookie(self):
        _set_db_mode(self.seed_app, 'production')
        app = self._boot(dict(os.environ, APP_MODE='development'))
        self.assertTrue(app.config.get('SESSION_COOKIE_SECURE'))
        res = app.test_client().get('/auth/login')
        self.assertIn('Strict-Transport-Security', res.headers)

    def test_database_development_does_not_relax_environment_production(self):
        _set_db_mode(self.seed_app, 'development')
        env = _without_secret_key()
        env['APP_MODE'] = 'production'
        with self.assertRaises(RuntimeError):
            self._boot(env)

    def test_database_development_keeps_hsts_when_environment_says_production(self):
        _set_db_mode(self.seed_app, 'development')
        app = self._boot(dict(os.environ, APP_MODE='production'))
        res = app.test_client().get('/auth/login')
        self.assertIn('Strict-Transport-Security', res.headers)

    def test_unreadable_database_leaves_the_environment_in_charge(self):
        pg_support.reset_schema()   # no system_setting table at the moment of the read
        env = _without_secret_key()
        env['APP_MODE'] = 'production'
        with self.assertRaises(RuntimeError):
            self._boot(env)

    def test_development_everywhere_boots_with_the_development_key(self):
        env = _without_secret_key()
        env['APP_MODE'] = 'development'
        app = self._boot(env)
        self.assertFalse(app.config.get('SESSION_COOKIE_SECURE'))
        res = app.test_client().get('/auth/login')
        self.assertNotIn('Strict-Transport-Security', res.headers)


if __name__ == '__main__':
    unittest.main()
