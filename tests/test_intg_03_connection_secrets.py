"""INTG-03 part B, §3.4: an integration connection's credential is write-only.

- SET-04: `INTEGRATION_CONNECTION_{}_SECRET` is an OWN_EDITOR family; the generic settings form ignores its members
  and the reveal endpoint refuses them, so only Settings > Integrations writes or clears one.
- `secret_of` reads a saved connection's own key and a virtual connection's legacy key; `secret_source` says where it
  is without reading it into the page.
- No repr carries a credential: the model, the virtual connection, the HTTP client built for it.
- A save that fails logs the error's class and a reference, never its text (a database error's text carries the
  statement's parameters, the credential among them).
"""
import logging
import os
import socket
import unittest
from unittest.mock import patch

from tests import pg_support

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

TOKEN = 'glpat-intg03b-sec-token'
LEGACY_TOKEN = 'glpat-intg03b-leg-token'


class PolicyTest(unittest.TestCase):

    def test_the_family_is_its_own_editors(self):
        from services.setting_key_policy import DYNAMIC_READERS, ENV_ONLY, OWN_EDITOR, listed_in
        self.assertIn('INTEGRATION_CONNECTION_{}_SECRET', OWN_EDITOR)
        self.assertTrue(listed_in('INTEGRATION_CONNECTION_12_SECRET', OWN_EDITOR))
        self.assertFalse(listed_in('INTEGRATION_CONNECTION_12_SECRET', ENV_ONLY))
        for function in ('secret_of', 'secret_source'):
            self.assertIn(('services/integrations/connections.py', function), DYNAMIC_READERS)

    def test_the_key_follows_the_id(self):
        from services.integrations.connections import SECRET_KEY_TEMPLATE, secret_key_for
        self.assertEqual(SECRET_KEY_TEMPLATE, 'INTEGRATION_CONNECTION_{}_SECRET')
        self.assertEqual(secret_key_for(7), 'INTEGRATION_CONNECTION_7_SECRET')
        self.assertEqual(secret_key_for('7'), 'INTEGRATION_CONNECTION_7_SECRET')
        with self.assertRaises(ValueError):
            secret_key_for('7; DROP')


class ReprTest(unittest.TestCase):

    def test_no_repr_carries_the_credential(self):
        from types import SimpleNamespace
        from models.native import NativeIntegrationConnection
        from services.integrations import connections
        saved = NativeIntegrationConnection(id=4, provider='gitlab', edition='self_hosted', name='Corp',
                                            web_url='https://gitlab.corp.example', host='gitlab.corp.example',
                                            auth_kind='private_token',
                                            secret_setting_key='INTEGRATION_CONNECTION_4_SECRET')
        virtual = connections.legacy_gitlab_connection('https://gitlab.legacy.example')
        settings = SimpleNamespace(get=lambda key, default=None: {
            'INTEGRATION_CONNECTION_4_SECRET': TOKEN, 'GITLAB_API_TOKEN': LEGACY_TOKEN}.get(key, default))
        self.assertTrue(connections.secret_of(saved, settings) == TOKEN)
        self.assertTrue(connections.secret_of(virtual, settings) == LEGACY_TOKEN)
        for subject in (saved, virtual):
            http = connections.http_for(subject, settings=settings)
            self.addCleanup(http.close)
            for text in (repr(subject), str(subject), repr(http), repr(vars(http)), repr(http._session.auth)):
                with self.subTest(subject=type(subject).__name__):
                    self.assertNotIn(TOKEN, text)
                    self.assertNotIn(LEGACY_TOKEN, text)

    def test_a_blank_credential_is_none(self):
        from types import SimpleNamespace
        from services.integrations import connections
        virtual = connections.legacy_gitlab_connection('https://gitlab.legacy.example')
        for value in (None, '', '   ', object()):
            settings = SimpleNamespace(get=lambda key, default=None, value=value: value)
            self.assertIsNone(connections.secret_of(virtual, settings))

    def test_the_legacy_connection_is_https_only(self):
        """U1: the bridge's GitLab connection is https like every other; a plain-http GITLAB_URL is refused by the
        HTTP layer (the GitLab paths that still read it directly are part C2's)."""
        from services.integrations import connections
        virtual = connections.legacy_gitlab_connection('http://gitlab.legacy.example')
        with self.assertRaises(ValueError):
            connections.http_for(virtual, secret=LEGACY_TOKEN)


class _AppCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            from models import db
            db.session.remove()
            db.drop_all()

    def setUp(self):
        from models import User, db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        if not db.session.get(User, 'intg03b-secret-admin'):
            admin = User(id='intg03b-secret-admin', name='Admin', email='intg03b-secret-admin@test.example')
            admin.role = 'admin'
            db.session.add(admin)
            db.session.commit()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'intg03b-secret-admin'
            sess['_fresh'] = True
        resolver = patch('services.integrations.netcheck.socket.getaddrinfo', side_effect=socket.gaierror)
        resolver.start()
        self.addCleanup(resolver.stop)

    def tearDown(self):
        from models import SystemSetting
        from models.native import NativeIntegrationConnection
        self.db.session.rollback()
        self.db.session.query(NativeIntegrationConnection).delete()
        self.db.session.query(SystemSetting).filter(SystemSetting.key.like('INTEGRATION_CONNECTION_%')).delete(
            synchronize_session=False)
        self.db.session.commit()
        self.db.session.remove()
        self.ctx.pop()

    def saved(self):
        response = self.client.post('/config/integrations/new', data={
            'provider': 'gitlab', 'edition': 'self_hosted', 'name': 'Secret test', 'auth_kind': 'private_token',
            'web_url': 'https://gitlab.secret.example', 'secret': TOKEN, 'enabled': '1', 'scm_enabled': '1'})
        self.assertEqual(response.status_code, 302)
        from models.native import NativeIntegrationConnection
        return self.db.session.query(NativeIntegrationConnection).one()


class WriteOnlyTest(_AppCase):

    def test_the_settings_form_ignores_the_key(self):
        connection = self.saved()
        key = connection.secret_setting_key
        response = self.client.post('/config/settings/update', data={
            key: 'glpat-written-past', 'active_category': 'application'})
        self.assertEqual(response.status_code, 302)
        from models import SystemSetting
        self.db.session.expire_all()
        self.assertTrue(self.db.session.get(SystemSetting, key).value == TOKEN)

    def test_the_reveal_endpoint_refuses_the_key(self):
        connection = self.saved()
        response = self.client.post('/config/settings/reveal', json={'key': connection.secret_setting_key})
        self.assertEqual(response.status_code, 404)
        self.assertNotIn(TOKEN, response.get_data(as_text=True))

    def test_where_the_credential_is(self):
        from services.integrations import connections
        connection = self.saved()
        self.assertEqual(connections.secret_source(connection), 'database')
        virtual = connections.legacy_gitlab_connection('https://gitlab.legacy.example')
        with patch.dict(os.environ):
            os.environ.pop('GITLAB_API_TOKEN', None)
            self.assertIsNone(connections.secret_source(virtual))
        with patch.dict(os.environ, {'GITLAB_API_TOKEN': LEGACY_TOKEN}):
            self.assertEqual(connections.secret_source(virtual), 'environment')
            self.assertTrue(connections.secret_of(virtual) == LEGACY_TOKEN)
        self.assertIsNone(connections.secret_source(connections.VirtualConnection(
            provider='gitlab', edition='self_hosted', web_url='https://x.example', api_url='https://x.example/api/v4',
            host='x.example', hosts=('x.example',), auth_kind='auto', secret_key='', settings_keys=(),
            scm_enabled=True, issues_enabled=True)))

    def test_a_failed_save_logs_no_credential(self):
        from sqlalchemy.exc import IntegrityError
        failure = IntegrityError(f'INSERT ... {TOKEN}', {'value': TOKEN}, Exception(f'duplicate {TOKEN}'))
        with patch('routes.integration_connections.db.session.commit', side_effect=failure), \
                self.assertLogs('routes.integration_connections', level=logging.ERROR) as logs:
            response = self.client.post('/config/integrations/new', data={
                'provider': 'gitlab', 'edition': 'self_hosted', 'name': 'Failing save', 'auth_kind': 'bearer',
                'web_url': 'https://gitlab.fail.example', 'secret': TOKEN, 'enabled': '1'})
        self.assertEqual(response.status_code, 500)
        text = '\n'.join(logs.output)
        self.assertIn('IntegrityError', text)
        self.assertNotIn(TOKEN, text)
        page = response.get_data(as_text=True)
        self.assertNotIn(TOKEN, page)
        from models.native import NativeIntegrationConnection
        self.assertEqual(self.db.session.query(NativeIntegrationConnection).count(), 0)

    def test_the_form_never_carries_the_value(self):
        connection = self.saved()
        page = self.client.get(f'/config/integrations/{connection.id}/edit').get_data(as_text=True)
        self.assertNotIn(TOKEN, page)
        self.assertNotIn('original__', page)
        self.assertIn(connection.secret_setting_key, page, 'the page names where it is stored')


if __name__ == '__main__':
    unittest.main()
