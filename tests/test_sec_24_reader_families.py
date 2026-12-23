"""SEC-24 part A2: every family of secret `system_setting` rows is read through the seal (plan sections 1.2 and 2.6).

One class per family. In each, a row is sealed by hand and the family's own reader sees the clear value; then the
installation's key is swapped for another one, so the stored value no longer opens, and

- the lenient readers answer "not set" (never the environment's value),
- the strict readers of the plan's table refuse with a fixed sentence: the clone credential chain (it never moves on
  to the next, broader credential), a scan's registry and DAST logins at dispatch, the report signing key (never the
  environment's key), the log and report masking (what cannot be masked is neither shown nor stored), `reveal_setting`
  and the Test buttons,
- the pages that list settings, connections, package registries, a Project and a Product still answer 200 and never
  print sealed text.

Keys, tokens and passwords here are made up.
"""
import base64
import os
import re
import socket
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support
from tests.manual_scan_test_utils import FakeK8sTransport, ManualScanTestBase

KEY_OTHER = 'fedcba9876543210' * 4          # a made-up key that is not the suite's test key
PLAIN = 'made-up-secret-0000-not-real'
FROM_ENVIRONMENT = 'made-up-value-from-the-environment'
STORED_FORMAT = re.compile(r'^sealed:v1:[0-9a-f]{8}:[A-Za-z0-9_-]+$')
ADMIN = 'admin_sec24_families'
HOST = 'code.sec24.example'
PUBLIC_ADDRESS = '203.0.113.10'

SECRET_SENTENCE = ("This secret is stored but cannot be read: the installation's settings encryption key is missing or "
                   "is not the key it was saved with. Enter the secret again.")
SCAN_SENTENCE = 'A credential this scan needs is stored but cannot be read; the scan was not started.'
REPORT_SENTENCE = 'The report was not stored: a credential it is masked with is stored but cannot be read.'
LOG_SENTENCE = 'The log is not shown: a credential it is masked with is stored but cannot be read.'

#: Blank, so no legacy connection and no host token comes from the developer's or the suite's environment.
_BLANK_ENV = {name: '' for name in (
    'GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN',
    'AZURE_DEVOPS_TOKEN', 'MANUAL_SCAN_CLONE_TOKEN', 'HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy',
    'NO_PROXY', 'no_proxy')}
_NAMED = ('MAIL_PASSWORD', 'MAIL_SERVER', 'KEYCLOAK_CLIENT_SECRET', 'KEYCLOAK_URL', 'GOOGLE_AI_STUDIO_API_KEY',
          'NVD_API_KEY', 'GITHUB_API_TOKEN', 'GITLAB_API_TOKEN', 'GITLAB_URL', 'MANUAL_SCAN_CLONE_TOKEN',
          'SCAN_REPORT_SIGNING_PKCS12', 'SCAN_REPORT_SIGNING_PASSWORD', 'SCAN_REPORT_SIGNING_CERT_INFO')
_FAMILIES = ('INTEGRATION_CONNECTION_%', 'PACKAGE_REGISTRY_%', 'DAST_LOGIN_%', 'CLONE_TOKEN_%')


def _resolve(host, port, *args, **kwargs):
    """A `getaddrinfo` stand-in: every name resolves to a public address (no DNS is asked in the suite)."""
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (PUBLIC_ADDRESS, port or 443))]


def _nothing_is_sent(*args, **kwargs):
    raise AssertionError('a request was about to be sent with a credential that cannot be read')


class _SealedRows:
    """Rows written by hand and the installation's key swapped, for both kinds of test case below."""

    def put(self, key, value, secret=True):
        from models import SystemSetting, db
        row = db.session.get(SystemSetting, key)
        if row is None:
            db.session.add(SystemSetting(key=key, value=value, is_secret=secret))
        else:
            row.value, row.is_secret = value, secret
        db.session.commit()
        return value

    def put_sealed(self, key, plain=PLAIN, secret=True):
        from services import secret_seal
        stored = secret_seal.seal(key, plain)
        self.assertRegex(stored, STORED_FORMAT)
        self.assertNotIn(plain, stored)
        return self.put(key, stored, secret=secret)

    def lose_the_key(self):
        """From here on the installation holds another key: every value sealed so far no longer opens. The suite's
        key comes back after the test."""
        from services import secret_seal, settings_service
        self.addCleanup(secret_seal.load_keys)          # runs after the environment is back
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ[secret_seal.KEY_ENV] = KEY_OTHER
        os.environ.pop(secret_seal.PREVIOUS_KEY_ENV, None)
        secret_seal.load_keys()
        settings_service._unreadable_logged_at.clear()

    def assert_no_sealed_text(self, text, *stored):
        self.assertNotIn('sealed:v1:', text)
        for value in stored:
            self.assertNotIn(value.rsplit(':', 1)[1], text)
        self.assertNotIn(PLAIN, text)


class _Case(_SealedRows, unittest.TestCase):
    """One application for the class; every test starts without the rows the others wrote."""

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        cls.app.config['SESSION_PROTECTION'] = None
        with cls.app.app_context():
            from models import User, db
            from models.native import NativeEnvironment, NativeProduct, NativeProject
            db.create_all()
            admin = User(id=ADMIN, name='Admin SEC24 families', email=f'{ADMIN}@test.example')
            admin.role = 'admin'
            product = NativeProduct(name='Sec24Portfolio')
            db.session.add_all([admin, product])
            db.session.flush()
            project = NativeProject(name='sec24portfolio-service', prod_type_id=product.id)
            db.session.add(project)
            db.session.flush()
            db.session.add(NativeEnvironment(name='Tag Release', product_id=project.id,
                                             source_code_management_uri=f'https://{HOST}/team/app'))
            db.session.commit()
            cls.product_id, cls.project_id = product.id, project.id
            db.session.remove()

    def setUp(self):
        from models import db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self._leave)
        self._clean()
        environment = mock.patch.dict(os.environ, _BLANK_ENV)
        environment.start()
        self.addCleanup(environment.stop)
        for key in _NAMED:
            if key not in _BLANK_ENV:
                os.environ.pop(key, None)
        resolver = mock.patch('services.integrations.netcheck.socket.getaddrinfo', side_effect=_resolve)
        resolver.start()
        self.addCleanup(resolver.stop)
        self.client = self.app.test_client()
        with self.client.session_transaction() as session:
            session['_user_id'] = ADMIN
            session['_fresh'] = True

    def _leave(self):
        self.db.session.rollback()
        self._clean()
        self.db.session.remove()
        self.ctx.pop()

    def _clean(self):
        from models import SystemSetting
        from models.native import NativeDastLogin, NativeIntegrationConnection, NativePackageRegistry
        from sqlalchemy import or_
        for model in (NativeIntegrationConnection, NativePackageRegistry, NativeDastLogin):
            self.db.session.query(model).delete(synchronize_session=False)
        self.db.session.query(SystemSetting).filter(or_(
            SystemSetting.key.in_(_NAMED), *[SystemSetting.key.like(pattern) for pattern in _FAMILIES])).delete(
            synchronize_session=False)
        self.db.session.commit()

    def page(self, address):
        response = self.client.get(address)
        self.assertEqual(response.status_code, 200, address)
        return response.get_data(as_text=True)

    def connection(self, host=HOST, token=PLAIN, sealed=True):
        from models.native import NativeIntegrationConnection
        row = NativeIntegrationConnection(
            provider='gitlab', edition='self_hosted', name=f'gitlab {host}', web_url=f'https://{host}', host=host,
            auth_kind='private_token', enabled=True, scm_enabled=True, issues_enabled=True)
        self.db.session.add(row)
        self.db.session.flush()
        row.secret_setting_key = f'INTEGRATION_CONNECTION_{row.id}_SECRET'
        self.db.session.commit()
        stored = self.put_sealed(row.secret_setting_key, token) if sealed else self.put(row.secret_setting_key, token)
        return row, stored

    def scan_job(self, **extra):
        """What the clone chain and the masking read of a job."""
        values = dict(id=1, project_id=self.project_id, scm_host=HOST, scm_project_path='team/app', kind=None,
                      config_snapshot={})
        values.update(extra)
        return SimpleNamespace(**values)


class NamedSecretTest(_Case):
    """`SECRET_SETTING_KEYS` (the older settings page): `reveal_setting`, the SMTP and AI Test buttons, the page."""

    def reveal(self, key):
        return self.client.post('/config/settings/reveal', json={'key': key})

    def test_reveal_gives_the_clear_value_of_a_sealed_row(self):
        self.put_sealed('MAIL_PASSWORD')
        response = self.reveal('MAIL_PASSWORD')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()['value'], PLAIN)

    def test_reveal_of_a_value_that_cannot_be_read_gives_the_fixed_sentence(self):
        stored = self.put_sealed('MAIL_PASSWORD')
        self.lose_the_key()
        os.environ['MAIL_PASSWORD'] = FROM_ENVIRONMENT
        response = self.reveal('MAIL_PASSWORD')
        self.assertEqual(response.status_code, 409)
        body = response.get_json()
        self.assertEqual((body['success'], body['message']), (False, SECRET_SENTENCE))
        self.assertNotIn('value', body)
        text = response.get_data(as_text=True)
        self.assert_no_sealed_text(text, stored)
        self.assertNotIn(FROM_ENVIRONMENT, text)

    def test_the_smtp_test_button_says_the_sentence_and_sends_nothing(self):
        self.put('MAIL_SERVER', 'smtp.sec24.example', secret=False)
        self.put_sealed('MAIL_PASSWORD')
        self.lose_the_key()
        os.environ['MAIL_PASSWORD'] = FROM_ENVIRONMENT
        with mock.patch('services.email_service.send_with_timeout', side_effect=_nothing_is_sent):
            for posted in ({}, {'MAIL_PASSWORD': '********'}):
                with self.subTest(posted=posted):
                    body = self.client.post('/config/test/smtp', json=posted).get_json()
                    self.assertEqual((body['success'], body['message']), (False, SECRET_SENTENCE))

    def test_the_ai_test_button_says_the_sentence_and_sends_nothing(self):
        self.put_sealed('GOOGLE_AI_STUDIO_API_KEY')
        self.lose_the_key()
        os.environ['GOOGLE_AI_STUDIO_API_KEY'] = FROM_ENVIRONMENT
        with mock.patch('requests.post', side_effect=_nothing_is_sent):
            body = self.client.post('/config/test/ai-review', json={'provider': 'google'}).get_json()
        self.assertEqual((body['success'], body['message']), (False, SECRET_SENTENCE))

    def test_the_settings_pages_answer_200_and_never_print_sealed_text(self):
        # A sealed value is opened whatever its row is called (a plain setting sealed by hand; `seal` itself leaves a
        # setting the page prints as plain text): the page shows its value.
        url = self.put_sealed('KEYCLOAK_URL', 'https://kc.sec24.example')
        secret = self.put_sealed('KEYCLOAK_CLIENT_SECRET')
        password = self.put_sealed('MAIL_PASSWORD')
        html = self.page('/config/settings/authentication')
        self.assertIn('value="https://kc.sec24.example"', html)
        self.assert_no_sealed_text(html, url, secret)
        self.lose_the_key()
        for address in ('/config/settings/authentication', '/config/settings/mail'):
            with self.subTest(address=address):
                html = self.page(address)
                self.assert_no_sealed_text(html, url, secret, password)
                self.assertNotIn('kc.sec24.example', html)


class RegistrySecretTest(_Case):
    """The setting registry's `secret` type (`setting_registry.SECRET_KEYS`): the page's own reader holds the row."""

    def field(self, key):
        from services import setting_registry
        spec = setting_registry.spec_for(key)
        view = setting_registry.section_view(spec.group, 'admin')
        return spec, next(field for field in view['fields'] if field['spec'].key == key)

    def test_the_registry_reads_a_sealed_secret_and_says_when_it_cannot(self):
        from services import setting_registry
        from services.settings_service import SECRET_SET, SECRET_UNREADABLE, SettingsService
        self.put_sealed('NVD_API_KEY')
        spec, field = self.field('NVD_API_KEY')
        self.assertEqual(setting_registry.current(spec), (PLAIN, setting_registry.SOURCE_DATABASE))
        self.assertEqual((field['value'], field['is_set'], field['secret_state']), ('', True, SECRET_SET))
        self.assertEqual(SettingsService().get('NVD_API_KEY'), PLAIN)

        self.lose_the_key()
        os.environ['NVD_API_KEY'] = FROM_ENVIRONMENT
        spec, field = self.field('NVD_API_KEY')
        # Still the database's row, and never the environment's value in its place.
        self.assertEqual(setting_registry.current(spec), ('', setting_registry.SOURCE_DATABASE))
        self.assertEqual((field['value'], field['is_set'], field['secret_state'], field['source']),
                         ('', True, SECRET_UNREADABLE, setting_registry.SOURCE_DATABASE))
        self.assertIsNone(SettingsService().get('NVD_API_KEY'))


class ConnectionSecretTest(_Case):
    """`INTEGRATION_CONNECTION_{}_SECRET`, `_WEBHOOK_SECRET` and `_WEBHOOK_SIGNING_TOKEN`."""

    def test_a_connection_reads_its_sealed_credential_and_webhook_secrets(self):
        from services.integrations import connections
        row, _stored = self.connection()
        row.webhook_secret_setting_key = f'INTEGRATION_CONNECTION_{row.id}_WEBHOOK_SECRET'
        self.db.session.commit()
        self.put_sealed(row.webhook_secret_setting_key, 'made-up-webhook-secret')
        self.put_sealed(f'INTEGRATION_CONNECTION_{row.id}_WEBHOOK_SIGNING_TOKEN', 'made-up-signing-token')
        self.assertEqual(connections.secret_of(row), PLAIN)
        self.assertEqual(connections.secret_of(row, strict=True), PLAIN)
        self.assertEqual(connections.secret_state(row), connections.SECRET_SET)
        self.assertEqual(connections.secret_source(row), 'database')
        self.assertEqual(connections.webhook_secret_of(row), 'made-up-webhook-secret')
        self.assertEqual(connections.webhook_signing_token_of(row), 'made-up-signing-token')
        self.assertEqual(connections.unsaved_secret('', row, False), PLAIN)

    def test_a_credential_that_cannot_be_read_is_not_set_and_the_strict_read_raises(self):
        from services import secret_seal
        from services.integrations import connections
        row, _stored = self.connection()
        row.webhook_secret_setting_key = f'INTEGRATION_CONNECTION_{row.id}_WEBHOOK_SECRET'
        self.db.session.commit()
        self.put_sealed(row.webhook_secret_setting_key, 'made-up-webhook-secret')
        self.put_sealed(f'INTEGRATION_CONNECTION_{row.id}_WEBHOOK_SIGNING_TOKEN', 'made-up-signing-token')
        self.lose_the_key()
        self.assertIsNone(connections.secret_of(row))
        self.assertEqual(connections.secret_state(row), connections.SECRET_UNREADABLE)
        self.assertEqual(connections.secret_source(row), 'database')            # it is there; the chip says so
        # A webhook delivery is verified against nothing: the verifier refuses it, as for a connection without one.
        self.assertIsNone(connections.webhook_secret_of(row))
        self.assertIsNone(connections.webhook_signing_token_of(row))
        with self.assertRaises(secret_seal.SecretUnreadable):
            connections.secret_of(row, strict=True)
        # Test before save: an empty field means the stored credential, which cannot be read; a typed one is used,
        # and "clear" sends none.
        with self.assertRaises(secret_seal.SecretUnreadable):
            connections.unsaved_secret('', row, False)
        self.assertEqual(connections.unsaved_secret('made-up-typed-token', row, False), 'made-up-typed-token')
        self.assertEqual(connections.unsaved_secret('', row, True), '')

    def test_the_test_button_says_the_sentence_and_sends_nothing(self):
        from services.integrations import connections
        row, stored = self.connection()
        self.lose_the_key()
        with mock.patch.object(connections, 'http_for', side_effect=_nothing_is_sent):
            result = connections.run_test(row)
            self.assertFalse(result.ok)
            self.assertTrue(result.info.get(connections.SECRET_UNREADABLE_INFO))
            self.assertEqual(result.message, SECRET_SENTENCE)
            response = self.client.post(f'/config/integrations/{row.id}/test')
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertEqual((body['ok'], body['message']), (False, SECRET_SENTENCE))
        self.assert_no_sealed_text(response.get_data(as_text=True), stored)

    def test_the_connections_page_answers_200(self):
        row, stored = self.connection()
        self.assertIn(row.name, self.page('/config/integrations/'))
        self.lose_the_key()
        html = self.page('/config/integrations/')
        self.assertIn(row.name, html)
        self.assert_no_sealed_text(html, stored)


class PackageRegistrySecretTest(_Case):
    """`PACKAGE_REGISTRY_{}_SECRET`: a scan's registry login at dispatch, the masking of its logs and reports, the
    No-Fix registry client, the page and its Test button."""

    def profile(self):
        from models.native import NativePackageRegistry
        row = NativePackageRegistry(name='sec24-maven', ecosystem='maven', protocol='maven_layout',
                                    base_url='https://repo.sec24.example/maven', auth_type='basic',
                                    username='made-up-user', enabled=True)
        self.db.session.add(row)
        self.db.session.flush()
        row.secret_setting_key = f'PACKAGE_REGISTRY_{row.id}_SECRET'
        self.db.session.commit()
        return row, self.put_sealed(row.secret_setting_key)

    def job_with_registry(self, row):
        return self.scan_job(kind='dast', config_snapshot={'build_registry': {
            'name': row.name, 'auth_type': 'basic', 'username': 'made-up-user',
            'secret_setting_key': row.secret_setting_key}})

    def test_a_scan_reads_its_sealed_registry_login(self):
        from services import manual_scan_service as ms
        from services import scan_log_service
        row, _stored = self.profile()
        settings = ms.get_settings()
        self.assertEqual(settings._get(row.secret_setting_key, ''), PLAIN)
        self.assertEqual(ms.scan_credential(settings, row.secret_setting_key), PLAIN)
        job = self.job_with_registry(row)
        self.assertIn(PLAIN, scan_log_service.build_registry_secrets(job))
        self.assertIn(PLAIN, scan_log_service._masking_secrets(self.db.session, job, None))

    def test_a_login_that_cannot_be_read_refuses_the_scan_and_the_masking(self):
        from services import manual_scan_callback_service as callbacks
        from services import manual_scan_service as ms
        from services import scan_log_service, secret_seal
        from services.settings_service import SettingUnreadable
        row, stored = self.profile()
        self.lose_the_key()
        os.environ[row.secret_setting_key] = FROM_ENVIRONMENT
        settings = ms.get_settings()
        # `ManualScanSettings._get` does not turn it into its default.
        with self.assertRaises(secret_seal.SecretUnreadable):
            settings._get(row.secret_setting_key, 'a default')
        # Dispatch (the Kubernetes Job and the pull runner's job answer build the login through this).
        with self.assertRaises(ms.ManualScanConflict) as refused:
            ms.scan_credential(settings, row.secret_setting_key)
        self.assertEqual(str(refused.exception), SCAN_SENTENCE)
        self.assertEqual(refused.exception.http_status, 409)
        self.assertIsNone(refused.exception.__cause__)
        # The masking is not skipped: a log is not shown or stored, a report delivery is refused.
        job = self.job_with_registry(row)
        with self.assertRaises(SettingUnreadable):
            scan_log_service.build_registry_secrets(job)
        with self.assertRaises(scan_log_service.MaskingUnavailable) as unmaskable:
            scan_log_service._masking_secrets(self.db.session, job, None)
        self.assert_no_sealed_text(str(unmaskable.exception), stored)
        self.assertEqual(scan_log_service.MASKING_UNAVAILABLE_SENTENCE, LOG_SENTENCE)
        with self.assertRaises(ms.CallbackRejected) as rejected:
            callbacks._registry_masking(job)
        self.assertEqual(str(rejected.exception), REPORT_SENTENCE)
        self.assertEqual(rejected.exception.http_status, 409)

    def test_the_page_answers_200_and_its_test_button_says_the_sentence(self):
        from services import package_registry_service
        row, stored = self.profile()
        self.assertIn(row.name, self.page('/config/package-registries'))
        self.lose_the_key()
        html = self.page('/config/package-registries')
        self.assertIn(row.name, html)
        self.assert_no_sealed_text(html, stored)
        with mock.patch.object(package_registry_service, 'check_registry_target', side_effect=_nothing_is_sent):
            response = self.client.post(f'/config/package-registries/{row.id}/test', follow_redirects=True, data={
                'package_name': 'org.sec24:made-up', 'installed_version': '1.0.0'})
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn('This secret is stored but cannot be read', html)
        self.assert_no_sealed_text(html, stored)


class DastLoginSecretTest(_Case):
    """`DAST_LOGIN_{}_SECRET`: read straight from its row at dispatch (`dast_login_service.dispatch_material`)."""

    def login(self):
        from models.native import NativeDastLogin
        from services import dast_login_service
        row = NativeDastLogin(product_type_id=self.product_id, name='sec24-login', host='app.sec24.example',
                              kind='client_credentials', token_url='https://sso.sec24.example/token',
                              client_id='made-up-client')
        self.db.session.add(row)
        self.db.session.flush()
        row.secret_setting_key = dast_login_service.secret_key_for(row.id)
        self.db.session.commit()
        job = self.scan_job(kind='dast', target_host=row.host, config_snapshot={
            'dast_login': {'id': row.id, 'name': row.name, 'host': row.host, 'kind': row.kind}})
        return row, job, self.put_sealed(row.secret_setting_key)

    def test_dispatch_reads_the_sealed_secret(self):
        from services import dast_login_service
        from services.settings_service import SECRET_SET
        row, job, _stored = self.login()
        data = dast_login_service.dispatch_material(self.db.session, job)
        self.assertEqual((data['secret'], data['client_id']), (PLAIN, 'made-up-client'))
        self.assertTrue(dast_login_service.has_secret(self.db.session, row))
        self.assertEqual(dast_login_service.secret_state(self.db.session, row), SECRET_SET)

    def test_a_secret_that_cannot_be_read_refuses_the_scan(self):
        from services import dast_login_service
        from services import manual_scan_service as ms
        from services.settings_service import SECRET_UNREADABLE
        row, job, stored = self.login()
        self.lose_the_key()
        os.environ[row.secret_setting_key] = FROM_ENVIRONMENT
        with self.assertRaises(ms.ManualScanConflict) as refused:
            dast_login_service.dispatch_material(self.db.session, job)
        self.assertEqual(str(refused.exception), SCAN_SENTENCE)
        self.assertIsNone(refused.exception.__cause__)
        self.assert_no_sealed_text(repr(refused.exception), stored)
        self.assertTrue(dast_login_service.has_secret(self.db.session, row))             # set, and it says so
        self.assertEqual(dast_login_service.secret_state(self.db.session, row), SECRET_UNREADABLE)


class CloneTokenTest(_Case):
    """`CLONE_TOKEN_PROJECT_{}` and `CLONE_TOKEN_PRODUCT_{}`, and the rest of the clone credential chain: a credential
    that cannot be read stops the chain; the next, broader one is never used in its place."""

    def setUp(self):
        super().setUp()
        self.project_key = f'CLONE_TOKEN_PROJECT_{self.project_id}'
        self.product_key = f'CLONE_TOKEN_PRODUCT_{self.product_id}'

    def credential(self, job=None, **kwargs):
        from services import scan_runner_service as runner
        return runner.clone_credential(self.db.session, job or self.scan_job(), **kwargs)

    def available(self, host=HOST):
        from services import scan_runner_service as runner
        return runner.clone_credential_available(self.db.session, project_id=self.project_id, scm_host=host,
                                                 scm_project_path='team/app')

    def assert_chain_stops(self, job=None):
        from services import scan_log_service
        from services import scan_runner_service as runner
        job = job or self.scan_job()
        for mint in (True, False):
            with self.subTest(mint=mint):
                with self.assertRaises(runner.CloneCredentialUnreadable) as stopped:
                    self.credential(job, mint=mint)
                self.assertIsInstance(stopped.exception, runner.CloneCredentialError)
                self.assertEqual(str(stopped.exception), SCAN_SENTENCE)
                self.assertIsNone(stopped.exception.__cause__)
        self.assertFalse(self.available(job.scm_host))
        # The log of such a job cannot be masked, so it is neither shown nor stored.
        with self.assertRaises(scan_log_service.MaskingUnavailable):
            scan_log_service._masking_secrets(self.db.session, job, None)

    def test_the_sealed_project_and_product_tokens_are_read(self):
        from services import scan_log_service
        from services.settings_service import SECRET_SET, SettingsService
        self.put_sealed(self.product_key, 'made-up-product-token')
        self.assertEqual(self.credential(), 'made-up-product-token')
        self.put_sealed(self.project_key, 'made-up-project-token')
        self.assertEqual(self.credential(), 'made-up-project-token')
        self.assertEqual(self.credential(mint=False), 'made-up-project-token')
        self.assertTrue(self.available())
        self.assertEqual(scan_log_service._masking_secrets(self.db.session, self.scan_job(), None),
                         ['made-up-project-token'])
        self.assertEqual(SettingsService().secret_state(self.project_key), SECRET_SET)

    def test_a_project_token_that_cannot_be_read_does_not_fall_to_the_product_token(self):
        self.put_sealed(self.project_key, 'made-up-project-token')
        self.lose_the_key()
        # Readable, broader credentials further down the chain: none of them is used.
        self.put(self.product_key, 'made-up-product-token')
        self.connection(sealed=False, token='made-up-connection-token')
        self.put('MANUAL_SCAN_CLONE_TOKEN', 'made-up-legacy-token', secret=False)
        os.environ[self.project_key] = FROM_ENVIRONMENT
        self.assert_chain_stops()

    def test_a_product_token_that_cannot_be_read_does_not_fall_to_the_connection(self):
        self.put_sealed(self.product_key, 'made-up-product-token')
        self.lose_the_key()
        self.connection(sealed=False, token='made-up-connection-token')
        self.put('MANUAL_SCAN_CLONE_TOKEN', 'made-up-legacy-token', secret=False)
        self.assert_chain_stops()

    def test_a_connection_credential_that_cannot_be_read_does_not_fall_to_the_legacy_token(self):
        self.connection(token='made-up-connection-token')
        self.put('MANUAL_SCAN_CLONE_TOKEN', 'made-up-legacy-token', secret=False)
        self.assertEqual(self.credential(), 'made-up-connection-token')         # sealed, and read
        self.lose_the_key()
        self.assert_chain_stops()

    def test_a_legacy_host_token_that_cannot_be_read_does_not_fall_to_the_legacy_clone_token(self):
        self.put_sealed('GITHUB_API_TOKEN', 'made-up-github-token')
        self.put('MANUAL_SCAN_CLONE_TOKEN', 'made-up-legacy-token', secret=False)
        self.lose_the_key()
        self.assert_chain_stops(self.scan_job(scm_host='github.com', scm_project_path='sec24/app'))

    def test_the_project_and_product_pages_answer_200(self):
        from services.settings_service import SECRET_UNREADABLE, SettingsService
        project = self.put_sealed(self.project_key, 'made-up-project-token')
        product = self.put_sealed(self.product_key, 'made-up-product-token')
        addresses = (f'/project/{self.project_id}', f'/product/{self.product_id}')
        for address in addresses:
            self.assert_no_sealed_text(self.page(address), project, product)
        self.lose_the_key()
        for address in addresses:
            with self.subTest(address=address):
                html = self.page(address)
                self.assert_no_sealed_text(html, project, product)
                self.assertNotIn('made-up-project-token', html)
                self.assertNotIn('made-up-product-token', html)
        for key in (self.project_key, self.product_key):
            self.assertEqual(SettingsService().secret_state(key), SECRET_UNREADABLE)


class SigningKeyTest(_Case):
    """`SCAN_REPORT_SIGNING_PKCS12` and `SCAN_REPORT_SIGNING_PASSWORD`: read with their own query, the row first and
    the environment only when there is no row."""

    KEY_BYTES = b'made-up-bytes-not-a-real-key-file'

    def rows(self, sealed=True):
        from services import scan_report_signing as signing
        write = self.put_sealed if sealed else self.put
        return (write(signing.PKCS12_KEY, base64.b64encode(self.KEY_BYTES).decode()),
                write(signing.PASSWORD_KEY, 'made-up-key-password'))

    def test_the_sealed_key_and_password_are_opened(self):
        from services import scan_report_signing as signing
        for sealed in (True, False):
            with self.subTest(sealed=sealed):
                self.rows(sealed)
                with mock.patch.object(signing, 'load_signing_key', return_value='the material') as opened:
                    self.assertEqual(signing.load_configured(self.db.session), 'the material')
                opened.assert_called_once()
                self.assertEqual(opened.call_args.args, (self.KEY_BYTES, 'made-up-key-password'))
                self.assertEqual(opened.call_args.kwargs['source'], signing.SOURCE_DATABASE)
                self.assertTrue(signing.is_configured(self.db.session))

    def test_a_key_that_cannot_be_read_is_not_replaced_by_the_environments(self):
        from services import scan_report_signing as signing
        self.rows()
        self.lose_the_key()
        os.environ[signing.PKCS12_KEY] = base64.b64encode(b'made-up-environment-key-file').decode()
        os.environ[signing.PASSWORD_KEY] = FROM_ENVIRONMENT
        with mock.patch.object(signing, 'load_signing_key', side_effect=_nothing_is_sent):
            with self.assertRaises(signing.SigningKeyError) as unusable:
                signing.load_configured(self.db.session)
            self.assertEqual(unusable.exception.reason, signing.UNREADABLE)
            self.assertIsNone(unusable.exception.__cause__)
            with self.app.test_request_context('/'):        # the card: its reason is in the request's language
                status = signing.certificate_status(self.db.session)
                reason_shown = str(status['reason_text'])
        self.assertTrue(signing.is_configured(self.db.session))                 # installed, and it cannot sign
        self.assertEqual((status['configured'], status['source'], status['state'], status['reason']),
                         (True, signing.SOURCE_DATABASE, 'unusable', signing.UNREADABLE))
        self.assertEqual(reason_shown, 'the stored key cannot be read')
        self.assertEqual(signing.REFUSAL_MSGIDS[signing.UNREADABLE],
                         'The report could not be sealed: the stored signing key cannot be read.')

    def test_a_password_that_cannot_be_read_is_not_replaced_by_the_environments(self):
        from services import scan_report_signing as signing
        self.put(signing.PKCS12_KEY, base64.b64encode(self.KEY_BYTES).decode())
        self.put_sealed(signing.PASSWORD_KEY, 'made-up-key-password')
        self.lose_the_key()
        os.environ[signing.PASSWORD_KEY] = FROM_ENVIRONMENT
        with mock.patch.object(signing, 'load_signing_key', side_effect=_nothing_is_sent):
            with self.assertRaises(signing.SigningKeyError) as unusable:
                signing.load_configured(self.db.session)
        self.assertEqual(unusable.exception.reason, signing.UNREADABLE)

    def test_a_leftover_password_row_does_not_fail_an_installation_without_a_key(self):
        from services import scan_report_signing as signing
        self.put_sealed(signing.PASSWORD_KEY, 'made-up-key-password')
        self.lose_the_key()
        self.assertIsNone(signing.load_configured(self.db.session))
        self.assertFalse(signing.is_configured(self.db.session))


class DispatchRefusalTest(_SealedRows, ManualScanTestBase):
    """A queued scan whose Project clone token cannot be read is not started: the attempt fails with the fixed sentence
    and nothing is created in the cluster, although the host's own token is there and readable."""

    def setUp(self):
        patcher = mock.patch.dict(os.environ, _BLANK_ENV)
        patcher.start()
        self.addCleanup(patcher.stop)
        super().setUp()
        self.enable_manual_scans(MANUAL_SCAN_CLONE_TOKEN='made-up-legacy-token',
                                 GITLAB_URL='https://gitlab.example.com', GITLAB_API_TOKEN='made-up-gitlab-token')
        self.transport = FakeK8sTransport()

    def test_dispatch_fails_the_attempt_with_the_fixed_sentence(self):
        from models import db
        from services import manual_scan_service as ms
        from services import scan_runner_service as runner
        job = self.enqueue(scanners=['Trivy'])              # queued the way the page does it, on gitlab.example.com
        self.assertEqual(job.project_id, self.project.id)
        stored = self.put_sealed(f'CLONE_TOKEN_PROJECT_{self.project.id}', 'made-up-project-token')
        self.lose_the_key()
        result = runner.dispatch_job(db.session, job, k8s_client=self.k8s_client(self.transport))
        self.assertFalse(result['dispatched'])
        self.assertEqual(job.status, ms.FAILED)
        self.assertIn(SCAN_SENTENCE, job.error)
        self.assert_no_sealed_text(job.error, stored)
        self.assertNotIn('made-up-gitlab-token', job.error)
        self.assertEqual((self.transport.jobs, self.transport.secrets), ({}, {}))


if __name__ == '__main__':
    unittest.main()
