"""INTG-07 part A1: saving and testing an Azure DevOps connection through the service layer
(`services/integrations/connections.py`), the virtual connection of the legacy `AZURE_DEVOPS_TOKEN`, and the
Connected features row. Part A2: the form (Settings > Integrations), the Test button's JSON steps, the list row and
the note next to `AZURE_DEVOPS_TOKEN` (`FormTest`).

- Services: the address is `https://dev.azure.com/<organization>` (one segment); `https://<org>.visualstudio.com`
  becomes it, with a note; `{org}.visualstudio.com` then finds the connection. Server: a collection address (at least
  one path segment) and an API version from the supported list; Entra is refused on Server.
- K19 (a): a second `dev.azure.com` connection is refused, and so is a second collection on one Server host.
- Entra needs a tenant ID and a client ID; a certificate PEM is checked when saved; the credential is stored under
  the connection's own setting and audited as `***`. Issues (Azure Boards) are the administrator's choice since
  INTG-05 part D (they were forced off before it).
- The connection test returns its steps as JSON (`result_payload`): the Entra token, the projects and the
  repositories, with the TSTU headers; a sign-in page (302 or HTML) is `auth`, `WWW-Authenticate: Negotiate` alone is
  `unsupported`, an older Server's api-version 400 is `unsupported`. No token, secret or provider text reaches the
  answer, the log or the audit.
- Connected features: `scm_azure_devops` is NOT_CONFIGURED until an enabled Azure DevOps SCM connection exists, then
  ON with its address, plus `login.microsoftonline.com` when one of them is an Entra connection.
- The virtual connection of `AZURE_DEVOPS_TOKEN` sends a PAT as Basic and keeps serving Boards next to a saved
  connection that has Issues off (one with Issues on replaces it: `tests/test_intg_05_azure_boards.py`).
"""
import logging
import os
import socket
import unittest
from unittest.mock import patch

from tests import pg_support
from tests.integrations.fake_azure_devops import entra_certificate, fixture
from tests.integrations.recorder import Answer, Recorder

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

TENANT_ID = '72f988bf-86f1-41af-91ab-2d7cd011db47'
CLIENT_ID = '6731de76-14a6-49ae-97bc-6eba6914391e'
CLIENT_SECRET = 'Qx08Q~INTG07A1pageSecretValue.abcdefghijklmnop'
PAT = 'INTG07A1pagePersonalAccessToken0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHI' + 'AZDO' + 'q7Zt'
ACCESS_TOKEN = 'eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.' + 'A' * 1500 + '.INTG07A1signature0000'
SECRET_TEXT = 'INTG07A1-PAGE-PROVIDER-TEXT'
PUBLIC_ADDRESS = '203.0.113.27'
LEGACY_ENV = ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN',
              'AZURE_DEVOPS_TOKEN')
#: INTG-14 part C3: `GET _apis/connectionData`, whose answer the test now reads for who the credential is.
CONNECTION_DATA = {'authenticatedUser': {'id': '0b1c2d3e-0000-4000-8000-0000000000aa',
                                         'providerDisplayName': 'Fabrikam Scanner'}}
TSTU = {'X-RateLimit-Resource': 'Core', 'X-RateLimit-Limit': '200', 'X-RateLimit-Remaining': '187',
        'X-RateLimit-Reset': '1900000300', 'ActivityId': '1b2c3d4e-0000-4000-8000-000000000001'}


def resolving_to(*addresses):
    def resolve(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (a, port or 443)) for a in addresses]
    return resolve


def pem_lines(pem):
    return [line for line in pem.splitlines() if line and not line.startswith('-----')]


def values(**overrides):
    base = {'edition': 'cloud', 'name': 'Fabrikam', 'web_url': 'https://dev.azure.com/fabrikam',
            'auth_kind': 'basic_pat', 'tenant_id': '', 'app_id': '', 'api_version': '', 'ca_bundle_pem': '',
            'scm_enabled': True, 'issues_enabled': False, 'enabled': True}
    base.update(overrides)
    return base


SERVER = dict(edition='self_hosted', name='Corp TFS', web_url='https://tfs.corp.example/tfs/DefaultCollection',
              api_version='7.0')
ENTRA = dict(auth_kind='entra_secret', tenant_id=TENANT_ID, app_id=CLIENT_ID)


class _ServiceCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        cls._env = patch.dict(os.environ, {})
        cls._env.start()
        for key in LEGACY_ENV:
            os.environ.pop(key, None)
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
        cls._env.stop()

    def setUp(self):
        from models import User, db
        from services.integrations import azure_devops_auth
        from services.integrations.scm import azure_devops
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self._clean()
        user = db.session.get(User, 'intg07a1-admin')
        if user is None:
            user = User(id='intg07a1-admin', name='intg07a1-admin', email='intg07a1-admin@test.example')
            user.role = 'admin'
            db.session.add(user)
        db.session.commit()
        self.user = user
        resolver = patch('services.integrations.netcheck.socket.getaddrinfo', side_effect=resolving_to(PUBLIC_ADDRESS))
        resolver.start()
        self.addCleanup(resolver.stop)
        azure_devops_auth.forget_tokens()
        azure_devops.reset_pacing()
        self.addCleanup(azure_devops_auth.forget_tokens)
        self.addCleanup(azure_devops.reset_pacing)
        pacing = patch('services.integrations.scm.azure_devops.MIN_INTERVAL_SECONDS', 0)
        pacing.start()
        self.addCleanup(pacing.stop)

    def tearDown(self):
        self.db.session.rollback()
        self._clean()
        self.db.session.remove()
        self.ctx.pop()

    def _clean(self):
        from models import AuditLog, IssueLink, SystemSetting
        from models.native import NativeIntegrationConnection
        self.db.session.query(IssueLink).delete()
        self.db.session.query(NativeIntegrationConnection).delete()
        self.db.session.query(SystemSetting).filter(
            SystemSetting.key.like('INTEGRATION_CONNECTION_%') | SystemSetting.key.in_(LEGACY_ENV)).delete(
            synchronize_session=False)
        self.db.session.query(AuditLog).filter(AuditLog.target_type == 'integration_connection').delete()
        self.db.session.commit()

    def save(self, secret=PAT, **overrides):
        from services.integrations import connections
        from utils.audit import human_actor
        return connections.save_azure_devops(values(**overrides), secret, actor=human_actor(self.user))

    def refused(self, secret=PAT, **overrides):
        from services.integrations import connections
        from utils.audit import human_actor
        with self.assertRaises(connections.ConnectionRefused) as caught:
            connections.save_azure_devops(values(**overrides), secret, actor=human_actor(self.user))
        self.db.session.rollback()
        return caught.exception.problems

    def audit_text(self):
        from models import AuditLog
        rows = AuditLog.query.filter(AuditLog.target_type == 'integration_connection').all()
        return '\n'.join(f'{row.action} {row.detail}' for row in rows)

    def admin(self):
        from flask import g
        g.pop('_settings_request_memo', None)
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 'intg07a1-admin'
            sess['_fresh'] = True
        return client


class SaveServicesTest(_ServiceCase):

    def test_a_services_pat_connection(self):
        from models import SystemSetting
        from services.integrations import connections
        saved = self.save(web_url='https://dev.azure.com/fabrikam/', issues_enabled=True)
        row = saved.connection
        self.assertEqual((row.provider, row.edition, row.web_url, row.api_url, row.host, row.auth_kind,
                          row.tenant_id, row.app_id, row.api_version, row.scm_enabled, row.issues_enabled),
                         ('azure_devops', 'cloud', 'https://dev.azure.com/fabrikam', None, 'dev.azure.com',
                          'basic_pat', None, None, None, True, True))      # INTG-05 part D: Issues are kept
        self.assertEqual(row.effective_api_url, 'https://dev.azure.com/fabrikam')
        self.assertEqual(row.hosts, ('dev.azure.com', 'fabrikam.visualstudio.com'))
        self.assertEqual(self.db.session.get(SystemSetting, row.secret_setting_key).value, PAT)
        self.assertEqual(connections.secret_of(row), PAT)
        audit = self.audit_text()
        self.assertIn('integration_connection_create', audit)
        self.assertIn('secret: ***', audit)
        self.assertNotIn(PAT, audit)
        self.assertEqual(saved.notes, ())

    def test_the_visualstudio_address_becomes_dev_azure_com(self):
        from services.integrations import connections
        saved = self.save(web_url='https://Fabrikam.visualstudio.com/DefaultCollection/')
        row = saved.connection
        self.assertEqual((row.web_url, row.host), ('https://dev.azure.com/fabrikam', 'dev.azure.com'))
        self.assertEqual(len(saved.notes), 1)
        self.assertIn('dev.azure.com/fabrikam', saved.notes[0])
        self.assertEqual(connections.by_host('fabrikam.visualstudio.com'), row)
        self.assertEqual(connections.by_host('dev.azure.com'), row)
        self.assertIsNone(connections.by_host('contoso.visualstudio.com'))
        self.assertEqual(connections.for_uri('https://fabrikam.visualstudio.com/Payments/_git/payments-api'),
                         (row, 'Payments/_git/payments-api'))
        self.assertEqual(connections.for_uri('https://dev.azure.com/fabrikam/Payments/_git/payments-api.git'),
                         (row, 'fabrikam/Payments/_git/payments-api'))

    def test_services_address_rules(self):
        for web_url in ('https://dev.azure.com', 'https://dev.azure.com/fabrikam/Payments', 'http://dev.azure.com/x',
                        'https://dev.azure.com/fab_rikam', 'https://fabrikam.visualstudio.com.evil.example/x',
                        'https://tfs.corp.example/tfs/DefaultCollection', ''):
            with self.subTest(web_url=web_url):
                problems = self.refused(web_url=web_url)
                self.assertTrue(problems)
        from models.native import NativeIntegrationConnection
        self.assertEqual(self.db.session.query(NativeIntegrationConnection).count(), 0)

    def test_a_second_dev_azure_com_connection_is_refused(self):
        """K19 (a): one Services organization per installation."""
        self.save()
        problems = self.refused(name='Contoso', web_url='https://dev.azure.com/contoso')
        self.assertEqual(problems, ['A connection for dev.azure.com already exists: an installation connects to one '
                                    'Azure DevOps organization.'])
        problems = self.refused(name='Contoso', web_url='https://contoso.visualstudio.com')
        self.assertIn('one Azure DevOps organization', ' '.join(problems))

    def test_editing_the_one_connection_is_not_a_second_one(self):
        from services.integrations import connections
        row = self.save().connection
        edited = connections.save_azure_devops(values(name='Fabrikam (renamed)'), '', connection=row)
        self.assertEqual(edited.connection.id, row.id)
        self.assertEqual(connections.secret_of(edited.connection), PAT)        # an empty field keeps the secret
        self.assertIn('name: Fabrikam -> Fabrikam (renamed)', self.audit_text())

    def test_an_entra_secret_connection(self):
        from services.integrations import connections
        row = self.save(secret=CLIENT_SECRET, **ENTRA).connection
        self.assertEqual((row.auth_kind, row.tenant_id, row.app_id), ('entra_secret', TENANT_ID, CLIENT_ID))
        self.assertEqual(connections.secret_of(row), CLIENT_SECRET)
        self.assertNotIn(CLIENT_SECRET, self.audit_text())
        self.assertIn(f'tenant_id: {TENANT_ID}', self.audit_text())
        # A domain name is a tenant ID too.
        self.db.session.commit()
        connections.save_azure_devops(values(tenant_id='contoso.onmicrosoft.com', **{
            k: v for k, v in ENTRA.items() if k != 'tenant_id'}), '', connection=row)
        self.assertEqual(row.tenant_id, 'contoso.onmicrosoft.com')

    def test_entra_fields_are_checked(self):
        for overrides, fragment in (
                (dict(ENTRA, tenant_id=''), 'tenant ID'),
                (dict(ENTRA, tenant_id='not a tenant/'), 'tenant ID'),
                (dict(ENTRA, app_id=''), 'client ID'),
                (dict(ENTRA, app_id='Iv23liNotAGuid'), 'client ID')):
            with self.subTest(overrides=overrides):
                self.assertIn(fragment, ' '.join(self.refused(secret=CLIENT_SECRET, **overrides)))

    def test_an_entra_certificate_connection(self):
        from services.integrations import connections
        pem, _certificate = entra_certificate()
        row = self.save(secret=pem, **dict(ENTRA, auth_kind='entra_certificate')).connection
        self.assertEqual(connections.secret_of(row).strip(), pem.strip())
        audit = self.audit_text()
        for line in pem_lines(pem):
            self.assertNotIn(line, audit)

    def test_a_certificate_that_cannot_be_used_is_refused_without_quoting_it(self):
        pem, _certificate = entra_certificate()
        expired, _old = entra_certificate('expired', expired=True)
        other, _other = entra_certificate('other')
        mismatch = pem[:pem.index('-----BEGIN CERTIFICATE-----')] + other[other.index('-----BEGIN CERTIFICATE-----'):]
        for text, fragment in ((expired, 'expired'), (mismatch, 'does not match'), ('nonsense', 'PEM')):
            with self.subTest(fragment=fragment):
                problems = ' '.join(self.refused(secret=text, **dict(ENTRA, auth_kind='entra_certificate')))
                self.assertIn(fragment, problems)
                for line in pem_lines(text):
                    self.assertNotIn(line, problems)

    def test_a_credential_is_needed_and_a_new_kind_needs_a_new_one(self):
        self.assertTrue(self.refused(secret=''))
        row = self.save().connection
        from services.integrations import connections
        with self.assertRaises(connections.ConnectionRefused) as caught:
            connections.save_azure_devops(values(**ENTRA), '', connection=row)
        self.assertIn('the stored one is of another kind', ' '.join(caught.exception.problems))

    def test_an_unusual_pat_saves_with_a_note(self):
        saved = self.save(secret='short-legacy-pat')
        self.assertEqual(len(saved.notes), 1)
        self.assertIn('84', saved.notes[0])


class SaveServerTest(_ServiceCase):

    def test_a_server_pat_connection(self):
        from services.integrations import azure_devops_auth
        row = self.save(**SERVER).connection
        self.assertEqual((row.edition, row.web_url, row.host, row.api_version, row.auth_kind),
                         ('self_hosted', 'https://tfs.corp.example/tfs/DefaultCollection', 'tfs.corp.example', '7.0',
                          'basic_pat'))
        self.assertEqual(row.hosts, ('tfs.corp.example',))
        self.assertEqual(azure_devops_auth.api_version_of(row), '7.0')

    def test_server_rules(self):
        for overrides, fragment in (
                (dict(SERVER, api_version=''), 'API version'),
                (dict(SERVER, api_version='5.0'), 'API version'),
                (dict(SERVER, web_url='https://tfs.corp.example'), 'collection'),
                (dict(SERVER, web_url='https://dev.azure.com/fabrikam'), 'Services'),
                (dict(SERVER, web_url='https://fabrikam.visualstudio.com/x'), 'Services'),
                (dict(SERVER, **ENTRA), 'personal access token')):
            with self.subTest(overrides=overrides):
                self.assertIn(fragment, ' '.join(self.refused(**overrides)))

    def test_one_collection_per_server_host(self):
        self.save(**SERVER)
        problems = self.refused(**dict(SERVER, name='Other collection',
                                       web_url='https://tfs.corp.example/tfs/OtherCollection'))
        self.assertEqual(problems, ['A connection for tfs.corp.example already exists: one Azure DevOps Server '
                                    'collection per host.'])

    def test_services_ignores_a_typed_api_version(self):
        row = self.save(api_version='6.0').connection
        self.assertIsNone(row.api_version)


class ConnectionTestTest(_ServiceCase):

    def script_services(self, recorder, projects=None, repositories=None):
        recorder.on('GET', '/fabrikam/_apis/connectionData', Answer(200, CONNECTION_DATA))
        recorder.on('POST', f'/{TENANT_ID}/oauth2/v2.0/token', Answer(200, {
            'token_type': 'Bearer', 'expires_in': 3599, 'ext_expires_in': 3599, 'access_token': ACCESS_TOKEN}))
        recorder.on('GET', '/fabrikam/_apis/projects', projects or Answer(
            200, fixture('projects'), dict(TSTU, **{'x-ms-continuationtoken': '1'})))
        recorder.on('GET', '/fabrikam/_apis/git/repositories', repositories or Answer(
            200, fixture('repositories'), TSTU))

    def payload(self, result):
        from routes.integration_connections import result_payload
        with self.app.test_request_context():
            return result_payload(result)

    def test_entra_steps_as_json(self):
        from services.integrations import connections
        row = self.save(secret=CLIENT_SECRET, **ENTRA).connection
        self.db.session.commit()
        recorder = Recorder().install(self)
        self.script_services(recorder)
        with self.assertLogs('services.integrations', level=logging.DEBUG) as logs:
            logging.getLogger('services.integrations').debug('marker')
            result = connections.run_test(row)
        self.assertTrue(result.ok, result)
        self.assertEqual([step['key'] for step in result.info['steps']], ['entra_token', 'projects', 'repositories'])
        self.assertTrue(all(step['ok'] for step in result.info['steps']))
        token_step, projects_step, repositories_step = result.info['steps']
        self.assertEqual(token_step['request'], f'POST login.microsoftonline.com/{TENANT_ID}/oauth2/v2.0/token')
        self.assertEqual(token_step['expires_in_minutes'], 59)
        self.assertEqual((projects_step['count'], projects_step['more']), (1, True))
        self.assertEqual((repositories_step['repositories'], repositories_step['disabled']), (2, 1))
        self.assertEqual(result.info['tstu'], {'resource': 'Core', 'limit': 200, 'remaining': 187,
                                               'reset': 1900000300})
        token_call, projects_call, repositories_call, identity_call = recorder.calls
        self.assertEqual(identity_call.path, '/fabrikam/_apis/connectionData')
        self.assertEqual(token_call.host, 'login.microsoftonline.com')
        self.assertIsNone(token_call.credential_header())
        self.assertEqual(dict(token_call.form)['scope'], '499b84ac-1321-427f-aa17-267ca6975798/.default')
        self.assertEqual(projects_call.params, {'$top': '1', 'api-version': '7.1'})
        self.assertEqual(repositories_call.params, {'api-version': '7.1'})
        for call in (projects_call, repositories_call, identity_call):
            self.assertEqual(call.host, 'dev.azure.com')
            self.assertTrue(call.credential_is('Authorization', f'Bearer {ACCESS_TOKEN}'))
            self.assertEqual(call.headers.get('accept'), 'application/json')
            self.assertEqual(call.options.get('allow_redirects'), False)
        payload = self.payload(result)
        self.assertTrue(payload['ok'])
        self.assertEqual(len(payload['steps']), 3)
        text = repr(payload) + '\n'.join(logs.output) + repr(result)
        for secret in (CLIENT_SECRET, ACCESS_TOKEN, ACCESS_TOKEN[40:120]):
            self.assertNotIn(secret, text)

    def test_a_pat_connection_skips_the_token_step(self):
        from services.integrations import connections
        row = self.save().connection
        self.db.session.commit()
        recorder = Recorder().install(self)
        recorder.on('GET', '/fabrikam/_apis/projects', Answer(200, fixture('projects'), TSTU))
        recorder.on('GET', '/fabrikam/_apis/git/repositories', Answer(200, fixture('repositories'), TSTU))
        recorder.on('GET', '/fabrikam/_apis/connectionData', Answer(200, CONNECTION_DATA))
        result = connections.run_test(row)
        self.assertTrue(result.ok, result)
        self.assertEqual([step['key'] for step in result.info['steps']], ['projects', 'repositories'])
        import base64
        basic = 'Basic ' + base64.b64encode(f':{PAT}'.encode()).decode()
        self.assertTrue(all(call.credential_is('Authorization', basic) for call in recorder.calls))
        self.assertEqual(result.info['steps'][0]['more'], False)

    def test_a_sign_in_page_is_auth(self):
        from services.integrations import connections
        row = self.save().connection
        self.db.session.commit()
        for answer in (Answer(302, f'<html>{SECRET_TEXT}</html>', {
                           'Location': 'https://spsprodweu5.vssps.visualstudio.com/_signin', 'Content-Type': 'text/html'}),
                       Answer(203, f'<html><body>{SECRET_TEXT} sign in</body></html>', {'Content-Type': 'text/html'}),
                       Answer(200, f'<!DOCTYPE html><html>{SECRET_TEXT}</html>', {'Content-Type': 'text/html'})):
            with self.subTest(status=answer.status):
                recorder = Recorder().install(self)
                recorder.on('GET', '/fabrikam/_apis/projects', answer)
                result = connections.run_test(row)
                self.assertEqual(result.error_class, 'auth')
                self.assertIn('sign-in page', result.message)
                self.assertNotIn(SECRET_TEXT, result.message)
                self.assertEqual([step['ok'] for step in result.info['steps']], [False])
                self.assertEqual(len(recorder.calls), 1)        # no redirect followed

    def test_a_rejected_pat_and_a_rejected_entra_token(self):
        from services.integrations import connections
        row = self.save().connection
        self.db.session.commit()
        recorder = Recorder().install(self)
        recorder.on('GET', '/fabrikam/_apis/projects', Answer(401, {'message': f'TF400813 {SECRET_TEXT}'}, {
            'WWW-Authenticate': 'Bearer authorization_uri=https://login.microsoftonline.com/x, Basic realm="x"'}))
        result = connections.run_test(row)
        self.assertEqual((result.error_class, result.status), ('auth', 401))
        self.assertIn('expired or been revoked', result.message)
        self.assertNotIn(SECRET_TEXT, result.message)

    def test_an_entra_token_refused_ends_the_test(self):
        from services.integrations import connections
        row = self.save(secret=CLIENT_SECRET, **ENTRA).connection
        self.db.session.commit()
        recorder = Recorder().install(self)
        recorder.on('POST', f'/{TENANT_ID}/oauth2/v2.0/token', Answer(401, fixture('token_error_invalid_client')))
        result = connections.run_test(row)
        self.assertEqual(result.error_class, 'auth')
        self.assertEqual([(step['key'], step['ok']) for step in result.info['steps']], [('entra_token', False)])
        self.assertNotIn('Invalid client secret provided', result.message)

    def test_a_windows_only_server_is_unsupported(self):
        from services.integrations import connections
        row = self.save(**SERVER).connection
        self.db.session.commit()
        recorder = Recorder().install(self)
        recorder.on('GET', '/tfs/DefaultCollection/_apis/projects', Answer(
            401, '<html>401 - Unauthorized</html>', {'WWW-Authenticate': 'Negotiate, NTLM', 'Content-Type': 'text/html'}))
        result = connections.run_test(row)
        self.assertEqual(result.error_class, 'unsupported')
        self.assertIn('Windows authentication', result.message)
        self.assertEqual(recorder.calls[0].params, {'$top': '1', 'api-version': '7.0'})

    def test_an_older_server_s_api_version_is_unsupported(self):
        from services.integrations import connections
        row = self.save(**dict(SERVER, api_version='7.1')).connection
        self.db.session.commit()
        recorder = Recorder().install(self)
        recorder.on('GET', '/tfs/DefaultCollection/_apis/projects',
                    Answer(400, fixture('server_api_version_out_of_range')))
        result = connections.run_test(row)
        self.assertEqual(result.error_class, 'unsupported')
        self.assertIn('API version 7.1', result.message)

    def test_forbidden_and_rate_limited(self):
        from services.integrations import connections
        row = self.save().connection
        self.db.session.commit()
        recorder = Recorder().install(self)
        recorder.on('GET', '/fabrikam/_apis/projects', Answer(403, {'message': SECRET_TEXT}))
        result = connections.run_test(row)
        self.assertEqual(result.error_class, 'forbidden')
        self.assertIn('Basic', result.message)
        recorder.on('GET', '/fabrikam/_apis/projects', *[Answer(
            429, {'message': f'TF400733: {SECRET_TEXT}'}, {'Retry-After': '1'})] * 3)
        with patch('services.integrations.http.time.sleep'):
            result = connections.run_test(row)
        self.assertEqual((result.error_class, result.info.get('retry_after')), ('rate_limited', 1))

    def test_the_address_check_comes_first(self):
        from services.integrations import connections
        row = self.save().connection
        self.db.session.commit()
        recorder = Recorder().install(self)
        with patch('services.integrations.netcheck.socket.getaddrinfo', side_effect=resolving_to('127.0.0.1')):
            result = connections.run_test(row)
        self.assertEqual((result.ok, result.error_class), (False, 'rejected'))
        self.assertEqual(recorder.calls, [])

    def test_an_entra_connection_never_reaches_http_for(self):
        from services.integrations import connections
        row = self.save(secret=CLIENT_SECRET, **ENTRA).connection
        with self.assertRaises(ValueError) as caught:
            connections.http_for(row)
        self.assertNotIn(CLIENT_SECRET, str(caught.exception))
        provider = connections.scm_provider(row)
        self.assertIsNone(provider.http)

    def test_the_clone_answers_ask_nothing(self):
        """The clone credential is a PAT's own and nothing is requested for it (part C: refs, trees, files and the
        Entra clone token are `test_intg_07_ado_scm` and `test_intg_07_ado_clone`; part D's pull requests have their
        own tests)."""
        from services.integrations import connections
        recorder = Recorder().install(self)
        pat_row = self.save().connection
        provider = connections.scm_provider(pat_row)
        repo = 'fabrikam/Payments/_git/payments-api'
        self.assertEqual(provider.clone_credential(repo), PAT)
        self.assertEqual((provider.clone_username(), provider.clone_auth_scheme()), ('pat', 'basic'))
        self.assertEqual(provider.clone_url(repo), 'https://dev.azure.com/fabrikam/Payments/_git/payments-api')
        self.db.session.query(type(pat_row)).delete()
        self.db.session.commit()
        entra_row = self.save(secret=CLIENT_SECRET, **ENTRA).connection
        entra = connections.scm_provider(entra_row, client=False)
        self.assertIsNone(entra.clone_credential(repo, mint=False), 'nothing is minted for the log viewer')
        self.assertIsNone(entra.last_clone_failure)
        self.assertEqual(entra.clone_auth_scheme(), 'bearer')
        self.assertEqual(recorder.calls, [])


class VirtualAndFeaturesTest(_ServiceCase):

    def set_legacy_token(self):
        from models import SystemSetting
        self.db.session.add(SystemSetting(key='AZURE_DEVOPS_TOKEN', value=PAT, is_secret=True))
        self.db.session.commit()

    def row(self):
        from services.outbound_registry import evaluate
        return {row['key']: row for row in evaluate(keys=['scm_azure_devops'])}['scm_azure_devops']

    def test_the_virtual_connection_sends_a_pat_as_basic(self):
        from services.integrations import connections
        self.set_legacy_token()
        [virtual] = [c for c in connections.legacy_virtual_connections() if c.provider == 'azure_devops']
        self.assertEqual((virtual.auth_kind, virtual.scm_enabled, virtual.issues_enabled, virtual.hosts),
                         ('basic_pat', False, True, ('dev.azure.com',)))
        http = connections.http_for(virtual)
        import base64
        self.assertEqual(http._session.auth.__class__.__name__, '_CredentialAuth')
        from services.integrations.http import credential_header
        self.assertEqual(credential_header(virtual.auth_kind, PAT)[1],
                         'Basic ' + base64.b64encode(f':{PAT}'.encode()).decode())
        http.close()

    def test_a_saved_scm_connection_leaves_the_boards_bridge_alone(self):
        """A saved connection with Issues off leaves Boards to AZURE_DEVOPS_TOKEN: it does not take the token's place
        in the list or on the settings tab (INTG-05 part D: one with Issues on does)."""
        from services.integrations import connections
        self.set_legacy_token()
        row = self.save().connection
        self.assertIn('azure_devops', [c.provider for c in connections.legacy_virtual_connections()])
        self.assertNotIn('AZURE_DEVOPS_TOKEN', connections.legacy_shadowed_keys())
        self.assertEqual(connections.by_host('dev.azure.com'), row)
        self.assertEqual([c.provider for c in connections.enabled('scm', provider='azure_devops')], ['azure_devops'])
        self.assertTrue(all(c.legacy for c in connections.enabled('issues', provider='azure_devops')))

    def test_the_scm_azure_devops_row(self):
        self.assertEqual(self.row()['state'], 'not_configured')
        self.set_legacy_token()
        self.assertEqual(self.row()['state'], 'not_configured')      # the legacy token serves Boards only
        self.save()
        row = self.row()
        self.assertEqual((row['state'], row['destination']), ('on', 'https://dev.azure.com/fabrikam'))
        self.save(**SERVER)
        self.assertEqual(self.row()['destination'],
                         'https://dev.azure.com/fabrikam, https://tfs.corp.example/tfs/DefaultCollection')
        from models.native import NativeIntegrationConnection
        self.db.session.query(NativeIntegrationConnection).filter_by(host='dev.azure.com').delete()
        self.db.session.commit()
        self.save(secret=CLIENT_SECRET, **ENTRA)
        self.assertEqual(self.row()['destination'],
                         'https://dev.azure.com/fabrikam, https://login.microsoftonline.com, '
                         'https://tfs.corp.example/tfs/DefaultCollection')
        self.db.session.query(NativeIntegrationConnection).update({'enabled': False})
        self.db.session.commit()
        self.assertEqual(self.row()['state'], 'not_configured')
        page = self.admin().get('/config/connected-features').get_data(as_text=True)
        self.assertIn('data-outbound="scm_azure_devops"', page)

    def test_no_azure_devops_connection_no_request(self):
        recorder = Recorder().install(self)
        self.set_legacy_token()
        client = self.admin()
        for url in ('/config/integrations/', '/config/integrations/new', '/config/connected-features'):
            self.assertEqual(client.get(url).status_code, 200)
        self.assertEqual(recorder.calls, [])


class FormTest(_ServiceCase):
    """INTG-07 part A2: the Settings > Integrations form saves Azure DevOps connections through
    `connections.save_azure_devops`; its refusals are form errors, its notes flash messages."""

    def post(self, client, url='/config/integrations/new', **fields):
        data = {'provider': 'azure_devops', 'edition': 'cloud', 'name': 'Fabrikam',
                'web_url': 'https://dev.azure.com/fabrikam', 'auth_kind': 'basic_pat', 'secret': PAT,
                'scm_enabled': '1', 'enabled': '1'}
        data.update({key: value for key, value in fields.items() if value is not None})
        for key in [key for key, value in fields.items() if value is None]:
            data.pop(key, None)
        return client.post(url, data=data)

    def only_connection(self):
        from models.native import NativeIntegrationConnection
        self.db.session.expire_all()
        rows = self.db.session.query(NativeIntegrationConnection).all()
        self.assertEqual(len(rows), 1)
        return rows[0]

    def count(self):
        from models.native import NativeIntegrationConnection
        return self.db.session.query(NativeIntegrationConnection).count()

    def assert_nothing_secret(self, text, *secrets):
        for secret in (PAT, CLIENT_SECRET, ACCESS_TOKEN) + secrets:
            self.assertNotIn(secret, text)

    def test_azure_devops_can_be_chosen_and_its_fields_start_hidden_and_off(self):
        page = self.admin().get('/config/integrations/new').get_data(as_text=True)
        self.assertRegex(page, r'<option value="azure_devops" >Azure DevOps</option>')
        self.assertNotRegex(page, r'<option value="azure_devops" disabled')
        for name in ('tenant_id', 'api_version', 'entra_certificate'):
            self.assertRegex(page, rf'name="{name}"[^>]*\sdisabled', name)
        self.assertRegex(page, r'id="ado-edition-cloud"[^>]*\sdisabled')
        self.assertRegex(page, r'id="ado-edition-self_hosted"[^>]*\sdisabled')
        for version in ('7.1', '7.0', '6.0'):
            self.assertIn(f'<option value="{version}"', page)
        self.assertRegex(page, r'data-provider-only="azure_devops"[^>]*\shidden')
        self.assertRegex(page, r'data-provider-only="azure_devops" data-edition-only="self_hosted"')
        self.assertRegex(page, r'id="ado-auth-entra_secret"[^>]*\sdisabled')
        # INTG-05 part D: the one Issues box serves Azure DevOps too (no stand-in, never kept disabled).
        self.assertNotIn('ado_issues_enabled', page)
        self.assertNotIn('with INTG-05', page)
        self.assertRegex(page, r'id="issues_enabled" data-connection-issues[^>]*>')
        self.assertNotRegex(page, r'id="issues_enabled"[^>]*disabled')
        self.assertIn('Issues: Azure Boards work items', page)

    def test_a_services_entra_secret_connection_through_the_form(self):
        client = self.admin()
        response = self.post(client, web_url='https://Fabrikam.visualstudio.com/', auth_kind='entra_secret',
                             tenant_id=TENANT_ID, app_id=CLIENT_ID, secret=CLIENT_SECRET, issues_enabled='1')
        self.assertEqual(response.status_code, 302, response.get_data(as_text=True)[:2000])
        row = self.only_connection()
        self.assertEqual((row.provider, row.edition, row.web_url, row.host, row.auth_kind, row.tenant_id, row.app_id,
                          row.api_version, row.issues_enabled, row.scm_enabled),
                         ('azure_devops', 'cloud', 'https://dev.azure.com/fabrikam', 'dev.azure.com', 'entra_secret',
                          TENANT_ID, CLIENT_ID, None, True, True))       # INTG-05 part D: Issues are kept
        from services.integrations import connections
        self.assertEqual(connections.secret_of(row), CLIENT_SECRET)
        page = client.get(response.headers['Location']).get_data(as_text=True)
        self.assertIn('Saved as https://dev.azure.com/fabrikam: the current form of the organization address.', page)
        self.assertIn(TENANT_ID, page)
        self.assertRegex(page, r'id="ado-auth-entra_secret"[^>]*checked')
        self.assertIn('data-credential-state="database"', page)
        list_page = client.get('/config/integrations/').get_data(as_text=True)
        self.assertIn('Microsoft Entra service principal', list_page)
        self.assertIn('#cloud"', list_page)
        audit = self.audit_text()
        self.assertIn('secret: ***', audit)
        self.assertIn(f'tenant_id: {TENANT_ID}', audit)
        for text in (page, list_page, audit):
            self.assert_nothing_secret(text)

    def test_a_server_pat_connection_through_the_form(self):
        client = self.admin()
        response = self.post(client, edition='self_hosted', name='Corp TFS', api_version='7.0',
                             web_url='https://tfs.corp.example/tfs/DefaultCollection')
        self.assertEqual(response.status_code, 302, response.get_data(as_text=True)[:2000])
        row = self.only_connection()
        self.assertEqual((row.edition, row.web_url, row.host, row.api_version, row.auth_kind, row.tenant_id),
                         ('self_hosted', 'https://tfs.corp.example/tfs/DefaultCollection', 'tfs.corp.example', '7.0',
                          'basic_pat', None))
        page = client.get(f'/config/integrations/{row.id}/edit').get_data(as_text=True)
        self.assertRegex(page, r'<option value="7.0" selected')
        self.assertRegex(page, r'id="ado-edition-self_hosted"[^>]*checked')
        list_page = client.get('/config/integrations/').get_data(as_text=True)
        self.assertIn('#server"', list_page)
        self.assertIn('Server 2022 · 7.0', list_page)
        for text in (page, list_page, self.audit_text()):
            self.assert_nothing_secret(text)

    def test_server_needs_a_version_and_refuses_entra(self):
        client = self.admin()
        response = self.post(client, edition='self_hosted', name='Corp TFS', auth_kind='entra_secret',
                             tenant_id=TENANT_ID, app_id=CLIENT_ID, secret=CLIENT_SECRET, api_version='7.1',
                             web_url='https://tfs.corp.example/tfs/DefaultCollection')
        self.assertEqual(response.status_code, 400)
        page = response.get_data(as_text=True)
        self.assertIn('Azure DevOps Server takes a personal access token only: Microsoft Entra service principals '
                      'work with Azure DevOps Services.', page)
        self.assert_nothing_secret(page)
        response = self.post(client, edition='self_hosted', name='Corp TFS', api_version='5.0',
                             web_url='https://tfs.corp.example/tfs/DefaultCollection')
        self.assertEqual(response.status_code, 400)
        self.assertIn('Choose the Azure DevOps Server version', response.get_data(as_text=True))
        self.assertEqual(self.count(), 0)

    def test_a_second_dev_azure_com_connection_is_refused_with_its_sentence(self):
        self.save()
        self.db.session.commit()
        response = self.post(self.admin(), name='Contoso', web_url='https://dev.azure.com/contoso')
        self.assertEqual(response.status_code, 400)
        page = response.get_data(as_text=True)
        self.assertIn('A connection for dev.azure.com already exists: an installation connects to one Azure DevOps '
                      'organization.', page)
        self.assert_nothing_secret(page)
        self.assertEqual(self.count(), 1)

    def test_a_certificate_connection_shows_its_thumbprint_never_the_pem(self):
        from services.integrations import azure_devops_auth
        pem, _certificate = entra_certificate('form')
        client = self.admin()
        response = self.post(client, auth_kind='entra_certificate', tenant_id=TENANT_ID, app_id=CLIENT_ID,
                             secret=None, entra_certificate=pem.replace('\n', '\r\n'))
        self.assertEqual(response.status_code, 302, response.get_data(as_text=True)[:2000])
        row = self.only_connection()
        info = azure_devops_auth.certificate_info(pem)
        page = client.get(f'/config/integrations/{row.id}/edit').get_data(as_text=True)
        self.assertIn(info.thumbprint, page)
        self.assertIn(info.not_after.strftime('%Y-%m-%d'), page)
        self.assertRegex(page, r'<textarea id="entra_certificate" name="entra_certificate"[^>]*></textarea>')
        list_page = client.get('/config/integrations/').get_data(as_text=True)
        for text in (page, list_page, self.audit_text()):
            for line in pem_lines(pem):
                self.assertNotIn(line, text)
            self.assertNotIn('PRIVATE KEY-----\n', text)
        # A wrong PEM is refused as a form error, without quoting it.
        expired, _old = entra_certificate('form-expired', expired=True)
        response = self.post(client, url=f'/config/integrations/{row.id}/edit', auth_kind='entra_certificate',
                             tenant_id=TENANT_ID, app_id=CLIENT_ID, secret=None, entra_certificate=expired)
        self.assertEqual(response.status_code, 400)
        refused = response.get_data(as_text=True)
        self.assertIn('The certificate has expired', refused)
        for line in pem_lines(expired):
            self.assertNotIn(line, refused)

    def test_the_test_button_answers_json_steps(self):
        row = self.save(secret=CLIENT_SECRET, **ENTRA).connection
        self.db.session.commit()
        recorder = Recorder().install(self)
        recorder.on('POST', f'/{TENANT_ID}/oauth2/v2.0/token', Answer(200, {
            'token_type': 'Bearer', 'expires_in': 3599, 'ext_expires_in': 3599, 'access_token': ACCESS_TOKEN}))
        recorder.on('GET', '/fabrikam/_apis/projects', Answer(
            200, fixture('projects'), dict(TSTU, **{'x-ms-continuationtoken': '1'})))
        recorder.on('GET', '/fabrikam/_apis/git/repositories', Answer(200, fixture('repositories'), TSTU))
        recorder.on('GET', '/fabrikam/_apis/connectionData', Answer(200, CONNECTION_DATA))
        response = self.admin().post(f'/config/integrations/{row.id}/test')
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertTrue(payload['ok'], payload)
        self.assertEqual([step['title'] for step in payload['steps']],
                         ['Microsoft Entra token issued', 'Projects visible', 'Repositories visible'])
        token, projects, repositories = (step['detail'] for step in payload['steps'])
        self.assertIn(f'POST login.microsoftonline.com/{TENANT_ID}/oauth2/v2.0/token → HTTP 200', token)
        self.assertIn('expires in 59 min', token)
        self.assertIn('held in memory only', token)
        self.assertIn('more than one project', projects)
        self.assertIn('2 repositories', repositories)
        self.assertIn('1 disabled, not counted', repositories)
        facts = dict(payload['facts'])
        self.assertIn('187 of 200 TSTU remaining', facts['Rate limit'])
        self.assertEqual(facts['Request id'], 'ActivityId: 1b2c3d4e-0000-4000-8000-000000000001')
        self.assert_nothing_secret(response.get_data(as_text=True), ACCESS_TOKEN[40:120])
        page = self.admin().get(f'/config/integrations/{row.id}/edit').get_data(as_text=True)
        self.assertIn('GET /_apis/git/repositories', page)
        self.assert_nothing_secret(page)

    def test_a_failed_step_is_named(self):
        from routes.integration_connections import result_payload
        from services.integrations.errors import IntegrationResult
        result = IntegrationResult(ok=False, status=401, error_class='auth', message='The credential was refused.',
                                   info={'steps': [{'key': 'projects', 'ok': False, 'status': 401,
                                                    'request': 'GET /fabrikam/_apis/projects?$top=1'}]})
        with self.app.test_request_context():
            payload = result_payload(result)
        self.assertEqual(payload['steps'][0]['title'], 'Projects not readable')

    def test_forget_tokens_on_delete_and_on_clearing_the_secret(self):
        row = self.save(secret=CLIENT_SECRET, **ENTRA).connection
        self.db.session.commit()
        connection_id = row.id
        client = self.admin()
        with patch('services.integrations.azure_devops_auth.forget_tokens') as forget:
            response = client.post(f'/config/integrations/{connection_id}/secret/clear')
            self.assertEqual(response.status_code, 302)
            forget.assert_any_call(connection_id)
        self.assertNotIn(CLIENT_SECRET, self.audit_text())
        with patch('services.integrations.azure_devops_auth.forget_tokens') as forget:
            response = client.post(f'/config/integrations/{connection_id}/delete')
            self.assertEqual(response.status_code, 302)
            forget.assert_any_call(connection_id)
        self.assertEqual(self.count(), 0)

    def test_clearing_through_the_form_and_an_edit_keep_the_rules(self):
        row = self.save().connection
        self.db.session.commit()
        client = self.admin()
        # An edit that types no credential keeps the stored one.
        response = self.post(client, url=f'/config/integrations/{row.id}/edit', name='Fabrikam (renamed)', secret='')
        self.assertEqual(response.status_code, 302, response.get_data(as_text=True)[:2000])
        from services.integrations import connections
        row = self.only_connection()
        self.assertEqual((row.name, connections.secret_of(row)), ('Fabrikam (renamed)', PAT))
        # Switching to Entra without a new credential is refused.
        response = self.post(client, url=f'/config/integrations/{row.id}/edit', auth_kind='entra_secret',
                             tenant_id=TENANT_ID, app_id=CLIENT_ID, secret='')
        self.assertEqual(response.status_code, 400)
        self.assertIn('the stored one is of another kind', response.get_data(as_text=True))

    def test_the_azure_devops_token_setting_is_on_the_legacy_settings_card(self):
        # The note the SCM Integration tab carried is gone with the tab (INTG-SCM-TAB-RETIRE-01 part D); the setting is
        # listed on Integrations > Connections, Legacy settings, with its state and never its value.
        self.app.config['SETTINGS_SERVICE'].set('AZURE_DEVOPS_TOKEN', 'ado-legacy-pat', is_secret=True)
        page = self.admin().get('/config/integrations/').get_data(as_text=True)
        self.assertIn('data-legacy-setting="AZURE_DEVOPS_TOKEN"', page)
        self.assertNotIn('ado-legacy-pat', page)


if __name__ == '__main__':
    unittest.main()
