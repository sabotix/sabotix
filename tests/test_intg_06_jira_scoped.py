"""INTG-06 part C: Jira Cloud with a scoped API token or a service account (plan §3.7, §6 Parça C, D15; K25 a).

A scoped token (and a service account's) is not accepted on `https://<site>.atlassian.net`: its requests go to the
Atlassian API gateway, `https://api.atlassian.com/ex/jira/<cloudId>/rest/api/3`, and the cloud id is the site's, read
from `GET <site>/_edge/tenant_info`. The connection stays a Jira Cloud connection with `basic_email_token` and no new
column: the form's option (`token_scope=gateway`) makes the save look the cloud id up and write the gateway address into
`api_url`; the web address stays the site, so the browse links do.

Tests, with no real Atlassian (K2 a: fakes and a recorder only):

- The lookup (`connections.cloud_id_of`) through `IntegrationHttp`: one GET at the site's origin, no credential, https
  only, no redirect followed, the answer's `cloudId` must be a UUID.
- The address shapes (`providers.jira_gateway_api_url` / `jira_gateway_cloud_id`).
- The adapter against a gateway-shaped fake (`fake_jira.FakeJiraServer(cloud_id=...)`) and at the recorder (the host
  `api.atlassian.com`): requests go to `/ex/jira/<id>/rest/api/3/...` with Basic, issue links stay on the site.
- The connection test: the cloud id, three steps (`myself`, `serverInfo`, a project read), and the sentence for a
  token whose scopes do not allow a call (Atlassian's answer names the scope or not).
- With a database: `connections.save_jira` (the lookup at save, a refusal saves nothing, an edit without a new lookup,
  the credential of another kind needs a new token), the form, the Test button, the Connected features row.
- A plain Cloud connection and a Data Center one are not touched.
"""
import logging
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support  # noqa: E402
from tests.integrations.fake_jira import FakeJiraServer  # noqa: E402
from tests.integrations.recorder import Answer, Recorder  # noqa: E402
from tests.intg02c_support import FakeSettings  # noqa: E402

CLOUD_ID = '1324a887-45db-1bf4-1e99-ef0ff456d421'
OTHER_CLOUD_ID = '9a7c1d52-0b3e-4f6a-8d21-5c4e7f903b18'
EMAIL = 'svc-secops@serviceaccount.atlassian.com'
TOKEN = 'ATATT3xFfGF0INTG06CSCOPEDTOKEN0000000000000000aaaa'
OTHER_TOKEN = 'ATATT3xFfGF0INTG06CWRONGTOKEN00000000000000000bbbb'
SECRET_KEY = 'INTEGRATION_CONNECTION_701_SECRET'
SITE = 'https://acme.atlassian.net'
GATEWAY = f'https://api.atlassian.com/ex/jira/{CLOUD_ID}/rest/api/3'
GATEWAY_PATH = f'/ex/jira/{CLOUD_ID}/rest/api/3'
PRIVATE_ADDRESS = '10.20.4.17'
LEGACY_ENV = ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN',
              'AZURE_DEVOPS_TOKEN')
ALL_SCOPES = ('read:jira-user', 'read:jira-work', 'write:jira-work')


def _quiet_proxies(test_case):
    values = {name: '' for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy',
                                    'all_proxy', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE')}
    values.update(NO_PROXY='127.0.0.1,localhost', no_proxy='127.0.0.1,localhost')
    patcher = patch.dict(os.environ, values)
    patcher.start()
    test_case.addCleanup(patcher.stop)


def _basic(email=EMAIL, token=TOKEN):
    import base64
    return 'Basic ' + base64.b64encode(f'{email}:{token}'.encode()).decode()


def _connection(*, web_url=SITE, api_url=GATEWAY, connection_id=701, email=EMAIL):
    """A saved Jira Cloud connection with a scoped token (its shape, without a database row)."""
    return SimpleNamespace(provider='jira', id=connection_id, key=str(connection_id), edition='cloud',
                           web_url=web_url, api_url=api_url, effective_api_url=api_url, auth_kind='basic_email_token',
                           username=email, ca_bundle_pem=None, legacy=False, secret_setting_key=SECRET_KEY,
                           name='Acme scoped', host='acme.atlassian.net', enabled=True, issues_enabled=True,
                           scm_enabled=False)


def resolving_to(*addresses):
    import socket

    def resolve(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (a, port or 443)) for a in addresses]
    return resolve


# -- the address shapes (no server) -----------------------------------------------------------------------------------

class AddressShapeTest(unittest.TestCase):

    def test_the_gateway_address_is_built_from_the_cloud_id(self):
        from services.integrations import providers
        self.assertEqual(providers.JIRA_GATEWAY_HOST, 'api.atlassian.com')
        self.assertEqual(providers.jira_gateway_api_url(CLOUD_ID), GATEWAY)
        self.assertEqual(providers.jira_gateway_api_url(CLOUD_ID.upper()), GATEWAY, 'one canonical form')

    def test_only_a_uuid_makes_an_address(self):
        from services.integrations import providers
        for bad in ('', 'acme', '../../x', CLOUD_ID + '/x', '1324a887-45db-1bf4-1e99', None, 7, f'{CLOUD_ID}?a=b'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                providers.jira_gateway_api_url(bad)

    def test_the_cloud_id_of_a_gateway_address(self):
        from services.integrations import providers
        self.assertEqual(providers.jira_gateway_cloud_id(GATEWAY), CLOUD_ID)
        self.assertEqual(providers.jira_gateway_cloud_id(GATEWAY + '/'), CLOUD_ID)
        for other in (None, '', SITE + '/rest/api/3', 'https://jira.corp.example/jira/rest/api/2',
                      f'http://api.atlassian.com/ex/jira/{CLOUD_ID}/rest/api/3',
                      f'https://api.atlassian.com.evil.example/ex/jira/{CLOUD_ID}/rest/api/3',
                      f'https://api.atlassian.com/ex/jira/{CLOUD_ID}/rest/api/2',
                      f'https://api.atlassian.com/ex/jira/not-a-uuid/rest/api/3',
                      f'https://api.atlassian.com/ex/confluence/{CLOUD_ID}/rest/api/3'):
            with self.subTest(other=other):
                self.assertIsNone(providers.jira_gateway_cloud_id(other))

    def test_a_connection_without_the_option_keeps_the_site_address(self):
        from services.integrations.providers import api_url
        self.assertEqual(api_url('jira', 'cloud', SITE), f'{SITE}/rest/api/3')


# -- the cloud id lookup (recorder) -----------------------------------------------------------------------------------

class CloudIdLookupTest(unittest.TestCase):

    def lookup(self, web_url=SITE, **kwargs):
        from services.integrations import connections
        return connections.cloud_id_of(web_url, **kwargs)

    def failure(self, web_url=SITE):
        from services.integrations import connections
        with self.assertRaises(connections.CloudIdError) as caught:
            connections.cloud_id_of(web_url)
        return caught.exception

    def test_one_get_at_the_sites_origin_without_a_credential(self):
        recorder = Recorder().install(self)
        recorder.on('GET', '/_edge/tenant_info', Answer(200, {'cloudId': CLOUD_ID.upper()}))
        self.assertEqual(self.lookup(), CLOUD_ID, 'the canonical, lower-case form')
        self.assertEqual([(call.method, call.host, call.path, call.credential_header()) for call in recorder.calls],
                         [('GET', 'acme.atlassian.net', '/_edge/tenant_info', None)])
        self.assertEqual(recorder.calls[0].options.get('allow_redirects'), False)

    def test_a_context_path_in_the_address_is_not_part_of_the_lookup(self):
        recorder = Recorder().install(self)
        recorder.on('GET', '/_edge/tenant_info', Answer(200, {'cloudId': CLOUD_ID}))
        self.lookup('https://jira.acme.example/some/path')
        self.assertEqual([(call.host, call.path) for call in recorder.calls],
                         [('jira.acme.example', '/_edge/tenant_info')])

    def test_a_missing_or_malformed_cloud_id_is_refused(self):
        for index, body in enumerate(({}, {'cloudId': ''}, {'cloudId': 'acme'}, {'cloudId': 7}, {'cloudId': [CLOUD_ID]},
                                      {'cloudId': f'{CLOUD_ID}/../x'}, {'cloudId': f'{CLOUD_ID}\n'}, [CLOUD_ID],
                                      'not json', None)):
            with self.subTest(body=body):
                recorder = Recorder().install(self)
                recorder.on('GET', '/_edge/tenant_info', Answer(200, body))
                error = self.failure()
                self.assertIn(error.reason, ('bad_id', 'unreadable'))
                self.assertEqual(len(recorder.calls), 1)
                recorder.unexpected.clear()

    def test_an_oversized_answer_is_not_read_as_an_id(self):
        recorder = Recorder().install(self)
        recorder.on('GET', '/_edge/tenant_info', Answer(200, '{"cloudId": "' + CLOUD_ID + '", "x": "' + 'a' * 9000 + '"}'))
        self.assertEqual(self.failure().reason, 'unreadable')

    def test_a_status_other_than_200_is_refused_with_it(self):
        for status in (404, 500, 503):
            with self.subTest(status=status):
                recorder = Recorder().install(self)
                recorder.on('GET', '/_edge/tenant_info', Answer(status, {'message': 'nope'}))
                error = self.failure()
                self.assertEqual((error.reason, error.status), ('status', status))

    def test_a_redirect_is_not_followed(self):
        recorder = Recorder().install(self)
        recorder.on('GET', '/_edge/tenant_info', Answer(302, None, {'Location': 'https://evil.example/_edge/tenant_info'}))
        error = self.failure()
        self.assertEqual((error.reason, error.status), ('redirect', 302))
        self.assertEqual([call.host for call in recorder.calls], ['acme.atlassian.net'],
                         'nothing was sent to the address the redirect names')
        self.assertFalse(recorder.unexpected)

    def test_a_site_that_does_not_answer_is_unreachable(self):
        import requests
        recorder = Recorder().install(self)
        recorder.on('GET', '/_edge/tenant_info', requests.exceptions.ConnectionError('refused'))
        with self.assertLogs('services.integrations.http', level='WARNING'):
            error = self.failure()
        self.assertEqual(error.reason, 'unreachable')

    def test_plain_http_is_never_sent(self):
        recorder = Recorder().install(self)
        self.assertEqual(self.failure('http://acme.atlassian.net').reason, 'refused')
        self.assertEqual(recorder.calls, [])


# -- the adapter on the gateway ---------------------------------------------------------------------------------------

class _GatewayCase(unittest.TestCase):
    """A fake Jira Cloud behind the gateway's shape (`/ex/jira/<id>/rest/api/3`) with `SEC`, and a connection to it whose
    web address is the site (`https://acme.atlassian.net`, which nothing is sent to)."""

    scopes = None
    scope_answer = 'plain'

    def setUp(self):
        _quiet_proxies(self)
        # The fake is served on 127.0.0.1 over http: its address has the gateway's path but not its host, so the test
        # maps the host (as the INTG-05/06 fakes do) by reading the path shape of a loopback address as a gateway's.
        from services.integrations import providers
        strict = providers.jira_gateway_cloud_id

        def mapped(api_url):
            text = str(api_url or '')
            if text.startswith('http://127.0.0.1:'):
                text = 'https://' + providers.JIRA_GATEWAY_HOST + '/' + text.split('/', 3)[3]
            return strict(text)
        patcher = patch('services.integrations.providers.jira_gateway_cloud_id', side_effect=mapped)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.server = FakeJiraServer(accounts={EMAIL: TOKEN}, cloud_id=CLOUD_ID, scopes=self.scopes,
                                     scope_answer=self.scope_answer)
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.server.add_project('SEC')
        self.connection = _connection(api_url=self.server.api_url)

    def tracker(self, connection=None, token=TOKEN):
        from services.issue_tracker.jira import JiraTrackerService
        return JiraTrackerService(FakeSettings({SECRET_KEY: token}), connection=connection or self.connection)

    def run_test(self, connection=None, token=TOKEN):
        from services.integrations import connections
        allowed = SimpleNamespace(ok=True, reason=None, message='')
        with patch('services.integrations.connections.netcheck.check_admin_address', return_value=allowed):
            return connections.run_test(connection or self.connection, secret=token)

    def payload(self, result):
        from app import create_app
        from routes.integration_connections import result_payload
        pg_support.reset_schema()
        app = create_app()
        try:
            with app.test_request_context():
                return result_payload(result)
        finally:
            from models import db
            with app.app_context():
                db.session.remove()


class AdapterTest(_GatewayCase):

    def test_every_request_goes_under_the_gateway_path_with_basic(self):
        self.assertEqual(self.server.api_url, f'{self.server.url}{GATEWAY_PATH}')
        tracker = self.tracker()
        ok, created = tracker.create_issue('SEC', 'T', 'Body')
        self.assertTrue(ok, created)
        tracker.add_comment('SEC', created['number'], 'Finding mitigated.')
        self.assertEqual(tracker.close_issue('SEC', created['number'], reason='mitigated'), (True, ''))
        self.assertTrue(self.server.seen)
        for seen in self.server.seen:
            with self.subTest(path=seen.path):
                self.assertTrue(seen.path.startswith(f'{GATEWAY_PATH}/'), seen.path)
                self.assertEqual(seen.headers.get('authorization'), _basic())

    def test_the_issue_link_stays_on_the_site(self):
        ok, created = self.tracker().create_issue('SEC', 'T', 'Body')
        self.assertTrue(ok, created)
        self.assertEqual(created['url'], f'{SITE}/browse/{created["number"]}')
        self.assertEqual(self.tracker().build_issue_url('SEC', 'SEC-9'), f'{SITE}/browse/SEC-9')

    def test_a_wrong_token_is_auth_and_never_reaches_a_log(self):
        with self.assertLogs(level='DEBUG') as logs:
            ok, result = self.tracker(token=OTHER_TOKEN).create_issue('SEC', 'T', 'B')
        self.assertFalse(ok)
        self.assertEqual(result['error'].error_class, 'auth')
        self.assertNotIn(OTHER_TOKEN, '\n'.join(logs.output))
        import base64
        self.assertNotIn(base64.b64encode(f'{EMAIL}:{OTHER_TOKEN}'.encode()).decode(), '\n'.join(logs.output))

    def test_the_cloud_id_is_the_connections_not_a_guess(self):
        self.assertEqual(self.tracker().cloud_id, CLOUD_ID)
        self.assertIsNone(self.tracker(connection=_connection(api_url=f'{SITE}/rest/api/3')).cloud_id)


class RecordedHostTest(unittest.TestCase):

    def test_requests_go_to_api_atlassian_com_and_nowhere_near_the_site(self):
        from services.issue_tracker.jira import JiraTrackerService
        recorder = Recorder().install(self)
        recorder.on('POST', f'{GATEWAY_PATH}/issue/SEC-1/comment', Answer(201, {'id': '1'}))
        tracker = JiraTrackerService(FakeSettings({SECRET_KEY: TOKEN}), connection=_connection())
        ok, error = tracker.add_comment('SEC', 'SEC-1', 'Finding mitigated.')
        self.assertTrue(ok, error)
        self.assertEqual([(call.method, call.host, call.path) for call in recorder.calls],
                         [('POST', 'api.atlassian.com', f'{GATEWAY_PATH}/issue/SEC-1/comment')])
        self.assertTrue(recorder.calls[0].credential_is('Authorization', _basic()))

    def test_a_request_to_the_site_s_origin_is_refused_by_the_client(self):
        from services.integrations import connections
        http = connections.http_for(_connection(), secret=TOKEN)
        self.addCleanup(http.close)
        with self.assertRaises(ValueError):
            http.request('GET', f'{SITE}/rest/api/3/myself')


# -- the connection test ----------------------------------------------------------------------------------------------

class ConnectionTestTest(_GatewayCase):
    scopes = ALL_SCOPES

    def test_the_cloud_id_and_three_steps(self):
        result = self.run_test()
        self.assertTrue(result.ok, result)
        self.assertEqual([(step['key'], step['ok']) for step in result.info['steps']],
                         [('jira_myself', True), ('jira_server', True), ('projects', True)])
        self.assertEqual(result.info['cloud_id'], CLOUD_ID)
        self.assertEqual([seen.path for seen in self.server.seen],
                         [f'{GATEWAY_PATH}/myself', f'{GATEWAY_PATH}/serverInfo', f'{GATEWAY_PATH}/project/search'])
        self.assertTrue(all(seen.headers.get('authorization') == _basic() for seen in self.server.seen))
        payload = self.payload(result)
        self.assertEqual([step['title'] for step in payload['steps']],
                         ['Credential accepted', 'Site answered', 'Projects visible'])
        facts = dict(payload['facts'])
        self.assertEqual(facts['Cloud id'], CLOUD_ID)
        self.assertIn('myself', facts['Token scopes'])
        self.assertNotIn(TOKEN, repr(payload))

    def test_a_plain_cloud_connection_keeps_its_two_steps_and_shows_no_cloud_id(self):
        server = FakeJiraServer(accounts={EMAIL: TOKEN})
        server.__enter__()
        self.addCleanup(server.__exit__, None, None, None)
        server.add_project('SEC')
        connection = _connection(web_url=server.url, api_url=None)
        connection.effective_api_url = server.api_url
        result = self.run_test(connection)
        self.assertTrue(result.ok, result)
        self.assertEqual([step['key'] for step in result.info['steps']], ['jira_myself', 'jira_server'])
        self.assertNotIn('cloud_id', result.info)
        self.assertNotIn('Cloud id', dict(self.payload(result)['facts']))

    def test_a_token_that_is_wrong_is_the_expiry_hint_not_a_scope_sentence(self):
        result = self.run_test(token=OTHER_TOKEN)
        self.assertFalse(result.ok)
        self.assertEqual((result.error_class, result.status), ('auth', 401))
        self.assertNotIn('scope', result.message.lower())
        step = result.info['steps'][0]
        self.assertFalse(step.get('scope_error'))
        self.assertIn('the token may have expired', self.payload(result)['steps'][0]['detail'])


class MissingScopeTest(_GatewayCase):
    """The gateway's own answer when a scope is missing does not name it (401 `scope does not match`)."""
    scopes = ('read:jira-work', 'write:jira-work')

    def test_myself_without_read_jira_user_says_the_scopes_do_not_allow_it(self):
        result = self.run_test()
        self.assertFalse(result.ok)
        self.assertEqual((result.error_class, result.status), ('auth', 401))
        self.assertEqual([(step['key'], step['ok']) for step in result.info['steps']], [('jira_myself', False)])
        self.assertTrue(result.info['steps'][0]['scope_error'])
        self.assertIn("The token's scopes do not allow GET /myself", result.message)
        self.assertIn('does not say which scope is missing', result.message)
        for scope in ALL_SCOPES:
            self.assertIn(scope, result.message, 'the scopes the connection needs are listed')
        self.assertRegex(result.message, r'\(reference [0-9a-f]{12}\)')
        payload = self.payload(result)
        self.assertEqual(payload['steps'][0]['title'], 'Credential rejected')
        self.assertIn("the token's scopes do not allow this request", payload['steps'][0]['detail'])
        self.assertNotIn('the token may have expired', payload['steps'][0]['detail'])


class MissingProjectScopeTest(_GatewayCase):
    scopes = ('read:jira-user',)

    def test_the_project_read_without_read_jira_work_stops_the_test_there(self):
        result = self.run_test()
        self.assertFalse(result.ok)
        self.assertEqual([(step['key'], step['ok']) for step in result.info['steps']],
                         [('jira_myself', True), ('jira_server', True), ('projects', False)])
        self.assertIn("The token's scopes do not allow GET /project/search", result.message)
        self.assertEqual(result.info['cloud_id'], CLOUD_ID, 'the cloud id is shown even when a step failed')
        self.assertIn('Cloud id', dict(self.payload(result)['facts']))


class NamedScopeTest(_GatewayCase):
    """When the answer names the scope, the sentence does too (and quotes nothing else of Atlassian's text)."""
    scopes = ('read:jira-user',)
    scope_answer = 'named'

    def test_the_missing_scope_is_named(self):
        result = self.run_test()
        self.assertFalse(result.ok)
        self.assertEqual((result.error_class, result.status), ('forbidden', 403))
        self.assertIn('it lacks read:jira-work', result.message)
        self.assertNotIn('does not say which', result.message)
        self.assertNotIn('The API token is missing', result.message, "Atlassian's own text stays in the log")
        step = result.info['steps'][-1]
        self.assertEqual(step['missing_scopes'], ['read:jira-work'])
        payload = self.payload(result)
        self.assertIn('read:jira-work', payload['steps'][-1]['detail'])

    def test_only_scope_looking_names_are_quoted(self):
        self.server.on('GET', f'{GATEWAY_PATH}/project/search', 403,
                       {'errorMessages': ['Missing scope <script>alert(1)</script> read:jira-work and 0xevil']})
        result = self.run_test()
        self.assertFalse(result.ok)
        self.assertNotIn('<script>', result.message)
        self.assertIn('it lacks read:jira-work', result.message)


# -- saving (database) -----------------------------------------------------------------------------------------------

def values(**overrides):
    base = {'edition': 'cloud', 'name': 'Acme scoped', 'web_url': SITE, 'api_url': 'https://elsewhere.example/api',
            'auth_kind': 'basic_email_token', 'username': EMAIL, 'ca_bundle_pem': '', 'scm_enabled': True,
            'issues_enabled': True, 'enabled': True, 'token_scope': 'gateway'}
    base.update(overrides)
    return base


class _PageCase(unittest.TestCase):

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
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self._clean()
        user = db.session.get(User, 'intg06c-admin')
        if user is None:
            user = User(id='intg06c-admin', name='intg06c-admin', email='intg06c-admin@test.example')
            user.role = 'admin'
            db.session.add(user)
        db.session.commit()
        self.user = user
        resolver = patch('services.integrations.netcheck.socket.getaddrinfo', side_effect=resolving_to(PRIVATE_ADDRESS))
        self.resolver = resolver.start()
        self.addCleanup(resolver.stop)
        self.recorder = Recorder().install(self)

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

    def tenant_info(self, cloud_id=CLOUD_ID, host=None):
        self.recorder.on('GET', '/_edge/tenant_info', Answer(200, {'cloudId': cloud_id}))

    def save(self, secret=TOKEN, connection=None, **overrides):
        from services.integrations import connections
        from utils.audit import human_actor
        return connections.save_jira(values(**overrides), secret, connection=connection, actor=human_actor(self.user))

    def refused(self, secret=TOKEN, connection=None, **overrides):
        from services.integrations import connections
        from utils.audit import human_actor
        with self.assertRaises(connections.ConnectionRefused) as caught:
            connections.save_jira(values(**overrides), secret, connection=connection, actor=human_actor(self.user))
        self.db.session.rollback()
        return ' | '.join(caught.exception.problems)

    def count(self):
        from models.native import NativeIntegrationConnection
        return self.db.session.query(NativeIntegrationConnection).count()

    def admin(self):
        from flask import g
        g.pop('_settings_request_memo', None)
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 'intg06c-admin'
            sess['_fresh'] = True
        return client

    def audit(self, connection_id):
        from models import AuditLog
        return (AuditLog.query.filter(AuditLog.target_type == 'integration_connection',
                                      AuditLog.target_id == str(connection_id)).order_by(AuditLog.id).all())


class SaveScopedTest(_PageCase):

    def test_the_save_looks_the_cloud_id_up_and_stores_the_gateway_address(self):
        self.tenant_info()
        saved = self.save()
        connection = saved.connection
        self.assertEqual([(call.method, call.host, call.path, call.credential_header())
                          for call in self.recorder.calls],
                         [('GET', 'acme.atlassian.net', '/_edge/tenant_info', None)])
        self.assertEqual((connection.provider, connection.edition, connection.auth_kind, connection.username,
                          connection.web_url, connection.host, connection.api_url, connection.issues_enabled,
                          connection.scm_enabled),
                         ('jira', 'cloud', 'basic_email_token', EMAIL, SITE, 'acme.atlassian.net', GATEWAY, True,
                          False))
        self.assertEqual(connection.effective_api_url, GATEWAY)
        details = ' '.join(row.detail for row in self.audit(connection.id))
        self.assertIn(f'api_url: {GATEWAY}', details)
        self.assertIn('secret: ***', details)
        self.assertNotIn(TOKEN, details)

    def test_a_cloud_id_in_capitals_is_stored_in_one_form(self):
        self.tenant_info(CLOUD_ID.upper())
        self.assertEqual(self.save().connection.api_url, GATEWAY)

    def test_a_bad_cloud_id_is_refused_and_nothing_is_saved(self):
        for body in ('acme', '', {'x': 1}):
            with self.subTest(body=body):
                self.tenant_info(body)
                problems = self.refused()
                self.assertIn('cloud id', problems)
                self.assertEqual(self.count(), 0)
                self.assertNotIn(TOKEN, problems)

    def test_a_site_that_answers_404_or_not_at_all_is_refused_with_a_sentence(self):
        import requests
        self.recorder.on('GET', '/_edge/tenant_info', Answer(404, {'message': 'Not found'}))
        self.assertIn('HTTP 404', self.refused())
        self.recorder.on('GET', '/_edge/tenant_info', requests.exceptions.ConnectionError('refused'))
        with self.assertLogs('services.integrations.http', level='WARNING'):
            self.assertIn('did not answer', self.refused())
        self.assertEqual(self.count(), 0)

    def test_a_redirect_is_refused_and_not_followed(self):
        self.recorder.on('GET', '/_edge/tenant_info',
                         Answer(301, None, {'Location': 'https://evil.example/_edge/tenant_info'}))
        problems = self.refused()
        self.assertIn('redirect', problems)
        self.assertEqual([call.host for call in self.recorder.calls], ['acme.atlassian.net'])
        self.assertEqual(self.count(), 0)

    def test_the_address_check_comes_first_and_nothing_is_sent_to_a_refused_address(self):
        self.resolver.side_effect = resolving_to('127.0.0.1')
        problems = self.refused()
        self.assertIn('Address', problems)
        self.assertEqual(self.recorder.calls, [], 'no lookup for an address netcheck refuses')
        self.resolver.side_effect = resolving_to(PRIVATE_ADDRESS)
        self.assertIn('https', self.refused(web_url='http://acme.atlassian.net'))
        self.assertEqual(self.recorder.calls, [])

    def test_other_refusals_make_no_request(self):
        self.assertIn('needs a name', self.refused(name=''))
        self.assertIn('e-mail', self.refused(username=''))
        self.assertEqual(self.recorder.calls, [])

    def test_a_plain_cloud_connection_is_saved_as_before_without_a_request(self):
        saved = self.save(token_scope='site', web_url='https://plain.atlassian.net', name='Plain')
        self.assertIsNone(saved.connection.api_url)
        self.assertEqual(saved.connection.effective_api_url, 'https://plain.atlassian.net/rest/api/3')
        self.assertEqual(self.recorder.calls, [])
        details = ' '.join(row.detail for row in self.audit(saved.connection.id))
        self.assertNotIn('api_url', details)

    def test_a_save_that_names_no_scope_is_a_plain_one(self):
        from services.integrations import connections
        from utils.audit import human_actor
        posted = values(web_url='https://nokey.atlassian.net', name='No key')
        posted.pop('token_scope')
        saved = connections.save_jira(posted, TOKEN, actor=human_actor(self.user))
        self.assertIsNone(saved.connection.api_url)
        self.assertEqual(self.recorder.calls, [])

    def test_data_center_ignores_the_option(self):
        saved = self.save(edition='self_hosted', auth_kind='pat', web_url='https://jira.corp.example/jira',
                          username='', name='Corp', token_scope='gateway', secret='NjE2ODQyNzk4MjE0OklOVEcwNkNQQVQw')
        self.assertIsNone(saved.connection.api_url)
        self.assertEqual(saved.connection.effective_api_url, 'https://jira.corp.example/jira/rest/api/2')
        self.assertEqual(self.recorder.calls, [])

    def test_a_rename_keeps_the_stored_cloud_id_without_asking_again(self):
        self.tenant_info()
        connection = self.save().connection
        self.recorder.calls.clear()
        renamed = self.save(secret='', connection=connection, name='Acme renamed').connection
        self.assertEqual((renamed.name, renamed.api_url), ('Acme renamed', GATEWAY))
        self.assertEqual(self.recorder.calls, [], 'the same site, the same cloud id: no request')

    def test_a_new_address_asks_again(self):
        self.tenant_info()
        connection = self.save().connection
        self.tenant_info(OTHER_CLOUD_ID)
        # SEC-082b L2: another site is another origin: the stored token is not kept, a new one is typed.
        self.assertIn('Enter the credential again: the address changed',
                      self.refused(secret='', connection=connection, web_url='https://other.atlassian.net'))
        moved = self.save(secret=OTHER_TOKEN, connection=connection, web_url='https://other.atlassian.net').connection
        self.assertEqual(moved.api_url, f'https://api.atlassian.com/ex/jira/{OTHER_CLOUD_ID}/rest/api/3')
        self.assertEqual(moved.web_url, 'https://other.atlassian.net')
        self.assertEqual([call.host for call in self.recorder.calls], ['acme.atlassian.net', 'other.atlassian.net'])

    def test_switching_the_token_kind_needs_the_new_token(self):
        self.tenant_info()
        scoped = self.save().connection
        self.assertIn('the stored one is of another kind', self.refused(secret='', connection=scoped,
                                                                         token_scope='site'))
        site = self.save(secret=TOKEN, connection=scoped, token_scope='site').connection
        self.assertIsNone(site.api_url)
        self.assertEqual(site.effective_api_url, f'{SITE}/rest/api/3')
        self.assertIn('the stored one is of another kind', self.refused(secret='', connection=site))
        self.tenant_info()
        again = self.save(secret=OTHER_TOKEN, connection=site).connection
        self.assertEqual(again.api_url, GATEWAY)

    def test_the_host_still_has_one_connection(self):
        self.tenant_info()
        self.save()
        self.tenant_info()
        self.assertIn('one connection per host', self.refused(name='Second'))


class FormTest(_PageCase):

    def form(self, **overrides):
        data = {'provider': 'jira', 'edition': 'cloud', 'name': 'Acme scoped', 'web_url': SITE, 'api_url': '',
                'auth_kind': 'basic_email_token', 'username': EMAIL, 'token_scope': 'gateway', 'secret': TOKEN,
                'ca_bundle_pem': '', 'issues_enabled': '1', 'enabled': '1'}
        data.update(overrides)
        return {k: v for k, v in data.items() if v is not None}

    def test_the_new_form_offers_the_scoped_option_and_the_script_names_no_provider(self):
        page = self.admin().get('/config/integrations/new').get_data(as_text=True)
        self.assertIn('id="jira-scope-site" value="site" data-connection-scope', page)
        self.assertIn('id="jira-scope-gateway" value="gateway" data-connection-scope', page)
        self.assertIn('Scoped API token / service account', page)
        self.assertIn('api.atlassian.com', page)
        self.assertRegex(page, r'id="jira-scope-site" value="site" data-connection-scope checked')
        self.assertNotRegex(page, r'id="jira-scope-gateway" value="gateway" data-connection-scope checked')
        # the rule the script reads: the placeholder of the gateway address, per edition and scope
        self.assertIn('api.atlassian.com/ex/jira/\\u003ccloudId\\u003e/rest/api/3', page)
        script = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                   'static', 'js', 'secops.js'), encoding='utf-8').read()
        body = script.split('function initIntegrationConnectionForm', 1)[1].split(
            'window.initIntegrationConnectionForm', 1)[0]
        for name in ('atlassian', 'gateway', 'cloudId'):
            self.assertNotIn(name, body, f'the form script names no provider ({name})')

    def test_a_scoped_connection_is_saved_shown_and_tested(self):
        client = self.admin()
        self.tenant_info()
        response = client.post('/config/integrations/new', data=self.form())
        self.assertEqual(response.status_code, 302, response.get_data(as_text=True)[:2000])
        from models.native import NativeIntegrationConnection
        connection = self.db.session.query(NativeIntegrationConnection).one()
        self.assertEqual((connection.api_url, connection.web_url, connection.host), (GATEWAY, SITE, 'acme.atlassian.net'))

        page = client.get(f'/config/integrations/{connection.id}/edit').get_data(as_text=True)
        self.assertNotIn(TOKEN, page)
        self.assertRegex(page, r'id="jira-scope-gateway" value="gateway" data-connection-scope checked')
        self.assertIn(CLOUD_ID, page)
        self.assertIn('GET /rest/api/3/myself', page)

        self.recorder.on('GET', f'{GATEWAY_PATH}/myself', Answer(200, {'accountId': '5b1', 'displayName': 'SecOps svc',
                                                                       'accountType': 'app'}))
        self.recorder.on('GET', f'{GATEWAY_PATH}/serverInfo', Answer(200, {'deploymentType': 'Cloud',
                                                                          'version': '1001.0.0-SNAPSHOT'}))
        self.recorder.on('GET', f'{GATEWAY_PATH}/project/search', Answer(200, {'values': [{'key': 'SEC'}]}))
        self.recorder.calls.clear()
        result = client.post(f'/config/integrations/{connection.id}/test').get_json()
        self.assertTrue(result['ok'], result)
        self.assertEqual([step['title'] for step in result['steps']],
                         ['Credential accepted', 'Site answered', 'Projects visible'])
        self.assertIn(['Cloud id', CLOUD_ID], result['facts'])
        self.assertEqual([(call.method, call.host, call.path) for call in self.recorder.calls],
                         [('GET', 'api.atlassian.com', f'{GATEWAY_PATH}/myself'),
                          ('GET', 'api.atlassian.com', f'{GATEWAY_PATH}/serverInfo'),
                          ('GET', 'api.atlassian.com', f'{GATEWAY_PATH}/project/search')])
        self.assertTrue(all(call.credential_is('Authorization', _basic()) for call in self.recorder.calls))
        self.assertNotIn(TOKEN, repr(result))

    def test_the_test_button_names_a_missing_scope(self):
        client = self.admin()
        self.tenant_info()
        client.post('/config/integrations/new', data=self.form())
        from models.native import NativeIntegrationConnection
        connection = self.db.session.query(NativeIntegrationConnection).one()
        self.recorder.on('GET', f'{GATEWAY_PATH}/myself', Answer(401, {'code': 401,
                                                                       'message': 'Unauthorized; scope does not match'}))
        with self.assertLogs(level='WARNING'):
            result = client.post(f'/config/integrations/{connection.id}/test').get_json()
        self.assertFalse(result['ok'])
        self.assertIn("The token's scopes do not allow GET /myself", result['message'])
        self.assertIn("the token's scopes do not allow this request", result['steps'][0]['detail'])
        self.assertNotIn('scope does not match', repr(result), "Atlassian's own text is only in the log")

    def test_a_refused_lookup_keeps_the_form_and_its_option(self):
        self.recorder.on('GET', '/_edge/tenant_info', Answer(404, None))
        response = self.admin().post('/config/integrations/new', data=self.form())
        self.assertEqual(response.status_code, 400)
        page = response.get_data(as_text=True)
        self.assertIn('HTTP 404', page)
        self.assertNotIn(TOKEN, page)
        self.assertRegex(page, r'id="jira-scope-gateway" value="gateway" data-connection-scope checked')
        self.assertEqual(self.count(), 0)

    def test_a_plain_cloud_form_posts_as_before(self):
        response = self.admin().post('/config/integrations/new', data=self.form(token_scope=None, name='Plain',
                                                                                 web_url='https://plain.atlassian.net'))
        self.assertEqual(response.status_code, 302, response.get_data(as_text=True)[:2000])
        from models.native import NativeIntegrationConnection
        connection = self.db.session.query(NativeIntegrationConnection).one()
        self.assertIsNone(connection.api_url)
        self.assertEqual(self.recorder.calls, [])
        page = self.admin().get(f'/config/integrations/{connection.id}/edit').get_data(as_text=True)
        self.assertRegex(page, r'id="jira-scope-site" value="site" data-connection-scope checked')
        self.assertNotIn(CLOUD_ID, page)


class ConnectedFeaturesTest(_PageCase):

    def test_the_jira_row_names_the_gateway_and_the_site_and_the_registry_explains_both(self):
        from services.outbound_registry import BY_KEY, evaluate
        self.tenant_info()
        self.save()
        row = next(r for r in evaluate() if r['key'] == 'jira')
        self.assertEqual(row['state'], 'on')
        self.assertIn(f'api.atlassian.com/ex/jira/{CLOUD_ID}/rest/api/3', row['destination'])
        self.assertIn('acme.atlassian.net', row['destination'], 'the cloud id lookup goes to the site at save')
        purpose = str(BY_KEY['jira'].purpose)
        self.assertIn('api.atlassian.com', purpose)
        self.assertIn('_edge/tenant_info', purpose)

    def test_a_plain_cloud_row_is_unchanged(self):
        from services.outbound_registry import evaluate
        self.save(token_scope='site', web_url='https://plain.atlassian.net', name='Plain')
        row = next(r for r in evaluate() if r['key'] == 'jira')
        self.assertEqual(row['destination'], 'plain.atlassian.net/rest/api/3')

    def test_the_network_document_lists_the_gateway(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        text = open(os.path.join(root, 'docs', 'deployment-network.md'), encoding='utf-8').read()
        row = next(line for line in text.splitlines() if line.startswith('| Jira Cloud issues'))
        self.assertIn('api.atlassian.com', row)
        self.assertIn('_edge/tenant_info', row)


class ListTest(_PageCase):

    def test_the_list_row_of_a_scoped_connection_is_a_jira_cloud_one(self):
        self.tenant_info()
        connection = self.save().connection
        listing = self.admin().get('/config/integrations/').get_data(as_text=True)
        row = listing.split(f'data-connection-row="{connection.id}"', 1)[1].split('</tr>', 1)[0]
        self.assertIn('Jira Cloud', row)
        self.assertNotIn(TOKEN, listing)


if __name__ == '__main__':
    logging.disable(logging.NOTSET)
    unittest.main()
