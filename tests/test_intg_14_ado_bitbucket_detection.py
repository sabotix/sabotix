"""INTG-14 part C3: the Azure DevOps and Bitbucket connection tests read what the credential is, and the result card says
what it can do.

- Azure DevOps (PAT and Entra service principal): `GET _apis/connectionData` says who the credential signs in as; with
  Issues on, `GET _apis/wit/fields` (its status only) says whether the work item API answers. A PAT's scopes cannot be
  read and a service principal has none, so `scopes` is "not reported" (never "none"); an answer to the work item probe
  proves reading (read-back), never writing (Issues stays "not confirmed"); a 401 or 403 means no work item access.
- Bitbucket Cloud: a 403 that names scopes (`error.detail.granted` / `required`, community-sourced, so every field is
  optional) is named on the failed step; a passing test asks once for the first listed repository's pull requests, which
  proves Dependency updates, or, when refused, gives the token's `granted` list. Data Center has no scopes.
- A failed detection never fails the test; nothing is stored (K44 a): the audit row and `last_error` carry no scope, name
  or provider text; no credential reaches the card, the audit or a log line.
"""
import json
import logging
import os
import socket
import unittest
from contextlib import contextmanager
from unittest.mock import patch

import requests

from tests import pg_support
from tests.integrations.fake_azure_devops import fixture as ado_fixture
from tests.integrations.fake_bitbucket import fixture as bitbucket_fixture
from tests.integrations.recorder import Answer, Recorder

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

TENANT_ID = '72f988bf-86f1-41af-91ab-2d7cd011db47'
CLIENT_ID = '6731de76-14a6-49ae-97bc-6eba6914391e'
CLIENT_SECRET = 'Qx08Q~INTG14C3pageSecretValue.abcdefghijklmnop'
PAT = 'INTG14C3pagePersonalAccessToken0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHI' + 'AZDO' + 'q7Zt'
ACCESS_TOKEN = 'eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.' + 'A' * 1500 + '.INTG14C3signature0000'
API_TOKEN = 'ATATT3xFfGF0INTG14C3pageApiToken0123456789abcdefghijklmnopqrstuvwxyz=A1B2C3D4'
REPO_TOKEN = 'ATCTT3xFfGF0INTG14C3pageAccessToken0123456789abcdefghijklmnopq=E5F6A7B8'
DC_TOKEN = 'BBDC-INTG14C3pageHttpAccessToken0123456789abcdefghijklmnopqrstuvwxyzAB'
SECRET_TEXT = 'INTG14C3-PROVIDER-TEXT'
PUBLIC_ADDRESS = '203.0.113.31'
LEGACY_ENV = ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN',
              'AZURE_DEVOPS_TOKEN')
CONNECTION_DATA = {'authenticatedUser': {'id': '0b1c2d3e-0000-4000-8000-0000000000aa',
                                         'providerDisplayName': 'Fabrikam Scanner'}}
PR_PATH = '/2.0/repositories/octo-corp/payments-api/pullrequests'


def resolving_to(*addresses):
    def resolve(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (a, port or 443)) for a in addresses]
    return resolve


def again(answer, times=3):
    """A request is tried three times when it gets a 5xx or no answer: script it as many times."""
    return [answer] * times


class _ListHandler(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


@contextmanager
def captured_logs():
    handler = _ListHandler()
    root = logging.getLogger()
    previous = root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    try:
        yield handler.lines
    finally:
        root.removeHandler(handler)
        root.setLevel(previous)


class _Case(unittest.TestCase):
    ADMIN = 'intg14c3-admin'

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
        from services.integrations.scm import azure_devops, bitbucket
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self._clean()
        user = db.session.get(User, self.ADMIN)
        if user is None:
            user = User(id=self.ADMIN, name=self.ADMIN, email=f'{self.ADMIN}@test.example')
            user.role = 'admin'
            db.session.add(user)
        db.session.commit()
        self.user = user
        for target in (patch('services.integrations.netcheck.socket.getaddrinfo',
                             side_effect=resolving_to(PUBLIC_ADDRESS)),
                       patch('services.integrations.http.time.sleep'),
                       patch('services.integrations.scm.azure_devops.MIN_INTERVAL_SECONDS', 0),
                       patch.multiple('services.integrations.scm.bitbucket', CLOUD_MIN_INTERVAL_SECONDS=0,
                                      DC_MIN_INTERVAL_SECONDS=0)):
            target.start()
            self.addCleanup(target.stop)
        azure_devops_auth.forget_tokens()
        azure_devops.reset_pacing()
        bitbucket.reset_pacing()
        self.addCleanup(azure_devops_auth.forget_tokens)
        self.addCleanup(azure_devops.reset_pacing)
        self.addCleanup(bitbucket.reset_pacing)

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

    def admin(self):
        from flask import g
        g.pop('_settings_request_memo', None)
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = self.ADMIN
            sess['_fresh'] = True
        return client

    def run_test(self, row):
        response = self.admin().post(f'/config/integrations/{row.id}/test')
        self.assertEqual(response.status_code, 200)
        self.assert_nothing_secret(response.get_data(as_text=True))
        return response.get_json()

    def assert_nothing_secret(self, text, *more):
        for secret in (PAT, CLIENT_SECRET, ACCESS_TOKEN, ACCESS_TOKEN[40:120], API_TOKEN, REPO_TOKEN, DC_TOKEN,
                       SECRET_TEXT) + more:
            self.assertNotIn(secret, text)

    def assert_nothing_stored(self, row, *names):
        """K44 a: the audit row has the class and the status only; `last_error` carries nothing of the detection."""
        from models import AuditLog
        self.db.session.expire_all()
        audit = '\n'.join(f'{r.action} {r.detail}' for r in AuditLog.query.filter(
            AuditLog.target_type == 'integration_connection').all())
        stored = audit + (row.last_error or '')
        for name in names:
            self.assertNotIn(name, stored)
        self.assert_nothing_secret(stored)

    @staticmethod
    def facts(result):
        return {label: value for label, value in result['facts']}

    @staticmethod
    def states(result):
        return {item['feature']: item['state'] for item in result['features']}

    @staticmethod
    def feature(result, key):
        return next(item for item in result['features'] if item['feature'] == key)


# -- Azure DevOps ------------------------------------------------------------------------------------------------------

class AzureDevOpsTest(_Case):

    def save(self, secret=PAT, **overrides):
        from services.integrations import connections
        from utils.audit import human_actor
        base = {'edition': 'cloud', 'name': 'Fabrikam', 'web_url': 'https://dev.azure.com/fabrikam',
                'auth_kind': 'basic_pat', 'tenant_id': '', 'app_id': '', 'api_version': '', 'ca_bundle_pem': '',
                'scm_enabled': True, 'issues_enabled': False, 'enabled': True}
        base.update(overrides)
        row = connections.save_azure_devops(base, secret, actor=human_actor(self.user)).connection
        self.db.session.commit()
        return row

    def entra(self, **overrides):
        return self.save(secret=CLIENT_SECRET, auth_kind='entra_secret', tenant_id=TENANT_ID, app_id=CLIENT_ID,
                         **overrides)

    def script(self, *, identity=None, fields=None, prefix='/fabrikam', entra=False):
        recorder = Recorder().install(self)
        if entra:
            recorder.on('POST', f'/{TENANT_ID}/oauth2/v2.0/token', Answer(200, {
                'token_type': 'Bearer', 'expires_in': 3599, 'ext_expires_in': 3599, 'access_token': ACCESS_TOKEN}))
        recorder.on('GET', f'{prefix}/_apis/projects', Answer(200, ado_fixture('projects')))
        recorder.on('GET', f'{prefix}/_apis/git/repositories', Answer(200, ado_fixture('repositories')))
        recorder.on('GET', f'{prefix}/_apis/connectionData',
                    *(identity if isinstance(identity, list) else [identity or Answer(200, CONNECTION_DATA)]))
        if fields is not None:
            recorder.on('GET', f'{prefix}/_apis/wit/fields', *(fields if isinstance(fields, list) else [fields]))
        return recorder

    def test_a_pat_says_who_it_is_and_that_its_scopes_cannot_be_read(self):
        row = self.save()
        recorder = self.script()
        with captured_logs() as lines:
            result = self.run_test(row)
        self.assertTrue(result['ok'], result)
        facts = self.facts(result)
        self.assertEqual(facts['Token'], 'Azure DevOps personal access token')
        self.assertEqual(facts['Signed in as'], 'Fabrikam Scanner')
        self.assertIn("does not report a personal access token's scopes", facts['Token scopes'])
        self.assertNotIn('none', facts['Token scopes'].lower(), 'not reported is never "none"')
        self.assertNotIn('Expires', facts)
        states = self.states(result)
        self.assertEqual(states['discovery'], 'ok', 'the project and repository lists the test just read prove it')
        for key in ('refs_tree_file', 'clone', 'dependency_updates'):
            self.assertEqual(states[key], 'unknown', key)
        self.assertEqual((states['issues'], states['readback']), ('off', 'off'))
        self.assertEqual(result['warnings'], [])
        self.assertEqual([call.path for call in recorder.calls], [
            '/fabrikam/_apis/projects', '/fabrikam/_apis/git/repositories', '/fabrikam/_apis/connectionData'],
            'Issues off: no work item probe')
        self.assertEqual(recorder.calls[2].params, {'api-version': '7.1'})
        self.assertTrue(all(call.host == 'dev.azure.com' for call in recorder.calls))
        self.assert_nothing_secret('\n'.join(lines))
        self.assert_nothing_stored(row, 'Fabrikam Scanner', 'Token scopes')

    def test_the_work_item_probe_proves_reading_and_never_writing(self):
        row = self.save(issues_enabled=True)
        recorder = self.script(fields=Answer(200, {'count': 0, 'value': []}))
        result = self.run_test(row)
        self.assertTrue(result['ok'], result)
        states = self.states(result)
        self.assertEqual(states['readback'], 'ok', 'a work item read answered')
        self.assertEqual(states['issues'], 'unknown', 'reading work items does not prove creating them')
        wit = [call for call in recorder.calls if call.path.endswith('/wit/fields')]
        self.assertEqual(len(wit), 1)
        self.assertEqual(wit[0].params, {'api-version': '7.1'})

    def test_a_refused_work_item_probe_is_missing_for_issues_and_readback_and_never_fails_the_test(self):
        for status in (401, 403):
            with self.subTest(status=status):
                row = self.save(issues_enabled=True)
                self.script(fields=Answer(status, {'message': SECRET_TEXT}))
                result = self.run_test(row)
                self.assertTrue(result['ok'], 'a refused probe warns and never fails the test (K41 a)')
                for key in ('issues', 'readback'):
                    item = self.feature(result, key)
                    self.assertEqual((item['state'], item['dot']), ('missing', 'var(--sev-high)'), key)
                self.assertEqual(self.states(result)['discovery'], 'ok')
                self.db.session.query(type(row)).delete()
                self.db.session.commit()

    def test_a_work_item_probe_that_says_neither_leaves_everything_unconfirmed(self):
        for answer in (Answer(404, {'message': SECRET_TEXT}), Answer(200, '<!DOCTYPE html><html>sign in</html>',
                                                                      {'Content-Type': 'text/html'}),
                       Answer(302, '', {'Location': 'https://login.example/'})):
            with self.subTest(status=answer.status):
                row = self.save(issues_enabled=True)
                self.script(fields=answer)
                result = self.run_test(row)
                self.assertTrue(result['ok'], result)
                states = self.states(result)
                self.assertEqual((states['issues'], states['readback']), ('unknown', 'unknown'))
                self.db.session.query(type(row)).delete()
                self.db.session.commit()

    def test_an_entra_service_principal_has_no_scopes_and_is_bearer_authenticated(self):
        row = self.entra(issues_enabled=True)
        recorder = self.script(entra=True, fields=Answer(200, {'count': 0, 'value': []}))
        with captured_logs() as lines:
            result = self.run_test(row)
        self.assertTrue(result['ok'], result)
        facts = self.facts(result)
        self.assertEqual(facts['Token'], 'Microsoft Entra service principal')
        self.assertEqual(facts['Signed in as'], 'Fabrikam Scanner')
        self.assertIn('a service principal has no scopes', facts['Token scopes'])
        self.assertIn('access level and group membership', facts['Token scopes'])
        self.assertEqual(self.states(result)['discovery'], 'ok')
        for call in recorder.calls[1:]:
            self.assertTrue(call.credential_is('Authorization', f'Bearer {ACCESS_TOKEN}'), call.path)
        self.assertEqual([call.path for call in recorder.calls][-2:],
                         ['/fabrikam/_apis/connectionData', '/fabrikam/_apis/wit/fields'])
        self.assert_nothing_secret('\n'.join(lines))
        self.assert_nothing_stored(row, 'Fabrikam Scanner')

    def test_a_connection_data_that_fails_never_fails_the_test(self):
        cases = (('401', [Answer(401, {'message': SECRET_TEXT})]), ('403', [Answer(403, {'message': SECRET_TEXT})]),
                 ('404', [Answer(404, {'message': SECRET_TEXT})]),
                 ('500', again(Answer(500, {'message': SECRET_TEXT}))),
                 ('html', [Answer(200, '<!DOCTYPE html><html>sign in</html>', {'Content-Type': 'text/html'})]),
                 ('not json', [Answer(200, 'plain text', {'Content-Type': 'text/plain'})]),
                 ('no user', [Answer(200, {'authenticatedUser': 'nobody'})]),
                 ('no name', [Answer(200, {'authenticatedUser': {'id': 'x', 'providerDisplayName': '  '}})]),
                 ('no answer', again(requests.ConnectionError('refused'))))
        for label, identity in cases:
            with self.subTest(case=label):
                row = self.save()
                self.script(identity=identity)
                with captured_logs() as lines:
                    result = self.run_test(row)
                self.assertTrue(result['ok'], result)
                facts = self.facts(result)
                self.assertNotIn('Signed in as', facts)
                self.assertEqual(facts['Token'], 'Azure DevOps personal access token', 'the kind is still said')
                self.assertEqual(self.states(result)['discovery'], 'ok')
                self.assertNotIn(SECRET_TEXT, '\n'.join(lines), 'only the path and the status are logged')
                self.db.session.query(type(row)).delete()
                self.db.session.commit()

    def test_a_400_for_the_api_version_is_asked_again_as_a_preview(self):
        row = self.save()
        recorder = self.script(identity=[Answer(400, {'message': 'VssVersionOutOfRange'}),
                                         Answer(200, CONNECTION_DATA)])
        result = self.run_test(row)
        self.assertEqual(self.facts(result)['Signed in as'], 'Fabrikam Scanner')
        asked = [call.params['api-version'] for call in recorder.calls if call.path.endswith('/connectionData')]
        self.assertEqual(asked, ['7.1', '7.1-preview'])

    def test_a_server_asks_with_its_own_api_version(self):
        row = self.save(edition='self_hosted', web_url='https://tfs.corp.example/tfs/DefaultCollection',
                        api_version='7.0')
        recorder = self.script(prefix='/tfs/DefaultCollection')
        result = self.run_test(row)
        self.assertTrue(result['ok'], result)
        self.assertEqual(self.facts(result)['Signed in as'], 'Fabrikam Scanner')
        identity = [call for call in recorder.calls if call.path.endswith('/connectionData')][0]
        self.assertEqual(identity.params, {'api-version': '7.0'})
        self.assertEqual(identity.host, 'tfs.corp.example')


# -- Bitbucket ---------------------------------------------------------------------------------------------------------

class BitbucketTest(_Case):

    def save(self, secret=API_TOKEN, **overrides):
        from services.integrations import connections
        from utils.audit import human_actor
        base = {'edition': 'cloud', 'name': 'Octo Bitbucket', 'web_url': 'https://bitbucket.org/octo-corp',
                'api_url': '', 'auth_kind': 'bitbucket_api_token', 'ca_bundle_pem': '', 'scm_enabled': True,
                'issues_enabled': False, 'enabled': True}
        base.update(overrides)
        row = connections.save_bitbucket(base, secret, actor=human_actor(self.user)).connection
        self.db.session.commit()
        return row

    def access_token(self):
        return self.save(secret=REPO_TOKEN, auth_kind='bitbucket_access_token')

    def datacenter(self):
        return self.save(secret=DC_TOKEN, edition='self_hosted', name='Corp Bitbucket',
                         web_url='https://git.corp.example/bitbucket', auth_kind='bitbucket_http_token')

    def script(self, pull_requests=None, *, workspace=None, repositories=None, user=True):
        recorder = Recorder().install(self)
        if user:
            recorder.on('GET', '/2.0/user', Answer(200, bitbucket_fixture('cloud_user')))
        recorder.on('GET', '/2.0/workspaces/octo-corp', workspace or Answer(200, bitbucket_fixture('cloud_workspace')))
        recorder.on('GET', '/2.0/repositories/octo-corp', repositories or Answer(
            200, bitbucket_fixture('cloud_repositories')))
        if pull_requests is not None:
            recorder.on('GET', PR_PATH, *(pull_requests if isinstance(pull_requests, list) else [pull_requests]))
        return recorder

    @staticmethod
    def refusal(granted=..., required=..., message='Your credentials lack one or more required privilege scopes.'):
        detail = {}
        if granted is not ...:
            detail['granted'] = granted
        if required is not ...:
            detail['required'] = required
        error = {'message': message}
        if detail:
            error['detail'] = detail
        return Answer(403, {'type': 'error', 'error': error})

    def test_an_answered_pull_request_probe_proves_dependency_updates_and_nothing_else(self):
        row = self.save()
        recorder = self.script(Answer(200, {'values': [], 'pagelen': 1}))
        with captured_logs() as lines:
            result = self.run_test(row)
        self.assertTrue(result['ok'], result)
        facts = self.facts(result)
        self.assertEqual(facts['Token'], 'Atlassian API token')
        self.assertEqual(facts['Signed in as'], 'Octo Bot')
        self.assertIn("does not list a token's scopes", facts['Token scopes'])
        states = self.states(result)
        self.assertEqual((states['discovery'], states['dependency_updates']), ('ok', 'ok'))
        self.assertEqual((states['refs_tree_file'], states['clone']), ('unknown', 'unknown'))
        self.assertEqual(result['warnings'], [])
        self.assertEqual([call.path for call in recorder.calls],
                         ['/2.0/user', '/2.0/workspaces/octo-corp', '/2.0/repositories/octo-corp', PR_PATH])
        self.assertEqual(recorder.calls[3].params, {'pagelen': '1'})
        self.assertTrue(all(call.credential_is('Authorization', f'Bearer {API_TOKEN}') for call in recorder.calls))
        self.assertTrue(all(call.host == 'api.bitbucket.org' for call in recorder.calls))
        self.assert_nothing_secret('\n'.join(lines))
        self.assert_nothing_stored(row, 'Octo Bot', 'Token scopes')

    def test_a_refused_pull_request_probe_gives_the_granted_scopes_and_the_missing_feature(self):
        row = self.save()
        self.script(self.refusal(granted=['read:repository:bitbucket', 'read:workspace:bitbucket',
                                          'write:repository:bitbucket'],
                                 required=['read:pullrequest:bitbucket']))
        result = self.run_test(row)
        self.assertTrue(result['ok'], 'a missing scope warns and never fails the test (K41 a)')
        self.assertEqual(self.facts(result)['Token scopes'],
                         'read:repository:bitbucket, read:workspace:bitbucket, write:repository:bitbucket')
        states = self.states(result)
        self.assertEqual(states['dependency_updates'], 'missing')
        self.assertEqual(self.feature(result, 'dependency_updates')['dot'], 'var(--sev-high)')
        self.assertEqual((states['refs_tree_file'], states['clone']), ('ok', 'ok'), 'the granted list has it')
        self.assertEqual(len(result['warnings']), 1)
        self.assertIn('write:repository:bitbucket', result['warnings'][0])

    def test_a_refusal_without_the_granted_field_is_tolerated_and_scopes_stay_not_reported(self):
        for answer in (self.refusal(),                                           # no detail at all
                       self.refusal(required=['read:pullrequest:bitbucket']),   # no granted
                       self.refusal(granted='everything', required=7),          # fields of the wrong type
                       Answer(403, {'unexpected': ['shape']}),
                       Answer(403, 'Forbidden', {'Content-Type': 'text/plain'}),
                       Answer(403, ['not', 'an', 'object'])):
            with self.subTest(body=answer.body):
                row = self.save()
                self.script(answer)
                result = self.run_test(row)
                self.assertTrue(result['ok'], result)
                self.assertIn("does not list a token's scopes", self.facts(result)['Token scopes'])
                self.assertEqual(self.states(result)['dependency_updates'], 'missing', 'the provider refused it')
                self.assertEqual(self.states(result)['refs_tree_file'], 'unknown')
                self.db.session.query(type(row)).delete()
                self.db.session.commit()

    def test_only_text_shaped_like_a_scope_is_taken_from_an_answer(self):
        row = self.save()
        self.script(self.refusal(granted=['read:repository:bitbucket', '<script>alert(1)</script>', 'Not A Scope',
                                          'x' * 300, 5, None, 'read:repository:bitbucket', SECRET_TEXT],
                                 required=['read:pullrequest:bitbucket']))
        result = self.run_test(row)
        self.assertEqual(self.facts(result)['Token scopes'], 'read:repository:bitbucket')

    def test_a_probe_that_says_neither_leaves_dependency_updates_unconfirmed(self):
        cases = (('404', [Answer(404, {'type': 'error', 'error': {'message': SECRET_TEXT}})]),
                 ('401', [Answer(401, {'type': 'error', 'error': {'message': SECRET_TEXT}})]),
                 ('html', [Answer(200, '<!DOCTYPE html><html>x</html>', {'Content-Type': 'text/html'})]),
                 ('500', again(Answer(500, {'message': SECRET_TEXT}))),
                 ('no answer', again(requests.ConnectionError('refused'))))
        for label, answers in cases:
            with self.subTest(case=label):
                row = self.save()
                self.script(answers)
                with captured_logs() as lines:
                    result = self.run_test(row)
                self.assertTrue(result['ok'], result)
                self.assertEqual(self.states(result)['dependency_updates'], 'unknown')
                self.assertEqual(self.states(result)['discovery'], 'ok')
                self.assertNotIn(SECRET_TEXT, '\n'.join(lines), 'only the path and the status are logged')
                self.db.session.query(type(row)).delete()
                self.db.session.commit()

    def test_no_listed_repository_no_probe(self):
        row = self.save()
        recorder = self.script(repositories=Answer(200, {'pagelen': 1, 'size': 0, 'page': 1, 'values': []}))
        result = self.run_test(row)
        self.assertTrue(result['ok'], result)
        self.assertEqual(len(recorder.calls), 3)
        self.assertEqual(self.states(result)['dependency_updates'], 'unknown')

    def test_a_repository_slug_that_is_not_a_slug_is_not_asked(self):
        row = self.save()
        values = [{'slug': '../../admin', 'uuid': '{x}'}]
        recorder = self.script(repositories=Answer(200, {'pagelen': 1, 'size': 1, 'page': 1, 'values': values}))
        self.assertTrue(self.run_test(row)['ok'])
        self.assertEqual(len(recorder.calls), 3)

    def test_an_access_token_that_cannot_read_its_workspace_is_not_a_failure_and_not_discovery_proof(self):
        row = self.access_token()
        recorder = self.script(Answer(200, {'values': []}), user=False,
                               workspace=Answer(403, bitbucket_fixture('cloud_error_403')))
        result = self.run_test(row)
        self.assertTrue(result['ok'], result)
        facts = self.facts(result)
        self.assertEqual(facts['Token'], 'Bitbucket access token')
        self.assertNotIn('Signed in as', facts, 'an access token is not a user')
        states = self.states(result)
        self.assertEqual(states['discovery'], 'unknown', 'the workspace could not be read')
        self.assertEqual(states['dependency_updates'], 'ok')
        self.assertTrue(all(call.credential_is('Authorization', f'Bearer {REPO_TOKEN}') for call in recorder.calls))

    def test_a_scope_refusal_is_named_on_the_failed_step_and_not_stored(self):
        row = self.save()
        recorder = self.script(workspace=Answer(403, bitbucket_fixture('cloud_error_403')))
        with captured_logs() as lines:
            result = self.run_test(row)
        self.assertFalse(result['ok'])
        self.assertEqual(result['error_class'], 'forbidden')
        self.assertIn('the token\'s scopes are not enough', result['message'], 'the failure sentence is unchanged')
        failed = result['steps'][-1]
        self.assertEqual(failed['title'], 'Workspace not readable')
        self.assertIn("the token's scopes do not allow this request", failed['detail'])
        self.assertIn('missing: account', failed['detail'])
        self.assertIn('granted: repository', failed['detail'])
        self.assertEqual((result['features'], result['warnings']), ([], []))
        self.assertEqual(len(recorder.calls), 2, 'no probe after a failed step')
        self.assertNotIn('account', result['message'])
        self.assert_nothing_stored(row, 'account', 'granted')
        self.assert_nothing_secret('\n'.join(lines))

    def test_a_403_that_names_no_scope_says_nothing_of_scopes(self):
        for body in (self.refusal(message='You do not have access to this workspace').body,
                     {'type': 'error', 'error': {'message': SECRET_TEXT}}, 'Forbidden', ['x']):
            with self.subTest(body=body):
                row = self.save()
                self.script(workspace=Answer(403, body))
                result = self.run_test(row)
                self.assertFalse(result['ok'])
                self.assertNotIn('scopes do not allow', result['steps'][-1]['detail'])
                self.assertNotIn('missing:', result['steps'][-1]['detail'])
                self.db.session.query(type(row)).delete()
                self.db.session.commit()

    def test_a_scope_refusal_with_only_the_message_is_a_scope_error_without_names(self):
        row = self.save()
        self.script(workspace=self.refusal())
        result = self.run_test(row)
        detail = result['steps'][-1]['detail']
        self.assertIn("the token's scopes do not allow this request", detail)
        self.assertNotIn('missing:', detail)

    def test_data_center_has_no_scopes_and_asks_nothing_more(self):
        row = self.datacenter()
        recorder = Recorder().install(self)
        recorder.on('GET', '/bitbucket/rest/api/latest/application-properties',
                    Answer(200, bitbucket_fixture('dc_application_properties')))
        recorder.on('GET', '/bitbucket/rest/api/latest/projects', Answer(200, bitbucket_fixture('dc_projects')))
        recorder.on('GET', '/bitbucket/rest/api/latest/repos', Answer(200, bitbucket_fixture('dc_repos')))
        result = self.run_test(row)
        self.assertTrue(result['ok'], result)
        self.assertEqual(len(recorder.calls), 3)
        facts = self.facts(result)
        self.assertEqual(facts['Token'], 'Bitbucket HTTP access token')
        self.assertIn('reports no permissions for an HTTP access token', facts['Token scopes'])
        self.assertNotIn('Signed in as', facts)
        states = self.states(result)
        self.assertEqual(states['discovery'], 'ok', 'the project and the repository steps passed')
        self.assertEqual((states['refs_tree_file'], states['clone'], states['dependency_updates']),
                         ('unknown', 'unknown', 'unknown'))
        self.assertEqual(result['warnings'], [])


class PayloadTest(_Case):
    """The card's JSON is plain text for `textContent`: what a provider sent is eager text, never a lazy string (which
    Jinja would render unescaped) and never markup the page interprets."""

    def test_provider_strings_are_eager_text(self):
        from datetime import datetime, timezone

        from flask_babel import LazyString

        from routes.integration_connections import _token_facts
        for provider, detected in (
                ('azure_devops', {'token_kind': 'pat', 'login': '<b>x</b>', 'scopes': None}),
                ('azure_devops', {'token_kind': 'entra', 'login': '<b>x</b>', 'scopes': None}),
                ('bitbucket', {'token_kind': 'api_token', 'login': '<b>x</b>', 'scopes': ['read:repository:bitbucket']}),
                ('bitbucket', {'token_kind': 'access_token', 'login': None, 'scopes': None}),
                ('bitbucket', {'token_kind': 'http_token', 'login': None, 'scopes': None})):
            with self.subTest(kind=detected['token_kind']), self.app.test_request_context():
                facts = _token_facts(detected, datetime.now(timezone.utc), provider)
                for label, value in facts:
                    self.assertNotIsInstance(label, LazyString)
                    self.assertNotIsInstance(value, LazyString)
                    json.dumps([label, value])
                self.assertEqual(facts[-1][0], 'Token scopes')


if __name__ == '__main__':
    unittest.main()
