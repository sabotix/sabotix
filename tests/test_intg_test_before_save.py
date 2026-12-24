"""Test before save: an integration connection's form can be tested before it is saved
(routes/integration_connections.check_unsaved_connection, `POST /config/integrations/test-unsaved` and
`/<id>/test-unsaved`).

- The unsaved form is tested by the same check as a saved connection (`connections.run_test`), and nothing is written:
  no connection row, no credential setting; only the audit row `integration_connection_test_unsaved`, by a human actor.
- On an existing connection's form an empty credential field means the stored credential (the save's rule); "clear"
  means none, and a changed origin asks for it again, as the save does.
- Admin only (the save's role), under CSRF.
- The address is refused by the save's own rules (https only, loopback / link-local / metadata refused, after DNS too):
  the test answers 400 with the sentence the save shows, and sends nothing.
- No exception text, no provider body and no credential reaches the answer or the log.
- The button: on the add and the edit form; disabled with the missing fields named until the fields its provider,
  edition and credential kind need are filled; on an edit form with a stored credential it starts enabled. The fields
  the page script reads (`data-test-required`) are enabled exactly for the chosen kind.
"""
import logging
import os
import re
import socket
import unittest
from html import unescape
from html.parser import HTMLParser
from unittest.mock import patch

from markupsafe import escape

from tests import pg_support
from tests.integrations.recorder import Answer, Recorder

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

TOKEN = 'glpat-tbs-unsaved-token'
STORED_TOKEN = 'glpat-TBS-STORED-8b20'
BITBUCKET_TOKEN = 'ATATT3xFfGF0-TBS-BITBUCKET-TOKEN-61c0'
SECRET_TEXT = 'TBS-PROVIDER-BODY-TEXT'
PUBLIC_ADDRESS = '203.0.113.10'
LEGACY_ENV = ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN',
              'AZURE_DEVOPS_TOKEN')
UNSAVED_URL = '/config/integrations/test-unsaved'


def resolving_to(*addresses):
    """A `getaddrinfo` stand-in: every name resolves to `addresses` (no DNS is asked in the suite)."""
    def resolve(host, port, *args, **kwargs):
        return [(socket.AF_INET6 if ':' in a else socket.AF_INET, socket.SOCK_STREAM, 6, '', (a, port or 443))
                for a in addresses]
    return resolve


class _Fields(HTMLParser):
    """The page's `data-test-required` fields ({id: enabled}) and its test-before-save button's attributes."""

    def __init__(self):
        super().__init__()
        self.required = {}
        self.button = None
        self.reason = None
        self._in_reason = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if 'data-test-required' in attrs:
            self.required[attrs.get('id')] = 'disabled' not in attrs
        if tag == 'button' and 'data-integration-test-form' in attrs:
            self.button = attrs
        if 'data-integration-test-reason' in attrs:
            self.reason = {'attrs': attrs, 'text': ''}
            self._in_reason = True

    def handle_endtag(self, tag):
        if tag == 'span':
            self._in_reason = False

    def handle_data(self, data):
        if self._in_reason and self.reason is not None:
            self.reason['text'] += data


def fields_of(page):
    parser = _Fields()
    parser.feed(page)
    return parser


class _Case(unittest.TestCase):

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
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self._clean()
        for user_id, role in (('tbs-admin', 'admin'), ('tbs-secadmin', 'sec_admin'), ('tbs-dev', 'developer')):
            from models import User
            if not db.session.get(User, user_id):
                user = User(id=user_id, name=user_id, email=f'{user_id}@test.example')
                user.role = role
                db.session.add(user)
        db.session.commit()
        self.resolver = patch('services.integrations.netcheck.socket.getaddrinfo',
                              side_effect=resolving_to(PUBLIC_ADDRESS))
        self.resolver.start()
        # Looked up at the end: one test puts another resolver in its place, and that is the one to stop.
        self.addCleanup(lambda: self.resolver.stop())

    def tearDown(self):
        self.db.session.rollback()
        self._clean()
        self.db.session.remove()
        self.ctx.pop()

    def _clean(self):
        from models import AuditLog, SystemSetting
        from models.native import NativeIntegrationConnection
        self.db.session.query(NativeIntegrationConnection).delete()
        self.db.session.query(SystemSetting).filter(
            SystemSetting.key.like('INTEGRATION_CONNECTION_%') | SystemSetting.key.in_(LEGACY_ENV)).delete(
            synchronize_session=False)
        self.db.session.query(AuditLog).filter(AuditLog.target_type == 'integration_connection').delete()
        self.db.session.commit()

    def client_as(self, user_id):
        from flask import g
        g.pop('_settings_request_memo', None)
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = user_id
            sess['_fresh'] = True
        return client

    def admin(self):
        return self.client_as('tbs-admin')

    def form(self, **overrides):
        data = {'provider': 'gitlab', 'edition': 'self_hosted', 'name': 'Company GitLab',
                'web_url': 'https://gitlab.corp.example', 'api_url': '', 'auth_kind': 'private_token',
                'secret': TOKEN, 'ca_bundle_pem': '', 'scm_enabled': '1', 'issues_enabled': '1', 'enabled': '1'}
        data.update(overrides)
        return {k: v for k, v in data.items() if v is not None}

    def save_stored(self, client):
        """A saved GitLab connection whose stored credential is `STORED_TOKEN`."""
        response = client.post('/config/integrations/new', data=self.form(secret=STORED_TOKEN))
        self.assertEqual(response.status_code, 302)
        return self.connections()[0]

    def connections(self):
        from models.native import NativeIntegrationConnection
        self.db.session.expire_all()
        return self.db.session.query(NativeIntegrationConnection).order_by(NativeIntegrationConnection.id).all()

    def secret_settings(self):
        from models import SystemSetting
        self.db.session.expire_all()
        return sorted(row.key for row in self.db.session.query(SystemSetting).filter(
            SystemSetting.key.like('INTEGRATION_CONNECTION_%')))

    def audit(self, action=None):
        from models import AuditLog
        self.db.session.expire_all()
        query = AuditLog.query.filter(AuditLog.target_type == 'integration_connection')
        if action:
            query = query.filter(AuditLog.action == action)
        return query.order_by(AuditLog.id).all()

    def recorder(self):
        return Recorder().install(self)

    def gitlab_ok(self, recorder):
        recorder.on('GET', '/api/v4/projects', Answer(200, [{'id': 1}], {'X-Total': '3'}))
        recorder.on('GET', '/api/v4/user', Answer(404, {'message': '404 Not Found'}))
        recorder.on('GET', '/api/v4/personal_access_tokens/self', Answer(404, {'message': '404 Not Found'}))

    def assert_no_secret(self, response, *secrets):
        body = response.get_data(as_text=True)
        for secret in secrets or (TOKEN, STORED_TOKEN, BITBUCKET_TOKEN):
            self.assertFalse(secret in body, 'a credential came back in the answer')


class UnsavedTestTest(_Case):

    def test_an_unsaved_form_is_tested_by_the_same_check_and_nothing_is_written(self):
        from services.integrations import connections
        recorder = self.recorder()
        self.gitlab_ok(recorder)
        with patch.object(connections, 'run_test', wraps=connections.run_test) as run_test:
            response = self.admin().post(UNSAVED_URL, data=self.form())
        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertTrue(result['ok'])
        self.assertEqual((result['label'], result['status']), ('OK', 200))
        self.assertEqual(run_test.call_count, 1)
        tested = run_test.call_args.args[0]
        self.assertEqual((tested.id, tested.provider, tested.host, tested.web_url, tested.secret_setting_key),
                         (None, 'gitlab', 'gitlab.corp.example', 'https://gitlab.corp.example', None))
        self.assertTrue(run_test.call_args.kwargs['secret'] == TOKEN, 'the typed credential is tested')
        self.assertEqual([(c.method, c.host, c.path) for c in recorder.calls],
                         [('GET', 'gitlab.corp.example', '/api/v4/projects'),
                          ('GET', 'gitlab.corp.example', '/api/v4/user'),
                          ('GET', 'gitlab.corp.example', '/api/v4/personal_access_tokens/self')])
        for sent in recorder.calls:
            self.assertTrue(sent.credential_is('PRIVATE-TOKEN', TOKEN))
            self.assertIs(sent.options.get('allow_redirects'), False)
        self.assertEqual(self.connections(), [], 'no connection row')
        self.assertEqual(self.secret_settings(), [], 'no credential setting')
        rows = self.audit()
        self.assertEqual([row.action for row in rows], ['integration_connection_test_unsaved'])
        self.assertEqual((rows[0].actor_type, rows[0].user_id), ('human', 'tbs-admin'))
        self.assertIsNone(rows[0].target_id)
        self.assertIn('not saved: ok', rows[0].detail)
        self.assertNotIn(TOKEN, rows[0].detail)
        self.assert_no_secret(response)

    def test_a_service_saved_provider_is_validated_by_its_save_rules_and_tested_by_run_test(self):
        from services.integrations import connections
        from services.integrations.errors import IntegrationResult
        form = self.form(provider='bitbucket', edition='cloud', name='Bitbucket', web_url='https://bitbucket.org/acme',
                         auth_kind='bitbucket_api_token', secret=BITBUCKET_TOKEN, issues_enabled=None)
        with patch.object(connections, 'run_test', return_value=IntegrationResult(ok=True, status=200)) as run_test:
            response = self.admin().post(UNSAVED_URL, data=form)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()['ok'])
        tested = run_test.call_args.args[0]
        self.assertEqual((tested.id, tested.provider, tested.edition, tested.host, tested.api_url),
                         (None, 'bitbucket', 'cloud', 'bitbucket.org', None))
        self.assertTrue(run_test.call_args.kwargs['secret'] == BITBUCKET_TOKEN)
        self.assertEqual((self.connections(), self.secret_settings()), ([], []))
        self.assert_no_secret(response)

    def test_the_edit_form_uses_the_stored_credential_when_the_field_is_empty(self):
        client = self.admin()
        connection = self.save_stored(client)
        recorder = self.recorder()
        self.gitlab_ok(recorder)
        response = client.post(f'/config/integrations/{connection.id}/test-unsaved',
                               data=self.form(secret='', name='Renamed on the form'))
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()['ok'])
        self.assertTrue(recorder.calls)
        for sent in recorder.calls:
            self.assertTrue(sent.credential_is('PRIVATE-TOKEN', STORED_TOKEN), 'the stored credential is used')
        saved = self.connections()[0]
        self.assertEqual(saved.name, 'Company GitLab', 'the form was not saved')
        self.assertIsNone(saved.last_ok_at, "an unsaved test is not the saved connection's last test")
        rows = self.audit('integration_connection_test_unsaved')
        self.assertEqual([row.target_id for row in rows], [str(connection.id)])
        self.assert_no_secret(response)

    def test_a_typed_credential_wins_on_the_edit_form(self):
        client = self.admin()
        connection = self.save_stored(client)
        recorder = self.recorder()
        self.gitlab_ok(recorder)
        client.post(f'/config/integrations/{connection.id}/test-unsaved', data=self.form(secret=TOKEN))
        for sent in recorder.calls:
            self.assertTrue(sent.credential_is('PRIVATE-TOKEN', TOKEN))
        from models import SystemSetting
        self.db.session.expire_all()
        self.assertTrue(self.db.session.get(SystemSetting, connection.secret_setting_key).value == STORED_TOKEN,
                        'the stored credential is unchanged')

    def test_clear_means_no_credential_and_nothing_is_called(self):
        client = self.admin()
        connection = self.save_stored(client)
        recorder = self.recorder()
        result = client.post(f'/config/integrations/{connection.id}/test-unsaved',
                             data=self.form(secret='', clear_secret='1')).get_json()
        self.assertEqual((result['ok'], result['error_class']), (False, 'not_configured'))
        self.assertEqual(recorder.calls, [])
        self.assertEqual(self.secret_settings(), [connection.secret_setting_key], 'the credential is not cleared')

    def test_the_stored_credential_is_not_sent_to_a_changed_origin(self):
        from services.integrations import connections
        client = self.admin()
        connection = self.save_stored(client)
        recorder = self.recorder()
        response = client.post(f'/config/integrations/{connection.id}/test-unsaved',
                               data=self.form(secret='', web_url='https://gitlab.other.example'))
        self.assertEqual(response.status_code, 400)
        with self.app.test_request_context():
            sentence = connections.origin_changed_problem()
        self.assertIn(sentence, response.get_json()['problems'])
        self.assertEqual(recorder.calls, [])


class UnsavedKeyTest(_Case):
    """INTG-TBS-F1: an add form's test has no id; it gets its own pacing and cache key, never `legacy:<provider>`."""

    def _tested_by(self, client, url, **overrides):
        """POST the form with `run_test` replaced by a stand-in that mints state the way a real test would (a pacer's
        turn, an installation token and an Entra token under the test's own cache keys); returns the tested row."""
        from datetime import datetime, timedelta, timezone
        from services.integrations import azure_devops_auth, connections, github_app
        from services.integrations.errors import IntegrationResult
        from services.integrations.scm import _common
        seen = []

        def run_test(tested, **kwargs):
            seen.append(tested)
            _common.Pacer(tested.key).wait_turn()
            later = datetime.now(timezone.utc) + timedelta(hours=1)
            seen.append(('keys', github_app.cache_key(tested, 'pem', _Profile),
                         azure_devops_auth.cache_key(tested, 'x')))
            github_app.keep_token(seen[-1][1], github_app.InstallationToken('t-gh', later))
            azure_devops_auth.keep_token(seen[-1][2], azure_devops_auth.EntraToken('t-az', later, 3600))
            return IntegrationResult(ok=True, status=200)

        with patch.object(connections, 'run_test', side_effect=run_test):
            response = client.post(url, data=self.form(**overrides))
        self.assertEqual(response.status_code, 200)
        return seen[0], seen[1][1:]

    def setUp(self):
        super().setUp()
        from datetime import datetime, timedelta, timezone
        from services.integrations import azure_devops_auth, github_app
        from services.integrations.scm import _common
        later = datetime.now(timezone.utc) + timedelta(hours=1)
        # Another connection's state, and the bridge's: nothing an unsaved test does may read or change them.
        self.other_gh = (7, None, '', None, '', '', 'd', 'p')
        self.other_az = (7, None, '', '', None, 'd')
        github_app.keep_token(self.other_gh, github_app.InstallationToken('t-other', later))
        azure_devops_auth.keep_token(self.other_az, azure_devops_auth.EntraToken('t-other', later, 3600))
        _common._PACE['legacy:gitlab'] = {'cooldown_until': 12345.0, 'next_at': None}
        _common._PACE['7'] = {'cooldown_until': None, 'next_at': 99.0}
        self.addCleanup(self._forget)

    def _forget(self):
        from services.integrations import azure_devops_auth, github_app
        from services.integrations.scm import _common
        github_app.forget_tokens(7)
        azure_devops_auth.forget_tokens(7)
        _common._PACE.clear()

    def test_two_add_form_tests_have_their_own_keys_and_neither_is_the_legacy_one(self):
        from services.integrations import connections
        client = self.admin()
        first, _ = self._tested_by(client, UNSAVED_URL)
        second, _ = self._tested_by(client, UNSAVED_URL)
        self.assertIsNone(first.id)
        self.assertRegex(first.key, r'^unsaved:gitlab:[0-9a-f]{32}$')
        self.assertRegex(second.key, r'^unsaved:gitlab:[0-9a-f]{32}$')
        self.assertNotEqual(first.key, second.key)
        for tested in (first, second):
            self.assertNotIn(tested.key, ('None', 'legacy:gitlab'))
            with connections.http_for(tested, secret=TOKEN) as http:
                self.assertEqual(http.key, tested.key, 'the HTTP layer uses the same key as the pacers')

    def test_an_add_form_test_leaves_the_legacy_and_other_connections_state_alone(self):
        from services.integrations import azure_devops_auth, github_app
        from services.integrations.scm import _common
        tested, keys = self._tested_by(self.admin(), UNSAVED_URL)
        self.assertEqual(_common._PACE['legacy:gitlab'], {'cooldown_until': 12345.0, 'next_at': None})
        self.assertEqual(_common._PACE['7'], {'cooldown_until': None, 'next_at': 99.0})
        self.assertNotIn(tested.key, _common._PACE, 'the test paced under its own key, and the entry went with it')
        self.assertNotIn('None', _common._PACE)
        self.assertEqual(github_app.cached_token(self.other_gh).token, 't-other')
        self.assertEqual(azure_devops_auth.cached_token(self.other_az).token, 't-other')
        self.assertEqual(keys[0][0], tested.unsaved_key)
        self.assertEqual(keys[1][0], tested.unsaved_key)

    def test_no_token_minted_by_an_add_form_test_is_kept(self):
        from services.integrations import azure_devops_auth, github_app
        _tested, keys = self._tested_by(self.admin(), UNSAVED_URL)
        self.assertIsNone(github_app.cached_token(keys[0]))
        self.assertIsNone(azure_devops_auth.cached_token(keys[1]))
        self.assertEqual(sorted(k[0] for k in github_app._TOKENS), [7])
        self.assertEqual(sorted(k[0] for k in azure_devops_auth._TOKENS), [7])

    def test_the_edit_form_test_still_shares_pacing_with_the_saved_row(self):
        from services.integrations import github_app
        from services.integrations import connections
        client = self.admin()
        connection = self.save_stored(client)
        tested, keys = self._tested_by(client, f'/config/integrations/{connection.id}/test-unsaved', secret='')
        self.assertEqual((tested.id, tested.unsaved_key, tested.key), (connection.id, None, str(connection.id)))
        with connections.http_for(tested, secret=STORED_TOKEN) as http:
            self.assertEqual(http.key, str(connection.id))
        self.assertEqual(keys[0][0], connection.id)
        self.assertIsNotNone(github_app.cached_token(keys[0]),
                             "an edit form's tokens are not dropped here: they age out, as before")
        github_app.forget_tokens(connection.id)


class _Profile:
    key = 'profile'


class GuardTest(_Case):

    def test_only_an_admin_may_test(self):
        recorder = self.recorder()
        for user_id in ('tbs-secadmin', 'tbs-dev'):
            response = self.client_as(user_id).post(UNSAVED_URL, data=self.form())
            self.assertEqual(response.status_code, 302, user_id)
            self.assert_no_secret(response)
        anonymous = self.app.test_client().post(UNSAVED_URL, data=self.form())
        self.assertIn(anonymous.status_code, (302, 401))
        self.assertEqual(recorder.calls, [], 'nothing is called for a refused user')
        self.assertEqual(self.audit(), [])

    def test_the_test_needs_the_csrf_token(self):
        self.app.config['WTF_CSRF_ENABLED'] = True
        self.addCleanup(self.app.config.__setitem__, 'WTF_CSRF_ENABLED', False)
        client = self.admin()
        recorder = self.recorder()
        self.assertEqual(client.post(UNSAVED_URL, data=self.form()).status_code, 400)
        self.assertEqual(recorder.calls, [])
        page = client.get('/config/integrations/new').get_data(as_text=True)
        token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
        self.gitlab_ok(recorder)
        response = client.post(UNSAVED_URL, data=dict(self.form(), csrf_token=token))
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()['ok'])

    def test_addresses_are_refused_as_the_save_refuses_them(self):
        client = self.admin()
        recorder = self.recorder()
        cases = [('http://gitlab.corp.example', None), ('https://127.0.0.1', None),
                 ('https://169.254.169.254', None), ('https://user:pw@gitlab.corp.example', None),
                 ('https://gitlab.inside.example', '127.0.0.1')]
        for address, resolves_to in cases:
            with self.subTest(address=address):
                if resolves_to:
                    self.resolver.stop()
                    self.resolver = patch('services.integrations.netcheck.socket.getaddrinfo',
                                          side_effect=resolving_to(resolves_to))
                    self.resolver.start()
                tested = client.post(UNSAVED_URL, data=self.form(web_url=address))
                self.assertEqual(tested.status_code, 400)
                problems = tested.get_json()['problems']
                self.assertTrue(problems)
                saved = client.post('/config/integrations/new', data=self.form(web_url=address))
                self.assertEqual(saved.status_code, 400)
                page = saved.get_data(as_text=True)
                for problem in problems:
                    self.assertIn(str(escape(problem)), page, 'the test refuses with the save\'s sentence')
                self.assert_no_secret(tested)
        self.assertEqual(recorder.calls, [], 'a refused address is never called')
        self.assertEqual((self.connections(), self.secret_settings(), self.audit()), ([], [], []))

    def test_a_service_saved_provider_refuses_an_http_address_like_its_save(self):
        client = self.admin()
        recorder = self.recorder()
        form = self.form(provider='bitbucket', edition='self_hosted', name='Bitbucket DC',
                         web_url='http://git.corp.example/bitbucket', auth_kind='bitbucket_http_token',
                         secret=BITBUCKET_TOKEN, issues_enabled=None)
        tested = client.post(UNSAVED_URL, data=form)
        self.assertEqual(tested.status_code, 400)
        saved = client.post('/config/integrations/new', data=form)
        self.assertEqual(saved.status_code, 400)
        for problem in tested.get_json()['problems']:
            self.assertIn(str(escape(problem)), saved.get_data(as_text=True))
        self.assertEqual(recorder.calls, [])

    def test_no_exception_text_or_credential_reaches_the_answer_or_the_log(self):
        from services.integrations import connections
        client = self.admin()
        with patch.object(connections, 'run_test', side_effect=RuntimeError(f'{SECRET_TEXT} {TOKEN}')), \
                self.assertLogs('utils.errors', level=logging.ERROR) as logs:
            response = client.post(UNSAVED_URL, data=self.form())
        self.assertEqual(response.status_code, 500)
        body = response.get_data(as_text=True)
        self.assertNotIn(SECRET_TEXT, body)
        self.assert_no_secret(response)
        self.assertRegex(response.get_json()['correlation_id'], r'^[0-9a-f]{12}$')
        log_text = '\n'.join(logs.output)
        self.assertIn(response.get_json()['correlation_id'], log_text)
        self.assertIn('RuntimeError', log_text)
        self.assertNotIn(SECRET_TEXT, log_text)
        self.assertFalse(TOKEN in log_text, 'the credential reached the log')
        self.assertEqual((self.connections(), self.secret_settings()), ([], []))

    def test_a_provider_refusal_answers_a_fixed_sentence(self):
        recorder = self.recorder()
        recorder.on('GET', '/api/v4/projects', Answer(401, {'message': f'401 Unauthorized {SECRET_TEXT} {TOKEN}'}))
        response = self.admin().post(UNSAVED_URL, data=self.form())
        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual((result['ok'], result['error_class'], result['label']), (False, 'auth', 'Credential rejected'))
        self.assertNotIn(SECRET_TEXT, response.get_data(as_text=True))
        self.assert_no_secret(response)
        self.assertIn('not saved: auth (HTTP 401)', self.audit('integration_connection_test_unsaved')[0].detail)


class ButtonTest(_Case):
    """The server draws the button's first state (`_test_missing`) and marks the fields the page script reads."""

    KINDS = {
        'gitlab': ({}, {'name', 'web_url', 'secret'}, 'Credential'),
        'github pat': ({'provider': 'github', 'edition': 'cloud', 'web_url': '', 'auth_kind': 'pat'},
                       {'name', 'web_url', 'secret'}, 'Credential'),
        'github app': ({'provider': 'github', 'edition': 'self_hosted', 'web_url': 'https://github.corp.example',
                        'auth_kind': 'github_app', 'app_id': '', 'installation_id': ''},
                       {'name', 'web_url', 'app_id', 'installation_id', 'private_key'},
                       'App ID or Client ID, Installation ID, Private key (PEM)'),
        'jira cloud': ({'provider': 'jira', 'edition': 'cloud', 'web_url': 'https://acme.atlassian.net',
                        'auth_kind': 'basic_email_token', 'username': ''},
                       {'name', 'web_url', 'username', 'secret'}, 'E-mail, Credential'),
        'jira data center': ({'provider': 'jira', 'edition': 'self_hosted', 'web_url': 'https://jira.corp.example/jira',
                              'auth_kind': 'pat'}, {'name', 'web_url', 'secret'}, 'Credential'),
        'azure devops entra secret': ({'provider': 'azure_devops', 'edition': 'cloud',
                                       'web_url': 'https://dev.azure.com/acme', 'auth_kind': 'entra_secret',
                                       'tenant_id': '', 'app_id': ''},
                                      {'name', 'web_url', 'tenant_id', 'entra_app_id', 'secret'},
                                      'Directory (tenant) ID, Application (client) ID, Credential'),
        'azure devops entra certificate': ({'provider': 'azure_devops', 'edition': 'cloud',
                                            'web_url': 'https://dev.azure.com/acme',
                                            'auth_kind': 'entra_certificate', 'tenant_id': '', 'app_id': ''},
                                           {'name', 'web_url', 'tenant_id', 'entra_app_id', 'entra_certificate'},
                                           'Directory (tenant) ID, Application (client) ID, '
                                           'Private key and certificate (PEM)'),
        'azure devops server': ({'provider': 'azure_devops', 'edition': 'self_hosted',
                                 'web_url': 'https://tfs.corp.example/tfs/DefaultCollection',
                                 'auth_kind': 'basic_pat', 'api_version': '7.1'}, {'name', 'web_url', 'secret'},
                                'Credential'),
        'bitbucket cloud': ({'provider': 'bitbucket', 'edition': 'cloud', 'web_url': 'https://bitbucket.org/acme',
                             'auth_kind': 'bitbucket_api_token'}, {'name', 'web_url', 'secret'}, 'Credential'),
        'bitbucket data center': ({'provider': 'bitbucket', 'edition': 'self_hosted',
                                   'web_url': 'https://git.corp.example/bitbucket',
                                   'auth_kind': 'bitbucket_http_token'}, {'name', 'web_url', 'secret'}, 'Credential'),
    }

    def test_the_add_form_starts_disabled_and_names_the_missing_fields(self):
        page = self.admin().get('/config/integrations/new').get_data(as_text=True)
        fields = fields_of(page)
        self.assertIsNotNone(fields.button, 'the add form has the test button from the start')
        self.assertIn('disabled', fields.button)
        self.assertIn('data-integration-test-blocked', fields.button)
        self.assertEqual(fields.button['data-integration-test-url'], UNSAVED_URL)
        self.assertNotIn('hidden', fields.reason['attrs'])
        self.assertEqual(unescape(fields.reason['text']).strip(), 'To test, fill in: Name, Address, Credential')
        self.assertEqual(fields.reason['attrs']['data-label-missing'], 'To test, fill in:')
        self.assertEqual({k for k, on in fields.required.items() if on}, {'name', 'web_url', 'secret'})
        self.assertIn('data-integration-test-result="form"', page)

    def test_each_kind_marks_its_own_required_fields_and_names_what_is_missing(self):
        client = self.admin()
        for kind, (overrides, required, missing) in self.KINDS.items():
            with self.subTest(kind=kind):
                # A refused save draws the form again with the posted values and never the credential.
                form = self.form(name=f'Conn {kind}', secret='', **overrides)
                response = client.post('/config/integrations/new', data=form)
                self.assertEqual(response.status_code, 400)
                fields = fields_of(response.get_data(as_text=True))
                self.assertEqual({k for k, on in fields.required.items() if on}, required)
                self.assertIn('disabled', fields.button)
                self.assertEqual(unescape(fields.reason['text']).strip(), f'To test, fill in: {missing}')
        self.assertEqual(self.connections(), [])

    def test_the_edit_form_with_a_stored_credential_starts_enabled(self):
        client = self.admin()
        connection = self.save_stored(client)
        page = client.get(f'/config/integrations/{connection.id}/edit').get_data(as_text=True)
        fields = fields_of(page)
        self.assertNotIn('disabled', fields.button)
        self.assertNotIn('data-integration-test-blocked', fields.button)
        self.assertEqual(fields.button['data-integration-test-url'],
                         f'/config/integrations/{connection.id}/test-unsaved')
        self.assertIn('hidden', fields.reason['attrs'])
        self.assertEqual(fields.reason['text'].strip(), '')
        # The credential field may stay empty while the stored one is of the chosen provider and kind.
        self.assertIn('data-test-stored="gitlab private_token"', page)
        # The saved connection's Test keeps its own button and route.
        self.assertIn(f'data-integration-test-url="/config/integrations/{connection.id}/test"', page)
        self.assertNotIn(STORED_TOKEN, page)

    def test_the_edit_form_without_a_stored_credential_asks_for_one(self):
        client = self.admin()
        connection = self.save_stored(client)
        client.post(f'/config/integrations/{connection.id}/secret/clear')
        fields = fields_of(client.get(f'/config/integrations/{connection.id}/edit').get_data(as_text=True))
        self.assertIn('disabled', fields.button)
        self.assertEqual(unescape(fields.reason['text']).strip(), 'To test, fill in: Credential')


if __name__ == '__main__':
    unittest.main()
