"""INTG-14 part C1: the GitLab connection test reads what the token is, and the result card says what it can do.

- A working test also asks `GET /user` (who, and whether it is a project or group bot) and `GET
  /personal_access_tokens/self` (scopes, expiry, name), through the connection's client and to its own host only.
- A detection call that fails, is refused (401, 403, 404: an older GitLab, an OAuth token) or answers something else
  never fails the test: the scopes are then "not reported" (None, never "none"), and no feature is shown as available
  on that account but those the test itself proved.
- The card: Token, Signed in as, Token scopes, Expires, one row per feature (available / missing / not confirmed / off)
  and warnings (more scope than needed, `sudo`, a token that expires within 14 days). Warnings, never a refusal (K41 a).
- The token reaches no response, no audit detail and no log line.
"""
import json
import logging
import os
import re
import socket
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import requests

from tests import pg_support
from tests.integrations.recorder import Answer, Recorder

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

ROOT = Path(__file__).resolve().parent.parent
TOKEN = 'glpat-INTG14C1-PAGE-3d9b'
PUBLIC_ADDRESS = '203.0.113.15'
HOST = 'gitlab.corp.example'
LEGACY_ENV = ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN',
              'AZURE_DEVOPS_TOKEN')


def resolving_to(*addresses):
    def resolve(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (a, port or 443)) for a in addresses]
    return resolve


def in_days(days):
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime('%Y-%m-%d')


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
        from models import User, db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self._clean()
        if not db.session.get(User, 'intg14c1-admin'):
            user = User(id='intg14c1-admin', name='intg14c1-admin', email='intg14c1-admin@test.example')
            user.role = 'admin'
            db.session.add(user)
            db.session.commit()
        resolver = patch('services.integrations.netcheck.socket.getaddrinfo', side_effect=resolving_to(PUBLIC_ADDRESS))
        resolver.start()
        self.addCleanup(resolver.stop)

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
            sess['_user_id'] = 'intg14c1-admin'
            sess['_fresh'] = True
        return client


class _GitLabCase(_Case):
    """A saved GitLab connection and a recorder that answers the project list."""

    def saved(self, **overrides):
        data = {'provider': 'gitlab', 'edition': 'self_hosted', 'name': 'Company GitLab',
                'web_url': f'https://{HOST}', 'api_url': '', 'auth_kind': 'private_token', 'secret': TOKEN,
                'ca_bundle_pem': '', 'scm_enabled': '1', 'issues_enabled': '1', 'enabled': '1'}
        data.update(overrides)
        client = self.admin()
        response = client.post('/config/integrations/new', data={k: v for k, v in data.items() if v is not None})
        self.assertEqual(response.status_code, 302, response.get_data(as_text=True)[:500])
        from models.native import NativeIntegrationConnection
        self.connection = self.db.session.query(NativeIntegrationConnection).one()
        return client

    def recorder(self, *, user=None, record=None, projects=None):
        """`user` and `record` are the answers of `GET /user` and `GET /personal_access_tokens/self` (an `Answer`, an
        exception, or a dict for a 200); None is a 404."""
        recorder = Recorder().install(self)
        recorder.on('GET', '/api/v4/projects', projects or Answer(200, [{'id': 1}], {'X-Total': '4'}))
        for path, answer in (('/api/v4/user', user), ('/api/v4/personal_access_tokens/self', record)):
            if answer is None:
                answer = Answer(404, {'message': '404 Not Found'})
            elif isinstance(answer, dict):
                answer = Answer(200, answer)
            recorder.on('GET', path, *(answer if isinstance(answer, list) else [answer]))
        return recorder

    def run_test(self, client):
        response = client.post(f'/config/integrations/{self.connection.id}/test')
        self.assertEqual(response.status_code, 200)
        return response.get_json()

    @staticmethod
    def facts(result):
        return {label: value for label, value in result['facts']}

    @staticmethod
    def states(result):
        return {item['feature']: item['state'] for item in result['features']}


def personal(scopes, expires=None, name='dashboard'):
    return {'id': 7, 'name': name, 'scopes': scopes, 'active': True, 'revoked': False, 'expires_at': expires}


class DetectionCardTest(_GitLabCase):

    def test_a_personal_token_shows_its_kind_login_scopes_expiry_and_what_it_can_do(self):
        client = self.saved()
        expires = in_days(40)
        recorder = self.recorder(user={'username': 'alice', 'bot': False},
                                 record=personal(['api', 'read_repository'], expires))
        result = self.run_test(client)
        self.assertTrue(result['ok'], result)
        facts = self.facts(result)
        self.assertEqual(facts['Token'], 'personal access token · named dashboard')
        self.assertEqual(facts['Signed in as'], 'alice')
        self.assertEqual(facts['Token scopes'], 'api, read_repository')
        self.assertTrue(facts['Expires'].startswith(expires), facts['Expires'])
        self.assertRegex(facts['Expires'], r'\(in (39|40) days\)')
        self.assertEqual([(c.method, c.host, c.path) for c in recorder.calls],
                         [('GET', HOST, '/api/v4/projects'), ('GET', HOST, '/api/v4/user'),
                          ('GET', HOST, '/api/v4/personal_access_tokens/self')])
        self.assertTrue(all(c.credential_is('PRIVATE-TOKEN', TOKEN) for c in recorder.calls))
        self.assertEqual(self.states(result), {
            'discovery': 'ok', 'refs_tree_file': 'ok', 'clone': 'ok', 'dependency_updates': 'ok', 'issues': 'ok',
            'readback': 'ok', 'user_lookup': 'ok', 'webhook': 'info'})
        self.assertEqual(result['warnings'], [])
        self.assertTrue(all(item['label'] for item in result['features']))

    def test_a_group_access_token_is_told_by_its_bot_user(self):
        client = self.saved(issues_enabled=None)
        self.recorder(user={'username': 'group_42_bot_5f3a9c', 'bot': True},
                      record=personal(['read_api', 'read_repository'], in_days(90), name='monarch'))
        result = self.run_test(client)
        facts = self.facts(result)
        self.assertEqual(facts['Token'], 'group access token · named monarch')
        self.assertEqual(facts['Signed in as'], 'group_42_bot_5f3a9c')
        self.assertEqual(result['warnings'], [])

    def test_a_project_access_token_is_told_by_its_bot_user(self):
        client = self.saved()
        self.recorder(user={'username': 'project_9_bot_ab12', 'bot': True}, record=personal(['api']))
        self.assertTrue(self.facts(self.run_test(client))['Token'].startswith('project access token'))

    def test_issues_off_leaves_the_issue_features_off(self):
        client = self.saved(issues_enabled=None)
        self.recorder(user={'username': 'alice', 'bot': False}, record=personal(['read_api', 'read_repository']))
        states = self.states(self.run_test(client))
        self.assertEqual((states['issues'], states['readback'], states['user_lookup']), ('off', 'off', 'off'))
        self.assertEqual((states['discovery'], states['clone']), ('ok', 'ok'))

    def test_a_token_without_api_is_missing_issues_when_issues_is_on(self):
        client = self.saved()
        self.recorder(user={'username': 'alice', 'bot': False}, record=personal(['read_api', 'read_repository']))
        result = self.run_test(client)
        issues = next(item for item in result['features'] if item['feature'] == 'issues')
        self.assertEqual(issues['state'], 'missing')
        self.assertIn('api', issues['reason'])
        self.assertEqual(issues['dot'], 'var(--sev-high)')
        self.assertTrue(result['ok'], 'a missing scope warns and never fails the test (K41 a)')

    def test_a_token_without_read_repository_is_missing_the_clone(self):
        client = self.saved(issues_enabled=None)
        self.recorder(user={'username': 'alice', 'bot': False}, record=personal(['read_api']))
        result = self.run_test(client)
        clone = next(item for item in result['features'] if item['feature'] == 'clone')
        self.assertEqual(clone['state'], 'missing')
        self.assertIn('read_repository', clone['reason'])

    def test_no_expiry_is_never(self):
        client = self.saved()
        self.recorder(user={'username': 'alice', 'bot': False}, record=personal(['api'], None))
        self.assertEqual(self.facts(self.run_test(client))['Expires'], 'never')


class NotReportedTest(_GitLabCase):
    """What the answer never says is "not reported": unknown, never ok and never "no scopes"."""

    def assert_unknown(self, result):
        self.assertTrue(result['ok'], result)
        self.assertIn('did not report', self.facts(result)['Token scopes'])
        states = self.states(result)
        self.assertEqual(states['discovery'], 'ok', 'the test itself listed projects: that one is proven')
        self.assertEqual(states['webhook'], 'info')
        for feature in ('refs_tree_file', 'clone', 'dependency_updates', 'issues', 'readback', 'user_lookup'):
            self.assertEqual(states[feature], 'unknown', feature)
        self.assertNotIn('missing', states.values())
        self.assertEqual(result['warnings'], [])
        self.assertNotIn('Expires', self.facts(result))

    def test_an_older_gitlab_or_an_oauth_token_answers_404(self):
        client = self.saved()
        self.recorder(user={'username': 'alice', 'bot': False}, record=None)
        result = self.run_test(client)
        self.assert_unknown(result)
        self.assertEqual(self.facts(result)['Token'], 'personal access token')

    def test_a_refusal_of_either_call_leaves_the_test_ok(self):
        for status in (401, 403, 404):
            with self.subTest(status=status):
                client = self.saved(name=f'GitLab {status}', web_url=f'https://gl{status}.corp.example',
                                    secret=TOKEN)
                refused = Answer(status, {'message': f'{status} refused PROVIDER-BODY-TEXT'})
                self.recorder(user=refused, record=refused)
                result = self.run_test(client)
                self.assert_unknown(result)
                self.assertNotIn('Signed in as', self.facts(result))
                self.assertNotIn('Token', self.facts(result))
                self.assertNotIn('PROVIDER-BODY-TEXT', json.dumps(result))
                self.db.session.expire_all()
                self.assertIsNotNone(self.connection.last_ok_at)
                self.assertIsNone(self.connection.last_error_at)
                self._clean()

    def test_a_call_that_gets_no_answer_leaves_the_test_ok(self):
        client = self.saved()
        # A read is retried on a transport failure (three attempts): script all of them, and do not wait for the backoff.
        self.recorder(user=[requests.ConnectionError('boom')] * 3, record=[requests.Timeout('slow')] * 3)
        with patch('time.sleep'):
            result = self.run_test(client)
        self.assert_unknown(result)

    def test_an_answer_that_is_not_the_expected_json_is_not_reported(self):
        client = self.saved()
        self.recorder(user=Answer(200, 'not json at all'), record=Answer(200, ['not', 'an', 'object']))
        self.assert_unknown(self.run_test(client))

    def test_the_scopes_field_that_is_not_a_list_is_not_reported(self):
        client = self.saved()
        self.recorder(user={'username': 'alice'}, record={'scopes': 'api', 'expires_at': None})
        self.assertIn('did not report', self.facts(self.run_test(client))['Token scopes'])

    def test_a_scope_list_that_is_empty_is_none_not_unknown(self):
        client = self.saved(issues_enabled=None)
        self.recorder(user={'username': 'alice', 'bot': False}, record=personal([]))
        result = self.run_test(client)
        self.assertEqual(self.facts(result)['Token scopes'], 'GitLab lists none')
        self.assertEqual(self.states(result)['clone'], 'missing')


class WarningsTest(_GitLabCase):

    def warnings_for(self, scopes, expires=None, **overrides):
        client = self.saved(**overrides)
        self.recorder(user={'username': 'alice', 'bot': False}, record=personal(scopes, expires))
        result = self.run_test(client)
        self.assertTrue(result['ok'], 'warnings never fail the test')
        return result['warnings']

    def test_api_with_issues_off_says_read_api_would_do(self):
        warnings = self.warnings_for(['api', 'read_repository'], issues_enabled=None)
        self.assertEqual(len(warnings), 1)
        self.assertIn('read_api', warnings[0])

    def test_api_with_issues_on_is_the_right_scope(self):
        self.assertEqual(self.warnings_for(['api', 'read_repository']), [])

    def test_scopes_the_connection_never_needs_are_named(self):
        warnings = self.warnings_for(['read_api', 'read_repository', 'sudo', 'write_repository', 'manage_runner'],
                                     issues_enabled=None)
        self.assertEqual(len(warnings), 1)
        for scope in ('sudo', 'write_repository', 'manage_runner'):
            self.assertIn(scope, warnings[0])

    def test_a_token_that_expires_within_two_weeks_warns(self):
        warnings = self.warnings_for(['api'], in_days(10))
        self.assertEqual(len(warnings), 1)
        self.assertIn('expires on', warnings[0])
        self.assertIn(in_days(10), warnings[0])

    def test_a_token_that_expires_in_a_month_does_not(self):
        self.assertEqual(self.warnings_for(['api'], in_days(30)), [])

    def test_an_expired_token_says_so(self):
        warnings = self.warnings_for(['api'], in_days(-3))
        self.assertEqual(warnings, ['The token has expired.'])

    def test_what_is_not_known_warns_of_nothing(self):
        client = self.saved(issues_enabled=None)
        self.recorder(user={'username': 'alice', 'bot': False}, record=None)
        self.assertEqual(self.run_test(client)['warnings'], [])


class FailedTestTest(_GitLabCase):

    def test_a_rejected_credential_asks_nothing_more_and_shows_no_card(self):
        client = self.saved()
        recorder = Recorder().install(self)
        recorder.on('GET', '/api/v4/projects', Answer(401, {'message': '401 Unauthorized'}))
        result = self.run_test(client)
        self.assertFalse(result['ok'])
        self.assertEqual((result['features'], result['warnings']), ([], []))
        self.assertEqual(len(recorder.calls), 1)
        self.assertNotIn('Token scopes', self.facts(result))


class TokenNeverLeaksTest(_GitLabCase):

    def test_the_token_is_in_no_answer_audit_row_or_log_line(self):
        from models import AuditLog
        client = self.saved()
        self.recorder(user={'username': 'alice', 'bot': False},
                      record=personal(['api', 'sudo'], in_days(5), name='ci'))
        with self.assertLogs('services.integrations', level=logging.DEBUG) as logs:
            result = self.run_test(client)
        self.assertNotIn(TOKEN, json.dumps(result))
        self.assertNotIn(TOKEN, '\n'.join(logs.output))
        details = ' '.join(row.detail or '' for row in AuditLog.query.filter(
            AuditLog.target_type == 'integration_connection').all())
        self.assertNotIn(TOKEN, details)
        self.assertNotIn('sudo', details, 'the scopes are shown on the card, never written to the audit row')
        self.assertNotIn('read_api', details)
        self.assertIn('integration_connection_test', [row.action for row in AuditLog.query.filter(
            AuditLog.target_type == 'integration_connection').all()])

    def test_the_card_script_writes_text_nodes_only(self):
        source = (ROOT / 'static/js/secops.js').read_text(encoding='utf-8')
        start = source.index('function initIntegrationConnectionTest')
        end = source.index('window.initIntegrationConnectionTest')
        body = source[start:end]
        self.assertIn('result.features', body)
        self.assertIn('result.warnings', body)
        self.assertNotIn('innerHTML', body)
        self.assertNotIn('insertAdjacentHTML', body)

    def test_provider_text_is_never_a_lazy_string(self):
        """A LazyString renders unescaped; the texts that carry a name GitLab sent are eager."""
        from routes.integration_connections import _token_facts, _token_warnings
        from services.integrations import scopes
        detected = {'scopes': ['<b>x</b>', 'sudo'], 'token_name': '<i>n</i>', 'login': '<u>l</u>', 'token_kind': 'personal'}
        with self.app.test_request_context('/'):
            facts = _token_facts(detected, datetime.now(timezone.utc), 'gitlab')
            connection = type('C', (), {'provider': 'gitlab', 'auth_kind': 'private_token', 'issues_enabled': False})()
            warnings = _token_warnings(connection, detected, datetime.now(timezone.utc))
        for value in [value for _, value in facts] + warnings:
            self.assertIs(type(value), str, value)
        self.assertEqual(scopes.least_privilege('gitlab', 'private_token', False, detected)[0].__class__, str)


class ExpiryParsingTest(unittest.TestCase):

    def test_a_date_is_midnight_utc_and_anything_else_is_none(self):
        from services.integrations.scm.gitlab import _expiry_of, _token_kind
        self.assertEqual(_expiry_of('2026-12-01'), datetime(2026, 12, 1, tzinfo=timezone.utc))
        for value in (None, '', 'soon', 20261201, ['2026-12-01']):
            self.assertIsNone(_expiry_of(value), value)
        self.assertEqual((_token_kind('group_42_bot_a1', True), _token_kind('project_9_bot_b2', True),
                          _token_kind('alice', False), _token_kind('service_account_x', True), _token_kind(None, None)),
                         ('group', 'project', 'personal', None, 'personal'))


if __name__ == '__main__':
    unittest.main()
