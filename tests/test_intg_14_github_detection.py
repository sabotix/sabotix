"""INTG-14 part C2: the GitHub connection test reads what the credential is, and the result card says what it can do.

- A personal access token: the card reads `X-OAuth-Scopes` of the test's own `GET /user` (a classic token lists its
  scopes, an empty header is a classic token with none) and the expiry header; a fine-grained token cannot report its
  permissions, so its scopes are "not reported" (None, never "none") and only what the test proved is available.
- A GitHub App: the App's own `permissions` (`GET /app`) are compared with what the matrix needs, through
  `github_permission_scopes`; `repository_selection: all` gets an information row. A token request GitHub refuses with
  422 names the permission the App lacks. No request is added: the answers the test already has are all it reads.
- Warnings, never a refusal (K41 a): more than needed, a classic token, an expiry within 14 days. Nothing is stored
  (K44 a): the audit row has the class and the status only.
- The token, the App's private key and the installation token reach no answer, no audit row and no log line; provider
  text on the card is eager text (a lazy string would render unescaped).
"""
import json
import logging
import os
import socket
import unittest
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from tests import pg_support
from tests.integrations.fake_github import app_key
from tests.integrations.recorder import Answer, Recorder

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

ROOT = Path(__file__).resolve().parent.parent
APP_ID = 'Iv23liINTG14C2PAGE000'
INSTALLATION_ID = '55120043'
FINE_GRAINED = 'github_pat_11INTG14C2PAGE00000_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTU'
CLASSIC = 'ghp_INTG14C2PAGEclassic'
INSTALLATION_TOKEN = 'ghs_INTG14C2installation'
PUBLIC_ADDRESS = '203.0.113.30'
LEGACY_ENV = ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN',
              'AZURE_DEVOPS_TOKEN')
BASE_PERMISSIONS = {'metadata': 'read', 'contents': 'read', 'pull_requests': 'read'}


def resolving_to(*addresses):
    def resolve(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (a, port or 443)) for a in addresses]
    return resolve


def expires_in(days):
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime('%Y-%m-%d %H:%M:%S UTC')


class _ListHandler(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


@contextmanager
def captured_logs():
    """Every log line of the run (a successful GitHub test may log nothing, which `assertLogs` would fail on)."""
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
        from services.integrations import github_app
        from services.integrations.scm import github
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self._clean()
        if not db.session.get(User, 'intg14c2-admin'):
            user = User(id='intg14c2-admin', name='intg14c2-admin', email='intg14c2-admin@test.example')
            user.role = 'admin'
            db.session.add(user)
            db.session.commit()
        resolver = patch('services.integrations.netcheck.socket.getaddrinfo', side_effect=resolving_to(PUBLIC_ADDRESS))
        resolver.start()
        self.addCleanup(resolver.stop)
        github_app.forget_tokens()
        github.reset_pacing()
        self.addCleanup(github_app.forget_tokens)
        self.addCleanup(github.reset_pacing)
        pacing = patch('services.integrations.scm.github.MIN_INTERVAL_SECONDS', 0)
        pacing.start()
        self.addCleanup(pacing.stop)
        self.pem = app_key()[0]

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
            sess['_user_id'] = 'intg14c2-admin'
            sess['_fresh'] = True
        return client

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

    @staticmethod
    def feature(result, key):
        return next(item for item in result['features'] if item['feature'] == key)

    # -- a saved GitHub personal access token connection, and a recorder for its two requests

    def saved_token(self, secret=FINE_GRAINED, **overrides):
        data = {'provider': 'github', 'edition': 'cloud', 'name': 'GitHub (octo-corp)', 'web_url': '', 'api_url': '',
                'auth_kind': 'pat', 'secret': secret, 'ca_bundle_pem': '', 'scm_enabled': '1',
                'issues_enabled': '1', 'enabled': '1'}
        data.update(overrides)
        client = self.admin()
        response = client.post('/config/integrations/new', data={k: v for k, v in data.items() if v is not None})
        self.assertEqual(response.status_code, 302, response.get_data(as_text=True)[:500])
        from models.native import NativeIntegrationConnection
        self.connection = self.db.session.query(NativeIntegrationConnection).one()
        return client

    def token_recorder(self, headers=None, login='octo-bot'):
        recorder = Recorder().install(self)
        recorder.on('GET', '/user', Answer(200, {'login': login}, headers or {}))
        recorder.on('GET', '/user/repos', Answer(200, [{'id': 1}]))
        return recorder

    # -- a saved GitHub App connection, and a recorder for its three requests

    def saved_app(self, **overrides):
        data = {'provider': 'github', 'edition': 'cloud', 'name': 'GitHub (octo-corp)', 'web_url': '', 'api_url': '',
                'auth_kind': 'github_app', 'app_id': APP_ID, 'installation_id': INSTALLATION_ID,
                'private_key': self.pem, 'secret': '', 'ca_bundle_pem': '', 'scm_enabled': '1',
                'issues_enabled': '1', 'enabled': '1'}
        data.update(overrides)
        client = self.admin()
        response = client.post('/config/integrations/new', data={k: v for k, v in data.items() if v is not None})
        self.assertEqual(response.status_code, 302, response.get_data(as_text=True)[:500])
        from models.native import NativeIntegrationConnection
        self.connection = self.db.session.query(NativeIntegrationConnection).one()
        return client

    def app_recorder(self, permissions=..., selection='selected', mint=None):
        """`permissions` is the App's own list (`...`: the answer has none)."""
        recorder = Recorder().install(self)
        app = {'id': 1234567, 'slug': 'secops-center-test', 'name': 'Sabotix (test)'}
        if permissions is not ...:
            app['permissions'] = permissions
        recorder.on('GET', '/app', Answer(200, app))
        recorder.on('POST', f'/app/installations/{INSTALLATION_ID}/access_tokens', mint or Answer(
            201, {'token': INSTALLATION_TOKEN, 'expires_at': '2099-01-01T00:00:00Z',
                  'permissions': BASE_PERMISSIONS, 'repository_selection': selection}))
        recorder.on('GET', '/installation/repositories', Answer(
            200, {'total_count': 3, 'repository_selection': selection, 'repositories': []}))
        return recorder


class ClassicTokenTest(_Case):

    def test_a_classic_token_shows_its_scopes_expiry_and_what_it_can_do(self):
        client = self.saved_token(CLASSIC)
        recorder = self.token_recorder({'X-OAuth-Scopes': 'repo, read:org', 'GitHub-Authentication-Token-Expiration':
                                  expires_in(40)})
        result = self.run_test(client)
        self.assertTrue(result['ok'], result)
        facts = self.facts(result)
        self.assertEqual(facts['Token'], 'classic personal access token')
        self.assertEqual(facts['Signed in as'], 'octo-bot')
        self.assertEqual(facts['Token scopes'], 'repo, read:org')
        self.assertRegex(facts['Expires'], r'^\d{4}-\d{2}-\d{2} \(in (39|40) days\)$')
        self.assertEqual(self.states(result), {
            'discovery': 'ok', 'refs_tree_file': 'ok', 'clone': 'ok', 'dependency_updates': 'ok', 'issues': 'ok',
            'readback': 'ok', 'user_lookup': 'ok', 'webhook': 'info'})
        self.assertEqual(len(result['warnings']), 1)
        self.assertIn('classic token', result['warnings'][0])
        self.assertEqual([(c.method, c.host, c.path) for c in recorder.calls],
                         [('GET', 'api.github.com', '/user'), ('GET', 'api.github.com', '/user/repos')],
                         'no request is added for the detection')
        self.assertTrue(all(c.credential_is('Authorization', f'Bearer {CLASSIC}') for c in recorder.calls))

    def test_scopes_that_write_are_named_in_a_warning_and_never_refuse(self):
        client = self.saved_token(CLASSIC)
        self.token_recorder({'X-OAuth-Scopes': 'repo, workflow, admin:org, delete_repo'})
        result = self.run_test(client)
        self.assertTrue(result['ok'], 'more scope than needed warns and never fails the test (K41 a)')
        named = [text for text in result['warnings'] if 'workflow' in text]
        self.assertEqual(len(named), 1)
        for scope in ('admin:org', 'delete_repo'):
            self.assertIn(scope, named[0])

    def test_public_repo_alone_is_only_in_part(self):
        client = self.saved_token(CLASSIC)
        self.token_recorder({'X-OAuth-Scopes': 'public_repo'})
        result = self.run_test(client)
        self.assertTrue(result['ok'])
        discovery = self.feature(result, 'discovery')
        self.assertEqual(discovery['state'], 'missing')
        self.assertIn('public repositories only', discovery['reason'])
        self.assertEqual(self.feature(result, 'refs_tree_file')['state'], 'missing')

    def test_an_empty_scope_header_is_a_classic_token_with_none(self):
        client = self.saved_token(CLASSIC)
        self.token_recorder({'X-OAuth-Scopes': ''})
        result = self.run_test(client)
        facts = self.facts(result)
        self.assertEqual(facts['Token'], 'classic personal access token')
        self.assertEqual(facts['Token scopes'], 'none: the token has no scope')
        self.assertEqual(self.states(result)['discovery'], 'missing')

    def test_a_classic_prefix_whose_header_was_dropped_is_not_reported_never_none(self):
        client = self.saved_token(CLASSIC)
        self.token_recorder()
        result = self.run_test(client)
        facts = self.facts(result)
        self.assertEqual(facts['Token'], 'classic personal access token')
        self.assertIn('did not report', facts['Token scopes'])
        states = self.states(result)
        self.assertEqual((states['discovery'], states['clone']), ('ok', 'unknown'))

    def test_an_issues_off_connection_leaves_the_issue_features_off(self):
        client = self.saved_token(CLASSIC, issues_enabled=None)
        self.token_recorder({'X-OAuth-Scopes': 'repo'})
        states = self.states(self.run_test(client))
        self.assertEqual((states['issues'], states['readback'], states['user_lookup']), ('off', 'off', 'off'))
        self.assertEqual(states['clone'], 'ok')


class FineGrainedTokenTest(_Case):

    def test_a_fine_grained_token_cannot_report_its_permissions(self):
        client = self.saved_token(FINE_GRAINED)
        recorder = self.token_recorder()
        result = self.run_test(client)
        self.assertTrue(result['ok'], result)
        facts = self.facts(result)
        self.assertEqual(facts['Token'], 'fine-grained personal access token')
        self.assertEqual(facts['Signed in as'], 'octo-bot')
        self.assertIn('does not report a fine-grained token', facts['Token scopes'])
        self.assertIn('403 or 404', facts['Token scopes'])
        self.assertNotIn('Expires', facts)
        states = self.states(result)
        self.assertEqual(states['discovery'], 'ok', 'the repository list the test just read proves discovery')
        for key in ('refs_tree_file', 'clone', 'dependency_updates', 'issues', 'readback'):
            self.assertEqual(states[key], 'unknown', key)
        self.assertEqual(result['warnings'], [])
        self.assertEqual(len(recorder.calls), 2)

    def test_a_fine_grained_token_with_an_expiry_header_shows_it(self):
        client = self.saved_token(FINE_GRAINED)
        self.token_recorder({'GitHub-Authentication-Token-Expiration': expires_in(90)})
        result = self.run_test(client)
        self.assertRegex(self.facts(result)['Expires'], r'\(in (89|90) days\)')
        self.assertEqual(result['warnings'], [])


class ExpiryTest(_Case):

    def test_a_token_that_expires_within_two_weeks_warns(self):
        client = self.saved_token(FINE_GRAINED)
        self.token_recorder({'GitHub-Authentication-Token-Expiration': expires_in(5)})
        result = self.run_test(client)
        self.assertTrue(result['ok'])
        self.assertEqual(len(result['warnings']), 1)
        self.assertIn('expires on', result['warnings'][0])

    def test_an_expired_token_says_so(self):
        client = self.saved_token(FINE_GRAINED)
        self.token_recorder({'GitHub-Authentication-Token-Expiration': expires_in(-1)})
        self.assertIn('has expired', self.run_test(client)['warnings'][0])

    def test_an_expiry_nobody_can_read_is_no_row_and_no_warning(self):
        client = self.saved_token(FINE_GRAINED)
        self.token_recorder({'GitHub-Authentication-Token-Expiration': 'next Tuesday, probably'})
        result = self.run_test(client)
        self.assertTrue(result['ok'])
        self.assertNotIn('Expires', self.facts(result))
        self.assertEqual(result['warnings'], [])


class AppTest(_Case):
    """A GitHub App connection (Issues on unless asked) and a recorder for its three requests."""

    def test_the_apps_permissions_are_compared_with_what_the_matrix_needs(self):
        client = self.saved_app()
        recorder = self.app_recorder({**BASE_PERMISSIONS, 'issues': 'write'})
        result = self.run_test(client)
        self.assertTrue(result['ok'], result)
        facts = self.facts(result)
        self.assertEqual(facts['Token'], 'GitHub App installation · named Sabotix (test)')
        self.assertEqual(facts['App permissions'],
                         'Contents: read, Issues: read and write, Metadata: read, Pull requests: read')
        self.assertNotIn('Token scopes', facts)
        self.assertNotIn('Expires', facts, 'an installation token lives an hour; no expiry is shown')
        self.assertNotIn('Repository access', facts, 'selected repositories need no note')
        self.assertEqual(self.states(result), {
            'discovery': 'ok', 'refs_tree_file': 'ok', 'clone': 'ok', 'dependency_updates': 'ok', 'issues': 'ok',
            'readback': 'ok', 'user_lookup': 'unknown', 'webhook': 'info'})
        self.assertEqual(result['warnings'], [])
        self.assertEqual(len(recorder.calls), 3, 'no request is added for the detection')

    def test_an_app_without_the_issues_permission_is_missing_issues_when_issues_is_on(self):
        client = self.saved_app()
        self.app_recorder(BASE_PERMISSIONS)
        result = self.run_test(client)
        self.assertTrue(result['ok'], 'a missing permission warns and never fails the test (K41 a)')
        issues = self.feature(result, 'issues')
        self.assertEqual((issues['state'], issues['dot']), ('missing', 'var(--sev-high)'))
        self.assertIn('Issues: read and write', issues['reason'])
        self.assertEqual(self.feature(result, 'clone')['state'], 'ok')

    def test_issues_off_leaves_the_issue_features_off(self):
        client = self.saved_app(issues_enabled=None)
        self.app_recorder(BASE_PERMISSIONS)
        states = self.states(self.run_test(client))
        self.assertEqual((states['issues'], states['readback']), ('off', 'off'))

    def test_a_permission_the_connection_never_needs_is_a_warning(self):
        client = self.saved_app()
        self.app_recorder({**BASE_PERMISSIONS, 'issues': 'write', 'contents': 'write', 'administration': 'write',
                       'workflows': 'write'})
        result = self.run_test(client)
        self.assertTrue(result['ok'])
        self.assertEqual(len(result['warnings']), 1)
        warning = result['warnings'][0]
        for name in ('Administration: read and write', 'Contents: read and write', 'Workflows: read and write'):
            self.assertIn(name, warning)
        self.assertNotIn('Metadata', warning)

    def test_repository_selection_all_gets_an_information_row(self):
        client = self.saved_app()
        self.app_recorder(BASE_PERMISSIONS, selection='all')
        result = self.run_test(client)
        self.assertTrue(result['ok'])
        self.assertIn('discovery lists every one of them', self.facts(result)['Repository access'])
        self.assertEqual(result['warnings'], [], 'an information row, not a warning')

    def test_an_app_that_reports_no_permissions_is_not_reported_never_none(self):
        client = self.saved_app()
        self.app_recorder()
        result = self.run_test(client)
        self.assertTrue(result['ok'])
        facts = self.facts(result)
        self.assertIn('did not report', facts['App permissions'])
        states = self.states(result)
        self.assertEqual((states['discovery'], states['clone'], states['issues']), ('ok', 'unknown', 'unknown'))
        self.assertEqual(result['warnings'], [])

    def test_a_token_request_refused_with_422_names_the_permission_the_app_lacks(self):
        client = self.saved_app()
        recorder = self.app_recorder({'metadata': 'read', 'pull_requests': 'read'},
                                 mint=Answer(422, {'message': 'PROVIDER-TEXT The permissions requested are not granted'}))
        with self.assertLogs('services.integrations.scm.github', level=logging.WARNING) as logs:
            result = self.run_test(client)
        self.assertFalse(result['ok'])
        self.assertEqual(result['error_class'], 'rejected')
        self.assertIn('The App lacks a permission the token asks for', result['message'])
        self.assertIn("The App's own permissions lack: Contents: read.", result['message'])
        self.assertNotIn('PROVIDER-TEXT', result['message'])
        self.assertIn('PROVIDER-TEXT', '\n'.join(logs.output), 'GitHub text stays in the log only')
        self.assertEqual((result['features'], result['warnings']), ([], []))
        self.assertEqual(len(recorder.calls), 2)

    def test_a_422_with_no_permission_list_keeps_the_plain_sentence(self):
        client = self.saved_app()
        self.app_recorder(mint=Answer(422, {'message': 'x'}))
        with self.assertLogs('services.integrations.scm.github', level=logging.WARNING):
            result = self.run_test(client)
        self.assertFalse(result['ok'])
        self.assertNotIn('own permissions lack', result['message'])

    def test_a_refused_jwt_asks_nothing_more_and_shows_no_card(self):
        client = self.saved_app()
        recorder = Recorder().install(self)
        recorder.on('GET', '/app', Answer(401, {'message': 'Bad credentials'}))
        with self.assertLogs('services.integrations.scm.github', level=logging.WARNING):
            result = self.run_test(client)
        self.assertFalse(result['ok'])
        self.assertEqual((result['features'], result['warnings']), ([], []))
        self.assertNotIn('App permissions', self.facts(result))


class NothingLeaksTest(_Case):

    def test_no_app_credential_reaches_an_answer_an_audit_row_or_a_log_line(self):
        from models import AuditLog
        client = self.saved_app()
        self.app_recorder({**BASE_PERMISSIONS, 'contents': 'write'}, selection='all')
        with captured_logs() as lines:
            result = self.run_test(client)
        self.assertTrue(result['ok'], result)
        self.assertIn('Contents: read and write', json.dumps(result))
        secret_lines = [line for line in self.pem.splitlines() if line and not line.startswith('-----')]
        rows = AuditLog.query.filter(AuditLog.target_type == 'integration_connection').all()
        details = ' '.join(row.detail or '' for row in rows)
        for text in (json.dumps(result), details, '\n'.join(lines)):
            self.assertNotIn(INSTALLATION_TOKEN, text)
            for line in secret_lines:
                self.assertNotIn(line, text)
        self.assertNotIn('Contents', details, 'what the detection read is shown on the card, never written to the audit')
        self.assertIn('integration_connection_test', [row.action for row in rows])

    def test_a_personal_token_reaches_no_answer_audit_row_or_log_line(self):
        from models import AuditLog
        client = self.saved_token(CLASSIC)
        self.token_recorder({'X-OAuth-Scopes': 'repo, workflow'})
        with captured_logs() as lines:
            result = self.run_test(client)
        self.assertTrue(result['ok'], result)
        rows = AuditLog.query.filter(AuditLog.target_type == 'integration_connection').all()
        details = ' '.join(row.detail or '' for row in rows)
        for text in (json.dumps(result), details, '\n'.join(lines)):
            self.assertNotIn(CLASSIC, text)
        self.assertNotIn('workflow', details)

    def test_the_card_script_needs_no_change_and_writes_text_nodes_only(self):
        source = (ROOT / 'static/js/secops.js').read_text(encoding='utf-8')
        start = source.index('function initIntegrationConnectionTest')
        end = source.index('window.initIntegrationConnectionTest')
        body = source[start:end]
        self.assertIn('result.features', body)
        self.assertNotIn('innerHTML', body)

    def test_provider_text_is_never_a_lazy_string(self):
        """A LazyString renders unescaped; what carries a name GitHub sent (the App's name, a login, a scope) is eager."""
        from routes.integration_connections import _token_facts, _token_warnings
        detected = {'token_kind': 'app', 'token_name': '<b>app</b>', 'login': '<u>l</u>',
                    'scopes': ['<i>Contents</i>: read', 'Administration: read', 'Administration: read and write'],
                    'repository_selection': 'all'}
        now = datetime.now(timezone.utc)
        connection = type('C', (), {'provider': 'github', 'auth_kind': 'github_app', 'issues_enabled': False})()
        with self.app.test_request_context('/'):
            facts = _token_facts(detected, now, 'github')
            warnings = _token_warnings(connection, detected, now)
        for value in [value for _, value in facts] + warnings:
            self.assertIs(type(value), str, value)
        self.assertIn('Administration: read and write', dict(facts)['App permissions'])
        self.assertNotIn('Administration: read,', dict(facts)['App permissions'], 'the highest level of each is shown')


class HeaderParsingTest(unittest.TestCase):

    def test_the_scope_header(self):
        from services.integrations.scm.github import parse_oauth_scopes
        self.assertEqual(parse_oauth_scopes('repo, workflow,read:org'), ['repo', 'workflow', 'read:org'])
        self.assertEqual(parse_oauth_scopes(''), [])
        self.assertIsNone(parse_oauth_scopes(None))

    def test_the_expiry_header(self):
        from services.integrations.scm.github import parse_token_expiration
        self.assertEqual(parse_token_expiration('2026-12-01 10:00:00 UTC'), datetime(2026, 12, 1, 10, tzinfo=timezone.utc))
        self.assertEqual(parse_token_expiration('2026-12-01 10:00:00 -0500'),
                         datetime(2026, 12, 1, 15, tzinfo=timezone.utc))
        for value in (None, '', 'tomorrow', '2026-12-01'):
            self.assertIsNone(parse_token_expiration(value), value)


if __name__ == '__main__':
    unittest.main()
