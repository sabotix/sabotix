"""INTG-04 part A: a GitHub connection on Settings > Integrations (routes/integration_connections.py).

- An admin saves a github.com connection with a GitHub App: the address is github.com's whatever was typed, the API
  address is derived, the App ID and the Installation ID are stored, the private key is stored under the connection's
  own setting and appears in no page, audit detail, flash or log line; the page shows its fingerprint and size.
- GHE.com takes `https://<subdomain>.ghe.com` only and derives `api.<subdomain>.ghe.com`; an Enterprise Server's API
  address is `<address>/api/v3` unless typed, and a typed one passes the address check too.
- The App fields are required and checked; a key that is not an unencrypted RSA PEM is refused with a fixed sentence;
  issues cannot be turned on for GitHub (D11); a stored credential of another kind is not kept by an edit.
- A personal access token: a classic one is saved with a warning.
- The Test button returns GitHub's steps, records the outcome, and keeps GitHub's text (even when it quotes the key)
  out of the answer, the page and the audit log.
- Connected features: the `scm_github` row is NOT_CONFIGURED until an enabled GitHub connection exists, then ON with
  its API address; the legacy GITHUB_API_TOKEN does not turn it on (issues only).
- `www.github.com` finds the github.com connection; the GitLab form is unchanged and sends no GitHub field.
"""
import logging
import os
import re
import socket
import unittest
from pathlib import Path
from unittest.mock import patch

from tests import pg_support
from tests.integrations.fake_github import app_key
from tests.integrations.recorder import Answer, Recorder

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

ROOT = Path(__file__).resolve().parent.parent
APP_ID = 'Iv23liINTG04PAGE00000'
INSTALLATION_ID = '78412233'
PAT = 'github_pat_11INTG04PAGE000000000_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRS'
CLASSIC_PAT = 'ghp_INTG04PAGEclassic'
SECRET_TEXT = 'INTG04A-PAGE-PROVIDER-TEXT'
PUBLIC_ADDRESS = '203.0.113.20'
LEGACY_ENV = ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN',
              'AZURE_DEVOPS_TOKEN')


def resolving_to(*addresses):
    def resolve(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (a, port or 443)) for a in addresses]
    return resolve


def pem_lines(pem):
    return [line for line in pem.splitlines() if line and not line.startswith('-----')]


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
        from services.integrations import github_app
        from services.integrations.scm import github
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self._clean()
        if not db.session.get(User, 'intg04a-admin'):
            user = User(id='intg04a-admin', name='intg04a-admin', email='intg04a-admin@test.example')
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
            sess['_user_id'] = 'intg04a-admin'
            sess['_fresh'] = True
        return client

    def form(self, **overrides):
        data = {'provider': 'github', 'edition': 'cloud', 'name': 'GitHub (octo-corp)', 'web_url': '',
                'api_url': '', 'auth_kind': 'github_app', 'app_id': APP_ID, 'installation_id': INSTALLATION_ID,
                'private_key': self.pem, 'secret': '', 'ca_bundle_pem': '', 'scm_enabled': '1', 'enabled': '1'}
        data.update(overrides)
        return {k: v for k, v in data.items() if v is not None}

    def save_new(self, client=None, **overrides):
        return (client or self.admin()).post('/config/integrations/new', data=self.form(**overrides))

    def only_connection(self):
        from models.native import NativeIntegrationConnection
        return self.db.session.query(NativeIntegrationConnection).one()

    def audit(self, connection_id=None):
        from models import AuditLog
        query = AuditLog.query.filter(AuditLog.target_type == 'integration_connection')
        if connection_id is not None:
            query = query.filter(AuditLog.target_id == str(connection_id))
        return query.order_by(AuditLog.id).all()

    def assert_no_key(self, text):
        for line in pem_lines(self.pem):
            self.assertNotIn(line, text)
        self.assertNotIn('PRIVATE KEY-----\n', text)


class SaveGitHubAppTest(_PageCase):

    def test_an_admin_saves_a_github_com_app_connection(self):
        client = self.admin()
        with self.assertNoLogs('routes.integration_connections', level=logging.ERROR):
            response = self.save_new(client, web_url='https://example.org/ignored', issues_enabled=None)
        self.assertEqual(response.status_code, 302)
        connection = self.only_connection()
        self.assertEqual((connection.provider, connection.edition, connection.web_url, connection.host,
                          connection.api_url, connection.effective_api_url, connection.auth_kind, connection.app_id,
                          connection.installation_id, connection.issues_enabled, connection.scm_enabled),
                         ('github', 'cloud', 'https://github.com', 'github.com', None, 'https://api.github.com',
                          'github_app', APP_ID, int(INSTALLATION_ID), False, True))
        from models import SystemSetting
        stored = self.db.session.get(SystemSetting, f'INTEGRATION_CONNECTION_{connection.id}_SECRET')
        self.assertTrue(stored.is_secret)
        self.assertTrue(stored.value == self.pem, 'the private key is stored, normalised, under its own key')

        from services.integrations import github_app
        info = github_app.key_info(self.pem)
        form_page = client.get(f'/config/integrations/{connection.id}/edit').get_data(as_text=True)
        list_page = client.get('/config/integrations/').get_data(as_text=True)
        for page in (form_page, list_page):
            self.assert_no_key(page)
            self.assertIn('data-credential-state="database"', page)
        self.assertIn(info.fingerprint, form_page)
        self.assertIn('RSA 2048', form_page)
        self.assertRegex(form_page, r'<textarea id="private_key" name="private_key"[^>]*></textarea>')
        self.assertIn('GitHub App', list_page)
        self.assertIn('github.com', list_page)

        details = ' '.join(row.detail for row in self.audit(connection.id))
        self.assert_no_key(details)
        self.assertIn('secret: ***', details)
        self.assertIn(f'app_id: {APP_ID}', details)
        self.assertIn(f'installation_id: {INSTALLATION_ID}', details)

    def test_ghe_com_and_enterprise_server_addresses(self):
        client = self.admin()
        self.save_new(client, edition='ghe_com', web_url='https://OctoCorp.ghe.com/some/path', name='GHE.com')
        connection = self.only_connection()
        self.assertEqual((connection.web_url, connection.host, connection.api_url, connection.effective_api_url),
                         ('https://octocorp.ghe.com', 'octocorp.ghe.com', None, 'https://api.octocorp.ghe.com'))
        self._clean()

        response = self.save_new(client, edition='ghe_com', web_url='https://ghe.corp.example', name='Wrong')
        self.assertEqual(response.status_code, 400)
        self.assertIn('A GHE.com address is https://&lt;subdomain&gt;.ghe.com.', response.get_data(as_text=True))

        self.save_new(client, edition='self_hosted', web_url='https://ghe.corp.example/', name='GHES')
        self.assertEqual(self.only_connection().effective_api_url, 'https://ghe.corp.example/api/v3')
        self._clean()
        self.save_new(client, edition='self_hosted', web_url='https://ghe.corp.example',
                      api_url='https://ghe-api.corp.example/api/v3/', name='GHES 2')
        self.assertEqual(self.only_connection().effective_api_url, 'https://ghe-api.corp.example/api/v3')
        self._clean()
        response = self.save_new(client, edition='self_hosted', web_url='https://ghe.corp.example',
                                 api_url='http://ghe.corp.example/api/v3', name='GHES 3')
        self.assertEqual(response.status_code, 400)
        self.assertIn('must start with https://', response.get_data(as_text=True))
        # github.com ignores a typed API address: it has one.
        self.save_new(client, api_url='https://api.elsewhere.example', name='github.com')
        self.assertEqual(self.only_connection().effective_api_url, 'https://api.github.com')

    def test_the_app_fields_are_required_and_checked(self):
        cases = (
            (dict(app_id=''), 'needs its App ID or Client ID'),
            (dict(app_id='Iv23 li'), 'The App ID is a number'),
            (dict(installation_id=''), 'needs its Installation ID'),
            (dict(installation_id='12ab'), 'The Installation ID is the number'),
            (dict(installation_id='0'), 'The Installation ID is the number'),
            (dict(private_key=''), "Paste the App&#39;s private key."),
        )
        for overrides, expected in cases:
            with self.subTest(**overrides):
                response = self.save_new(**overrides)
                self.assertEqual(response.status_code, 400)
                self.assertIn(expected, response.get_data(as_text=True))
        from models.native import NativeIntegrationConnection
        self.assertEqual(self.db.session.query(NativeIntegrationConnection).count(), 0)

    def test_a_key_that_is_not_an_unencrypted_rsa_pem_is_refused(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
        encrypted = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(b'pw-intg04')).decode()
        ec_pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
        broken = self.pem.replace(pem_lines(self.pem)[2], 'B' * len(pem_lines(self.pem)[2]))
        cases = ((encrypted, 'protected by a password'), (ec_pem, 'unencrypted RSA private key in PEM form'),
                 (broken, 'unencrypted RSA private key in PEM form'), (PAT, 'unencrypted RSA private key in PEM form'),
                 (self.pem + 'x' * 65536, 'longer than 64 KiB'))
        for key, expected in cases:
            with self.subTest(expected=expected, start=key[:12]):
                response = self.save_new(private_key=key)
                page = response.get_data(as_text=True)
                self.assertEqual(response.status_code, 400)
                self.assertIn(expected, page)
                for line in pem_lines(key)[:3]:
                    self.assertNotIn(line, page)

    def test_issues_can_be_turned_on_for_github(self):
        # INTG-05 part B: a GitHub connection with Issues on can be bound to a project (it was refused until then).
        response = self.save_new(issues_enabled='1')
        self.assertEqual(response.status_code, 302)
        self.assertTrue(self.only_connection().issues_enabled)

    @staticmethod
    def issues_box(page):
        """(checked, the form follows the provider) of a rendered connection form."""
        tag = re.search(r'<input[^>]*name="issues_enabled"[^>]*>', page).group(0)
        return bool(re.search(r'\schecked\b', tag)), 'data-issues-follow-provider' in page

    def test_a_new_form_lets_the_issues_box_follow_the_provider(self):
        # INTG-05 part B (organizer, 2026-10-04): ticked for GitLab, the default provider; the script unticks it for
        # GitHub until the administrator sets it.
        page = self.admin().get('/config/integrations/new').get_data(as_text=True)
        self.assertEqual(self.issues_box(page), (True, True))

    def test_a_refused_save_shows_the_box_as_it_was_posted(self):
        for posted, expected in (('1', True), (None, False)):
            with self.subTest(issues_enabled=posted):
                response = self.save_new(name='', issues_enabled=posted)
                self.assertEqual(response.status_code, 400)
                self.assertEqual(self.issues_box(response.get_data(as_text=True)), (expected, False))

    def test_an_existing_connections_form_keeps_its_box(self):
        client = self.admin()
        self.save_new(client, issues_enabled='1')
        connection = self.only_connection()
        page = client.get(f'/config/integrations/{connection.id}/edit').get_data(as_text=True)
        self.assertEqual(self.issues_box(page), (True, False))

    def test_an_edit_keeps_the_key_and_a_kind_change_needs_a_new_credential(self):
        client = self.admin()
        self.save_new(client)
        connection = self.only_connection()
        url = f'/config/integrations/{connection.id}/edit'
        response = client.post(url, data=self.form(private_key='', name='Renamed'))
        self.assertEqual(response.status_code, 302)
        from models import SystemSetting
        self.db.session.expire_all()
        self.assertTrue(self.db.session.get(SystemSetting, connection.secret_setting_key).value == self.pem)
        response = client.post(url, data=self.form(private_key='', auth_kind='pat', name='Renamed'))
        self.assertEqual(response.status_code, 400)
        self.assertIn('Enter the new credential: the stored one is of another kind.', response.get_data(as_text=True))
        response = client.post(url, data=self.form(private_key='', auth_kind='pat', secret=PAT, name='Renamed'))
        self.assertEqual(response.status_code, 302)
        self.db.session.expire_all()
        connection = self.only_connection()
        self.assertEqual((connection.auth_kind, connection.app_id, connection.installation_id), ('pat', None, None))

    def test_a_classic_token_is_saved_with_a_warning(self):
        client = self.admin()
        response = client.post('/config/integrations/new', data=self.form(auth_kind='pat', secret=CLASSIC_PAT,
                                                                           private_key='', app_id='',
                                                                           installation_id=''),
                               follow_redirects=True)
        page = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('This is a classic personal access token', page)
        self.assertNotIn(CLASSIC_PAT, page)
        self._clean()
        response = client.post('/config/integrations/new', data=self.form(auth_kind='pat', secret=PAT,
                                                                           private_key=''), follow_redirects=True)
        self.assertNotIn('This is a classic personal access token', response.get_data(as_text=True))
        self.assertEqual(self.only_connection().app_id, None)

    def test_the_form_starts_on_gitlab_with_the_github_fields_hidden_and_off(self):
        page = self.admin().get('/config/integrations/new').get_data(as_text=True)
        self.assertRegex(page, r'<option value="github" >GitHub</option>')
        for name in ('app_id', 'installation_id', 'private_key'):
            self.assertRegex(page, rf'id="{name}" name="{name}"[^>]*\sdisabled')
        self.assertRegex(page, r'<input id="secret" name="secret" type="password" autocomplete="new-password"')
        self.assertNotRegex(page, r'id="secret" name="secret"[^>]*\sdisabled')
        self.assertRegex(page, r'data-provider-only="github" data-github-app-setup hidden')


class TestButtonTest(_PageCase):

    def saved(self):
        self.save_new()
        return self.only_connection()

    def script_app(self, recorder, *, app_answer=None):
        recorder.on('GET', '/app', app_answer or Answer(
            200, {'id': 1234567, 'slug': 'secops-center-test', 'name': 'Sabotix (test)'},
            {'X-GitHub-Request-Id': 'AB12:0001'}))
        recorder.on('POST', f'/app/installations/{INSTALLATION_ID}/access_tokens', Answer(
            201, {'token': 'ghs_INTG04PAGEtoken000000000000000000', 'expires_at': '2099-01-01T00:00:00Z',
                  'permissions': {'metadata': 'read', 'contents': 'read', 'pull_requests': 'read'},
                  'repository_selection': 'selected'}))
        recorder.on('GET', '/installation/repositories', Answer(
            200, {'total_count': 3, 'repository_selection': 'selected', 'repositories': []},
            {'x-ratelimit-remaining': '4997', 'X-GitHub-Request-Id': 'AB12:0003'}))

    def test_the_steps_of_an_app_test(self):
        connection = self.saved()
        recorder = Recorder().install(self)
        self.script_app(recorder)
        result = self.admin().post(f'/config/integrations/{connection.id}/test').get_json()
        self.assertTrue(result['ok'], result)
        self.assertEqual([step['title'] for step in result['steps']],
                         ['App key accepted', 'Installation token minted', 'Repositories visible'])
        self.assertIn('App Sabotix (test) (id 1234567)', result['steps'][0]['detail'])
        self.assertIn('contents: read, metadata: read, pull_requests: read', result['steps'][1]['detail'])
        self.assertIn('held in memory only', result['steps'][1]['detail'])
        self.assertIn('3 repositories · repository_selection: selected', result['steps'][2]['detail'])
        self.assertIn(['Rate limit', '4997 remaining'], result['facts'])
        self.assertIn(['Request id', 'X-GitHub-Request-Id: AB12:0003'], result['facts'])
        self.assertEqual([call.host for call in recorder.calls], ['api.github.com'] * 3)
        self.assertEqual([call.credential_header() for call in recorder.calls], ['authorization'] * 3)
        self.assertTrue(recorder.calls[2].credential_is('Authorization',
                                                        'Bearer ghs_INTG04PAGEtoken000000000000000000'))
        self.assertEqual(recorder.calls[1].json,
                         {'permissions': {'contents': 'read', 'metadata': 'read', 'pull_requests': 'read'}})
        self.db.session.expire_all()
        self.assertIsNotNone(self.only_connection().last_ok_at)
        self.assertIn('ok', self.audit(connection.id)[-1].detail)

    def test_github_s_text_and_the_key_stay_out_of_the_answer_the_page_and_the_audit(self):
        connection = self.saved()
        recorder = Recorder().install(self)
        quoted = pem_lines(self.pem)[4]
        recorder.on('GET', '/app', Answer(401, {'message': f'{SECRET_TEXT} {quoted}'}))
        with self.assertLogs('services.integrations.scm.github', level=logging.WARNING) as logs:
            answer = self.admin().post(f'/config/integrations/{connection.id}/test')
        result = answer.get_json()
        self.assertEqual((result['ok'], result['error_class'], result['label']), (False, 'auth', 'Credential rejected'))
        self.assertEqual([step['title'] for step in result['steps']], ['App key rejected'])
        log_text = '\n'.join(logs.output)
        self.assertIn(SECRET_TEXT, log_text)
        self.assert_no_key(log_text)
        page = self.admin().get(f'/config/integrations/{connection.id}/edit').get_data(as_text=True)
        for text in (answer.get_data(as_text=True), page, ' '.join(r.detail for r in self.audit(connection.id))):
            self.assertNotIn(SECRET_TEXT, text)
            self.assert_no_key(text)
        self.assertIn('auth (HTTP 401)', self.audit(connection.id)[-1].detail)

    def test_an_installation_that_is_not_the_app_s(self):
        connection = self.saved()
        recorder = Recorder().install(self)
        recorder.on('GET', '/app', Answer(200, {'id': 1, 'name': 'App'}))
        recorder.on('POST', f'/app/installations/{INSTALLATION_ID}/access_tokens',
                    Answer(404, {'message': 'Not Found'}))
        result = self.admin().post(f'/config/integrations/{connection.id}/test').get_json()
        self.assertEqual((result['error_class'], result['label']), ('target_missing', 'Installation not found'))
        self.assertIn('The Installation ID does not belong to this App', result['message'])

    def test_a_token_connection_s_steps(self):
        self.save_new(auth_kind='pat', secret=PAT, private_key='', app_id='', installation_id='')
        connection = self.only_connection()
        recorder = Recorder().install(self)
        recorder.on('GET', '/user', Answer(200, {'login': 'octo-bot'}, {'X-OAuth-Scopes': 'repo'}))
        recorder.on('GET', '/user/repos', Answer(200, [{'id': 1}]))
        result = self.admin().post(f'/config/integrations/{connection.id}/test').get_json()
        self.assertTrue(result['ok'], result)
        self.assertEqual([step['title'] for step in result['steps']], ['Token accepted', 'Repositories visible'])
        self.assertIn('signed in as octo-bot', result['steps'][0]['detail'])
        self.assertIn('Token', [fact[0] for fact in result['facts']])
        self.assertTrue(all(call.credential_is('Authorization', f'Bearer {PAT}') for call in recorder.calls))


class ConnectedFeaturesAndHostsTest(_PageCase):

    def row(self):
        from services.outbound_registry import evaluate
        return {row['key']: row for row in evaluate(keys=['scm_github'])}['scm_github']

    def test_the_scm_github_row(self):
        self.assertEqual(self.row()['state'], 'not_configured')
        from models import SystemSetting
        self.db.session.add(SystemSetting(key='GITHUB_API_TOKEN', value='ghp_legacyINTG04', is_secret=True))
        self.db.session.commit()
        self.assertEqual(self.row()['state'], 'not_configured')      # the legacy token serves issues only
        self.save_new()
        self.save_new(edition='self_hosted', web_url='https://ghe.corp.example', name='GHES')
        row = self.row()
        self.assertEqual(row['state'], 'on')
        self.assertEqual(row['destination'], 'https://api.github.com, https://ghe.corp.example/api/v3')
        from models.native import NativeIntegrationConnection
        self.db.session.query(NativeIntegrationConnection).update({'enabled': False})
        self.db.session.commit()
        self.assertEqual(self.row()['state'], 'not_configured')
        page = self.admin().get('/config/connected-features').get_data(as_text=True)
        self.assertIn('data-outbound="scm_github"', page)

    def test_www_github_com_finds_the_github_com_connection(self):
        from services.integrations import connections
        self.save_new()
        connection = self.only_connection()
        self.assertEqual(connection.hosts, ('github.com', 'www.github.com'))
        self.assertEqual(connections.by_host('www.github.com'), connection)
        self.assertEqual(connections.for_uri('https://www.github.com/octo-corp/payments-api.git'),
                         (connection, 'octo-corp/payments-api'))

    def test_no_github_connection_no_request(self):
        """Offline first: with no GitHub connection, the pages make no call (the drift test covers the code)."""
        recorder = Recorder().install(self)
        client = self.admin()
        for url in ('/config/integrations/', '/config/integrations/new', '/config/connected-features'):
            self.assertEqual(client.get(url).status_code, 200)
        self.assertEqual(recorder.calls, [])


class TemplateRulesTest(unittest.TestCase):

    def test_no_inline_script_raw_colour_or_unknown_icon(self):
        source = (ROOT / 'templates/config/integration_connection_form.html').read_text(encoding='utf-8')
        self.assertNotIn('<script', source)
        self.assertIsNone(re.search(r'\son[a-z]+=', source))
        self.assertNotRegex(source, r'#[0-9a-fA-F]{3,6}\b')
        sprite = (ROOT / 'static/icons/lucide.svg').read_text(encoding='utf-8')
        names = set(re.findall(r"icon\('([a-z0-9-]+)'", source))
        self.assertEqual(sorted(n for n in names if f'<symbol id="{n}"' not in sprite), [])

    def test_the_form_script_is_in_secops_js_and_writes_no_html(self):
        script = (ROOT / 'static/js/secops.js').read_text(encoding='utf-8')
        self.assertIn('function initIntegrationConnectionForm', script)
        body = script.split('function initIntegrationConnectionForm', 1)[1].split(
            'window.initIntegrationConnectionForm', 1)[0]
        self.assertNotIn('innerHTML', body)


if __name__ == '__main__':
    unittest.main()
