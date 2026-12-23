"""INTG-03 part B: Settings > Integrations, the integration connections page (routes/integration_connections.py).

- The page and every write are the admin's (U4 a): sec_admin and a developer get the application's usual refusal.
- An admin saves a self-managed GitLab connection, tests it and disables it; each write leaves an audit row, and the
  credential appears in no page, no audit detail and no log line.
- The credential field is write-only: empty keeps it, "clear" removes it, a new connection needs one.
- The address check (D7, U1): https only, RFC 1918 allowed, loopback / link-local / metadata refused, after DNS too.
- One connection per host (D5) and per name; gitlab.com fixes its own address.
- A connection that issue links name cannot be deleted.
- The legacy settings show as virtual rows; "Convert to a connection" fills the address, never the token, and a saved
  connection for the legacy host replaces the legacy row and marks its keys on the SCM Integration tab (U3 a).
- The Test button sends `GET /api/v4/projects?per_page=1&membership=true` (D8) through the HTTP layer; a refusal is
  classified, and GitLab's text stays in the log under its reference.
"""
import logging
import os
import re
import socket
import unittest
from pathlib import Path
from unittest.mock import patch

from tests import pg_support
from tests.integrations.recorder import Answer, Recorder

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

ROOT = Path(__file__).resolve().parent.parent
TOKEN = 'glpat-INTG03B-PAGE-9f3a'
OTHER_TOKEN = 'glpat-intg03b-oth-token'
LEGACY_TOKEN = 'glpat-intg03b-leg-token'
SECRET_TEXT = 'INTG03B-PROVIDER-BODY-TEXT'
PUBLIC_ADDRESS = '203.0.113.10'
LEGACY_ENV = ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN',
              'AZURE_DEVOPS_TOKEN')


def resolving_to(*addresses):
    """A `getaddrinfo` stand-in: every name resolves to `addresses` (no DNS is asked in the suite)."""
    def resolve(host, port, *args, **kwargs):
        return [(socket.AF_INET6 if ':' in a else socket.AF_INET, socket.SOCK_STREAM, 6, '', (a, port or 443))
                for a in addresses]
    return resolve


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
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self._clean()
        for user_id, role in (('intg03b-admin', 'admin'), ('intg03b-secadmin', 'sec_admin'),
                              ('intg03b-dev', 'developer')):
            from models import User
            if not db.session.get(User, user_id):
                user = User(id=user_id, name=user_id, email=f'{user_id}@test.example')
                user.role = role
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

    def client_as(self, user_id):
        # The requests share this test's app context, and with it `g`, where the settings memo lives.
        from flask import g
        g.pop('_settings_request_memo', None)
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = user_id
            sess['_fresh'] = True
        return client

    def admin(self):
        return self.client_as('intg03b-admin')

    def form(self, **overrides):
        data = {'provider': 'gitlab', 'edition': 'self_hosted', 'name': 'Company GitLab',
                'web_url': 'https://gitlab.corp.example', 'api_url': '', 'auth_kind': 'private_token',
                'secret': TOKEN, 'ca_bundle_pem': '', 'scm_enabled': '1', 'issues_enabled': '1', 'enabled': '1'}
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

    def recorder(self):
        return Recorder().install(self)


class AccessTest(_PageCase):

    def test_connections_fold_status_into_the_name_and_use_a_card_container(self):
        from lxml import html
        client = self.client_as('intg03b-admin')
        self.save_new(client=client)
        response = client.get('/config/integrations/')
        self.assertEqual(response.status_code, 200)
        page = html.fromstring(response.data)
        card = page.xpath('//*[@data-connections and contains(@class, "integration-card")]')[0]
        self.assertIsNotNone(card)
        self.assertEqual([h.text_content().strip() for h in card.xpath('.//thead//th')],
                         ['Name', 'Capabilities', 'Sync', 'Credential', 'Actions'])
        name = card.xpath('.//td[contains(@class, "integrations-identity")]//div[@class="integrations-name"]')[0]
        self.assertTrue(name.xpath('./a'))
        self.assertIn('Enabled', name.xpath('./span[@class="integrations-status"]')[0].text_content())
        self.assertTrue(card.xpath('.//td[contains(@class, "integrations-identity")]//*[@data-integration-test-result]'))
        self.assertIn('@container integration-card (max-width: 1000px)', response.get_data(as_text=True))

    def test_the_admin_sees_the_page(self):
        response = self.admin().get('/config/integrations/')
        self.assertEqual(response.status_code, 200)
        self.assertIn('data-connections', response.get_data(as_text=True))

    def test_sec_admin_and_a_developer_get_the_usual_refusal(self):
        for user_id in ('intg03b-secadmin', 'intg03b-dev'):
            client = self.client_as(user_id)
            for method, url in (('get', '/config/integrations/'), ('get', '/config/integrations/new'),
                                ('post', '/config/integrations/new')):
                with self.subTest(user=user_id, url=url, method=method):
                    response = getattr(client, method)(url, data=self.form() if method == 'post' else None)
                    self.assertEqual(response.status_code, 302)
                    self.assertTrue(response.headers['Location'].endswith('/'), response.headers['Location'])
        from models.native import NativeIntegrationConnection
        self.assertEqual(self.db.session.query(NativeIntegrationConnection).count(), 0)

    def test_the_sidebar_link_is_the_admins(self):
        link = re.compile(r'<a href="/config/integrations/" class="nav-item')
        admin_page = self.admin().get('/config/integrations/').get_data(as_text=True)
        self.assertRegex(admin_page, link)
        sec_page = self.client_as('intg03b-secadmin').get('/config/connected-features').get_data(as_text=True)
        self.assertIn('Connected features', sec_page)
        self.assertNotRegex(sec_page, link)

    def test_a_fresh_installation_has_no_connection_and_calls_nothing(self):
        recorder = self.recorder()
        page = self.admin().get('/config/integrations/').get_data(as_text=True)
        self.assertIn('No connection yet', page)
        self.assertNotIn('data-status-band="integrations-legacy"', page)
        self.assertEqual(recorder.calls, [])


class SaveTestDisableTest(_PageCase):

    def test_an_admin_saves_tests_and_disables_a_self_managed_connection(self):
        client = self.admin()
        response = self.save_new(client)
        connection = self.only_connection()
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith(f'/config/integrations/{connection.id}/edit'))
        self.assertEqual((connection.provider, connection.edition, connection.host, connection.web_url,
                          connection.api_url, connection.auth_kind, connection.enabled),
                         ('gitlab', 'self_hosted', 'gitlab.corp.example', 'https://gitlab.corp.example', None,
                          'private_token', True))
        self.assertEqual(connection.effective_api_url, 'https://gitlab.corp.example/api/v4')
        key = f'INTEGRATION_CONNECTION_{connection.id}_SECRET'
        self.assertEqual(connection.secret_setting_key, key)
        from models import SystemSetting
        stored = self.db.session.get(SystemSetting, key)
        self.assertTrue(stored.is_secret)
        self.assertTrue(stored.value == TOKEN, 'the credential is stored under its own key')

        form_page = client.get(f'/config/integrations/{connection.id}/edit').get_data(as_text=True)
        list_page = client.get('/config/integrations/').get_data(as_text=True)
        for page in (form_page, list_page):
            self.assertNotIn(TOKEN, page)
            self.assertIn('data-credential-state="database"', page)
        self.assertRegex(form_page, r'<input id="secret" name="secret" type="password" autocomplete="new-password"')
        self.assertNotRegex(form_page, r'name="secret"[^>]*\svalue=')

        recorder = self.recorder()
        recorder.on('GET', '/api/v4/projects', Answer(200, [{'id': 1}], {'X-Total': '7', 'RateLimit-Remaining': '599'}))
        # INTG-14 part C1: the test also asks who the token is and what it may do; an older GitLab answers 404.
        recorder.on('GET', '/api/v4/user', Answer(404, {'message': '404 Not Found'}))
        recorder.on('GET', '/api/v4/personal_access_tokens/self', Answer(404, {'message': '404 Not Found'}))
        answer = client.post(f'/config/integrations/{connection.id}/test')
        self.assertEqual(answer.status_code, 200)
        result = answer.get_json()
        self.assertTrue(result['ok'])
        self.assertEqual((result['label'], result['status']), ('OK', 200))
        self.assertIn(['Member of', '7 projects (X-Total). Discovery also lists internal and public projects: there '
                                    'the token can only read.'], result['facts'])
        self.assertIn(['Rate limit', '599 remaining'], result['facts'])
        self.assertEqual([(c.method, c.host, c.path) for c in recorder.calls],
                         [('GET', 'gitlab.corp.example', '/api/v4/projects'),
                          ('GET', 'gitlab.corp.example', '/api/v4/user'),
                          ('GET', 'gitlab.corp.example', '/api/v4/personal_access_tokens/self')])
        call = recorder.calls[0]
        self.assertEqual(call.params, {'per_page': '1', 'membership': 'true'})
        for sent in recorder.calls:
            self.assertTrue(sent.credential_is('PRIVATE-TOKEN', TOKEN))
            self.assertIs(sent.options.get('allow_redirects'), False)
        self.db.session.expire_all()
        self.assertIsNotNone(self.only_connection().last_ok_at)

        response = client.post(f'/config/integrations/{connection.id}/disable')
        self.assertEqual(response.status_code, 302)
        self.db.session.expire_all()
        self.assertFalse(self.only_connection().enabled)
        self.assertIn('data-enabled="0"', client.get('/config/integrations/').get_data(as_text=True))

        actions = [row.action for row in self.audit(connection.id)]
        self.assertEqual(actions, ['integration_connection_create', 'integration_connection_secret_set',
                                   'integration_connection_test', 'integration_connection_disable'])
        for row in self.audit(connection.id):
            self.assertNotIn(TOKEN, row.detail or '')
        self.assertIn('secret: ***', self.audit(connection.id)[0].detail)
        self.assertIn('web_url: https://gitlab.corp.example', self.audit(connection.id)[0].detail)

        client.post(f'/config/integrations/{connection.id}/enable')
        self.db.session.expire_all()
        self.assertTrue(self.only_connection().enabled)
        self.assertEqual(self.audit(connection.id)[-1].action, 'integration_connection_enable')

    def test_an_edit_audits_what_changed_and_an_empty_credential_keeps_the_stored_one(self):
        client = self.admin()
        self.save_new(client)
        connection = self.only_connection()
        client.post(f'/config/integrations/{connection.id}/edit',
                    data=self.form(secret='', name='Company GitLab 2', auth_kind='bearer'))
        self.db.session.expire_all()
        connection = self.only_connection()
        self.assertEqual((connection.name, connection.auth_kind), ('Company GitLab 2', 'bearer'))
        from models import SystemSetting
        self.assertTrue(self.db.session.get(SystemSetting, connection.secret_setting_key).value == TOKEN)
        update = self.audit(connection.id)[-1]
        self.assertEqual(update.action, 'integration_connection_update')
        self.assertIn('name: Company GitLab -> Company GitLab 2', update.detail)
        self.assertIn('auth_kind: private_token -> bearer', update.detail)
        self.assertNotIn('secret', update.detail)

    def test_a_new_credential_replaces_and_clear_removes_it(self):
        client = self.admin()
        self.save_new(client)
        connection = self.only_connection()
        key = connection.secret_setting_key
        client.post(f'/config/integrations/{connection.id}/edit', data=self.form(secret=OTHER_TOKEN))
        from models import SystemSetting
        self.db.session.expire_all()
        self.assertTrue(self.db.session.get(SystemSetting, key).value == OTHER_TOKEN)
        client.post(f'/config/integrations/{connection.id}/edit', data=self.form(secret='', clear_secret='1'))
        self.db.session.expire_all()
        self.assertIsNone(self.db.session.get(SystemSetting, key))
        self.assertIsNone(self.only_connection().secret_setting_key)
        self.assertEqual(self.audit(connection.id)[-1].action, 'integration_connection_secret_cleared')
        page = client.get(f'/config/integrations/{connection.id}/edit').get_data(as_text=True)
        self.assertIn('data-credential-state="none"', page)

        recorder = self.recorder()
        result = client.post(f'/config/integrations/{connection.id}/test').get_json()
        self.assertEqual((result['ok'], result['error_class']), (False, 'not_configured'))
        self.assertEqual(recorder.calls, [], 'no credential: nothing is called')

    def test_the_clear_button_removes_the_credential(self):
        client = self.admin()
        self.save_new(client)
        connection = self.only_connection()
        client.post(f'/config/integrations/{connection.id}/secret/clear')
        from models import SystemSetting
        self.db.session.expire_all()
        self.assertIsNone(self.only_connection().secret_setting_key)
        self.assertIsNone(self.db.session.get(SystemSetting, f'INTEGRATION_CONNECTION_{connection.id}_SECRET'))

    def test_a_new_connection_needs_a_credential(self):
        response = self.save_new(secret='')
        self.assertEqual(response.status_code, 400)
        self.assertIn('Enter the credential', response.get_data(as_text=True))
        from models.native import NativeIntegrationConnection
        self.assertEqual(self.db.session.query(NativeIntegrationConnection).count(), 0)

    def test_a_refused_form_does_not_echo_the_credential(self):
        response = self.save_new(web_url='http://gitlab.corp.example')
        page = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 400)
        self.assertNotIn(TOKEN, page)
        self.assertIn('https://', page)

    def test_gitlab_com_fixes_its_own_address(self):
        self.save_new(edition='cloud', web_url='https://example.org/whatever', name='gitlab.com')
        connection = self.only_connection()
        self.assertEqual((connection.web_url, connection.host, connection.effective_api_url),
                         ('https://gitlab.com', 'gitlab.com', 'https://gitlab.com/api/v4'))

    def test_a_provider_not_open_yet_cannot_be_saved(self):
        # INTG-04 part A opened GitHub (tests/test_intg_04_github_connection.py), INTG-05 part C Jira (JiraConnectionTest
        # below), INTG-07 part A2 Azure DevOps (tests/test_intg_07_ado_connection.py), INTG-08 part A Bitbucket
        # (tests/test_intg_08_bitbucket_connection.py): every row of the table is open, so a name it does not have.
        response = self.save_new(provider='gitea')
        self.assertEqual(response.status_code, 400)
        self.assertIn('Only GitLab, GitHub, Azure DevOps, Bitbucket and Jira connections can be saved',
                      response.get_data(as_text=True))


JIRA_TOKEN = 'ATATT3xFfGF0INTG03BJIRATOKEN000000000000000000aaaa'
JIRA_EMAIL = 'security-bot@acme.example'


class JiraConnectionTest(_PageCase):
    """INTG-05 part C: a Jira Cloud connection is saved with its account e-mail (the Basic credential's user name, C-1)
    and an API token; its API address is `<site>/rest/api/3` (C-2), it serves issues only, and its Test button asks
    `GET /myself` and `GET /serverInfo` through the HTTP layer (C-5)."""

    def jira(self, client=None, **overrides):
        data = dict(provider='jira', edition='cloud', name='Acme Jira', web_url='https://acme.atlassian.net/',
                    api_url='https://elsewhere.example/api', auth_kind='basic_email_token', username=JIRA_EMAIL,
                    secret=JIRA_TOKEN, scm_enabled='1')
        data.update(overrides)
        return self.save_new(client, **data)

    def test_the_form_offers_jira_with_an_e_mail_field(self):
        page = self.admin().get('/config/integrations/new').get_data(as_text=True)
        self.assertRegex(page, r'<option value="jira"\s*>Jira</option>')
        self.assertIn('name="username"', page)
        self.assertIn('>E-mail <span', page)
        self.assertIn('value="basic_email_token"', page)
        self.assertIn('data-placeholder-jira="https://your-site.atlassian.net"', page)

    def test_a_jira_connection_is_saved_with_its_e_mail_and_tested(self):
        client = self.admin()
        response = self.jira(client)
        self.assertEqual(response.status_code, 302, response.get_data(as_text=True)[:2000])
        connection = self.only_connection()
        self.assertEqual((connection.provider, connection.edition, connection.host, connection.web_url,
                          connection.api_url, connection.auth_kind, connection.username, connection.scm_enabled,
                          connection.issues_enabled),
                         ('jira', 'cloud', 'acme.atlassian.net', 'https://acme.atlassian.net', None,
                          'basic_email_token', JIRA_EMAIL, False, True))
        self.assertEqual(connection.effective_api_url, 'https://acme.atlassian.net/rest/api/3')
        form_page = client.get(f'/config/integrations/{connection.id}/edit').get_data(as_text=True)
        self.assertNotIn(JIRA_TOKEN, form_page)
        self.assertIn(f'value="{JIRA_EMAIL}"', form_page, 'the e-mail is not a secret: the admin page shows it')
        self.assertIn('GET /rest/api/3/myself', form_page)
        (create, secret_set) = self.audit(connection.id)
        self.assertIn(f'username: {JIRA_EMAIL}', create.detail)
        self.assertNotIn(JIRA_TOKEN, create.detail + secret_set.detail)

        recorder = self.recorder()
        recorder.on('GET', '/rest/api/3/myself', Answer(200, {'accountId': '5b10', 'displayName': 'Security Bot',
                                                              'accountType': 'atlassian'}))
        recorder.on('GET', '/rest/api/3/serverInfo', Answer(200, {'deploymentType': 'Cloud',
                                                                  'version': '1001.0.0-SNAPSHOT'}))
        result = client.post(f'/config/integrations/{connection.id}/test').get_json()
        self.assertTrue(result['ok'], result)
        self.assertEqual([step['title'] for step in result['steps']], ['Credential accepted', 'Site answered'])
        import base64
        basic = 'Basic ' + base64.b64encode(f'{JIRA_EMAIL}:{JIRA_TOKEN}'.encode()).decode()
        self.assertEqual([(call.host, call.path) for call in recorder.calls],
                         [('acme.atlassian.net', '/rest/api/3/myself'), ('acme.atlassian.net', '/rest/api/3/serverInfo')])
        self.assertTrue(all(call.credential_is('Authorization', basic) for call in recorder.calls))

    def test_the_e_mail_is_required_and_checked(self):
        for username, expected in (('', 'needs the e-mail of the account'),
                                   ('not-an-address', 'one address'),
                                   ('a:b@example.com', 'one address')):
            with self.subTest(username=username):
                response = self.jira(username=username)
                self.assertEqual(response.status_code, 400)
                page = response.get_data(as_text=True)
                self.assertIn(expected, page)
                self.assertNotIn(JIRA_TOKEN, page)
        from models.native import NativeIntegrationConnection
        self.assertEqual(self.db.session.query(NativeIntegrationConnection).count(), 0)

    def test_a_gitlab_connection_keeps_no_user_name(self):
        self.save_new(username=JIRA_EMAIL)
        self.assertIsNone(self.only_connection().username)


class AddressRulesTest(_PageCase):

    def refused(self, web_url, expected, **overrides):
        response = self.save_new(web_url=web_url, **overrides)
        self.assertEqual(response.status_code, 400, web_url)
        self.assertIn(expected, response.get_data(as_text=True))

    def test_https_only_and_no_internal_addresses(self):
        self.refused('http://gitlab.corp.example', 'must start with https://')
        self.refused('https://127.0.0.1', 'Loopback, link-local')
        self.refused('https://169.254.169.254', 'Loopback, link-local')
        self.refused('https://localhost:8443', 'Local and cloud metadata host names')
        self.refused('https://bot:pw@gitlab.corp.example', 'Put the credential in its own field')

    def test_a_name_that_resolves_to_loopback_is_refused(self):
        with patch('services.integrations.netcheck.socket.getaddrinfo', side_effect=resolving_to('127.0.0.1')):
            self.refused('https://gitlab.corp.example', 'resolves to a loopback')

    def test_a_private_network_address_is_allowed(self):
        response = self.save_new(web_url='https://10.20.30.40:8443/gitlab/')
        self.assertEqual(response.status_code, 302)
        connection = self.only_connection()
        self.assertEqual((connection.host, connection.web_url, connection.effective_api_url),
                         ('10.20.30.40', 'https://10.20.30.40:8443/gitlab', 'https://10.20.30.40:8443/gitlab/api/v4'))

    def test_the_api_address_is_checked_too(self):
        self.refused('https://gitlab.corp.example', 'API address', api_url='https://169.254.169.254/api/v4')

    def test_one_connection_per_host_and_per_name(self):
        self.assertEqual(self.save_new().status_code, 302)
        self.refused('https://GITLAB.corp.example/', 'one connection per host', name='Second')
        self.refused('https://other.corp.example', 'A connection with this name already exists')

    def test_a_ca_bundle_must_be_pem_certificates(self):
        self.refused('https://gitlab.corp.example', 'not a list of PEM certificates', ca_bundle_pem='not a pem')


class DeleteTest(_PageCase):

    def test_a_connection_issue_links_name_cannot_be_deleted(self):
        from models import IssueLink, SystemSetting
        client = self.admin()
        self.save_new(client)
        connection = self.only_connection()
        self.db.session.add(IssueLink(finding_id=990301, tracker_type='gitlab', connection_id=connection.id))
        self.db.session.commit()
        response = client.post(f'/config/integrations/{connection.id}/delete')
        self.assertEqual(response.status_code, 302)
        self.db.session.expire_all()
        self.assertEqual(self.only_connection().id, connection.id)
        page = client.get(f'/config/integrations/{connection.id}/edit').get_data(as_text=True)
        self.assertRegex(page, r'disabled title="1 linked issue uses this connection; disable it instead\.')

        self.db.session.query(IssueLink).delete()
        self.db.session.commit()
        client.post(f'/config/integrations/{connection.id}/delete')
        from models.native import NativeIntegrationConnection
        self.assertEqual(self.db.session.query(NativeIntegrationConnection).count(), 0)
        self.assertIsNone(self.db.session.get(SystemSetting, f'INTEGRATION_CONNECTION_{connection.id}_SECRET'))
        self.assertEqual(self.audit(connection.id)[-1].action, 'integration_connection_delete')


class FailedTestTest(_PageCase):

    def test_a_rejected_credential_is_classified_and_gitlabs_text_stays_in_the_log(self):
        client = self.admin()
        self.save_new(client)
        connection = self.only_connection()
        recorder = self.recorder()
        recorder.on('GET', '/api/v4/projects', Answer(401, {'message': f'401 Unauthorized {SECRET_TEXT} {TOKEN}'}))
        with self.assertLogs('services.integrations.http', level=logging.WARNING) as logs:
            result = client.post(f'/config/integrations/{connection.id}/test').get_json()
        self.assertEqual((result['ok'], result['error_class'], result['status'], result['label']),
                         (False, 'auth', 401, 'Credential rejected'))
        reference = re.search(r'reference ([0-9a-f]{12})', result['message']).group(1)
        self.assertNotIn(SECRET_TEXT, result['message'])
        log_text = '\n'.join(logs.output)
        self.assertIn(reference, log_text)
        self.assertNotIn(TOKEN, log_text)
        self.db.session.expire_all()
        connection = self.only_connection()
        self.assertEqual(connection.last_error_class, 'auth')
        self.assertNotIn(SECRET_TEXT, connection.last_error)
        page = client.get(f'/config/integrations/{connection.id}/edit').get_data(as_text=True)
        self.assertIn('Credential rejected', page)
        self.assertNotIn(SECRET_TEXT, page)
        self.assertIn('integration_connection_test', [row.action for row in self.audit(connection.id)])
        self.assertIn('auth (HTTP 401)', self.audit(connection.id)[-1].detail)

    def test_a_rate_limit_says_when_to_try_again(self):
        client = self.admin()
        self.save_new(client)
        connection = self.only_connection()
        recorder = self.recorder()
        recorder.on('GET', '/api/v4/projects', *[Answer(429, {'message': 'slow down'}, {'Retry-After': '60'})] * 3)
        result = client.post(f'/config/integrations/{connection.id}/test').get_json()
        self.assertEqual((result['ok'], result['error_class']), (False, 'rate_limited'))
        self.assertIn(['Retry after', '60 s'], result['facts'])
        self.assertEqual(len(recorder.calls), 1, 'a Retry-After past the retry budget is not waited for')

    def test_a_disabled_saved_connection_can_still_be_tested_on_request(self):
        client = self.admin()
        self.save_new(client, enabled=None)
        connection = self.only_connection()
        self.assertFalse(connection.enabled)
        recorder = self.recorder()
        recorder.on('GET', '/api/v4/projects', Answer(200, []))
        recorder.on('GET', '/api/v4/user', Answer(404, {}))
        recorder.on('GET', '/api/v4/personal_access_tokens/self', Answer(404, {}))
        self.assertTrue(client.post(f'/config/integrations/{connection.id}/test').get_json()['ok'])
        self.assertEqual(len(recorder.calls), 3)


class LegacyRowsTest(_PageCase):

    def set_legacy(self):
        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('GITLAB_URL', 'https://gitlab.legacy.example/')
        settings.set('GITLAB_API_TOKEN', LEGACY_TOKEN, is_secret=True)
        settings.set('GITHUB_API_TOKEN', 'ghp_legacy_token', is_secret=True)

    def test_the_legacy_settings_are_virtual_rows_and_nothing_is_copied(self):
        self.set_legacy()
        client = self.admin()
        page = client.get('/config/integrations/').get_data(as_text=True)
        self.assertIn('data-status-band="integrations-legacy"', page)
        self.assertIn('gitlab.legacy.example', page)
        self.assertIn('data-connection-row="legacy:gitlab"', page)
        self.assertIn('data-connection-row="legacy:github"', page)
        self.assertIn('GitLab (legacy settings)', page)
        self.assertNotIn(LEGACY_TOKEN, page)
        self.assertNotIn('ghp_legacy_token', page)

        form = client.get('/config/integrations/new?from_legacy=gitlab').get_data(as_text=True)
        self.assertIn('value="https://gitlab.legacy.example"', form)
        self.assertNotIn(LEGACY_TOKEN, form)

    def test_a_saved_connection_for_the_legacy_host_replaces_the_legacy_row(self):
        self.set_legacy()
        client = self.admin()
        self.save_new(client, web_url='https://gitlab.legacy.example', name='Legacy host, saved')
        connection = self.only_connection()
        page = client.get('/config/integrations/').get_data(as_text=True)
        self.assertNotIn('data-connection-row="legacy:gitlab"', page)
        self.assertNotIn('data-status-band="integrations-legacy"', page)
        self.assertIn(f'data-connection-row="{connection.id}"', page)
        self.assertIn('data-connection-row="legacy:github"', page)

        # The SCM Integration tab's "legacy" notes are the Legacy settings card's states now (part D).
        for key, state in (('GITLAB_URL', 'replaced'), ('GITLAB_API_TOKEN', 'replaced'),
                           ('GITHUB_API_TOKEN', 'not_replaced')):
            self.assertIn(f'data-legacy-setting="{key}" data-legacy-source="database" data-legacy-state="{state}"', page)
        self.assertIn('Legacy host, saved', page)
        # Only an administrator opens the card: a security administrator is refused the page.
        sec = self.client_as('intg03b-secadmin').get('/config/integrations/')
        self.assertEqual(sec.status_code, 302)
        self.assertNotIn(b'data-legacy-settings', sec.data)

    def test_without_a_saved_connection_no_legacy_setting_is_replaced(self):
        self.set_legacy()
        page = self.admin().get('/config/integrations/').get_data(as_text=True)
        self.assertIn('data-legacy-setting="GITLAB_URL"', page)
        self.assertNotIn('data-legacy-state="replaced"', page)


class TemplateRulesTest(unittest.TestCase):
    """The design system's rules (the frontend design-system rules) on the two new templates and their sprite icons."""

    TEMPLATES = ('templates/config/integration_connections.html', 'templates/config/integration_connection_form.html')

    def test_no_inline_script_and_no_raw_colour(self):
        for name in self.TEMPLATES:
            source = (ROOT / name).read_text(encoding='utf-8')
            with self.subTest(template=name):
                self.assertNotIn('<script', source)
                self.assertIsNone(re.search(r'\son[a-z]+=', source))
                self.assertNotRegex(source, r'#[0-9a-fA-F]{3,6}\b')

    def test_every_icon_is_in_the_sprite(self):
        sprite = (ROOT / 'static/icons/lucide.svg').read_text(encoding='utf-8')
        names = set()
        for name in self.TEMPLATES + ('templates/base.html',):
            names |= set(re.findall(r"icon\('([a-z0-9-]+)'", (ROOT / name).read_text(encoding='utf-8')))
        names |= {'plug', 'gitlab', 'github'}
        missing = sorted(n for n in names if f'<symbol id="{n}"' not in sprite)
        self.assertEqual(missing, [])

    def test_the_page_script_is_in_secops_js(self):
        script = (ROOT / 'static/js/secops.js').read_text(encoding='utf-8')
        self.assertIn('function initIntegrationConnectionTest', script)
        self.assertIn('window.initIntegrationConnectionTest = initIntegrationConnectionTest', script)
        body = script.split('function initIntegrationConnectionTest', 1)[1].split('window.initIntegrationConnectionTest', 1)[0]
        self.assertNotIn('innerHTML', body)


if __name__ == '__main__':
    unittest.main()
