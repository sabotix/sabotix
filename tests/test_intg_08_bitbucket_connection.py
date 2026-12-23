"""INTG-08 part A: saving a Bitbucket connection through the service layer (`connections.save_bitbucket`), the form
(Settings > Integrations), the Test button's JSON steps, the list row, the Connected features row, the repository
address rule (`scm/bitbucket.repository_path`, plan §3.3) and the form script's provider-free matching.

- Cloud (K26 a): the address is `https://bitbucket.org/<workspace>`, the workspace's slug (lower case), never the
  root, a `{uuid}` or a repository; its API address is `https://api.bitbucket.org/2.0`, derived, never typed. One
  `bitbucket.org` connection per installation: a second is refused with its sentence.
- Data Center: the installation address with its context path; a typed `/rest/...` or `/scm` tail is cut, with a note;
  private networks are allowed; the API address is optional. Cloud's credential kinds are refused on Data Center and the
  reverse (K27 a).
- SCM only: Issues stay off and greyed, with the Jira note. The token is stored under the connection's own setting,
  audited as `***`, never rendered; an unusual token shape is a note, not a refusal.
- The Test button answers JSON steps (`user`, `workspace`, `repositories`; Data Center `version`, `projects`,
  `repositories`) with the rate-limit fact (the clone address is a row of the page); no token reaches the answer,
  the page or the audit.
- Connected features: `scm_bitbucket` is NOT_CONFIGURED until an enabled Bitbucket SCM connection exists, then ON with
  its API address. Visiting the pages sends nothing to Bitbucket.
- `initIntegrationConnectionForm` names no provider: what differs per provider is on the provider options' `data-*`.
"""
import os
import re
import socket
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tests import pg_support
from tests.integrations.fake_bitbucket import fixture
from tests.integrations.recorder import Answer, Recorder

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

ROOT = Path(__file__).resolve().parent.parent
API_TOKEN = 'ATATT3xFfGF0INTG08ApageApiToken0123456789abcdefghijklmnopqrstuvwxyz=A1B2C3D4'
ACCESS_TOKEN = 'ATCTT3xFfGF0INTG08ApageAccessToken0123456789abcdefghijklmnopq=E5F6A7B8'
DC_TOKEN = 'BBDC-INTG08ApageHttpAccessToken0123456789abcdefghijklmnopqrstuvwxyzAB'
SECRET_TEXT = 'INTG08A-PAGE-PROVIDER-TEXT'
PUBLIC_ADDRESS = '203.0.113.48'
PRIVATE_ADDRESS = '10.20.30.40'
LEGACY_ENV = ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN',
              'AZURE_DEVOPS_TOKEN')
HOURLY = {'X-RateLimit-Limit': '1000', 'X-RateLimit-Resource': 'repository', 'X-RateLimit-NearLimit': 'false'}


def resolving_to(*addresses):
    def resolve(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (a, port or 443)) for a in addresses]
    return resolve


def values(**overrides):
    base = {'edition': 'cloud', 'name': 'Octo Bitbucket', 'web_url': 'https://bitbucket.org/octo-corp',
            'api_url': '', 'auth_kind': 'bitbucket_api_token', 'ca_bundle_pem': '', 'scm_enabled': True,
            'issues_enabled': True, 'enabled': True}
    base.update(overrides)
    return base


DC = dict(edition='self_hosted', name='Corp Bitbucket', web_url='https://git.corp.example/bitbucket',
          auth_kind='bitbucket_http_token')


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
        from services.integrations.scm import bitbucket
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self._clean()
        user = db.session.get(User, 'intg08a-admin')
        if user is None:
            user = User(id='intg08a-admin', name='intg08a-admin', email='intg08a-admin@test.example')
            user.role = 'admin'
            db.session.add(user)
        db.session.commit()
        self.user = user
        self.resolver = patch('services.integrations.netcheck.socket.getaddrinfo',
                              side_effect=resolving_to(PUBLIC_ADDRESS))
        self.resolver.start()
        self.addCleanup(self.resolver.stop)
        bitbucket.reset_pacing()
        self.addCleanup(bitbucket.reset_pacing)
        pacing = patch.multiple('services.integrations.scm.bitbucket', CLOUD_MIN_INTERVAL_SECONDS=0,
                                DC_MIN_INTERVAL_SECONDS=0)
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

    def save(self, secret=API_TOKEN, **overrides):
        from services.integrations import connections
        from utils.audit import human_actor
        return connections.save_bitbucket(values(**overrides), secret, actor=human_actor(self.user))

    def refused(self, secret=API_TOKEN, **overrides):
        from services.integrations import connections
        from utils.audit import human_actor
        with self.assertRaises(connections.ConnectionRefused) as caught:
            connections.save_bitbucket(values(**overrides), secret, actor=human_actor(self.user))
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
            sess['_user_id'] = 'intg08a-admin'
            sess['_fresh'] = True
        return client

    def count(self):
        from models.native import NativeIntegrationConnection
        return self.db.session.query(NativeIntegrationConnection).count()

    def assert_nothing_secret(self, text, *more):
        for secret in (API_TOKEN, ACCESS_TOKEN, DC_TOKEN) + more:
            self.assertNotIn(secret, text)


class SaveCloudTest(_ServiceCase):

    def test_a_cloud_api_token_connection(self):
        from services.integrations import connections
        saved = self.save(web_url='https://bitbucket.org/Octo-Corp/', api_url='https://elsewhere.example/api',
                          ca_bundle_pem='-----BEGIN CERTIFICATE-----')
        row = saved.connection
        self.assertEqual((row.provider, row.edition, row.web_url, row.host, row.api_url, row.auth_kind,
                          row.scm_enabled, row.issues_enabled, row.ca_bundle_pem, row.username),
                         ('bitbucket', 'cloud', 'https://bitbucket.org/octo-corp', 'bitbucket.org', None,
                          'bitbucket_api_token', True, False, None, None))
        self.assertEqual(row.effective_api_url, 'https://api.bitbucket.org/2.0')
        self.assertEqual(row.hosts, ('bitbucket.org',))
        self.assertEqual(connections.secret_of(row), API_TOKEN)
        self.assertEqual(saved.notes, ())
        audit = self.audit_text()
        self.assertIn('integration_connection_create', audit)
        self.assertIn('secret: ***', audit)
        self.assertIn('web_url: https://bitbucket.org/octo-corp', audit)
        self.assert_nothing_secret(audit)

    def test_a_cloud_access_token_connection(self):
        row = self.save(secret=ACCESS_TOKEN, auth_kind='bitbucket_access_token').connection
        self.assertEqual(row.auth_kind, 'bitbucket_access_token')

    def test_cloud_address_rules(self):
        for address in ('https://bitbucket.org', 'https://bitbucket.org/', 'https://bitbucket.org/octo-corp/payments',
                        'https://bitbucket.org/{6b1f0c2e-0000-4000-8000-000000000001}', 'https://example.org/octo',
                        'https://api.bitbucket.org/2.0', 'http://bitbucket.org/octo-corp',
                        'https://bitbucket.org/octo corp'):
            with self.subTest(address=address):
                problems = self.refused(web_url=address)
                self.assertTrue(any('bitbucket.org/<workspace>' in str(p) or 'https' in str(p) for p in problems),
                                problems)
        self.assertIn('Use the workspace slug from the address bar, not its {uuid}.',
                      ' '.join(self.refused(web_url='https://bitbucket.org/{6b1f0c2e-0000-4000-8000-000000000001}')))
        self.assertEqual(self.count(), 0)

    def test_the_credential_kind_follows_the_edition(self):
        problems = self.refused(secret=DC_TOKEN, auth_kind='bitbucket_http_token')
        self.assertIn('Bitbucket Cloud takes an API token or an access token: HTTP access tokens are Bitbucket Data '
                      'Center\'s.', problems)
        problems = self.refused(auth_kind='bitbucket_api_token', **{k: v for k, v in DC.items() if k != 'auth_kind'})
        self.assertIn('Bitbucket Data Center takes an HTTP access token: API tokens and access tokens are Bitbucket '
                      'Cloud\'s.', problems)
        self.assertIn('Choose Bitbucket Cloud or Bitbucket Data Center.', self.refused(edition='ghe_com'))
        self.assertIn('Choose how the credential is sent.', self.refused(auth_kind='pat'))

    def test_one_workspace_per_installation(self):
        self.save()
        self.db.session.commit()
        problems = self.refused(name='Second workspace', web_url='https://bitbucket.org/another-ws')
        self.assertIn('A connection for bitbucket.org already exists: an installation connects to one Bitbucket '
                      'workspace.', problems)
        self.assertEqual(self.count(), 1)

    def test_editing_the_one_connection_is_not_a_second_one(self):
        from services.integrations import connections
        row = self.save().connection
        self.db.session.commit()
        saved = connections.save_bitbucket(values(name='Octo (renamed)', web_url='https://bitbucket.org/octo-corp'),
                                           '', connection=row)
        self.assertEqual((saved.connection.name, connections.secret_of(saved.connection)), ('Octo (renamed)', API_TOKEN))

    def test_a_credential_is_needed_and_a_new_kind_needs_a_new_one(self):
        from services.integrations import connections
        self.assertIn('Enter the token.', self.refused(secret=''))
        row = self.save().connection
        self.db.session.commit()
        with self.assertRaises(connections.ConnectionRefused) as caught:
            connections.save_bitbucket(values(auth_kind='bitbucket_access_token'), '', connection=row)
        self.db.session.rollback()
        self.assertIn('Enter the new credential: the stored one is of another kind.', caught.exception.problems)
        self.assertIn('The credential must be one line of at most 512 characters, without spaces.',
                      self.refused(secret='two words'))

    def test_an_unusual_token_shape_is_a_note(self):
        saved = self.save(secret='plainTokenWithoutAPrefix0123456789')
        self.assertEqual(len(saved.notes), 1)
        self.assertIn('ATATT', saved.notes[0])
        self.db.session.query(type(saved.connection)).delete()
        self.db.session.commit()
        saved = self.save(secret='ATBBINTG08ApageAppPassword0123456789')
        self.assertTrue(any('app password' in note for note in saved.notes), saved.notes)


class SaveDataCenterTest(_ServiceCase):

    def test_a_data_center_connection_with_its_context_path(self):
        from services.integrations import connections
        saved = self.save(secret=DC_TOKEN, ca_bundle_pem='', **DC)
        row = saved.connection
        self.assertEqual((row.edition, row.web_url, row.host, row.api_url, row.auth_kind, row.issues_enabled),
                         ('self_hosted', 'https://git.corp.example/bitbucket', 'git.corp.example', None,
                          'bitbucket_http_token', False))
        self.assertEqual(row.effective_api_url, 'https://git.corp.example/bitbucket/rest/api/latest')
        self.assertEqual(connections.secret_of(row), DC_TOKEN)
        self.assertEqual(saved.notes, ())

    def test_a_rest_or_scm_tail_is_cut_with_a_note(self):
        from models.native import NativeIntegrationConnection
        for typed, stored in (('https://Git.Corp.Example/bitbucket/rest/api/latest/', 'https://git.corp.example/bitbucket'),
                              ('https://git.corp.example/bitbucket/rest', 'https://git.corp.example/bitbucket'),
                              ('https://git.corp.example/scm', 'https://git.corp.example'),
                              ('https://git.corp.example/rest/api/1.0', 'https://git.corp.example')):
            with self.subTest(typed=typed):
                saved = self.save(secret=DC_TOKEN, **dict(DC, web_url=typed))
                self.assertEqual(saved.connection.web_url, stored)
                self.assertTrue(any(stored in note for note in saved.notes), saved.notes)
                self.db.session.query(NativeIntegrationConnection).delete()
                self.db.session.commit()

    def test_data_center_rules(self):
        self.assertIn('This is a Bitbucket Cloud address: choose Bitbucket Cloud.',
                      self.refused(secret=DC_TOKEN, **dict(DC, web_url='https://bitbucket.org/octo-corp')))
        problems = self.refused(secret=DC_TOKEN, **dict(DC, web_url='http://git.corp.example/bitbucket'))
        self.assertTrue(any('https' in str(problem) for problem in problems), problems)
        problems = self.refused(secret=DC_TOKEN, **dict(DC, api_url='http://git.corp.example/api'))
        self.assertTrue(any('API address' in str(problem) for problem in problems), problems)
        self.assertIn('The CA bundle is not a list of PEM certificates.',
                      self.refused(secret=DC_TOKEN, **dict(DC, ca_bundle_pem='not a certificate')))

    def test_private_networks_and_an_own_api_address(self):
        with patch('services.integrations.netcheck.socket.getaddrinfo', side_effect=resolving_to(PRIVATE_ADDRESS)):
            row = self.save(secret=DC_TOKEN,
                            **dict(DC, api_url='https://api-proxy.corp.example/bitbucket/rest/api/latest/')).connection
        self.assertEqual((row.host, row.api_url),
                         ('git.corp.example', 'https://api-proxy.corp.example/bitbucket/rest/api/latest'))
        self.assertEqual(row.effective_api_url, 'https://api-proxy.corp.example/bitbucket/rest/api/latest')

    def test_one_installation_per_host(self):
        self.save(secret=DC_TOKEN, **DC)
        self.db.session.commit()
        problems = self.refused(secret=DC_TOKEN, **dict(DC, name='Again', web_url='https://git.corp.example/other'))
        self.assertIn('A connection for git.corp.example already exists: one Bitbucket Data Center installation per '
                      'host.', problems)


class AddressTest(unittest.TestCase):
    """§3.3: which repository paths a connection reads, and the clone address it builds (no request, no database)."""

    def cloud(self):
        return SimpleNamespace(provider='bitbucket', edition='cloud', web_url='https://bitbucket.org/octo-corp',
                               host='bitbucket.org', id=1, key='1')

    def dc(self, web_url='https://git.corp.example/bitbucket'):
        return SimpleNamespace(provider='bitbucket', edition='self_hosted', web_url=web_url, host='git.corp.example',
                               id=2, key='2')

    def test_cloud_paths(self):
        from services.integrations.scm.bitbucket import repository_path
        cloud = self.cloud()
        for path, expected in (('octo-corp/payments-api', ('octo-corp', 'payments-api')),
                               ('Octo-Corp/Payments-API.git', ('octo-corp', 'payments-api')),
                               ('octo-corp/payments-api/src/main/app', ('octo-corp', 'payments-api')),
                               ('octo-corp/payments-api/pull-requests/4', ('octo-corp', 'payments-api')),
                               ('another-ws/payments-api', None), ('octo-corp', None),
                               ('octo-corp/payments-api/wiki/Home', None), ('octo-corp/../x', None),
                               ('octo-corp/pay ments', None)):
            with self.subTest(path=path):
                found = repository_path(cloud, path)
                self.assertEqual(tuple(found) if found else None, expected)
        self.assertIsNone(repository_path(cloud, 'octo-corp/payments-api', host='api.bitbucket.org'))

    def test_data_center_paths(self):
        from services.integrations.scm.bitbucket import repository_path
        dc = self.dc()
        for path, expected in (('bitbucket/projects/PAY/repos/payments-api', ('PAY', 'payments-api')),
                               ('bitbucket/projects/pay/repos/payments-api/browse/src/app.py', ('PAY', 'payments-api')),
                               ('bitbucket/scm/pay/payments-api', ('PAY', 'payments-api')),
                               ('Bitbucket/scm/PAY/payments-api.git', ('PAY', 'payments-api')),
                               ('bitbucket/users/jdoe/repos/sandbox', ('~jdoe', 'sandbox')),
                               ('bitbucket/scm/~jdoe/sandbox', ('~jdoe', 'sandbox')),
                               ('projects/PAY/repos/payments-api', None),
                               ('other/projects/PAY/repos/payments-api', None),
                               ('bitbucket/projects/PAY', None), ('bitbucket/projects/9AY/repos/x', None)):
            with self.subTest(path=path):
                found = repository_path(dc, path)
                self.assertEqual(tuple(found) if found else None, expected)
        self.assertIsNone(repository_path(dc, 'bitbucket/scm/pay/payments-api', host='elsewhere.example'))
        root = self.dc('https://git.corp.example')
        self.assertEqual(tuple(repository_path(root, 'projects/PAY/repos/payments-api')), ('PAY', 'payments-api'))

    def test_clone_addresses(self):
        from services.integrations.scm.bitbucket import BitbucketScmProvider
        cloud = BitbucketScmProvider(self.cloud(), None, secret=API_TOKEN)
        self.assertEqual(cloud.clone_url('octo-corp/payments-api'), 'https://bitbucket.org/octo-corp/payments-api.git')
        dc = BitbucketScmProvider(self.dc(), None, secret=DC_TOKEN)
        self.assertEqual(dc.clone_url('bitbucket/projects/PAY/repos/payments-api'),
                         'https://git.corp.example/bitbucket/scm/pay/payments-api.git')
        self.assertEqual(dc.clone_url('bitbucket/users/jdoe/repos/sandbox'),
                         'https://git.corp.example/bitbucket/scm/~jdoe/sandbox.git')
        for provider, path in ((cloud, 'another-ws/payments-api'), (dc, 'other/projects/PAY/repos/x')):
            with self.subTest(path=path), self.assertRaises(ValueError):
                provider.clone_url(path)


class FormTest(_ServiceCase):
    """The Settings > Integrations form saves Bitbucket connections through `connections.save_bitbucket`; its
    refusals are form errors, its notes flash messages."""

    def post(self, client, url='/config/integrations/new', **fields):
        data = {'provider': 'bitbucket', 'edition': 'cloud', 'name': 'Octo Bitbucket',
                'web_url': 'https://bitbucket.org/octo-corp', 'auth_kind': 'bitbucket_api_token', 'secret': API_TOKEN,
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

    def test_bitbucket_can_be_chosen_and_its_fields_start_hidden_and_off(self):
        page = self.admin().get('/config/integrations/new').get_data(as_text=True)
        self.assertRegex(page, r'<option value="bitbucket"[^>]*>Bitbucket</option>')
        self.assertNotRegex(page, r'<option value="bitbucket"[^>]*\sdisabled')
        self.assertNotIn('with INTG-08', page)
        for element in ('bitbucket-edition-cloud', 'bitbucket-edition-self_hosted', 'bitbucket-auth-bitbucket_api_token',
                        'bitbucket-auth-bitbucket_access_token', 'bitbucket-auth-bitbucket_http_token'):
            self.assertRegex(page, rf'id="{element}"[^>]*\sdisabled', element)
        self.assertRegex(page, r'data-provider-only="bitbucket"[^>]*\shidden')
        self.assertRegex(page, r'data-provider-only="bitbucket" data-edition-only="self_hosted"')
        # SCM only: the Issues box is drawn off, with the Jira note, and never enabled.
        self.assertRegex(page, r'id="bitbucket_issues_enabled"[^>]*data-keep-disabled[^>]*\sdisabled')
        self.assertIn('Bitbucket has no issue tracker', page)
        self.assertIn('Jira', page)
        self.assertIn('data-placeholder-bitbucket="https://bitbucket.org/&lt;workspace&gt;"', page)
        self.assertIn('Creating the token', page)

    def test_a_cloud_connection_through_the_form(self):
        client = self.admin()
        response = self.post(client, web_url='https://bitbucket.org/Octo-Corp', issues_enabled='1')
        self.assertEqual(response.status_code, 302, response.get_data(as_text=True)[:2000])
        row = self.only_connection()
        self.assertEqual((row.provider, row.edition, row.web_url, row.host, row.auth_kind, row.issues_enabled,
                          row.scm_enabled, row.api_url),
                         ('bitbucket', 'cloud', 'https://bitbucket.org/octo-corp', 'bitbucket.org',
                          'bitbucket_api_token', False, True, None))
        page = client.get(response.headers['Location']).get_data(as_text=True)
        self.assertRegex(page, r'id="bitbucket-edition-cloud"[^>]*checked')
        self.assertRegex(page, r'id="bitbucket-auth-bitbucket_api_token"[^>]*checked')
        self.assertIn('data-credential-state="database"', page)
        self.assertIn('GET /2.0/workspaces/octo-corp', page)
        self.assertIn('https://bitbucket.org/octo-corp/&lt;repository&gt;.git', page)
        list_page = client.get('/config/integrations/').get_data(as_text=True)
        self.assertIn('#git-branch"', list_page)
        self.assertIn('API token (Atlassian account)', list_page)
        self.assertRegex(list_page, r'<span>Cloud</span>')
        audit = self.audit_text()
        for text in (page, list_page, audit):
            self.assert_nothing_secret(text)

    def test_a_data_center_connection_through_the_form(self):
        client = self.admin()
        response = self.post(client, edition='self_hosted', name='Corp Bitbucket', auth_kind='bitbucket_http_token',
                             secret=DC_TOKEN, web_url='https://git.corp.example/bitbucket/rest/api/latest')
        self.assertEqual(response.status_code, 302, response.get_data(as_text=True)[:2000])
        row = self.only_connection()
        self.assertEqual((row.edition, row.web_url, row.host, row.auth_kind),
                         ('self_hosted', 'https://git.corp.example/bitbucket', 'git.corp.example',
                          'bitbucket_http_token'))
        page = client.get(response.headers['Location']).get_data(as_text=True)
        self.assertIn('Saved as https://git.corp.example/bitbucket', page)
        self.assertRegex(page, r'id="bitbucket-edition-self_hosted"[^>]*checked')
        self.assertIn('GET /rest/api/latest/application-properties', page)
        list_page = client.get('/config/integrations/').get_data(as_text=True)
        self.assertRegex(list_page, r'<span>Data Center</span>')
        for text in (page, list_page, self.audit_text()):
            self.assert_nothing_secret(text)

    def test_refusals_are_form_errors(self):
        client = self.admin()
        response = self.post(client, web_url='https://bitbucket.org')
        self.assertEqual(response.status_code, 400)
        page = response.get_data(as_text=True)
        self.assertIn('A Bitbucket Cloud address is https://bitbucket.org/&lt;workspace&gt;', page)
        self.assert_nothing_secret(page)
        self.post(client)
        response = self.post(client, name='Second', web_url='https://bitbucket.org/another-ws')
        self.assertEqual(response.status_code, 400)
        self.assertIn('an installation connects to one Bitbucket workspace', response.get_data(as_text=True))
        self.assertEqual(self.count(), 1)

    def test_the_test_button_answers_json_steps(self):
        row = self.save().connection
        self.db.session.commit()
        recorder = Recorder().install(self)
        recorder.on('GET', '/2.0/user', Answer(200, fixture('cloud_user')))
        recorder.on('GET', '/2.0/workspaces/octo-corp', Answer(200, fixture('cloud_workspace')))
        recorder.on('GET', '/2.0/repositories/octo-corp', Answer(200, fixture('cloud_repositories'), HOURLY))
        # INTG-14 part C3: the pull request probe on the first listed repository.
        recorder.on('GET', '/2.0/repositories/octo-corp/payments-api/pullrequests', Answer(200, {'values': []}))
        response = self.admin().post(f'/config/integrations/{row.id}/test')
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertTrue(payload['ok'], payload)
        self.assertEqual([step['title'] for step in payload['steps']],
                         ['Token accepted', 'Workspace visible', 'Repositories visible'])
        user, workspace, repositories = (step['detail'] for step in payload['steps'])
        self.assertIn('GET /2.0/user → HTTP 200', user)
        self.assertIn('Octo Bot', user)
        self.assertIn('private workspace', workspace)
        self.assertIn('7 repositories', repositories)
        facts = dict(payload['facts'])
        self.assertIn('1000 per hour for repository', facts['Rate limit'])
        self.assertIn('X-RateLimit-NearLimit: false', facts['Rate limit'])
        # The clone address and user name are on the card already (the page's own row): not repeated as a fact.
        self.assertNotIn('Clone', facts)
        for call in recorder.calls:
            self.assertEqual(call.host, 'api.bitbucket.org')
            self.assertTrue(call.credential_is('Authorization', f'Bearer {API_TOKEN}'))
            self.assertEqual(call.options.get('allow_redirects'), False)
        self.assertEqual([call.params for call in recorder.calls[2:]], [{'pagelen': '1'}, {'pagelen': '1'}])
        self.assert_nothing_secret(response.get_data(as_text=True))

    def test_a_refused_token_on_the_test_button(self):
        row = self.save().connection
        self.db.session.commit()
        recorder = Recorder().install(self)
        recorder.on('GET', '/2.0/user', Answer(401, {'type': 'error', 'error': {'message': SECRET_TEXT}}))
        payload = self.admin().post(f'/config/integrations/{row.id}/test').get_json()
        self.assertFalse(payload['ok'])
        self.assertEqual(payload['label'], 'Credential rejected')
        self.assertIn('App passwords stopped working on 2026-07-28', payload['message'])
        self.assertEqual(payload['steps'][0]['title'], 'Token rejected')
        self.assertNotIn(SECRET_TEXT, repr(payload))
        page = self.admin().get(f'/config/integrations/{row.id}/edit').get_data(as_text=True)
        self.assertIn('App passwords stopped working', page)
        self.assertNotIn(SECRET_TEXT, page)

    def test_a_data_center_version_warning_on_the_test_button(self):
        row = self.save(secret=DC_TOKEN, **DC).connection
        self.db.session.commit()
        recorder = Recorder().install(self)
        properties = dict(fixture('dc_application_properties'), version='8.19.4')
        recorder.on('GET', '/bitbucket/rest/api/latest/application-properties', Answer(200, properties))
        recorder.on('GET', '/bitbucket/rest/api/latest/projects', Answer(200, fixture('dc_projects')))
        recorder.on('GET', '/bitbucket/rest/api/latest/repos', Answer(200, fixture('dc_repos')))
        payload = self.admin().post(f'/config/integrations/{row.id}/test').get_json()
        self.assertTrue(payload['ok'], payload)
        self.assertEqual([step['title'] for step in payload['steps']],
                         ['Version read', 'Projects visible', 'Repositories visible'])
        self.assertIn('Bitbucket Data Center 8.19.4', payload['steps'][0]['detail'])
        self.assertIn('no credential sent', payload['steps'][0]['detail'])
        self.assertEqual(payload['steps'][0]['dot'], 'var(--sev-medium)')
        self.assertIn('below 9.0', dict(payload['facts'])['Version'])
        self.assertIsNone(recorder.calls[0].credential_header())

    def test_the_edit_page_keeps_the_rules(self):
        row = self.save().connection
        self.db.session.commit()
        client = self.admin()
        response = self.post(client, url=f'/config/integrations/{row.id}/edit', name='Octo (renamed)', secret='')
        self.assertEqual(response.status_code, 302, response.get_data(as_text=True)[:2000])
        from services.integrations import connections
        row = self.only_connection()
        self.assertEqual((row.name, connections.secret_of(row)), ('Octo (renamed)', API_TOKEN))
        response = self.post(client, url=f'/config/integrations/{row.id}/edit', auth_kind='bitbucket_access_token',
                             secret='')
        self.assertEqual(response.status_code, 400)
        self.assertIn('the stored one is of another kind', response.get_data(as_text=True))


class FeaturesTest(_ServiceCase):

    def row(self):
        from services.outbound_registry import evaluate
        return {row['key']: row for row in evaluate(keys=['scm_bitbucket'])}['scm_bitbucket']

    def test_the_scm_bitbucket_row(self):
        self.assertEqual(self.row()['state'], 'not_configured')
        self.save()
        row = self.row()
        self.assertEqual((row['state'], row['destination']), ('on', 'https://api.bitbucket.org/2.0'))
        self.save(secret=DC_TOKEN, **DC)
        self.assertEqual(self.row()['destination'],
                         'https://api.bitbucket.org/2.0, https://git.corp.example/bitbucket/rest/api/latest')
        from models.native import NativeIntegrationConnection
        self.db.session.query(NativeIntegrationConnection).update({'enabled': False})
        self.db.session.commit()
        self.assertEqual(self.row()['state'], 'not_configured')
        page = self.admin().get('/config/connected-features').get_data(as_text=True)
        self.assertIn('data-outbound="scm_bitbucket"', page)

    def test_no_request_without_a_test(self):
        recorder = Recorder().install(self)
        self.save()
        self.save(secret=DC_TOKEN, **DC)
        self.db.session.commit()
        client = self.admin()
        for url in ('/config/integrations/', '/config/integrations/new', '/config/connected-features'):
            self.assertEqual(client.get(url).status_code, 200)
        self.assertEqual(recorder.calls, [])


class FormScriptTest(unittest.TestCase):
    """Organizer item 9: the form script decides per provider from the options' `data-*`, never by a provider's
    name, so a new provider is a row of attributes, not a script change."""

    def test_the_form_script_names_no_provider(self):
        source = (ROOT / 'static' / 'js' / 'secops.js').read_text(encoding='utf-8')
        start = source.index('function initIntegrationConnectionForm(')
        end = source.index('window.initIntegrationConnectionForm', start)
        body = source[start:end]
        for name in ('gitlab', 'github', 'jira', 'azure_devops', 'bitbucket'):
            self.assertIsNone(re.search(rf"""['"`]{name}['"`]""", body), name)
        for word in ('Github', 'Jira', 'AzureDevops', 'Bitbucket'):
            self.assertNotIn(f'placeholder{word}', body)


if __name__ == '__main__':
    unittest.main()
