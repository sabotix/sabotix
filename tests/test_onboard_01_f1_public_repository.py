"""ONBOARD-01-F1: the wizard's repository step takes a public repository on github.com or gitlab.com without a connection.

- with no connection and `MANUAL_SCAN_PUBLIC_CLONE_ENABLED` on, a full https address is looked up without a token and
  saved: Project, Environment and address, both audit rows, no connection named; the saved Environment then resolves as
  anonymous for a scan, and the later steps open;
- with the switch (or scans) off the step says what it said before and asks nothing;
- the gate is the scan's: a host with a connection, a disabled one included, is not read without a token;
- another host, a user part, plain http, another port, a private address and a bare path are refused before any request;
- a private repository and an absent one give one and the same sentence; a rate limit has its own and is then kept
  without a request; nothing of the host's answer and no exception text reaches the page;
- with another connection in place a public address is read the same way; every other value goes to the connection;
- step 5 says that a repository on github.com runs no GitLab CI job; the result page offers "Run a scan now".

No request leaves the test: `connections.public_scan_http` and `connections.public_scan_address_check` are replaced.
"""
import html
import os
import re
import sys
import unittest
from contextlib import contextmanager
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services.integrations import connections
from tests import pg_support
from tests.test_ms_public_01_enqueue import HOST_TEXT, FakeHttp, FakeResponse, no_answer, refusing

SWITCH = 'MANUAL_SCAN_PUBLIC_CLONE_ENABLED'
SETTINGS = {'MANUAL_SCAN_ENABLED': 'true', SWITCH: 'true', 'MANUAL_SCAN_SCANNERS': 'Trivy,Gitleaks,Semgrep',
            'DASHBOARD_URL': 'https://secops.onbf1.test'}
#: An installation's own source code settings must not decide these tests.
CLEARED_ENV = ('GITLAB_URL', 'GITLAB_APP_TOKEN', 'GITLAB_TOKEN', 'GITHUB_API_TOKEN', 'AZURE_DEVOPS_ORG_URL',
               'AZURE_DEVOPS_TOKEN', 'JIRA_URL')
NO_CONNECTION = 'No source-code connection is set up yet. Add one in Integrations › Connections first.'
WANTED = 'Enter the full https address of a public repository on '


def github_repository(path, **extra):
    """github.com's answer to `GET /repos/<path>`; its `html_url` names another host, which must not be believed."""
    body = {'id': 4242, 'full_name': path, 'name': path.split('/')[1], 'owner': {'login': path.split('/')[0]},
            'private': False, 'visibility': 'public', 'default_branch': 'main',
            'html_url': f'https://evil.example/{path}', **extra}

    def answer(method, asked, kwargs):
        if asked.lower() == f'/repos/{path}'.lower():
            return FakeResponse(200, body=body)
        return FakeResponse(404, text=HOST_TEXT)
    return answer


def gitlab_project(path):
    body = {'id': 5151, 'path_with_namespace': path, 'name': path.rsplit('/', 1)[1], 'visibility': 'public',
            'namespace': {'full_path': path.rsplit('/', 1)[0]}, 'default_branch': 'main',
            'web_url': f'https://evil.example/{path}'}

    def answer(method, asked, kwargs):
        if asked == '/projects/' + path.replace('/', '%2F'):
            return FakeResponse(200, body=body)
        return FakeResponse(404, text=HOST_TEXT)
    return answer


class _Base(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, CACHE=None)
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import User, db
            for user_id, role in (('f1_admin', 'admin'), ('f1_secadmin', 'sec_admin'), ('f1_dev', 'user')):
                user = User(id=user_id, name=user_id, email=f'{user_id}@test.com')
                user.role, user.locale = role, 'en'
                db.session.add(user)
            db.session.commit()
            db.session.remove()

    def setUp(self):
        from models import db
        from services.gitlab_service import GitLabService
        from services.settings_service import SettingsService
        environment = {key: value for key, value in os.environ.items() if key not in CLEARED_ENV}
        patcher = mock.patch.dict(os.environ, environment, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.settings = SettingsService()
        for key, value in SETTINGS.items():
            self.settings.set(key, value)
        self.app.config['GITLAB_SERVICE'] = GitLabService(settings_service=self.settings)
        self._reset_pacing()
        self.client = self.app.test_client()
        self.login()
        self.clients, self.made = [], []
        self.seq = 0
        self.product = self.make_product()

    def tearDown(self):
        from models import SystemSetting
        from models.native import NativeIntegrationConnection
        self._reset_pacing()
        self.db.session.rollback()
        self.db.session.query(NativeIntegrationConnection).delete()
        self.db.session.query(SystemSetting).filter(
            SystemSetting.key.in_(tuple(SETTINGS)) | SystemSetting.key.like('INTEGRATION_CONNECTION_%')).delete(
                synchronize_session=False)
        self.db.session.commit()
        self.db.session.remove()
        self.ctx.pop()

    @staticmethod
    def _reset_pacing():
        from services.integrations.scm.github import reset_pacing
        reset_pacing()

    def login(self, user_id='f1_admin'):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = user_id
            sess['_fresh'] = True

    def unique(self, stem):
        self.seq += 1
        return f'{stem}{os.getpid()}x{self.seq}x{id(self) % 9973}'

    def make_product(self):
        from models.native import NativeProduct
        product = NativeProduct(name=self.unique('f1prod'))
        self.db.session.add(product)
        self.db.session.commit()
        return product

    def saved_connection(self, provider, host, *, enabled=True):
        from models import SystemSetting
        from models.native import NativeIntegrationConnection
        row = NativeIntegrationConnection(
            provider=provider, edition='cloud' if provider == 'github' else 'self_hosted', name=f'{provider} {host}',
            web_url=f'https://{host}', host=host,
            api_url='https://api.github.com' if provider == 'github' else f'https://{host}/api/v4',
            auth_kind='pat' if provider == 'github' else 'private_token', enabled=enabled, scm_enabled=True,
            issues_enabled=False)
        self.db.session.add(row)
        self.db.session.flush()
        row.secret_setting_key = f'INTEGRATION_CONNECTION_{row.id}_SECRET'
        self.db.session.add(SystemSetting(key=row.secret_setting_key, value='x' * 40, is_secret=True))
        self.db.session.commit()
        return row

    @contextmanager
    def host(self, answer, *, address_ok=True):
        """The anonymous client answers with `answer`; the address check says `address_ok`."""
        def make(connection):
            self.made.append(connection)
            self.clients.append(FakeHttp(answer))
            return self.clients[-1]
        check = SimpleNamespace(ok=address_ok, reason=None if address_ok else 'resolves_to_blocked')
        with mock.patch.object(connections, 'public_scan_http', side_effect=make), \
                mock.patch.object(connections, 'public_scan_address_check', return_value=check):
            yield

    def requests_sent(self):
        return [(method, path) for client in self.clients for method, path, _ in client.calls]

    def post(self, address, step='lookup', **extra):
        return self.client.post('/onboarding/repository', data={'product_id': str(self.product.id),
                                                                'repository': address, 'step': step, **extra})

    def page(self, response):
        return html.unescape(response.get_data(as_text=True))

    def refusal(self, response):
        """The refusal's sentence on the page."""
        match = re.search(r'data-status-band="onboarding-error".*?status-band-message">(.*?)</div>',
                          response.get_data(as_text=True), re.S)
        self.assertIsNotNone(match, self.page(response)[:2000])
        return html.unescape(match.group(1)).strip()

    def rows(self):
        from models.native import NativeEnvironment, NativeProject
        self.db.session.expire_all()
        return (self.db.session.query(NativeProject).count(), self.db.session.query(NativeEnvironment).count())

    def saved(self, response):
        from models.native import NativeEnvironment, NativeProject
        self.assertEqual(response.status_code, 302, self.page(response)[:2000])
        self.db.session.expire_all()
        project = self.db.session.get(NativeProject, int(response.headers['Location'].rsplit('/', 1)[1]))
        return project, self.db.session.query(NativeEnvironment).filter_by(product_id=project.id).one()

    def audits(self, action):
        from models import AuditLog
        return self.db.session.query(AuditLog).filter_by(action=action).order_by(AuditLog.id).all()


class NoConnectionTestCase(_Base):

    def test_the_step_shows_the_form_and_names_the_hosts(self):
        for user_id in ('f1_admin', 'f1_secadmin'):
            self.login(user_id)
            page = self.page(self.client.get(f'/onboarding/repository?product_id={self.product.id}'))
            self.assertIn('data-onboarding-repository-form', page)
            self.assertIn('github.com, gitlab.com', page)
            self.assertNotIn('onboarding-no-source', page)
        self.login('f1_dev')
        self.assertEqual(self.post('https://github.com/acme/shop').status_code, 403)

    def walk(self, address, path, answer, request, action):
        from services import manual_scan_service as ms
        before = self.rows()
        with self.host(answer):
            review = self.post(address)
            self.assertEqual(review.status_code, 200, self.page(review)[:2000])
            self.assertIn('data-onboarding-review', self.page(review))
            self.assertEqual(self.rows(), before)
            project, environment = self.saved(self.post(address, 'apply'))
        self.assertEqual(self.requests_sent(), [('GET', request)] * 2)
        self.assertTrue(all(client.closed for client in self.clients))
        self.assertTrue(all(isinstance(c, connections.PublicScanConnection) for c in self.made))
        self.assertEqual(project.prod_type_id, self.product.id)
        host = address.split('/')[2]
        self.assertEqual(environment.source_code_management_uri, f'https://{host}/{path}')
        self.assertIs(environment.scm_repository_private, False)
        # The scan path takes the saved Environment as a public repository read without a token.
        target = ms.resolve_scm_target(environment, settings=ms.get_settings(), allow_public=True)
        self.assertEqual((target['host'], target['project_path'], target.get(ms.TARGET_ANONYMOUS_KEY)),
                         (host, path, True))
        imported = self.audits(action)[-1]
        self.assertIn(path, imported.detail)
        self.assertNotIn('Connection:', imported.detail)
        step = [a for a in self.audits('onboarding_step') if a.target_id == str(project.id)]
        self.assertEqual(len(step), 1)
        self.assertIn('step=2 repository', step[0].detail)
        self.assertIn('read without a token', step[0].detail)
        # The later steps open for it.
        base = f'/onboarding/{project.id}'
        self.assertIn('data-step="repository" data-status="done"', self.page(self.client.get(base)))
        self.assertEqual(self.client.post(f'{base}/definitions', data={'preset': ['trivy-default']}).status_code, 302)
        self.assertEqual(self.client.get(f'{base}/token').status_code, 200)
        result = self.page(self.client.get(base))
        self.assertIn('data-onboarding-run', result)
        self.assertIn(f'environment_id={environment.id}', result)
        return self.page(self.client.get(f'{base}/ci'))

    def test_a_github_repository_goes_end_to_end(self):
        path = f"acme/{self.unique('shop')}"
        ci = self.walk(f'https://github.com/{path}', path, github_repository(path), f'/repos/{path}',
                       'scm_discovery_import')
        self.assertIn('onboarding-ci-other-host', ci)
        self.assertIn('The repository is on github.com, which does not run it.', ci)

    def test_a_gitlab_repository_in_a_subgroup_goes_end_to_end(self):
        path = f"acme/web/{self.unique('shop')}"
        ci = self.walk(f'https://gitlab.com/{path}', path, gitlab_project(path),
                       '/projects/' + path.replace('/', '%2F'), 'gitlab_discovery_import')
        self.assertIn('data-onboarding-snippet', ci)
        self.assertNotIn('onboarding-ci-other-host', ci)

    def test_a_clone_address_and_a_page_of_the_repository_name_the_repository(self):
        path = f"acme/{self.unique('shop')}"
        for address in (f'https://github.com/{path}.git', f'https://www.github.com/{path}/tree/main'):
            with self.subTest(address=address), self.host(github_repository(path)):
                self.assertEqual(self.post(address).status_code, 200)
        self.assertEqual(set(self.requests_sent()), {('GET', f'/repos/{path}')})

    def test_a_project_without_an_address_is_missing_the_step_not_blocked(self):
        from models.native import NativeProject
        project = NativeProject(name=self.unique('f1bare'), prod_type_id=self.product.id)
        self.db.session.add(project)
        self.db.session.commit()
        self.assertIn('data-step="repository" data-status="missing"',
                      self.page(self.client.get(f'/onboarding/{project.id}')))
        self.settings.set(SWITCH, 'false')
        self.assertIn('data-step="repository" data-status="blocked"',
                      self.page(self.client.get(f'/onboarding/{project.id}')))


class SwitchOffTestCase(_Base):

    def test_the_switch_or_scans_off_keep_the_old_message(self):
        before = self.rows()
        for key in (SWITCH, 'MANUAL_SCAN_ENABLED'):
            self.settings.set(key, 'false')
            with self.subTest(off=key), self.host(github_repository('acme/shop')):
                for response in (self.client.get(f'/onboarding/repository?product_id={self.product.id}'),
                                 self.post('https://github.com/acme/shop'),
                                 self.post('https://github.com/acme/shop', 'apply')):
                    page = self.page(response)
                    self.assertEqual(response.status_code, 200)
                    self.assertIn('onboarding-no-source', page)
                    self.assertIn(NO_CONNECTION, page)
                    self.assertNotIn('data-onboarding-repository-form', page)
            self.settings.set(key, 'true')
        self.assertEqual(self.made, [])
        self.assertEqual(self.rows(), before)


class RefusalTestCase(_Base):

    def refused(self, address, answer=None, status=400, **host):
        """Both buttons refuse with one sentence and write nothing; that sentence."""
        before = self.rows()
        sentences = set()
        with self.host(answer or github_repository('acme/shop'), **host):
            for step in ('lookup', 'apply'):
                response = self.post(address, step)
                self.assertEqual(response.status_code, status, address)
                self.assertNotIn(HOST_TEXT, self.page(response))
                sentences.add(self.refusal(response))
        self.assertEqual(self.rows(), before)
        self.assertEqual(len(sentences), 1)
        return sentences.pop()

    def test_what_is_no_public_address_is_refused_before_any_request(self):
        for address in ('https://git.example.com/acme/shop', 'https://github.com.evil.example/acme/shop',
                        'https://user@github.com/acme/shop', 'https://user:pass@github.com/acme/shop',
                        'https://github.com@evil.example/acme/shop', 'http://github.com/acme/shop',
                        'https://github.com:8443/acme/shop', 'https://github.com:port/acme/shop',
                        'https://127.0.0.1/acme/shop', 'https://10.0.0.5/acme/shop', 'https://[::1]/acme/shop',
                        'https://169.254.169.254/latest/meta-data', 'ssh://git@github.com/acme/shop',
                        'git@github.com:acme/shop.git', 'acme/shop', 'github.com/acme/shop', '',
                        'https://github.com/acme', 'https://github.com/acme/..', 'https://gitlab.com/acme',
                        'https://gitlab.com/acme/../shop'):
            with self.subTest(address=address):
                self.assertTrue(self.refused(address).startswith(WANTED))
        self.assertEqual(self.made, [])

    def test_a_host_with_a_disabled_connection_is_not_read(self):
        self.saved_connection('github', 'github.com', enabled=False)
        for address in ('https://github.com/acme/shop', 'https://www.github.com/acme/shop'):
            self.assertTrue(self.refused(address).startswith(WANTED + 'gitlab.com.'))
        self.assertEqual(self.made, [])

    def test_both_hosts_with_a_disabled_connection_keep_the_old_message(self):
        self.saved_connection('github', 'github.com', enabled=False)
        self.saved_connection('gitlab', 'gitlab.com', enabled=False)
        with self.host(github_repository('acme/shop')):
            self.assertIn(NO_CONNECTION, self.page(self.post('https://github.com/acme/shop')))
        self.assertEqual(self.made, [])

    def test_a_private_and_an_absent_repository_cannot_be_told_apart(self):
        for address in ('https://github.com/acme/shop', 'https://gitlab.com/acme/shop'):
            host = address.split('/')[2]
            sentences = {self.refused(address, refusing(status), 404) for status in (404, 401, 403, 301)}
            self.assertEqual(len(sentences), 1, sentences)
            self.assertTrue(sentences.pop().startswith(f'{host} did not show this repository'))

    def test_a_rate_limit_is_said_and_then_kept_without_a_request(self):
        sentence = self.refused('https://github.com/acme/shop', refusing(403, {'X-RateLimit-Remaining': '0'}), 502)
        self.assertTrue(sentence.startswith('github.com is limiting requests without a token right now.'))
        # The second button met the cool-down: one request in all.
        self.assertEqual(len(self.requests_sent()), 1)
        sentence = self.refused('https://gitlab.com/acme/shop', refusing(429), 502)
        self.assertTrue(sentence.startswith('gitlab.com is limiting requests without a token right now.'))

    def test_no_answer_and_a_refused_address_check_have_the_no_answer_sentence(self):
        for address in ('https://github.com/acme/shop', 'https://gitlab.com/acme/shop'):
            self.assertIn('did not answer a request without a token', self.refused(address, no_answer, 502))
        self.clients.clear()
        self.assertIn('did not answer a request without a token',
                      self.refused('https://github.com/acme/shop', status=502, address_ok=False))
        self.assertEqual(self.clients, [])


class WithConnectionTestCase(_Base):

    def test_a_public_address_beside_another_connection_is_read_without_a_token(self):
        self.saved_connection('gitlab', 'gitlab.onbf1.test')
        path = f"acme/{self.unique('shop')}"
        page = self.page(self.client.get(f'/onboarding/repository?product_id={self.product.id}'))
        self.assertIn('can also be given by its full https address', page)
        with self.host(github_repository(path)):
            _project, environment = self.saved(self.post(f'https://github.com/{path}', 'apply'))
        self.assertEqual(environment.source_code_management_uri, f'https://github.com/{path}')
        self.assertNotIn('Connection:', self.audits('scm_discovery_import')[-1].detail)

    def test_every_other_value_goes_to_the_connection(self):
        from services import onboarding_service as onboarding
        own = self.saved_connection('gitlab', 'gitlab.onbf1.test')
        bridge = self.app.config['GITLAB_SERVICE']
        for value in ('', 'acme/shop', 'https://gitlab.onbf1.test/acme/shop', 'http://github.com/acme/shop'):
            context = onboarding.resolve_source('', bridge, value)
            self.assertEqual((context.anonymous, context.provider, context.connection.id), (False, 'gitlab', own.id))
        with self.host(github_repository('acme/shop')):
            response = self.post('http://github.com/acme/shop')
        self.assertEqual(response.status_code, 400)
        self.assertIn("not on this connection's GitLab", self.refusal(response))
        self.assertEqual(self.made, [])

    def test_a_host_with_its_own_connection_is_read_through_it(self):
        from services import onboarding_service as onboarding
        own = self.saved_connection('github', 'github.com')
        self.assertEqual(onboarding.public_hosts(), ('gitlab.com',))
        context = onboarding.resolve_source('', self.app.config['GITLAB_SERVICE'], 'https://github.com/acme/shop')
        self.assertEqual((context.anonymous, context.connection.id), (False, own.id))
        self.assertIsInstance(context.source, onboarding.discovery.GitHubSource)


if __name__ == '__main__':
    unittest.main()
