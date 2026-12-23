"""DISC-02-F1: the path/address lookup of repository discovery on GitHub, Azure DevOps and Bitbucket (Cloud and Data
Center), with DISC-02 part D's contract.

- `repository_lookup_path` (no request): a path in the provider's own shape, or an address on one of the connection's
  hosts that names a repository (`.git`, tree/blob/browse tails, `_git`, `user@` taken off); a foreign host, a bad
  path or an address with a password is refused.
- The page (INTG-04/07/08's fakes): a path or an address finds the repository through the provider's own read and
  joins the list once with the "Looked up" chip; a foreign host or a bad path makes no request at all; a repository the
  provider does not show gets the provider's own sentence; any other failure is a flash without the host; a repository
  that is already listed is not repeated.
"""
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import quote

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support  # noqa: E402
from tests.integrations.fake_github import app_key  # noqa: E402
from tests.integrations.recorder import Answer  # noqa: E402
from tests.test_intg_04_github_discovery import (  # noqa: E402
    APP_ID, INSTALLATION_ID, LEGACY_ENV, _State as GitHubState, gh_repo, page as gh_page, rate)
from tests.test_intg_07_ado_discovery import (  # noqa: E402
    LIST_PATH as ADO_LIST, _PageCase as AdoPageCase, ado_repo, connection as ado_namespace, guid, listing)
from tests.test_intg_08_bitbucket_discovery import (  # noqa: E402
    CLOUD_LIST, DC_PREFIX, DC_WEB, CloudPageCase, DcPageCase, cloud_connection, cloud_repo, dc_connection, dc_repo)


def github_namespace(auth_kind='github_app'):
    return SimpleNamespace(provider='github', edition='cloud', web_url='https://github.com', host='github.com',
                           hosts=('github.com', 'www.github.com'), auth_kind=auth_kind)


class LookupPathTestCase(unittest.TestCase):
    """`repository_lookup_path`: validated before any request, in the provider's own shape."""

    def path(self, connection, value):
        from services.scm_discovery_service import repository_lookup_path
        return repository_lookup_path(connection, value)

    def refused(self, connection, values):
        from services.scm_discovery_service import LookupRefused
        for value in values:
            with self.assertRaises(LookupRefused, msg=value):
                self.path(connection, value)

    def test_github_takes_owner_and_repo_from_a_path_or_an_address(self):
        gh = github_namespace()
        for value in ('octo-corp/payments-api', ' /octo-corp/payments-api/ ', 'octo-corp/payments-api.git',
                      'https://github.com/octo-corp/payments-api', 'https://www.github.com/octo-corp/payments-api.git',
                      'https://github.com/octo-corp/payments-api/tree/main/src?x=1#top',
                      'https://github.com/octo-corp/payments-api/blob/main/README.md',
                      'https://x-access@github.com/octo-corp/payments-api.git', 'HTTPS://GitHub.com/octo-corp/payments-api'):
            self.assertEqual(self.path(gh, value), 'octo-corp/payments-api', value)

    def test_github_refuses_a_foreign_host_a_bad_path_and_credentials(self):
        self.refused(github_namespace(), (
            'https://evil.example/octo-corp/payments-api', 'https://github.com.evil.example/a/b',
            'http://169.254.169.254/latest/meta-data', 'ftp://github.com/a/b', 'https://user:pw@github.com/a/b',
            'https://user:@github.com/a/b', 'https://github.com/octo-corp', '', '   ', 'payments-api', 'a/b/c',
            'a/../b', 'a//b', './b', 'a/b%20c', 'a/b?x=1', 'a/' + 'x' * 300, '-bad/repo', 'a/b c'))

    def test_a_github_enterprise_host_is_the_connections_own(self):
        ghes = SimpleNamespace(provider='github', edition='self_hosted', web_url='https://ghe.corp.example',
                               host='ghe.corp.example', hosts=('ghe.corp.example',), auth_kind='pat')
        self.assertEqual(self.path(ghes, 'https://ghe.corp.example/team/svc'), 'team/svc')
        self.refused(ghes, ('https://github.com/team/svc',))

    def test_azure_devops_takes_project_and_repo(self):
        ado = ado_namespace()
        for value in ('Web Portal/Web.Portal', 'Web Portal/_git/Web.Portal',
                      'https://dev.azure.com/fabrikam/Web%20Portal/_git/Web.Portal',
                      'https://fabrikam@dev.azure.com/fabrikam/Web%20Portal/_git/Web.Portal',
                      'https://dev.azure.com/fabrikam/Web%20Portal/_git/Web.Portal/pullrequests?x=1',
                      'https://dev.azure.com/fabrikam/Web%20Portal/_git/Web.Portal?path=%2FREADME.md&version=GBmain',
                      'https://fabrikam.visualstudio.com/Web%20Portal/_git/Web.Portal',
                      'https://fabrikam.visualstudio.com/DefaultCollection/Web%20Portal/_git/Web.Portal'):
            self.assertEqual(self.path(ado, value), 'Web Portal/Web.Portal', value)
        # A repository named after its project has no project segment in its address.
        self.assertEqual(self.path(ado, 'https://dev.azure.com/fabrikam/Payments/_git/Payments'), 'Payments/Payments')
        self.assertEqual(self.path(ado, 'https://dev.azure.com/fabrikam/_git/Payments'), 'Payments/Payments')

    def test_azure_devops_refuses_another_host_organization_or_a_bad_path(self):
        self.refused(ado_namespace(), (
            'https://evil.example/fabrikam/P/_git/r', 'https://dev.azure.com/other/P/_git/r',
            'https://other.visualstudio.com/P/_git/r', 'http://169.254.169.254/x/y',
            'https://user:pw@dev.azure.com/fabrikam/P/_git/r', 'https://dev.azure.com/fabrikam/P/r',
            'https://dev.azure.com/fabrikam/P/_git', 'https://dev.azure.com/fabrikam', '', 'onlyone', 'a/b/c/d', 'a/../b',
            'a//b', '_git/x/y', 'P/r%2Fs', 'P/r?x', 'P/r#x', 'P/' + 'x' * 300))

    def test_azure_devops_server_reads_the_collections_own_address(self):
        server = ado_namespace(edition='self_hosted', web_url='https://tfs.corp.example/tfs/DefaultCollection')
        server.host, server.hosts = 'tfs.corp.example', ('tfs.corp.example',)
        self.assertEqual(self.path(server, 'https://tfs.corp.example/tfs/DefaultCollection/Pay/_git/api'), 'Pay/api')
        self.assertEqual(self.path(server, 'Pay/api'), 'Pay/api')
        self.refused(server, ('https://tfs.corp.example/tfs/Other/Pay/_git/api',
                              'https://dev.azure.com/fabrikam/Pay/_git/api'))

    def test_bitbucket_cloud_takes_workspace_and_slug(self):
        cloud = cloud_connection('https://api.bitbucket.org/2.0')
        for value in ('octo-corp/new-slug', 'octo-corp/new-slug.git', 'https://bitbucket.org/octo-corp/new-slug',
                      'https://bitbucket.org/octo-corp/new-slug/src/main/README.md',
                      'https://user@bitbucket.org/octo-corp/new-slug.git', 'OCTO-CORP/New-Slug'):
            self.assertEqual(self.path(cloud, value), 'octo-corp/new-slug', value)

    def test_bitbucket_cloud_refuses_another_workspace_host_or_a_bad_path(self):
        self.refused(cloud_connection('https://api.bitbucket.org/2.0'), (
            'other/new-slug', 'https://bitbucket.org/other/new-slug', 'https://evil.example/octo-corp/new-slug',
            'http://169.254.169.254/x/y', 'https://user:pw@bitbucket.org/octo-corp/new-slug', '', 'new-slug',
            'octo-corp/a/b', 'a/../b', 'octo-corp//x', 'octo-corp/' + 'x' * 300))

    def test_bitbucket_data_center_takes_key_and_slug(self):
        dc = dc_connection(DC_WEB, host='git.corp.example')
        for value in ('PAY/new-slug', 'pay/new-slug', f'{DC_WEB}/projects/PAY/repos/new-slug',
                      f'{DC_WEB}/projects/PAY/repos/new-slug/browse/README.md?at=main',
                      f'{DC_WEB}/scm/pay/new-slug.git', f'https://jdoe@git.corp.example/bitbucket/scm/PAY/new-slug.git'):
            self.assertEqual(self.path(dc, value), 'PAY/new-slug', value)
        self.assertEqual(self.path(dc, f'{DC_WEB}/users/JDoe/repos/dotfiles'), '~jdoe/dotfiles')
        self.assertEqual(self.path(dc, '~JDoe/dotfiles'), '~jdoe/dotfiles')

    def test_bitbucket_data_center_refuses_a_foreign_host_or_a_bad_path(self):
        self.refused(dc_connection(DC_WEB, host='git.corp.example'), (
            'https://evil.example/bitbucket/projects/PAY/repos/x', 'https://git.corp.example/other/projects/PAY/repos/x',
            'http://169.254.169.254/x/y', 'https://u:pw@git.corp.example/bitbucket/projects/PAY/repos/x', '', 'new-slug',
            '1/x', 'PAY/a/b', 'a/../b', 'PAY//x', 'PAY/' + 'x' * 300))


class GitHubLookupPageTest(GitHubState):
    """The page on a GitHub App connection, against the GitHub-shaped server of INTG-04."""

    def setUp(self):
        super().setUp()
        env = patch.dict(os.environ, {})
        env.start()
        self.addCleanup(env.stop)
        for key in LEGACY_ENV:
            os.environ.pop(key, None)
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, CACHE=None)
        self.app.config.pop('GITLAB_SERVICE', None)
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import User, db
        self.db = db
        admin = User(id='disc-f1-admin', name='Disc F1 Admin', email='disc-f1-admin@test.example')
        admin.role, admin.locale = 'admin', 'en'
        db.session.add(admin)
        db.session.commit()
        self.addCleanup(self._teardown)
        self.gh = self.server()
        self.repos = [gh_repo(880001, 'octo-corp/payments-api'), gh_repo(880002, 'octo-corp/web-portal')]
        self.gh.on('GET', '/installation/repositories', body=gh_page(self.repos), headers=rate(4900), times=None)
        self.extra = gh_repo(880100, 'octo-corp/extra-service')
        for body in self.repos + [self.extra]:
            self.gh.on('GET', f"/repos/{body['full_name']}", body=body, headers=rate(4900), times=None)
        self.conn = self.github_connection()

    def _teardown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def github_connection(self):
        from models import SystemSetting
        from models.native import NativeIntegrationConnection
        row = NativeIntegrationConnection(
            provider='github', edition='cloud', name='GitHub (octo-corp)', web_url='https://github.com',
            api_url=self.gh.api_url, host='github.com', auth_kind='github_app', app_id=APP_ID,
            installation_id=INSTALLATION_ID, scm_enabled=True, issues_enabled=False, enabled=True)
        self.db.session.add(row)
        self.db.session.flush()
        row.secret_setting_key = f'INTEGRATION_CONNECTION_{row.id}_SECRET'
        self.db.session.add(SystemSetting(key=row.secret_setting_key, value=app_key()[0], is_secret=True))
        self.db.session.commit()
        return row

    def get(self, value):
        from flask import g
        g.pop('_settings_request_memo', None)
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 'disc-f1-admin'
            sess['_fresh'] = True
        return client.get('/config/discover-projects?lookup=' + quote(value, safe=''))

    def repo_reads(self):
        return [seen.path for seen in self.gh.seen if seen.path.startswith('/repos')]

    def test_the_form_is_offered_with_the_providers_placeholder(self):
        html = self.get('').data.decode()
        self.assertIn('data-discovery-lookup', html)
        self.assertIn('name="lookup"', html)
        self.assertIn('placeholder="owner/repository"', html)
        self.assertIn("Enter the repository", html)

    def test_a_path_that_is_not_listed_joins_the_list_with_the_chip(self):
        html = self.get('octo-corp/extra-service').data.decode()
        self.assertEqual(self.repo_reads(), ['/repos/octo-corp/extra-service'])
        start = html.index('data-repository-id="880100"')
        row = html[start:html.index('</tr>', start)]
        self.assertIn('data-looked-up', row)
        self.assertIn('Looked up', row)
        self.assertIn('name="project_ids" value="880100"', row)
        self.assertIn('https://github.com/octo-corp/extra-service', row)
        self.assertNotIn('data-discovery-lookup-error', html)
        self.assertIn('Importable (3)', html)

    def test_an_address_on_the_connections_host_gives_the_path(self):
        self.get('https://github.com/octo-corp/extra-service.git')
        self.get('https://www.github.com/octo-corp/extra-service/tree/main/src')
        self.assertEqual(self.repo_reads(), ['/repos/octo-corp/extra-service'] * 2)
        self.assertEqual({seen.path for seen in self.gh.seen if seen.path.startswith('/repos')},
                         {'/repos/octo-corp/extra-service'})

    def test_a_foreign_host_or_a_bad_path_makes_no_request(self):
        for value in ('https://evil.example/octo-corp/extra-service', 'http://169.254.169.254/a/b', 'a/../b',
                      'extra-service', 'https://u:pw@github.com/octo-corp/extra-service'):
            resp = self.get(value)
            self.assertEqual(resp.status_code, 200)
            self.assertIn('data-discovery-lookup-error', resp.data.decode(), value)
        self.assertEqual(self.repo_reads(), [])

    def test_a_repository_the_installation_does_not_cover_says_how_to_add_it(self):
        html = self.get('octo-corp/secret').data.decode()
        self.assertEqual(self.repo_reads(), ['/repos/octo-corp/secret'])
        self.assertIn('data-discovery-lookup-error', html)
        self.assertIn("add the repository to the installation on GitHub", html)
        self.assertIn('Importable (2)', html)

    def test_a_token_connection_says_the_token_cannot_see_it(self):
        from services.scm_discovery_service import GitHubSource
        source = GitHubSource(None, github_namespace(auth_kind='pat'))
        self.assertIn("the token cannot see it", source.lookup_not_found())
        self.assertNotIn("installation", source.lookup_not_found())

    def test_a_failure_is_not_written_to_the_page(self):
        self.gh.on('GET', '/repos/octo-corp/boom', status=500, body={'message': 'secret-marker-4711'}, times=None)
        resp = self.get('octo-corp/boom')
        html = resp.data.decode()
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn('secret-marker-4711', html)
        self.assertNotIn(self.gh.api_url, html)
        self.assertNotIn('data-discovery-lookup-error', html)
        self.assertIn('Could not look the repository up on GitHub', html)
        self.assertIn('payments-api', html)

    def test_a_repository_already_listed_is_not_repeated(self):
        html = self.get('octo-corp/payments-api').data.decode()
        self.assertEqual(html.count('data-repository-id="880001"'), 1)
        self.assertEqual(html.count('data-looked-up'), 1)
        self.assertIn('That repository is already in the list.', html)


class AzureDevOpsLookupPageTest(AdoPageCase):
    """The page on a PAT connection to the `fabrikam` organization (INTG-07's `Recorder`)."""

    PROJECT, NAME = 'Security Tools', 'scanner'
    READ = '/fabrikam/Security%20Tools/_apis/git/repositories/scanner'

    def setUp(self):
        super().setUp()
        self.recorder.on('GET', ADO_LIST, *[Answer(200, listing(self.repos)) for _ in range(12)])
        self.extra = ado_repo(guid(20), self.PROJECT, self.NAME)

    def get(self, value):
        return self.client().get('/config/discover-projects?lookup=' + quote(value, safe=''))

    def lookup_calls(self):
        return [c for c in self.recorder.calls if c.path != ADO_LIST]

    def test_the_form_is_offered_with_the_providers_placeholder(self):
        html = self.get('').data.decode()
        self.assertIn('data-discovery-lookup', html)
        self.assertIn('placeholder="project/repository"', html)

    def test_a_path_that_is_not_listed_joins_the_list_with_the_chip(self):
        self.recorder.on('GET', self.READ, Answer(200, self.extra))
        html = self.get('Security Tools/scanner').data.decode()
        self.assertEqual([c.path for c in self.lookup_calls()], [self.READ])
        self.assertEqual(self.lookup_calls()[0].host, 'dev.azure.com')
        start = html.index(f'data-repository-id="{guid(20)}"')
        row = html[start:html.index('</tr>', start)]
        self.assertIn('data-looked-up', row)
        self.assertIn('Looked up', row)
        self.assertIn('Security Tools/_git/scanner', row)
        self.assertNotIn('data-discovery-lookup-error', html)
        self.assertIn('Importable (7)', html)

    def test_an_address_on_the_connections_host_gives_the_path(self):
        self.recorder.on('GET', self.READ, Answer(200, self.extra), Answer(200, self.extra), Answer(200, self.extra))
        self.get('https://dev.azure.com/fabrikam/Security%20Tools/_git/scanner')
        self.get('https://fabrikam@dev.azure.com/fabrikam/Security%20Tools/_git/scanner?path=%2FREADME.md')
        self.get('https://fabrikam.visualstudio.com/Security%20Tools/_git/scanner/pullrequests')
        self.assertEqual([c.path for c in self.lookup_calls()], [self.READ] * 3)
        self.assertEqual({c.host for c in self.lookup_calls()}, {'dev.azure.com'})

    def test_a_foreign_host_or_a_bad_path_makes_no_request(self):
        for value in ('https://evil.example/fabrikam/Security%20Tools/_git/scanner',
                      'https://dev.azure.com/other/Security%20Tools/_git/scanner', 'http://169.254.169.254/a/b',
                      'a/../b', 'scanner', 'https://u:pw@dev.azure.com/fabrikam/P/_git/r'):
            resp = self.get(value)
            self.assertEqual(resp.status_code, 200)
            self.assertIn('data-discovery-lookup-error', resp.data.decode(), value)
        self.assertEqual(self.lookup_calls(), [])

    def test_a_repository_the_credential_does_not_show_names_the_project_access(self):
        self.recorder.on('GET', self.READ, Answer(404, {'message': 'TF401019'}))
        html = self.get('Security Tools/scanner').data.decode()
        self.assertIn('data-discovery-lookup-error', html)
        self.assertIn("has access to the project", html)
        self.assertIn('Importable (6)', html)

    def test_a_failure_is_not_written_to_the_page(self):
        self.recorder.on('GET', self.READ, Answer(403, {'message': 'secret-marker-4711'}))
        resp = self.get('Security Tools/scanner')
        html = resp.data.decode()
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn('secret-marker-4711', html)
        self.assertNotIn('data-discovery-lookup-error', html)
        self.assertIn('Could not look the repository up on Azure DevOps', html)

    def test_a_repository_already_listed_is_not_repeated(self):
        self.recorder.on('GET', '/fabrikam/Payments/_apis/git/repositories/payments-api', Answer(200, self.repos[0]))
        html = self.get('Payments/payments-api').data.decode()
        self.assertEqual(html.count(f'data-repository-id="{guid(1)}"'), 1)
        self.assertEqual(html.count('data-looked-up'), 1)
        self.assertIn('That repository is already in the list.', html)


class _BitbucketLookupTests:
    """What both editions' lookups do the same."""

    new_slug = 'new-slug'

    def get(self, value):
        return self.client().get('/config/discover-projects?lookup=' + quote(value, safe=''))

    def lookup_calls(self):
        return [c for c in self.recorder.calls if c.path != self.list_path]

    def test_the_form_is_offered_with_the_providers_placeholder(self):
        self.script(times=12)
        html = self.get('').data.decode()
        self.assertIn('data-discovery-lookup', html)
        self.assertIn(f'placeholder="{self.placeholder}"', html)

    def test_a_path_that_is_not_listed_joins_the_list_with_the_chip(self):
        self.script(times=12)
        self.recorder.on('GET', self.new_read, Answer(200, self.new_body))
        html = self.get(self.new_path).data.decode()
        self.assertEqual([c.path for c in self.lookup_calls()], [self.new_read])
        start = html.index(f'data-repository-id="{self.new_id}"')
        row = html[start:html.index('</tr>', start)]
        self.assertIn('data-looked-up', row)
        self.assertIn('Looked up', row)
        self.assertNotIn('data-discovery-lookup-error', html)

    def test_an_address_on_the_connections_host_gives_the_path(self):
        self.script(times=12)
        self.recorder.on('GET', self.new_read, *[Answer(200, self.new_body) for _ in self.new_addresses])
        for address in self.new_addresses:
            self.get(address)
        self.assertEqual([c.path for c in self.lookup_calls()], [self.new_read] * len(self.new_addresses))

    def test_a_foreign_host_or_a_bad_path_makes_no_request(self):
        self.script(times=12)
        for value in ('https://evil.example/' + self.new_path, 'http://169.254.169.254/a/b', 'a/../b', self.new_slug,
                      'https://u:pw@' + self.new_addresses[0].split('://', 1)[1]) + self.more_refused:
            resp = self.get(value)
            self.assertEqual(resp.status_code, 200)
            self.assertIn('data-discovery-lookup-error', resp.data.decode(), value)
        self.assertEqual(self.lookup_calls(), [])

    def test_a_repository_the_token_does_not_show_names_the_tokens_scope(self):
        self.script(times=12)
        self.recorder.on('GET', self.new_read, Answer(404, {'error': {'message': 'nope'}}))
        html = self.get(self.new_path).data.decode()
        self.assertIn('data-discovery-lookup-error', html)
        self.assertIn("workspace, project and repository access", html)

    def test_a_failure_is_not_written_to_the_page(self):
        self.script(times=12)
        self.recorder.on('GET', self.new_read, Answer(403, {'error': {'message': 'secret-marker-4711'}}))
        resp = self.get(self.new_path)
        html = resp.data.decode()
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn('secret-marker-4711', html)
        self.assertNotIn('data-discovery-lookup-error', html)
        self.assertIn('Could not look the repository up on Bitbucket', html)

    def test_a_repository_already_listed_is_not_repeated(self):
        self.script(times=12)
        self.recorder.on('GET', self.listed_read, Answer(200, self.listed_body))
        html = self.get(self.listed_path).data.decode()
        self.assertEqual(html.count(f'data-repository-id="{self.listed_id}"'), 1)
        self.assertEqual(html.count('data-looked-up'), 1)
        self.assertIn('That repository is already in the list.', html)


class BitbucketCloudLookupPageTest(_BitbucketLookupTests, CloudPageCase):
    placeholder = 'workspace/repository'
    new_path = 'octo-corp/new-slug'
    new_read = f'{CLOUD_LIST}/new-slug'
    new_addresses = ('https://bitbucket.org/octo-corp/new-slug', 'https://user@bitbucket.org/octo-corp/new-slug.git',
                     'https://bitbucket.org/octo-corp/new-slug/src/main/README.md')
    more_refused = ('other/new-slug', 'https://bitbucket.org/other/new-slug')

    def setUp(self):
        super().setUp()
        self.new_body = cloud_repo(30, 'new-slug')
        self.new_id = self.new_body['uuid']
        self.listed_body = self.bodies[0]
        self.listed_id = self.listed_body['uuid']
        self.listed_path = 'octo-corp/payments-api'
        self.listed_read = f'{CLOUD_LIST}/payments-api'


class BitbucketDataCenterLookupPageTest(_BitbucketLookupTests, DcPageCase):
    placeholder = 'PROJECTKEY/repository'
    new_path = 'PAY/new-slug'
    new_read = f'{DC_PREFIX}/projects/PAY/repos/new-slug'
    new_addresses = (f'{DC_WEB}/projects/PAY/repos/new-slug', f'{DC_WEB}/scm/PAY/new-slug.git',
                     f'{DC_WEB}/projects/PAY/repos/new-slug/browse/README.md?at=main')
    more_refused = ('https://git.corp.example/other/projects/PAY/repos/x',)

    def setUp(self):
        super().setUp()
        self.new_body = dc_repo(31, 'new-slug')
        self.new_id = str(self.new_body['id'])
        self.listed_body = self.bodies[0]
        self.listed_id = str(self.listed_body['id'])
        self.listed_path = 'PAY/payments-api'
        self.listed_read = f'{DC_PREFIX}/projects/PAY/repos/payments-api'


if __name__ == '__main__':
    unittest.main()
