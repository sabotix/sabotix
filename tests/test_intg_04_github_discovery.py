"""INTG-04 part B: repository discovery on GitHub, and what it changes for GitLab (plan §3.3, D8-D10, D13, D18).

- Listing (against a GitHub-shaped server on 127.0.0.1): an App reads `GET /installation/repositories` with its
  installation token, a token `GET /user/repos` with `affiliation`, `visibility` and `sort`; pages are followed while
  `Link` names a next one, up to the cap (cut), and stop early, as cut, under the rate limit reserve; a failed page
  raises; the App's `repository_selection` is kept. The address is the connection's, never the answer's.
- `get_repository` reads `GET /repos/{owner}/{repo}`; 404 and a redirect (renamed) are None; a path that is not
  `owner/repo` sends nothing.
- Names (D9): GitHub's go through the CI generator's slug rule (`Octo-Corp/My.Repo` -> `octo-corp` /
  `octo-corp-my-repo`); GitLab's keep GitLab's rule.
- Visibility (D10): private and internal are private, public is not, unknown is NULL; written on the environment by
  GitHub and by GitLab discovery; a public repository is imported, with its chip (U7 a).
- The page: one connection needs no picker, two show one (the legacy GitLab first); a connection that is off, does
  not read repositories or does not exist is refused with 400 and nothing is asked of GitHub.
- The review and import steps list again and read each repository by `owner/repo` (D8); a repository gone from the
  listing is named and nothing is written; one transaction with the audit row `scm_discovery_import` (GitLab keeps
  `gitlab_discovery_import`); a failure part-way writes nothing.
- D13: a repository an environment carries by id is `imported` (same path) or `renamed` (another path), never new; an
  id on another host does not match; the review row of a renamed repository starts on its environment, and the import
  updates the address instead of adding a project.
"""
import copy
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support
from tests.integrations.fake_github import FakeGitHubServer, app_key, fixture

APP_ID = '1234567'
INSTALLATION_ID = 78412233
PAT = 'github_pat_11INTG04DISC000000000_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRS'
GITLAB = 'https://gitlab.example.com'
LEGACY_ENV = ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN',
              'AZURE_DEVOPS_TOKEN')


def gh_repo(rid, full_name, visibility='private', archived=False, branch='main'):
    """A GitHub repository object, from the documented shape (`repository.json`)."""
    body = copy.deepcopy(fixture('repository'))
    owner, name = full_name.split('/')
    body.update(id=rid, name=name, full_name=full_name, private=visibility != 'public', visibility=visibility,
                archived=archived, html_url=f'https://github.com/{full_name}', default_branch=branch)
    body['owner'] = dict(body['owner'], login=owner)
    return body


def page(repos, selection='selected', total=None):
    return {'total_count': total if total is not None else len(repos), 'repository_selection': selection,
            'repositories': repos}


def next_link(server, path, number):
    return {'Link': f'<{server.api_url}{path}?per_page=100&page={number}>; rel="next"'}


def rate(remaining):
    return {'x-ratelimit-limit': '5000', 'x-ratelimit-remaining': str(remaining), 'x-ratelimit-reset': '4102444800'}


def _quiet_proxies(test_case):
    values = {name: '' for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy',
                                    'all_proxy', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE')}
    values.update(NO_PROXY='127.0.0.1,localhost', no_proxy='127.0.0.1,localhost')
    patcher = patch.dict(os.environ, values)
    patcher.start()
    test_case.addCleanup(patcher.stop)


class _State(unittest.TestCase):
    """No cached token or cool-down before or after a test; no pacing pause (checked in part A)."""

    def setUp(self):
        from services.integrations import github_app
        from services.integrations.scm import github
        github_app.forget_tokens()
        github.reset_pacing()
        self.addCleanup(github_app.forget_tokens)
        self.addCleanup(github.reset_pacing)
        patcher = patch('services.integrations.scm.github.MIN_INTERVAL_SECONDS', 0)
        patcher.start()
        self.addCleanup(patcher.stop)
        _quiet_proxies(self)

    def server(self, **kwargs):
        pem, public = app_key()
        kwargs.setdefault('public_key', public)
        kwargs.setdefault('issuer', int(APP_ID))
        kwargs.setdefault('installation_id', INSTALLATION_ID)
        server = FakeGitHubServer(**kwargs)
        server.__enter__()
        self.addCleanup(server.__exit__, None, None, None)
        return server


def connection(api_url, *, auth_kind='github_app', connection_id=501, web_url='https://github.com'):
    from datetime import datetime
    return SimpleNamespace(provider='github', id=connection_id, key=str(connection_id), edition='cloud',
                           web_url=web_url, api_url=api_url, effective_api_url=api_url, auth_kind=auth_kind,
                           app_id=APP_ID, installation_id=INSTALLATION_ID, ca_bundle_pem=None, legacy=False,
                           host='github.com', hosts=('github.com', 'www.github.com'),
                           updated_at=datetime(2026, 10, 4, 9, 0))


class ProviderListingTest(_State):

    def app_provider(self, server, **kwargs):
        from services.integrations.scm.github import GitHubScmProvider
        return GitHubScmProvider(connection(server.api_url, **kwargs), None, secret=app_key()[0])

    def test_an_app_lists_every_page_with_its_installation_token(self):
        server = self.server()
        path = '/installation/repositories'
        server.on('GET', path, body=page([gh_repo(1, 'octo-corp/a'), gh_repo(2, 'octo-corp/b', 'internal')],
                                         total=3), headers={**next_link(server, path, 2), **rate(4000)})
        server.on('GET', path, body=page([gh_repo(3, 'octo-corp/c', 'public', archived=True)], total=3),
                  headers=rate(3999))
        scm = self.app_provider(server)
        repos, truncated = scm.list_repositories()
        self.assertFalse(truncated)
        self.assertEqual([(r.id, r.full_path, r.namespace, r.web_url, r.visibility, r.private, r.archived)
                          for r in repos],
                         [('1', 'octo-corp/a', 'octo-corp', 'https://github.com/octo-corp/a', 'private', True, False),
                          ('2', 'octo-corp/b', 'octo-corp', 'https://github.com/octo-corp/b', 'internal', True, False),
                          ('3', 'octo-corp/c', 'octo-corp', 'https://github.com/octo-corp/c', 'public', False, True)])
        self.assertEqual({r.provider for r in repos}, {'github'})
        self.assertEqual(scm.last_listing, {'source': path, 'repository_selection': 'selected', 'total_count': 3,
                                            'pages': 2, 'stopped': None})
        listed = server.requests_to(path)
        self.assertEqual([s.query for s in listed], [{'per_page': '100', 'page': '1'},
                                                    {'per_page': '100', 'page': '2'}])
        token = listed[0].headers['authorization']
        self.assertTrue(token.startswith('Bearer ghs_'), 'the installation token, not the JWT')
        # One token for both pages, minted with the application profile (no repository list: the whole installation).
        self.assertEqual(len(server.token_requests), 1)
        self.assertNotIn('repositories', server.token_requests[0])
        self.assertEqual(listed[1].headers['authorization'], token)
        for seen in listed:
            self.assertEqual(seen.headers['x-github-api-version'], '2022-11-28')
            self.assertTrue(seen.headers['user-agent'].startswith('python-requests/'))

    def test_the_answers_address_is_not_used(self):
        """§3.8: the repository's address comes from the connection, whatever `html_url` says."""
        server = self.server()
        body = gh_repo(7, 'octo-corp/a')
        body['html_url'] = 'https://evil.example/octo-corp/a'
        server.on('GET', '/installation/repositories', body=page([body]))
        repos, _ = self.app_provider(server).list_repositories()
        self.assertEqual(repos[0].web_url, 'https://github.com/octo-corp/a')

    def test_the_page_cap_and_the_rate_limit_reserve_cut_the_walk(self):
        server = self.server()
        path = '/installation/repositories'
        for number in (2, 3):
            server.on('GET', path, body=page([gh_repo(number, f'octo-corp/r{number}')]),
                      headers={**next_link(server, path, number), **rate(4000)})
        scm = self.app_provider(server)
        repos, truncated = scm.list_repositories(max_pages=2)
        self.assertTrue(truncated)
        self.assertEqual((len(repos), scm.last_listing['stopped'], len(server.requests_to(path))),
                         (2, 'page_cap', 2))

        server2 = self.server()
        from services.integrations.scm.github import RATE_LIMIT_RESERVE
        server2.on('GET', path, body=page([gh_repo(1, 'octo-corp/r1')]),
                   headers={**next_link(server2, path, 2), **rate(RATE_LIMIT_RESERVE - 1)})
        scm2 = self.app_provider(server2, connection_id=502)
        repos, truncated = scm2.list_repositories()
        self.assertTrue(truncated)
        self.assertEqual((len(repos), scm2.last_listing['stopped'], len(server2.requests_to(path))),
                         (1, 'rate_limit_reserve', 1))

    def test_a_failed_page_raises_instead_of_a_half_list(self):
        from services.integrations.scm.github import GitHubCallError
        server = self.server()
        path = '/installation/repositories'
        server.on('GET', path, body=page([gh_repo(1, 'octo-corp/a')]), headers=next_link(server, path, 2))
        server.on('GET', path, status=500, body={'message': 'Server Error'})
        with self.assertRaises(GitHubCallError) as caught:
            self.app_provider(server).list_repositories()
        self.assertIn('reference', str(caught.exception))

    def test_a_token_lists_its_own_and_its_organisations_repositories(self):
        from services.integrations.scm.github import GitHubScmProvider
        server = self.server(pats=(PAT,))
        scm = GitHubScmProvider(connection(server.api_url, auth_kind='pat'), None, secret=PAT)
        repos, truncated = scm.list_repositories()
        self.assertFalse(truncated)
        self.assertEqual([r.full_path for r in repos], ['octo-corp/payments-api'])
        seen = server.requests_to('/user/repos')
        self.assertEqual(seen[0].query, {'affiliation': 'owner,collaborator,organization_member',
                                         'visibility': 'all', 'sort': 'full_name', 'per_page': '100', 'page': '1'})
        self.assertEqual(seen[0].headers['authorization'], f'Bearer {PAT}')
        self.assertEqual(scm.last_listing['source'], '/user/repos')
        self.assertIsNone(scm.last_listing['repository_selection'])
        self.assertEqual(server.token_requests, [])

    def test_get_repository_reads_owner_repo(self):
        server = self.server()
        server.on('GET', '/repos/octo-corp/Web.Portal', body=gh_repo(9, 'octo-corp/Web.Portal', 'internal'))
        server.on('GET', '/repos/octo-corp/gone', status=404, body={'message': 'Not Found'})
        server.on('GET', '/repos/octo-corp/old-name', status=301,
                  body={'message': 'Moved Permanently', 'url': f'{server.api_url}/repositories/9'},
                  headers={'Location': f'{server.api_url}/repositories/9'})
        scm = self.app_provider(server)
        repo = scm.get_repository('octo-corp/Web.Portal')
        self.assertEqual((repo.id, repo.full_path, repo.visibility, repo.private), ('9', 'octo-corp/Web.Portal',
                                                                                   'internal', True))
        self.assertIsNone(scm.get_repository('octo-corp/gone'))
        self.assertIsNone(scm.get_repository('octo-corp/old-name'))
        self.assertEqual(server.requests_to('/repositories/9'), [], 'no redirect is followed')
        before = len(server.seen)
        self.assertIsNone(scm.get_repository('octo-corp/team/repo'))
        self.assertIsNone(scm.get_repository('nothing'))
        self.assertEqual(len(server.seen), before)


class NamesAndVisibilityTest(unittest.TestCase):

    def test_github_names_follow_the_ci_generator(self):
        from services.ci_generator import _slug
        from services.integrations.scm.base import RepositoryInfo
        from services.scm_discovery_service import ci_identity
        cases = {'Octo-Corp/My.Repo': ('octo-corp', 'octo-corp-my-repo'),
                 'octo/Web.Portal': ('octo', 'octo-web-portal'),
                 'a_b/C__D': ('a-b', 'a-b-c-d'),
                 'Güvenlik/şifre-api': ('g-venlik', 'g-venlik-ifre-api')}
        for full_path, (portfolio, project) in cases.items():
            with self.subTest(full_path=full_path):
                owner, name = full_path.split('/')
                repo = RepositoryInfo(id='1', full_path=full_path, namespace=owner, name=name, provider='github')
                self.assertEqual(ci_identity(repo), {'portfolio': portfolio, 'project': project,
                                                     'environment': 'Development'})
                # The very function the CI generator names its jobs and files with.
                self.assertEqual((portfolio, project), (_slug(owner), _slug(f'{owner}-{name}')))
        # GitLab keeps GitLab's own rule (63 characters, one '-' per character).
        gitlab = {'id': 1, 'path_with_namespace': 'Grp/Sub__x', 'namespace_full_path': 'Grp', 'web_url': None}
        self.assertEqual(ci_identity(gitlab)['project'], 'grp-sub--x')

    def test_visibility_is_private_internal_public_or_unknown(self):
        from services.integrations.scm.base import private_of
        from services.integrations.scm.github import repository_info
        from services.integrations.scm.gitlab import repository_info as gitlab_info
        self.assertEqual([private_of(v) for v in ('private', 'internal', 'public', 'PUBLIC', None, 'other')],
                         [True, True, False, False, None, None])
        self.assertIs(private_of('public', True), True)     # GitHub's own flag wins
        conn = SimpleNamespace(web_url='https://github.com/')
        body = gh_repo(1, 'o/r')
        del body['visibility']
        body['private'] = False
        self.assertEqual((repository_info(body, conn).visibility, repository_info(body, conn).private),
                         ('public', False))
        self.assertIsNone(repository_info({'id': 1, 'full_name': 'o/r/x'}, conn))
        self.assertIsNone(repository_info({'full_name': 'o/r'}, conn))
        detail = {'id': 5, 'path_with_namespace': 'g/p', 'namespace_full_path': 'g', 'name': 'p',
                  'web_url': f'{GITLAB}/g/p', 'default_branch': 'main'}
        self.assertIsNone(gitlab_info(detail).private)
        self.assertIs(gitlab_info(dict(detail, visibility='internal')).private, True)
        self.assertEqual(gitlab_info(dict(detail, visibility='public')).id, '5')


class FakeGitLab:
    """The bridge's two discovery calls (DISC-01's stand-in), with GitLab's single-project read's visibility."""
    DISCOVERY_MAX_PAGES = 50
    gitlab_url = GITLAB

    def __init__(self, projects):
        self.projects = {p['id']: p for p in projects}

    def list_project_details(self, token):
        return [{k: v for k, v in p.items() if k != 'visibility'} for p in self.projects.values()], False

    def get_project_detail(self, token, project_id):
        return self.projects.get(int(project_id))


def gl_detail(pid, path, visibility=None):
    detail = {'id': pid, 'path_with_namespace': path, 'namespace_full_path': path.rsplit('/', 1)[0],
              'name': path.rsplit('/', 1)[-1], 'web_url': f'{GITLAB}/{path}', 'default_branch': 'main'}
    if visibility:
        detail['visibility'] = visibility
    return detail


class DiscoveryPageTest(_State):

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
        admin = User(id='disc-b-admin', name='Disc B Admin', email='disc-b-admin@test.example')
        admin.role, admin.locale = 'admin', 'en'
        db.session.add(admin)
        db.session.commit()
        self.addCleanup(self._teardown)
        self.gh = self.server()
        self.path = '/installation/repositories'
        self.repos = [gh_repo(880001, 'octo-corp/payments-api'),
                      gh_repo(880002, 'octo-corp/Web.Portal', 'internal', branch='develop'),
                      gh_repo(880003, 'octo-corp/design-tokens', 'public'),
                      gh_repo(880004, 'octo-corp/legacy-billing', archived=True, branch='master'),
                      gh_repo(880005, 'octo-corp/payments-api-v1')]
        self.gh.on('GET', self.path, body=page(self.repos), headers=rate(4900), times=None)
        for body in self.repos:
            self.gh.on('GET', f"/repos/{body['full_name']}", body=body, headers=rate(4900), times=None)
        self.conn = self.github_connection()

    def _teardown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def github_connection(self, auth_kind='github_app', secret=None, **fields):
        from models import SystemSetting
        from models.native import NativeIntegrationConnection
        row = NativeIntegrationConnection(
            provider='github', edition='cloud', name=fields.pop('name', 'GitHub (octo-corp)'),
            web_url='https://github.com', api_url=self.gh.api_url, host='github.com', auth_kind=auth_kind,
            app_id=APP_ID if auth_kind == 'github_app' else None,
            installation_id=INSTALLATION_ID if auth_kind == 'github_app' else None,
            scm_enabled=True, issues_enabled=False, enabled=True, **fields)
        self.db.session.add(row)
        self.db.session.flush()
        row.secret_setting_key = f'INTEGRATION_CONNECTION_{row.id}_SECRET'
        self.db.session.add(SystemSetting(key=row.secret_setting_key, value=secret or app_key()[0], is_secret=True))
        self.db.session.commit()
        return row

    def client(self):
        from flask import g
        g.pop('_settings_request_memo', None)
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 'disc-b-admin'
            sess['_fresh'] = True
        return client

    def environment(self, portfolio, project, name, uri, repository_id=None):
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        owner = self.db.session.query(NativeProduct).filter_by(name=portfolio).first()
        if owner is None:
            owner = NativeProduct(name=portfolio)
            self.db.session.add(owner)
            self.db.session.flush()
        target = NativeProject(name=project, prod_type_id=owner.id, dedup_enabled=True)
        self.db.session.add(target)
        self.db.session.flush()
        env = NativeEnvironment(product_id=target.id, name=name, source_code_management_uri=uri,
                                scm_repository_id=repository_id)
        self.db.session.add(env)
        self.db.session.commit()
        return env

    def counts(self):
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        self.db.session.expire_all()
        return tuple(self.db.session.query(m).count() for m in (NativeProduct, NativeProject, NativeEnvironment))

    def import_form(self, ids, **edits):
        """The review form as the screen posts it: the defaults of a fresh plan, then `edits`."""
        from services import scm_discovery_service as discovery
        from services.integrations.scm.github import repository_info
        by_id = {b['id']: b for b in self.repos}
        repos = [repository_info(by_id[i], self.conn) for i in ids if i in by_id]
        form = {'step': 'import', 'project_ids': [str(i) for i in ids]}
        for row in discovery.plan_rows(self.db.session, repos, hosts=self.conn.hosts):
            rid = row.repo_id
            form.update({f'portfolio_{rid}': row.portfolio_choice, f'portfolio_name_{rid}': row.portfolio_name,
                         f'project_{rid}': row.project_name, f'environment_{rid}': row.environment_name,
                         f'update_scm_{rid}': '1'})
        self.db.session.rollback()
        form.update(edits)
        return form

    @staticmethod
    def row_html(html, rid):
        start = html.index(f'data-repository-id="{rid}"')
        return html[start:html.index('</tr>', start)]

    # -- the list ---------------------------------------------------------------------------------------------------

    def test_the_list_shows_visibility_and_matches_on_the_repository_id(self):
        # 880004 imported with its id; 880005 imported under its old name; 880001's id on another host is not it.
        self.environment('octo-corp', 'octo-corp-legacy-billing', 'Development',
                         'https://github.com/octo-corp/legacy-billing', '880004')
        self.environment('octo-corp', 'octo-corp-payments-api', 'Development',
                         'https://github.com/octo-corp/payments-api', '880005')
        self.environment('gl', 'gl-other', 'Development', f'{GITLAB}/gl/other', '880001')
        resp = self.client().get('/config/discover-projects')
        html = resp.data.decode()
        self.assertEqual(resp.status_code, 200, html[:800])
        self.assertIn('Repository discovery', html)
        self.assertNotIn('data-discovery-connection', html)       # one connection: no picker
        self.assertIn('data-status-band="discovery-source"', html)
        self.assertIn('selected repositories only', html)
        self.assertIn('data-status="new"', self.row_html(html, 880001))
        self.assertIn('data-status="imported"', self.row_html(html, 880004))
        self.assertRegex(self.row_html(html, 880004), r'value="880004"\s+aria-label="[^"]*"\s+disabled')
        renamed = self.row_html(html, 880005)
        self.assertIn('data-status="renamed"', renamed)
        self.assertIn('renamed on GitHub (matched by repository id)', renamed)
        self.assertNotRegex(renamed, r'aria-label="[^"]*"\s+disabled')
        # 880001 is new although an environment names its path: that environment carries 880005, the repository that
        # had the name before its rename.
        self.assertIn('data-visibility="public"', self.row_html(html, 880003))
        self.assertIn('Public · issues are not opened here', self.row_html(html, 880003))
        self.assertIn('Internal', self.row_html(html, 880002))
        self.assertIn('Archived', self.row_html(html, 880004))
        self.assertIn('https://github.com/octo-corp/Web.Portal', html)
        self.assertEqual(len(self.gh.requests_to(self.path)), 1)

    def test_the_lookup_form_is_offered_and_the_list_has_its_tabs(self):
        # DISC-02-F1: the lookup is on GitHub too; a repository that is already listed is not repeated; the list has
        # the two tabs.
        self.environment('octo-corp', 'octo-corp-legacy-billing', 'Development',
                         'https://github.com/octo-corp/legacy-billing', '880004')
        resp = self.client().get('/config/discover-projects?lookup=octo-corp/payments-api')
        html = resp.data.decode()
        self.assertEqual(resp.status_code, 200, html[:800])
        self.assertIn('data-discovery-lookup', html)
        self.assertIn('name="lookup"', html)
        self.assertIn('That repository is already in the list.', html)
        self.assertEqual(html.count('data-repository-id="880001"'), 1)
        self.assertIn('Importable (4)', html)
        self.assertIn('Already imported (1)', html)
        self.assertEqual(len(self.gh.requests_to(self.path)), 1)
        self.assertEqual(len(self.gh.requests_to('/repos/octo-corp/payments-api')), 1)

    def test_the_page_speaks_turkish(self):
        import flask_babel
        from models import User
        self.db.session.get(User, 'disc-b-admin').locale = 'tr'
        self.db.session.commit()
        flask_babel.refresh()
        self.addCleanup(flask_babel.refresh)
        html = self.client().get('/config/discover-projects').data.decode()
        self.assertIn('Depo keşfi', html)
        self.assertIn('Herkese açık · burada issue açılmaz', html)
        self.assertIn('Görünürlük', html)
        self.assertNotIn('Repository discovery', html)

    def test_two_connections_offer_a_picker_starting_on_the_legacy_gitlab(self):
        os.environ['GITLAB_URL'] = GITLAB
        self.app.config['GITLAB_SERVICE'] = FakeGitLab([gl_detail(41, 'contoso/recorder')])
        with patch('utils.auth.get_gitlab_token', return_value='glpat-test'):
            html = self.client().get('/config/discover-projects').data.decode()
        self.assertIn('data-discovery-connection', html)
        self.assertIn('legacy settings', html)
        self.assertRegex(html, r'<option value="legacy:gitlab"\s+selected>')
        self.assertIn('contoso/recorder', html)
        self.assertEqual(self.gh.seen, [])
        html = self.client().get(f'/config/discover-projects?connection={self.conn.id}').data.decode()
        self.assertIn('octo-corp/design-tokens', html)
        self.assertNotIn('contoso/recorder', html)
        self.assertRegex(html, rf'<option value="{self.conn.id}"\s+selected>')

    def test_a_connection_that_is_off_or_unknown_is_refused(self):
        self.conn.scm_enabled = False
        self.db.session.commit()
        client = self.client()
        resp = client.post('/config/discover-projects', data={'connection': str(self.conn.id), 'step': 'review',
                                                              'project_ids': ['880001']})
        self.assertEqual(resp.status_code, 400)
        self.assertIn('data-discovery-error', resp.data.decode())
        self.conn.scm_enabled, self.conn.enabled = True, False
        self.db.session.commit()
        self.assertEqual(client.post('/config/discover-projects', data=self.import_form(
            [880001], connection=str(self.conn.id))).status_code, 400)
        self.assertEqual(client.get('/config/discover-projects?connection=999').status_code, 400)
        self.assertEqual(self.gh.seen, [])
        self.assertEqual(self.counts(), (0, 0, 0))

    def test_a_token_connection_lists_what_the_token_sees(self):
        from models.native import NativeIntegrationConnection
        self.db.session.query(NativeIntegrationConnection).delete()
        self.db.session.commit()
        self.gh.pats.add(PAT)
        self.conn = self.github_connection(auth_kind='pat', secret=PAT, name='GitHub token')
        html = self.client().get('/config/discover-projects').data.decode()
        self.assertIn('personal access token', html)
        self.assertIn('octo-corp/payments-api', html)
        self.assertEqual(len(self.gh.requests_to('/user/repos')), 1)
        self.assertEqual(self.gh.token_requests, [])

    # -- review and import ----------------------------------------------------------------------------------------

    def test_review_and_import_read_each_repository_again_and_write_id_and_visibility(self):
        from models.dashboard import AuditLog
        from models.native import NativeEnvironment
        client = self.client()
        resp = client.post('/config/discover-projects', data={'step': 'review', 'project_ids': ['880002', '880003']})
        html = resp.data.decode()
        self.assertEqual(resp.status_code, 200, html[:800])
        self.assertIn('value="octo-corp"', html)
        self.assertIn('value="octo-corp-web-portal"', html)
        self.assertIn('value="octo-corp-design-tokens"', html)
        self.assertIn('data-cigen-note', html)
        self.assertNotIn('PRODUCT_NAME', html)          # GitLab's CI warning is not GitHub's
        self.assertIn('Public · issues are not opened here', html)
        self.assertEqual(len(self.gh.requests_to(self.path)), 1)
        self.assertEqual(len(self.gh.requests_to('/repos/octo-corp/Web.Portal')), 1)

        resp = client.post('/config/discover-projects', data=self.import_form([880002, 880003]))
        html = resp.data.decode()
        self.assertEqual(resp.status_code, 200, html[:800])
        self.assertIn('CI integration wizard', html)
        # D8: the import step listed again and read both repositories by owner/repo.
        self.assertEqual(len(self.gh.requests_to(self.path)), 2)
        self.assertEqual(len(self.gh.requests_to('/repos/octo-corp/Web.Portal')), 2)
        self.assertEqual(len(self.gh.requests_to('/repos/octo-corp/design-tokens')), 2)
        self.db.session.expire_all()
        envs = {e.scm_repository_id: e for e in self.db.session.query(NativeEnvironment)}
        self.assertEqual((envs['880002'].source_code_management_uri, envs['880002'].scm_repository_private,
                          envs['880002'].name), ('https://github.com/octo-corp/Web.Portal', True, 'Development'))
        self.assertEqual((envs['880003'].source_code_management_uri, envs['880003'].scm_repository_private),
                         ('https://github.com/octo-corp/design-tokens', False))     # U7 a: public is imported
        self.assertEqual(self.counts(), (1, 2, 2))
        row = self.db.session.query(AuditLog).filter_by(action='scm_discovery_import').one()
        self.assertEqual((row.target_type, row.target_id), ('scm_discovery', '880002,880003'))
        self.assertIn('(GitHub)', row.detail)
        self.assertIn('octo-corp/design-tokens -> octo-corp / octo-corp-design-tokens / Development', row.detail)
        self.assertIn('Connection: GitHub (octo-corp) (github.com).', row.detail)
        self.assertEqual(self.db.session.query(AuditLog).filter_by(action='gitlab_discovery_import').count(), 0)

    def test_a_repository_gone_from_the_listing_is_named_and_nothing_is_written(self):
        form = self.import_form([880002, 880099])
        resp = self.client().post('/config/discover-projects', data=form)
        self.assertEqual(resp.status_code, 400)
        self.assertIn('GitHub no longer returns repository id(s) 880099', resp.data.decode())
        self.assertEqual(self.counts(), (0, 0, 0))
        # A read that answers another id (the name now belongs to another repository) is missing too.
        self.gh.on('GET', '/repos/octo-corp/Web.Portal', body=gh_repo(990000, 'octo-corp/Web.Portal'), times=None)
        self.gh._rules.insert(0, self.gh._rules.pop())
        resp = self.client().post('/config/discover-projects', data=self.import_form([880002]))
        self.assertEqual(resp.status_code, 400)
        self.assertIn('repository id(s) 880002', resp.data.decode())
        self.assertEqual(self.counts(), (0, 0, 0))

    def test_a_failure_part_way_writes_nothing(self):
        from models.dashboard import AuditLog
        from services import scan_stream_service
        real = scan_stream_service.get_or_create_environment
        calls = {'n': 0}

        def second_fails(*args, **kwargs):
            calls['n'] += 1
            if calls['n'] == 2:
                raise RuntimeError('disk full')
            return real(*args, **kwargs)
        with patch.object(scan_stream_service, 'get_or_create_environment', side_effect=second_fails):
            resp = self.client().post('/config/discover-projects', data=self.import_form([880001, 880002]))
        html = resp.data.decode()
        self.assertEqual(resp.status_code, 500)
        self.assertIn('octo-corp/Web.Portal', html)
        self.assertNotIn('disk full', html)
        self.assertEqual(self.counts(), (0, 0, 0))
        self.assertEqual(self.db.session.query(AuditLog).filter_by(action='scm_discovery_import').count(), 0)

    def test_a_renamed_repository_updates_its_environment_instead_of_adding_a_project(self):
        from models.native import NativeEnvironment, NativeProject
        env = self.environment('octo-corp', 'octo-corp-payments-api', 'Development',
                               'https://github.com/octo-corp/payments-api', '880005')
        resp = self.client().post('/config/discover-projects', data={'step': 'review', 'project_ids': ['880005']})
        html = resp.data.decode()
        self.assertIn('data-renamed-from', html)
        self.assertIn('value="octo-corp-payments-api"', html)
        self.assertRegex(html, r'name="update_scm_880005" value="1" checked')
        resp = self.client().post('/config/discover-projects', data=self.import_form([880005]))
        self.assertEqual(resp.status_code, 200, resp.data.decode()[:800])
        self.db.session.expire_all()
        self.assertEqual(self.db.session.query(NativeProject).count(), 1)
        env = self.db.session.get(NativeEnvironment, env.id)
        self.assertEqual((env.source_code_management_uri, env.scm_repository_id, env.scm_repository_private),
                         ('https://github.com/octo-corp/payments-api-v1', '880005', True))

    # -- GitLab --------------------------------------------------------------------------------------------------

    def test_gitlab_discovery_writes_visibility_and_matches_on_the_id(self):
        from models.dashboard import AuditLog
        from models.native import NativeEnvironment
        from models.native import NativeIntegrationConnection
        self.db.session.query(NativeIntegrationConnection).delete()
        self.db.session.commit()
        self.app.config['GITLAB_SERVICE'] = FakeGitLab([
            gl_detail(41, 'contoso/one', 'internal'), gl_detail(42, 'contoso/two', 'public'),
            gl_detail(43, 'contoso/three'), gl_detail(44, 'contoso/renamed')])
        self.environment('contoso', 'contoso-old', 'Development', f'{GITLAB}/contoso/old-name', '44')
        self.environment('elsewhere', 'elsewhere-x', 'Development', 'https://github.com/o/x', '41')
        token = patch('utils.auth.get_gitlab_token', return_value='glpat-test')
        token.start()
        self.addCleanup(token.stop)
        html = self.client().get('/config/discover-projects').data.decode()
        self.assertIn('data-status="renamed"', self.row_html(html, 44))
        self.assertIn('renamed on GitLab', self.row_html(html, 44))
        self.assertIn('data-status="new"', self.row_html(html, 41))     # id 41 on github.com is not this one
        self.assertNotIn('<th scope="col">Visibility</th>', html)       # GitLab's list says nothing about it
        form = {'step': 'import', 'project_ids': ['41', '42', '43']}
        for rid, path in ((41, 'one'), (42, 'two'), (43, 'three')):
            form.update({f'portfolio_{rid}': 'new', f'portfolio_name_{rid}': 'contoso-gl',
                         f'project_{rid}': f'contoso-{path}', f'environment_{rid}': 'Development',
                         f'update_scm_{rid}': '1'})
        resp = self.client().post('/config/discover-projects', data=form)
        self.assertEqual(resp.status_code, 200, resp.data.decode()[:800])
        self.db.session.expire_all()
        private = {e.scm_repository_id: e.scm_repository_private
                   for e in self.db.session.query(NativeEnvironment).filter(
                       NativeEnvironment.source_code_management_uri.like(f'{GITLAB}/contoso/%'))}
        self.assertEqual({k: private[k] for k in ('41', '42', '43')}, {'41': True, '42': False, '43': None})
        self.assertEqual(self.db.session.query(AuditLog).filter_by(action='gitlab_discovery_import').count(), 1)
        self.assertEqual(self.db.session.query(AuditLog).filter_by(action='scm_discovery_import').count(), 0)
        self.assertEqual(self.gh.seen, [])


class ReExportTest(unittest.TestCase):

    def test_the_old_module_name_is_the_new_module(self):
        from services import gitlab_discovery_service as old
        from services import scm_discovery_service as new
        for name in new.__all__:
            self.assertIs(getattr(old, name), getattr(new, name), name)


if __name__ == '__main__':
    unittest.main()
