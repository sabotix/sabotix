"""INTG-04 part D: dependency update pull and merge requests (plan §3.6, §3.7, D16, U3 a).

GitHub, against the GitHub-shaped server on 127.0.0.1 (`tests/integrations/fake_github.py`):
- the request (`GET /repos/{owner}/{repo}/pulls?state=open&sort=created&direction=asc&per_page=100`, GitHub's
  headers, the token or the App's installation token) and the dicts the page reads, the address built from the
  connection's web address;
- the bot rule: `dependabot[bot]`, `renovate[bot]`, a self-hosted `…renovate[bot]`, the `dependencies` label, a
  `chore(deps):`/`fix(deps):` title; anything else is not listed;
- at most three pages by GitHub's `Link`; `If-None-Match` with the kept `ETag`, a 304 reuses the page and is counted;
- under the rate limit reserve the walk stops, the rest keep their last list, and the next run starts where it
  stopped (not before GitHub's reset); a secondary limit (403 + `Retry-After`) starts a cool-down without a request;
  a repository GitHub does not find is skipped; a path that is not `owner/repo` is not asked.
GitLab, against recorded answers (`tests/integrations/recorder.py`): up to three pages by `X-Next-Page` (or a full
page), `If-None-Match`/304, `bot` from the author's user name.
The refresh and the page: a GitHub connection's repositories are read next to GitLab's, the cache entry keeps its
shape, and the page is "Dependency updates" with the provider and the bot of each row, at `/renovate`.
"""
import os
import time
import unittest
from datetime import date, datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

from tests import pg_support
from tests.integrations.fake_github import FakeGitHubServer, app_key
from tests.integrations.recorder import Answer, Recorder

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

PAT = 'github_pat_11INTG04DEPS000000000_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRS'
APP_ID = '1234567'
INSTALLATION_ID = 78412233
LEGACY_ENV = ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN',
              'AZURE_DEVOPS_TOKEN')


def _created(days_old):
    return (datetime.now(timezone.utc) - timedelta(days=days_old, hours=1)).strftime('%Y-%m-%dT%H:%M:%SZ')


def pr(number, title, days_old, login, labels=()):
    return {'number': number, 'title': title, 'created_at': _created(days_old), 'user': {'login': login},
            'labels': [{'name': name} for name in labels],
            'html_url': f'https://evil.example/{number}', 'draft': False}


def _quiet_proxies(test_case):
    values = {name: '' for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy',
                                    'all_proxy', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE')}
    values.update(NO_PROXY='127.0.0.1,localhost', no_proxy='127.0.0.1,localhost')
    patcher = patch.dict(os.environ, values)
    patcher.start()
    test_case.addCleanup(patcher.stop)


def connection(api_url, *, auth_kind='pat', connection_id=411, **extra):
    fields = dict(provider='github', id=connection_id, key=str(connection_id), name='GitHub (octo-corp)',
                  host='github.com', edition='cloud', web_url='https://github.com', api_url=api_url,
                  effective_api_url=api_url, auth_kind=auth_kind, app_id=None, installation_id=None,
                  ca_bundle_pem=None, legacy=False, updated_at=datetime(2026, 10, 4, 9, 0))
    fields.update(extra)
    return SimpleNamespace(**fields)


class _State(unittest.TestCase):
    """No cached token, cool-down, page or cursor from another test."""

    def setUp(self):
        from services.integrations import github_app
        from services.integrations.scm import dependency_updates, github
        for reset in (github_app.forget_tokens, github.reset_pacing, dependency_updates.reset):
            reset()
            self.addCleanup(reset)
        patcher = patch('services.integrations.scm.github.MIN_INTERVAL_SECONDS', 0)
        patcher.start()
        self.addCleanup(patcher.stop)


class GitHubPullRequestsTest(_State):

    def setUp(self):
        super().setUp()
        _quiet_proxies(self)
        self.server = FakeGitHubServer(pats=(PAT,))
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)

    def provider(self, **extra):
        from services.integrations.scm.github import GitHubScmProvider
        return GitHubScmProvider(connection(self.server.api_url, **extra), secret=PAT)

    def pulls(self, repo='octo-corp/payments-api'):
        return f'/repos/{repo}/pulls'

    def test_the_request_the_bot_rule_and_the_dicts(self):
        self.server.on('GET', self.pulls(), 200, [
            pr(11, 'Bump urllib3 from 2.2.1 to 2.5.0 in /services/api', 19, 'dependabot[bot]',
               ('dependencies', 'python')),
            pr(12, 'Update dependency axios to v1.12.2', 12, 'renovate[bot]'),
            pr(13, 'Update docker/login-action digest', 3, 'self-hosted-renovate[bot]'),
            pr(14, 'Pin a library', 30, 'alice', ('dependencies',)),
            pr(15, 'chore(deps): update node to v22', 40, 'bob'),
            pr(16, 'Add a feature', 50, 'carol', ('enhancement',)),
            pr(17, 'Bump tool', 5, 'github-actions[bot]'),
            {'number': 'x', 'title': 'chore(deps): broken', 'created_at': _created(1), 'user': {'login': 'x'}},
        ])
        provider = self.provider()
        found = provider.list_dependency_updates(['octo-corp/payments-api'])
        (seen,) = self.server.requests_to(self.pulls())
        self.assertEqual(seen.query, {'state': 'open', 'sort': 'created', 'direction': 'asc', 'per_page': '100'})
        self.assertEqual(seen.headers['authorization'], f'Bearer {PAT}')
        self.assertEqual(seen.headers['accept'], 'application/vnd.github+json')
        self.assertEqual(seen.headers['x-github-api-version'], '2022-11-28')
        self.assertNotIn('if-none-match', seen.headers)
        self.assertEqual([(d['id'], d['bot']) for d in found],
                         [(15, 'unknown'), (14, 'unknown'), (11, 'dependabot'), (12, 'renovate'), (13, 'renovate')])
        self.assertEqual(found[2], {
            'id': 11, 'title': 'Bump urllib3 from 2.2.1 to 2.5.0 in /services/api',
            'project_path': 'octo-corp/payments-api', 'project_name': 'payments-api',
            'web_url': 'https://github.com/octo-corp/payments-api/pull/11', 'created_at': found[2]['created_at'],
            'age_days': 19, 'author': 'dependabot[bot]', 'labels': ['dependencies', 'python'], 'provider': 'github',
            'connection_name': 'GitHub (octo-corp)', 'host': 'github.com', 'bot': 'dependabot'})
        self.assertEqual(provider.last_walk, {'repositories': 1, 'requests': 1, 'not_modified': 0, 'cut': False})

    def test_only_owner_repo_paths_are_asked(self):
        self.server.on('GET', self.pulls('o/r'), 200, [])
        self.assertEqual(self.provider().list_dependency_updates(['grp/sub/app', '', 'o/r', 'o/r/', '../x']), [])
        self.assertEqual([s.path for s in self.server.seen], [self.pulls('o/r')])

    def test_at_most_three_pages_by_githubs_link(self):
        def link(page):
            return {'Link': f'<{self.server.api_url}/repositories/9/pulls?per_page=100&page={page}>; rel="next", '
                            f'<{self.server.api_url}/repositories/9/pulls?per_page=100&page=9>; rel="last"'}
        for page in (1, 2, 3):
            self.server.on('GET', self.pulls(), 200, [pr(page, f'chore(deps): page {page}', page, 'x')],
                           headers=link(page + 1))
        found = self.provider().list_dependency_updates(['octo-corp/payments-api'])
        seen = self.server.requests_to(self.pulls())
        self.assertEqual([s.query.get('page') for s in seen], [None, '2', '3'])
        self.assertEqual(sorted(d['id'] for d in found), [1, 2, 3])

    def test_a_304_reuses_the_page_and_is_counted(self):
        self.server.on('GET', self.pulls(), 200, [pr(1, 'chore(deps): a', 4, 'renovate[bot]')],
                       headers={'ETag': 'W/"abc"'})
        self.server.on('GET', self.pulls(), 304, None, headers={'ETag': 'W/"abc"'})
        first = self.provider().list_dependency_updates(['octo-corp/payments-api'])
        provider = self.provider()
        second = provider.list_dependency_updates(['octo-corp/payments-api'])
        seen = self.server.requests_to(self.pulls())
        self.assertEqual(seen[1].headers.get('if-none-match'), 'W/"abc"')
        self.assertEqual(second, first)
        self.assertEqual(provider.last_walk, {'repositories': 1, 'requests': 1, 'not_modified': 1, 'cut': False})

    def test_under_the_reserve_the_walk_stops_and_resumes_where_it_stopped(self):
        low = {'x-ratelimit-remaining': '42', 'x-ratelimit-reset': str(int(time.time()) - 5)}
        self.server.on('GET', self.pulls('o/a'), 200, [pr(1, 'chore(deps): a', 4, 'x')], headers=low)
        provider = self.provider()
        found = provider.list_dependency_updates(['o/a', 'o/b', 'o/c'])
        self.assertEqual([s.path for s in self.server.seen], [self.pulls('o/a')])
        self.assertEqual([d['id'] for d in found], [1])
        self.assertTrue(provider.last_walk['cut'])
        # The next run starts at o/b (the reset has passed); o/a keeps the list it had.
        self.server.on('GET', self.pulls('o/b'), 200, [pr(2, 'chore(deps): b', 2, 'x')])
        self.server.on('GET', self.pulls('o/c'), 200, [])
        self.server.on('GET', self.pulls('o/a'), 200, [pr(1, 'chore(deps): a', 4, 'x')])
        provider = self.provider()
        found = provider.list_dependency_updates(['o/a', 'o/b', 'o/c'])
        self.assertEqual([s.path for s in self.server.seen][1:], [self.pulls('o/b'), self.pulls('o/c'),
                                                                 self.pulls('o/a')])
        self.assertEqual(sorted(d['id'] for d in found), [1, 2])
        self.assertFalse(provider.last_walk['cut'])

    def test_before_the_reset_nothing_is_asked_and_the_last_lists_stay(self):
        low = {'x-ratelimit-remaining': '7', 'x-ratelimit-reset': str(int(time.time()) + 900)}
        self.server.on('GET', self.pulls('o/a'), 200, [pr(1, 'chore(deps): a', 4, 'x')], headers=low)
        self.provider().list_dependency_updates(['o/a', 'o/b'])
        provider = self.provider()
        found = provider.list_dependency_updates(['o/a', 'o/b'])
        self.assertEqual(len(self.server.seen), 1)
        self.assertEqual([d['id'] for d in found], [1])
        self.assertEqual(provider.last_walk, {'repositories': 2, 'requests': 0, 'not_modified': 0, 'cut': True})

    def test_a_secondary_limit_starts_a_cool_down_without_another_request(self):
        self.server.on('GET', self.pulls('o/a'), 403,
                       {'message': 'You have exceeded a secondary rate limit. Please wait a few minutes.'},
                       headers={'Retry-After': '30'})
        with self.assertLogs('services.integrations.scm.github', level='WARNING'):
            provider = self.provider()
            self.assertEqual(provider.list_dependency_updates(['o/a', 'o/b']), [])
        self.assertTrue(provider.last_walk['cut'])
        provider = self.provider()
        self.assertEqual(provider.list_dependency_updates(['o/a', 'o/b']), [])
        self.assertEqual(len(self.server.seen), 1)
        self.assertEqual(provider.last_walk['requests'], 0)

    def test_a_repository_github_does_not_find_is_skipped(self):
        self.server.on('GET', self.pulls('o/gone'), 404, {'message': 'Not Found'})
        self.server.on('GET', self.pulls('o/ok'), 200, [pr(5, 'chore(deps): x', 1, 'renovate[bot]')])
        with self.assertLogs('services.integrations.scm.github', level='WARNING') as logs:
            provider = self.provider()
            found = provider.list_dependency_updates(['o/gone', 'o/ok'])
        self.assertEqual([(d['project_path'], d['id']) for d in found], [('o/ok', 5)])
        self.assertFalse(provider.last_walk['cut'])
        self.assertNotIn(PAT, '\n'.join(logs.output))


class GitHubAppPullRequestsTest(_State):

    def test_an_app_connection_asks_with_its_installation_token(self):
        _quiet_proxies(self)
        pem, public = app_key()
        server = FakeGitHubServer(public_key=public, issuer=int(APP_ID), installation_id=INSTALLATION_ID)
        server.__enter__()
        self.addCleanup(server.__exit__, None, None, None)
        server.on('GET', '/repos/o/r/pulls', 200, [pr(3, 'Bump x', 2, 'dependabot[bot]')])
        from services.integrations.scm.github import GitHubScmProvider
        provider = GitHubScmProvider(connection(server.api_url, auth_kind='github_app', app_id=APP_ID,
                                                installation_id=INSTALLATION_ID), secret=pem)
        found = provider.list_dependency_updates(['o/r'])
        self.assertEqual([d['id'] for d in found], [3])
        (seen,) = server.requests_to('/repos/o/r/pulls')
        self.assertTrue(seen.headers['authorization'].startswith('Bearer ghs_'))
        self.assertEqual(server.token_requests[0]['permissions'],
                         {'metadata': 'read', 'contents': 'read', 'pull_requests': 'read'})


# -- GitLab: recorded answers -------------------------------------------------------------------------------------------

GITLAB_URL = 'https://code.example.com'
TOKEN = 'glpat-deps-token'
MRS = '/api/v4/projects/{}/merge_requests'


def mr(iid, title, days_old, username='renovate-bot'):
    return {'iid': iid, 'title': title, 'created_at': _created(days_old), 'web_url': f'{GITLAB_URL}/mr/{iid}',
            'author': {'name': 'Renovate Bot', 'username': username}, 'labels': []}


class _AppCase(unittest.TestCase):

    def setUp(self):
        from services.integrations.scm import dependency_updates
        dependency_updates.reset()
        self.addCleanup(dependency_updates.reset)
        env = patch.dict(os.environ, {})
        env.start()
        self.addCleanup(env.stop)
        for key in LEGACY_ENV:
            os.environ.pop(key, None)
        pg_support.reset_schema()
        from app import create_app
        from models import db
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        db.create_all()
        self.settings = self.app.config['SETTINGS_SERVICE']
        from routes.renovate import RENOVATE_CACHE_KEY
        self.cache = self.app.config['CACHE']
        if self.cache is not None:
            self.cache.delete(RENOVATE_CACHE_KEY)

    def tearDown(self):
        from routes.renovate import RENOVATE_CACHE_KEY
        if self.cache is not None:
            self.cache.delete(RENOVATE_CACHE_KEY)
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()


class GitLabMergeRequestsTest(_AppCase):

    def setUp(self):
        super().setUp()
        self.settings.set('GITLAB_URL', GITLAB_URL)
        self.settings.set('GITLAB_API_TOKEN', TOKEN)
        self.rec = Recorder().install(self)

    def read(self, paths):
        return self.app.config['GITLAB_SERVICE'].get_renovate_mrs(TOKEN, paths)

    def test_up_to_three_pages(self):
        path = MRS.format('grp%2Falpha')
        full = [mr(i, f'chore(deps): {i}', 3) for i in range(1, 101)]
        self.rec.on('GET', path, Answer(200, full, {'X-Next-Page': '2'}),
                    Answer(200, [mr(101, 'fix(deps): b', 2)] * 100, {'X-Next-Page': '3'}),
                    Answer(200, [mr(201, 'fix(deps): c', 1)], {'X-Next-Page': '4'}))
        found = self.read(['grp/alpha'])
        self.assertEqual([call.params.get('page') for call in self.rec.calls], [None, '2', '3'])
        self.assertEqual(len(found), 201)
        self.assertEqual({d['bot'] for d in found}, {'renovate'})
        self.assertEqual({(d['provider'], d['host']) for d in found}, {('gitlab', 'code.example.com')})

    def test_a_full_page_without_paging_headers_asks_for_the_next(self):
        path = MRS.format('grp%2Fbeta')
        self.rec.on('GET', path, Answer(200, [mr(i, 'chore(deps): x', 1) for i in range(100)]), Answer(200, []))
        self.assertEqual(len(self.read(['grp/beta'])), 100)
        self.assertEqual(len(self.rec.calls), 2)

    def test_a_304_reuses_the_page(self):
        path = MRS.format('grp%2Falpha')
        self.rec.on('GET', path, Answer(200, [mr(1, 'chore(deps): a', 5, username='alice')], {'ETag': 'W/"g1"'}),
                    Answer(304, None, {'ETag': 'W/"g1"'}))
        first = self.read(['grp/alpha'])
        second = self.read(['grp/alpha'])
        self.assertEqual(second, first)
        self.assertEqual(first[0]['bot'], 'unknown')
        self.assertNotIn('if-none-match', self.rec.calls[0].headers)
        self.assertEqual(self.rec.calls[1].headers.get('if-none-match'), 'W/"g1"')


class RefreshAndPageTest(_AppCase):

    def setUp(self):
        super().setUp()
        _quiet_proxies(self)
        from services.integrations import github_app
        from services.integrations.scm import github
        for reset in (github_app.forget_tokens, github.reset_pacing):
            reset()
            self.addCleanup(reset)
        patcher = patch('services.integrations.scm.github.MIN_INTERVAL_SECONDS', 0)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.server = FakeGitHubServer(pats=(PAT,))
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        from models.native import NativeIntegrationConnection
        from services.integrations.connections import secret_key_for
        row = NativeIntegrationConnection(provider='github', edition='cloud', name='GitHub (octo-corp)',
                                          web_url='https://github.com', api_url=self.server.api_url,
                                          host='github.com', auth_kind='pat', scm_enabled=True,
                                          issues_enabled=False, enabled=True)
        self.db.session.add(row)
        self.db.session.flush()
        row.secret_setting_key = secret_key_for(row.id)
        self.db.session.commit()
        self.settings.set(row.secret_setting_key, PAT)
        self.project('payments-api', 'https://github.com/octo-corp/payments-api.git')
        self.project('elsewhere', 'https://code.example.com/grp/elsewhere')
        self.settings.set('RENOVATE_REFRESH_ENABLED', '1')

    def project(self, name, scm_uri):
        from models.native import (NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeScanTool,
                                   NativeTest)
        portfolio = NativeProduct(name=f'{name} portfolio')
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name=name, prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(name='env', product_id=project.id, source_code_management_uri=scm_uri)
        tool = NativeScanTool(name=f'{name} tool')
        self.db.session.add_all([env, tool])
        self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test)
        self.db.session.flush()
        self.db.session.add(NativeFinding(test_id=test.id, title=f'{name} finding', severity='High',
                                          date=date.today(), active=True, verified=False))
        self.db.session.commit()

    def test_github_without_gitlab_the_cache_entry_and_the_page(self):
        from routes.renovate import RENOVATE_CACHE_KEY, refresh_renovate_cache
        self.server.on('GET', '/repos/octo-corp/payments-api/pulls', 200,
                       [pr(21, 'Bump urllib3 from 2.2.1 to 2.5.0', 19, 'dependabot[bot]', ('dependencies',))])
        self.assertTrue(refresh_renovate_cache(self.app))
        self.assertEqual([s.path for s in self.server.seen], ['/repos/octo-corp/payments-api/pulls'])
        if self.cache is None:
            self.skipTest('no cache configured')
        entry = self.cache.get(RENOVATE_CACHE_KEY)
        self.assertEqual(sorted(entry), ['last_update', 'mrs', 'projects'])
        self.assertEqual(entry['projects'], ['octo-corp/payments-api'])

        from models import User
        admin = User(id='intg04d-deps-admin', name='Admin', email='intg04d-deps-admin@test.example')
        admin.role = 'admin'
        self.db.session.add(admin)
        self.db.session.commit()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = admin.id
            sess['_fresh'] = True
        body = client.get('/renovate').get_data(as_text=True)
        self.assertIn('<title>Dependency updates |', body)
        self.assertIn('data-provider="github" data-bot="dependabot"', body)
        self.assertIn('href="https://github.com/octo-corp/payments-api/pull/21"', body)
        self.assertIn('github.com/octo-corp/payments-api', body)
        self.assertIn('data-provider-count="github"', body)
        self.assertNotIn('selectProject(', body)                # the page's script is in secops.js now
        self.assertEqual(len(self.server.seen), 1)          # the page reads the cache, it asks nothing

    def test_tracking_off_asks_nothing(self):
        from routes.renovate import refresh_renovate_cache
        self.settings.set('RENOVATE_REFRESH_ENABLED', '0')
        self.assertIsNone(refresh_renovate_cache(self.app))
        self.assertEqual(self.server.seen, [])


if __name__ == '__main__':
    unittest.main()
