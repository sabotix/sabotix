"""INTG-07 part D: dependency update pull requests from Azure DevOps (plan §3.7, §3.8).

Recorded at `Session.send` (`tests/integrations/recorder.py`); nothing leaves the process.

- The request (`GET {project}/_apis/git/repositories/{repo}/pullrequests?searchCriteria.status=active&$top=100&$skip=N`
  with the connection's `api-version` and credential, an Entra bearer token too) and the dicts the page reads; the
  pull request's address is built from the connection's web address, never taken from the answer.
- The bot rule, in the plan's order: the source branch's prefix (`renovate/`, `dependabot/`), the author, a label, the
  title's prefix; the bot comes from the branch, else the author, else it is `unknown`.
- Paging: `$skip` 0, 100, 200 (at most three pages), a short page ends the repository; no `ETag` is sent or kept.
- `Retry-After` on a 200 holds the next request; a 429 starts a cool-down that makes no request; under the TSTU
  reserve the walk stops, keeps the repositories' last lists, and resumes where it stopped after the reset; a Server
  sends no rate-limit header and is never paused by the reserve.
- Repositories outside the connection's organization, duplicates and unreadable answers are skipped.
- INTG-13 with Azure DevOps entries: entries map back to Projects by (host, `canonical_path`), whatever form the
  Project's address is in; a restricted reader sees only their Projects' entries, `[]` sees nothing; the refresh and
  the page work end to end and the page asks nothing.
"""
import os
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

from tests import pg_support
from tests.integrations.recorder import Answer, Recorder

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

PAT = 'INTG07DdependencyPAT0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQR' + 'AZDO' + 'q7Zt'
TENANT_ID = '72f988bf-86f1-41af-91ab-2d7cd011db47'
CLIENT_ID = '6731de76-14a6-49ae-97bc-6eba6914391e'
CLIENT_SECRET = 'Qx08Q~INTG07Dsecret.abcdefghijklmnopqrstuvwxyz0'
ACCESS_TOKEN = 'eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.' + 'D' * 1500 + '.INTG07Dsignature0000'
ORG = 'https://dev.azure.com/fabrikam'
REPO = 'fabrikam/Payments/_git/payments-api'
REPO_2 = 'fabrikam/Web%20Portal/_git/Web.Portal'
PULLS = '/fabrikam/Payments/_apis/git/repositories/payments-api/pullrequests'
PULLS_2 = '/fabrikam/Web%20Portal/_apis/git/repositories/Web.Portal/pullrequests'
LEGACY_ENV = ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN',
              'AZURE_DEVOPS_TOKEN')
PUBLIC_ADDRESS = '203.0.113.27'


def _created(days_old):
    # Azure DevOps writes seven fractional digits.
    moment = datetime.now(timezone.utc) - timedelta(days=days_old, hours=1)
    return moment.strftime('%Y-%m-%dT%H:%M:%S.') + '1234567Z'


def pr(number, title, days_old, *, branch='refs/heads/feature/x', author='Alice Example', unique='alice@example.com',
       labels=(), draft=False, status='active'):
    return {'pullRequestId': number, 'title': title, 'creationDate': _created(days_old), 'status': status,
            'sourceRefName': branch, 'targetRefName': 'refs/heads/main', 'isDraft': draft,
            'createdBy': {'displayName': author, 'uniqueName': unique},
            'labels': [{'id': f'l{i}', 'name': name, 'active': True} for i, name in enumerate(labels)],
            'url': f'https://evil.example/pullRequests/{number}',
            'repository': {'webUrl': 'https://evil.example/repo', 'name': 'payments-api'}}


def pulls(*items):
    return {'value': list(items), 'count': len(items)}


def connection(*, auth_kind='basic_pat', edition='cloud', web_url=ORG, host='dev.azure.com', connection_id=703):
    return SimpleNamespace(
        provider='azure_devops', id=connection_id, key=str(connection_id), name='Fabrikam', edition=edition,
        web_url=web_url, api_url=web_url, effective_api_url=web_url, auth_kind=auth_kind, tenant_id=TENANT_ID,
        app_id=CLIENT_ID, api_version=None, ca_bundle_pem=None, legacy=False, host=host,
        updated_at=datetime(2026, 10, 4, 9, 0),
        hosts=(host, 'fabrikam.visualstudio.com') if edition == 'cloud' else (host,))


def _quiet(test_case, interval=0):
    import socket
    from services.integrations import azure_devops_auth
    from services.integrations.scm import azure_devops, dependency_updates
    for reset in (azure_devops_auth.forget_tokens, azure_devops.reset_pacing, dependency_updates.reset):
        reset()
        test_case.addCleanup(reset)

    def resolve(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (PUBLIC_ADDRESS, port or 443))]
    for patcher in (patch('services.integrations.scm.azure_devops.MIN_INTERVAL_SECONDS', interval),
                    patch('services.integrations.netcheck.socket.getaddrinfo', side_effect=resolve),
                    patch('services.integrations.http.time.sleep')):
        patcher.start()
        test_case.addCleanup(patcher.stop)


class BotRuleTest(unittest.TestCase):
    """§3.7's rule, in order: branch prefix, author, label, title prefix."""

    def rule(self, branch='refs/heads/feature/x', author='Alice', unique='alice@example.com', labels=(), title='Add'):
        from services.integrations.scm.azure_devops import dependency_bot
        return dependency_bot(branch, {'displayName': author, 'uniqueName': unique}, labels, title)

    def test_the_table(self):
        table = (
            # (what, kwargs, (is a dependency update, bot))
            ('renovate branch', dict(branch='refs/heads/renovate/axios-1.x'), (True, 'renovate')),
            ('dependabot branch', dict(branch='refs/heads/dependabot/npm_and_yarn/x'), (True, 'dependabot')),
            ('prefix only at the start', dict(branch='refs/heads/feature/renovate/x'), (False, 'unknown')),
            ('prefix needs the slash', dict(branch='refs/heads/renovate-fix'), (False, 'unknown')),
            ('branch without refs/heads', dict(branch='renovate/x'), (False, 'unknown')),
            ('author display name', dict(author='Renovate Bot'), (True, 'renovate')),
            ('author sign-in name', dict(author='Service', unique='svc-dependabot@corp.example'),
             (True, 'dependabot')),
            ('author in capitals', dict(author='RENOVATE'), (True, 'renovate')),
            ('branch wins over the author', dict(branch='refs/heads/dependabot/x', author='Renovate Bot'),
             (True, 'dependabot')),
            ('author wins over a label', dict(author='Renovate Bot', labels=['dependencies']), (True, 'renovate')),
            ('dependencies label', dict(labels=['dependencies']), (True, 'unknown')),
            ('renovate label', dict(labels=['Renovate']), (True, 'unknown')),
            ('another label', dict(labels=['enhancement']), (False, 'unknown')),
            ('chore(deps) title', dict(title='chore(deps): update node to v22'), (True, 'unknown')),
            ('fix(deps) title', dict(title='fix(deps): update dependency x'), (True, 'unknown')),
            ('title prefix is a prefix', dict(title='Please chore(deps): later'), (False, 'unknown')),
            ('nothing', dict(), (False, 'unknown')),
        )
        for what, kwargs, expected in table:
            with self.subTest(what):
                self.assertEqual(self.rule(**kwargs), expected)

    def test_missing_parts_are_not_a_match(self):
        from services.integrations.scm.azure_devops import dependency_bot
        self.assertEqual(dependency_bot(None, None, None, None), (False, 'unknown'))
        self.assertEqual(dependency_bot(None, 'not a dict', ['x'], ''), (False, 'unknown'))


class _Provider(unittest.TestCase):

    def setUp(self):
        _quiet(self)
        self.recorder = Recorder().install(self)
        self.sleeps = []
        self.now = 1_000_000.0

    def provider(self, **kwargs):
        from services.integrations.scm.azure_devops import AzureDevOpsScmProvider
        entra = kwargs.get('auth_kind', 'basic_pat') != 'basic_pat'
        return AzureDevOpsScmProvider(connection(**kwargs), None, secret=CLIENT_SECRET if entra else PAT,
                                      clock=lambda: 1000.0, wall_clock=lambda: self.now, sleep=self.sleeps.append)

    def pull_calls(self, path=PULLS):
        return [call for call in self.recorder.calls if call.path == path]


class RequestAndEntryTest(_Provider):

    def test_the_request_the_entries_and_the_address_from_the_connection(self):
        self.recorder.on('GET', PULLS, Answer(200, pulls(
            pr(11, 'Bump urllib3 from 2.2.1 to 2.5.0', 19, branch='refs/heads/dependabot/pip/urllib3-2.5.0',
               labels=('dependencies', 'python')),
            pr(12, 'Update dependency axios to v1.12.2', 12, branch='refs/heads/renovate/axios-1.x', draft=True),
            pr(13, 'Update docker/login-action digest', 3, author='Renovate Bot'),
            pr(14, 'Pin a library', 30, labels=('dependencies',)),
            pr(15, 'chore(deps): update node to v22', 40),
            pr(16, 'Add a feature', 50, labels=('enhancement',)),
            pr(17, 'Abandoned update', 5, branch='refs/heads/renovate/old', status='abandoned'),
            {'pullRequestId': 'x', 'title': 'chore(deps): broken', 'creationDate': _created(1)},
            {'pullRequestId': 18, 'title': 'chore(deps): no date'},
            {'pullRequestId': 19, 'title': 'chore(deps): bad date', 'creationDate': 'yesterday'},
            'not a pull request')))
        scm = self.provider()
        found = scm.list_dependency_updates([REPO])
        (call,) = self.pull_calls()
        self.assertEqual(call.params, {'searchCriteria.status': 'active', '$top': '100', '$skip': '0',
                                       'api-version': '7.1'})
        self.assertEqual(call.host, 'dev.azure.com')
        self.assertEqual(call.headers['accept'], 'application/json')
        import base64
        self.assertTrue(call.credential_is('Authorization', 'Basic ' + base64.b64encode(f':{PAT}'.encode()).decode()))
        self.assertEqual([(d['id'], d['bot']) for d in found],
                         [(15, 'unknown'), (14, 'unknown'), (11, 'dependabot'), (12, 'renovate'), (13, 'renovate')])
        self.assertEqual(found[2], {
            'id': 11, 'title': 'Bump urllib3 from 2.2.1 to 2.5.0', 'project_path': REPO, 'project_name': 'payments-api',
            'web_url': f'{ORG}/Payments/_git/payments-api/pullrequest/11', 'created_at': found[2]['created_at'],
            'age_days': 19, 'author': 'Alice Example', 'labels': ['dependencies', 'python'],
            'provider': 'azure_devops', 'connection_name': 'Fabrikam', 'host': 'dev.azure.com', 'bot': 'dependabot'})
        self.assertTrue(found[2]['created_at'].endswith('.1234567Z'))
        self.assertEqual(scm.last_walk, {'repositories': 1, 'requests': 1, 'not_modified': 0, 'cut': False})
        for entry in found:
            self.assertTrue(entry['web_url'].startswith(f'{ORG}/Payments/_git/payments-api/pullrequest/'))
            self.assertNotIn('evil.example', repr(entry))

    def test_a_name_with_a_space_is_encoded_in_the_request_and_the_address(self):
        self.recorder.on('GET', PULLS_2, Answer(200, pulls(pr(7, 'chore(deps): x', 2))))
        (entry,) = self.provider().list_dependency_updates([REPO_2])
        self.assertEqual(entry['project_path'], REPO_2)
        self.assertEqual(entry['web_url'], f'{ORG}/Web%20Portal/_git/Web.Portal/pullrequest/7')
        self.assertEqual(entry['project_name'], 'Web.Portal')

    def test_a_server_collection_reads_its_own_address_and_api_version(self):
        scm = self.provider(edition='self_hosted', web_url='https://ado.corp.example/tfs/DefaultCollection',
                            host='ado.corp.example')
        scm.connection.api_version = '7.0'
        path = '/tfs/DefaultCollection/Proj/_apis/git/repositories/repo/pullrequests'
        self.recorder.on('GET', path, Answer(200, pulls(pr(3, 'chore(deps): x', 1))))
        (entry,) = scm.list_dependency_updates(['tfs/DefaultCollection/Proj/_git/repo'])
        (call,) = self.pull_calls(path)
        self.assertEqual(call.params['api-version'], '7.0')
        self.assertEqual(entry['web_url'], 'https://ado.corp.example/tfs/DefaultCollection/Proj/_git/repo/pullrequest/3')
        self.assertEqual((entry['host'], entry['project_path']),
                         ('ado.corp.example', 'tfs/DefaultCollection/Proj/_git/repo'))

    def test_an_entra_connection_sends_its_bearer_token(self):
        self.recorder.on('POST', f'/{TENANT_ID}/oauth2/v2.0/token', Answer(200, {
            'token_type': 'Bearer', 'expires_in': 3599, 'access_token': ACCESS_TOKEN}))
        self.recorder.on('GET', PULLS, Answer(200, pulls(pr(1, 'chore(deps): x', 1))))
        found = self.provider(auth_kind='entra_secret').list_dependency_updates([REPO])
        self.assertEqual(len(found), 1)
        self.assertTrue(self.pull_calls()[0].credential_is('Authorization', f'Bearer {ACCESS_TOKEN}'))

    def test_only_this_connections_repositories_are_asked_once_each(self):
        self.recorder.on('GET', PULLS, Answer(200, pulls()))
        scm = self.provider()
        found = scm.list_dependency_updates([
            REPO, REPO.lower(), 'Payments/_git/payments-api',              # the same repository three ways
            'contoso/Payments/_git/payments-api',                          # another organization
            'fabrikam/Payments', 'fabrikam/Payments/_git/payments-api/pullrequests', '', None, '../x'])
        self.assertEqual(found, [])
        self.assertEqual([call.path for call in self.recorder.calls], [PULLS])
        self.assertEqual(scm.last_walk['repositories'], 1)

    def test_no_repository_no_request(self):
        scm = self.provider()
        self.assertEqual(scm.list_dependency_updates([]), [])
        self.assertEqual(scm.list_dependency_updates(['nonsense']), [])
        self.assertEqual(self.recorder.calls, [])

    def test_there_is_no_conditional_request(self):
        for _ in range(2):
            self.recorder.on('GET', PULLS, Answer(200, pulls(pr(1, 'chore(deps): x', 1)), {'ETag': '"abc"'}))
        scm = self.provider()
        scm.list_dependency_updates([REPO])
        scm.list_dependency_updates([REPO])
        first, second = self.pull_calls()
        self.assertNotIn('if-none-match', first.headers)
        self.assertNotIn('if-none-match', second.headers)
        self.assertEqual(second.params, first.params)
        from services.integrations.scm import dependency_updates as deps
        self.assertIsNone(deps.cached_page('703', REPO, 1))


class PagingTest(_Provider):

    @staticmethod
    def page(first, count, title='chore(deps): update thing'):
        return Answer(200, pulls(*[pr(first + i, f'{title} {first + i}', 1) for i in range(count)]))

    def test_three_full_pages_by_skip_and_no_fourth(self):
        self.recorder.on('GET', PULLS, self.page(0 + 1, 100), self.page(101, 100), self.page(201, 100),
                         self.page(301, 100))
        scm = self.provider()
        with self.assertLogs('services.integrations.scm.azure_devops', level='INFO') as logs:
            found = scm.list_dependency_updates([REPO])
        self.assertEqual([call.params['$skip'] for call in self.pull_calls()], ['0', '100', '200'])
        self.assertEqual({call.params['$top'] for call in self.pull_calls()}, {'100'})
        self.assertEqual(len(found), 300)
        self.assertEqual(scm.last_walk['requests'], 3)
        self.assertTrue(any('more than 3 pages' in line for line in logs.output))

    def test_a_short_page_ends_the_repository(self):
        self.recorder.on('GET', PULLS, self.page(1, 100), self.page(101, 40))
        found = self.provider().list_dependency_updates([REPO])
        self.assertEqual([call.params['$skip'] for call in self.pull_calls()], ['0', '100'])
        self.assertEqual(len(found), 140)

    def test_an_empty_first_page_is_one_request(self):
        self.recorder.on('GET', PULLS, Answer(200, pulls()))
        self.assertEqual(self.provider().list_dependency_updates([REPO]), [])
        self.assertEqual(len(self.pull_calls()), 1)

    def test_the_count_that_makes_a_page_full_is_the_answers_not_the_matches(self):
        # 100 pull requests, none a dependency update: still a full page, so the next one is asked.
        self.recorder.on('GET', PULLS, self.page(1, 100, title='Add feature'),
                         Answer(200, pulls(pr(500, 'chore(deps): late', 1))))
        found = self.provider().list_dependency_updates([REPO])
        self.assertEqual([entry['id'] for entry in found], [500])
        self.assertEqual(len(self.pull_calls()), 2)


class RateLimitTest(_Provider):

    def test_retry_after_on_a_200_holds_the_next_request(self):
        self.recorder.on('GET', PULLS, Answer(200, pulls(pr(1, 'chore(deps): a', 1)), {'Retry-After': '7'}))
        self.recorder.on('GET', PULLS_2, Answer(200, pulls(pr(2, 'chore(deps): b', 1))))
        found = self.provider().list_dependency_updates([REPO, REPO_2])
        self.assertEqual(sorted(entry['id'] for entry in found), [1, 2])
        self.assertEqual(self.sleeps, [7.0])
        self.assertEqual([call.path for call in self.recorder.calls], [PULLS, PULLS_2])

    def test_a_429_starts_a_cooldown_that_asks_nothing(self):
        # A `Retry-After` past the client's own retry budget is not waited for there: one request, one 429.
        self.recorder.on('GET', PULLS, Answer(429, {'message': 'TF400733: slow down'}, {'Retry-After': '30'}))
        scm = self.provider()
        found = scm.list_dependency_updates([REPO, REPO_2])
        self.assertEqual(found, [])
        self.assertTrue(scm.last_walk['cut'])
        self.assertEqual([call.path for call in self.recorder.calls], [PULLS], 'the second repository is not asked')
        again = self.provider()
        self.assertEqual(again.list_dependency_updates([REPO, REPO_2]), [])
        self.assertEqual(len(self.recorder.calls), 1, 'the cool-down makes no request')
        self.assertTrue(again.last_walk['cut'])

    def test_under_the_tstu_reserve_the_walk_stops_keeps_the_list_and_resumes_after_the_reset(self):
        reset = int(self.now) + 120
        self.recorder.on('GET', PULLS, Answer(200, pulls(pr(1, 'chore(deps): a', 1)), {
            'X-RateLimit-Remaining': '5', 'X-RateLimit-Reset': str(reset)}),
            Answer(200, pulls(pr(1, 'chore(deps): a', 1)), {'X-RateLimit-Remaining': '150',
                                                             'X-RateLimit-Reset': str(reset + 300)}))
        scm = self.provider()
        with self.assertLogs('services.integrations.scm.azure_devops', level='INFO') as logs:
            found = scm.list_dependency_updates([REPO, REPO_2])
        self.assertEqual([entry['id'] for entry in found], [1])
        self.assertTrue(scm.last_walk['cut'])
        self.assertEqual([call.path for call in self.recorder.calls], [PULLS])
        self.assertTrue(any('under the reserve of 20' in line for line in logs.output))
        # Before the reset nothing is asked, and the first repository keeps its list.
        held = self.provider()
        self.assertEqual([entry['id'] for entry in held.list_dependency_updates([REPO, REPO_2])], [1])
        self.assertEqual(len(self.recorder.calls), 1)
        # After it the walk starts where it stopped.
        self.now = reset + 1
        self.recorder.on('GET', PULLS_2, Answer(200, pulls(pr(2, 'chore(deps): b', 1))))
        resumed = self.provider()
        found = resumed.list_dependency_updates([REPO, REPO_2])
        self.assertEqual(sorted(entry['id'] for entry in found), [1, 2])
        self.assertEqual([call.path for call in self.recorder.calls], [PULLS, PULLS_2, PULLS])
        self.assertFalse(resumed.last_walk['cut'])

    def test_a_server_sends_no_rate_limit_header_and_is_never_paused_by_the_reserve(self):
        scm = self.provider(edition='self_hosted', web_url='https://ado.corp.example/tfs/DefaultCollection',
                            host='ado.corp.example')
        for repo in ('One', 'Two', 'Three'):
            self.recorder.on('GET', f'/tfs/DefaultCollection/Proj/_apis/git/repositories/{repo}/pullrequests',
                             Answer(200, pulls()))
        scm.list_dependency_updates([f'tfs/DefaultCollection/Proj/_git/{repo}' for repo in ('One', 'Two', 'Three')])
        self.assertEqual(len(self.recorder.calls), 3)
        self.assertFalse(scm.last_walk['cut'])

    def test_a_pause_in_a_later_page_keeps_nothing_half_read(self):
        full = Answer(200, pulls(*[pr(i, f'chore(deps): {i}', 1) for i in range(1, 101)]),
                      {'X-RateLimit-Remaining': '3', 'X-RateLimit-Reset': str(int(self.now) + 60)})
        self.recorder.on('GET', PULLS, full)
        scm = self.provider()
        self.assertEqual(scm.list_dependency_updates([REPO]), [])
        self.assertEqual(len(self.pull_calls()), 1)
        self.assertTrue(scm.last_walk['cut'])


class SkippedRepositoriesTest(_Provider):

    def test_a_repository_that_refuses_is_skipped_and_the_others_are_read(self):
        self.recorder.on('GET', PULLS, Answer(404, {'message': 'TF401019: not found'}))
        self.recorder.on('GET', PULLS_2, Answer(200, pulls(pr(2, 'chore(deps): b', 1))))
        scm = self.provider()
        with self.assertLogs('services.integrations.scm.azure_devops', level='WARNING') as logs:
            found = scm.list_dependency_updates([REPO, REPO_2])
        self.assertEqual([entry['id'] for entry in found], [2])
        self.assertTrue(any('skipped' in line for line in logs.output))
        self.assertFalse(scm.last_walk['cut'])

    def test_a_forbidden_repository_a_sign_in_page_and_a_non_list_are_skipped(self):
        for body in (Answer(403, {'message': 'denied'}),
                     Answer(200, '<html>Sign in</html>', {'Content-Type': 'text/html'}),
                     Answer(200, {'value': 'nope'}), Answer(200, ['not', 'an', 'object']), Answer(200, 'not json')):
            with self.subTest(body=body.status, kind=type(body.body).__name__):
                self.recorder.on('GET', PULLS, body)
                with self.assertLogs('services.integrations.scm.azure_devops', level='WARNING'):
                    self.assertEqual(self.provider().list_dependency_updates([REPO]), [])

    def test_the_credential_never_reaches_a_log_line(self):
        self.recorder.on('GET', PULLS, Answer(401, {'message': f'bad token {PAT}'}))
        with self.assertLogs('services.integrations.scm.azure_devops', level='WARNING') as logs:
            self.provider().list_dependency_updates([REPO])
        self.assertNotIn(PAT, '\n'.join(logs.output))


# -- INTG-13 with Azure DevOps entries ---------------------------------------------------------------------------------

def entry(number, path, age=10, *, provider='azure_devops', host='dev.azure.com', bot='renovate'):
    web = f'https://{host}/{path}/pullrequest/{number}'
    return {'id': number, 'title': f'chore(deps): update thing{number}', 'project_path': path,
            'project_name': path.rsplit('/', 1)[-1], 'web_url': web, 'created_at': '2026-09-01T00:00:00.1234567Z',
            'age_days': age, 'author': 'Renovate Bot', 'labels': [], 'provider': provider, 'connection_name': 'Fabrikam',
            'host': host, 'bot': bot}


class _App(unittest.TestCase):

    def setUp(self):
        env = patch.dict(os.environ, {})
        env.start()
        self.addCleanup(env.stop)
        for key in LEGACY_ENV:
            os.environ.pop(key, None)
        _quiet(self)
        pg_support.reset_schema()
        from app import create_app
        from models import User, db
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self._teardown)
        self.db = db
        db.create_all()
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.settings.set('RENOVATE_REFRESH_ENABLED', '1')
        self.cache = self.app.config['CACHE']
        if self.cache is None:
            self.skipTest('no cache configured')
        from routes.renovate import RENOVATE_CACHE_KEY
        self.cache_key = RENOVATE_CACHE_KEY
        self.cache.delete(self.cache_key)
        self.users = {}
        for uid, role in (('admin', 'admin'), ('dev', 'user'), ('nobody', 'user')):
            user = User(id=f'intg07d-{uid}', name=uid, email=f'intg07d-{uid}@test.example')
            user.role = role
            db.session.add(user)
            self.users[uid] = user
        db.session.commit()
        self.projects = {}

    def _teardown(self):
        self.cache.delete(self.cache_key)
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def ado_connection(self, secret=PAT, **overrides):
        from services.integrations import connections
        from utils.audit import human_actor
        values = {'edition': 'cloud', 'name': 'Fabrikam', 'web_url': ORG, 'auth_kind': 'basic_pat', 'tenant_id': '',
                  'app_id': '', 'api_version': '', 'ca_bundle_pem': '', 'scm_enabled': True, 'issues_enabled': False,
                  'enabled': True}
        values.update(overrides)
        return connections.save_azure_devops(values, secret, actor=human_actor(self.users['admin'])).connection

    def project(self, name, scm_uri, member=None):
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeProjectMember
        portfolio = NativeProduct(name=f'{name} portfolio')
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name=name, prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.flush()
        self.db.session.add(NativeEnvironment(name='env', product_id=project.id, source_code_management_uri=scm_uri))
        if member:
            self.db.session.add(NativeProjectMember(product_id=project.id, user_id=self.users[member].id,
                                                    access_level='developer'))
        self.db.session.commit()
        self.projects[name] = project.id
        return project.id

    def products(self):
        service = self.app.config.get('FINDINGS_SERVICE') or self.app.config.get('DOJO_SERVICE')
        return service.get_all_products(gitlab_url='')

    def page(self, uid):
        from flask import g
        g.pop('_settings_request_memo', None)
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = self.users[uid].id
            sess['_fresh'] = True
        response = client.get('/renovate')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)


class ScopeMapTest(_App):

    PAYMENTS = [
        'https://dev.azure.com/fabrikam/Payments/_git/payments-api',
        'https://fabrikam@dev.azure.com/fabrikam/Payments/_git/payments-api',
        'https://fabrikam.visualstudio.com/Payments/_git/payments-api',
        'https://fabrikam.visualstudio.com/DefaultCollection/Payments/_git/payments-api',
        'https://dev.azure.com/fabrikam/Payments/_git/payments-api/',
    ]

    def test_every_form_of_a_projects_address_maps_to_the_entrys_canonical_key(self):
        from routes.renovate import _canonical_hosts, project_repository_map
        self.ado_connection()
        from services.integrations import connections
        ado = connections.enabled('scm', provider='azure_devops')
        key = ('dev.azure.com', REPO)
        for index, uri in enumerate(self.PAYMENTS):
            with self.subTest(uri=uri):
                self.project(f'payments{index}', uri)
        products = self.products()
        repository_map = project_repository_map(products, _canonical_hosts(), ado)
        self.assertEqual(repository_map[key], {self.projects[f'payments{i}'] for i in range(len(self.PAYMENTS))})

    def test_unencoded_names_and_a_project_on_another_organization(self):
        from routes.renovate import _canonical_hosts, project_repository_map
        self.ado_connection()
        from services.integrations import connections
        ado = connections.enabled('scm', provider='azure_devops')
        portal = self.project('portal', 'https://dev.azure.com/fabrikam/Web Portal/_git/Web.Portal')
        core = self.project('core', 'https://dev.azure.com/fabrikam/Fabrikam%20(Core)/_git/core')
        self.project('elsewhere', 'https://dev.azure.com/contoso/Payments/_git/payments-api')
        repository_map = project_repository_map(self.products(), _canonical_hosts(), ado)
        self.assertEqual(repository_map[('dev.azure.com', REPO_2)], {portal})
        self.assertEqual(repository_map[('dev.azure.com', 'fabrikam/Fabrikam%20%28Core%29/_git/core')], {core})
        self.assertNotIn(('dev.azure.com', REPO), repository_map)

    def test_repository_paths_for_the_walk_are_canonical_and_only_the_connections_own(self):
        from routes.renovate import azure_devops_repository_paths
        self.ado_connection()
        from services.integrations import connections
        (ado,) = connections.enabled('scm', provider='azure_devops')
        self.project('a', self.PAYMENTS[2])
        self.project('b', 'https://dev.azure.com/fabrikam/Web Portal/_git/Web.Portal')
        self.project('c', 'https://dev.azure.com/contoso/Payments/_git/payments-api')
        self.project('d', 'https://github.com/octo/beta')
        self.project('e', 'https://dev.azure.com/fabrikam/Payments')
        self.assertEqual(azure_devops_repository_paths(self.products(), ado), {REPO, REPO_2})

    def test_entries_are_scoped_by_host_and_canonical_path(self):
        from routes.renovate import _canonical_hosts, project_repository_map, scope_dependency_updates
        self.ado_connection()
        from services.integrations import connections
        ado = connections.enabled('scm', provider='azure_devops')
        alpha = self.project('alpha', self.PAYMENTS[2])
        beta = self.project('beta', 'https://dev.azure.com/fabrikam/Web Portal/_git/Web.Portal')
        mrs = [entry(1, REPO), entry(2, REPO_2), entry(3, 'fabrikam/Nowhere/_git/x'),
               entry(4, REPO, provider='github', host='github.com')]
        repository_map = project_repository_map(self.products(), _canonical_hosts(), ado)

        def ids(scope):
            return sorted(m['id'] for m in scope_dependency_updates(mrs, scope, repository_map, None, _canonical_hosts()))
        self.assertEqual(ids(None), [1, 2, 3, 4])
        self.assertEqual(ids([alpha]), [1])
        self.assertEqual(ids([beta]), [2])
        self.assertEqual(ids([alpha, beta]), [1, 2])
        self.assertEqual(ids([]), [])


class PageTest(_App):
    """The refresh and the page, end to end; the page asks nothing."""

    def setUp(self):
        super().setUp()
        self.recorder = Recorder().install(self)
        self.ado = self.ado_connection()
        self.project('payments', 'https://dev.azure.com/fabrikam/Payments/_git/payments-api', member='dev')
        self.project('portal', 'https://fabrikam.visualstudio.com/Web Portal/_git/Web.Portal')
        self.recorder.on('GET', PULLS, Answer(200, pulls(
            pr(11, 'Update dependency axios to v1.12.2', 12, branch='refs/heads/renovate/axios-1.x'),
            pr(12, 'Add a feature', 3))))
        self.recorder.on('GET', PULLS_2, Answer(200, pulls(
            pr(21, 'Bump urllib3', 20, branch='refs/heads/dependabot/pip/urllib3'))))

    def refresh(self):
        from routes.renovate import refresh_renovate_cache
        self.assertTrue(refresh_renovate_cache(self.app))

    def test_the_refresh_reads_the_connections_repositories_and_fills_the_cache(self):
        self.refresh()
        self.assertEqual(sorted(call.path for call in self.recorder.calls), [PULLS, PULLS_2])
        cached = self.cache.get(self.cache_key)
        self.assertEqual(sorted((m['id'], m['provider'], m['bot'], m['host']) for m in cached['mrs']),
                         [(11, 'azure_devops', 'renovate', 'dev.azure.com'),
                          (21, 'azure_devops', 'dependabot', 'dev.azure.com')])
        self.assertEqual(cached['projects'], sorted([REPO, REPO_2]))
        self.assertNotIn('partial', cached)

    def test_the_page_has_the_provider_and_bot_chips_and_asks_nothing(self):
        self.refresh()
        asked = len(self.recorder.calls)
        body = self.page('admin')
        self.assertIn('data-provider-count="azure_devops"', body)
        self.assertIn('Azure DevOps 2', body)
        self.assertIn('data-bot-count="renovate"', body)
        self.assertIn('data-bot-count="dependabot"', body)
        self.assertIn(f'href="{ORG}/Payments/_git/payments-api/pullrequest/11"', body)
        self.assertIn('data-provider="azure_devops"', body)
        self.assertIn(f'dev.azure.com/{REPO}', body)
        self.assertEqual(len(self.recorder.calls), asked, 'rendering asks nothing')

    def test_a_member_sees_only_their_projects_entries_and_nobody_sees_none(self):
        self.refresh()
        asked = len(self.recorder.calls)
        body = self.page('dev')
        self.assertIn('pullrequest/11"', body)
        self.assertNotIn('pullrequest/21"', body)
        body = self.page('nobody')
        self.assertNotIn('pullrequest/11"', body)
        self.assertNotIn('pullrequest/21"', body)
        self.assertEqual(len(self.recorder.calls), asked)

    def test_the_source_counts_put_azure_devops_after_github(self):
        from routes.renovate import _source_counts
        mrs = [dict(entry(1, REPO)), dict(entry(2, 'o/r', provider='github', host='github.com')),
               dict(entry(3, 'g/p', provider='gitlab', host='code.example.com', bot='unknown'))]
        providers, bots = _source_counts(mrs)
        self.assertEqual([(name, label) for name, label, _ in providers],
                         [('gitlab', 'GitLab'), ('github', 'GitHub'), ('azure_devops', 'Azure DevOps')])
        self.assertEqual(dict(bots), {'renovate': 2, 'unknown': 1})

    def test_a_disabled_connection_is_not_read(self):
        row = self.ado
        row.enabled = False
        self.db.session.commit()
        from routes.renovate import refresh_renovate_cache
        refresh_renovate_cache(self.app)
        self.assertEqual(self.recorder.calls, [])
        self.recorder._script.clear()

    def test_the_outbound_row_names_the_azure_devops_address(self):
        from services.outbound_registry import _dependency_update_addresses
        self.assertIn(ORG, _dependency_update_addresses(self.settings))


if __name__ == '__main__':
    unittest.main()
