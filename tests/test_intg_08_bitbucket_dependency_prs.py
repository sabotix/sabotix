"""INTG-08 part D: dependency update pull requests from Bitbucket (plan §3.7, §3.8, D14, D15).

Recorded at `Session.send` (`tests/integrations/recorder.py`); nothing leaves the process.

- The requests: Cloud `GET /2.0/repositories/<ws>/<repo>/pullrequests?state=OPEN&pagelen=50&fields=...` and the
  answer's own `next` (same listing, API origin, not seen before); Data Center `GET .../projects/<KEY>/repos/<slug>/
  pull-requests?state=OPEN&limit=100&withAttributes=false&withProperties=false&start=N` and `nextPageStart`. At most
  three pages per repository. `Authorization: Bearer` only.
- The rule (D14), in order: the source branch (`renovate/`, `dependabot/`), the author (`renovate` anywhere in a name,
  `mend` as a word), the title's prefix; no labels. The bot comes from the branch, else the author (`renovate`), else
  `unknown`.
- The entries: the address is built from the connection (Cloud `https://bitbucket.org/<ws>/<repo>/pull-requests/<id>`,
  Data Center `<address>/projects/<KEY>/repos/<slug>/pull-requests/<id>`), never from the answer's `links`; Data
  Center's epoch milliseconds become an ISO date.
- The budget (D15): a walk stops after `CLOUD_DEPENDENCY_PR_MAX_REQUESTS` (100) requests on Cloud and
  `DC_DEPENDENCY_PR_MAX_REQUESTS` (300) on Data Center, and the next walk starts where it stopped. `X-RateLimit-
  NearLimit: true` stops the walk and holds the connection's walks for 15 minutes; a 429 starts a cool-down
  (`Retry-After`, else 5 minutes on Cloud and 15 seconds on Data Center) that asks nothing. A repository not reached
  keeps its last list.
- The page: the refresh reads Bitbucket connections too (a disabled one is not read), the chips and rows carry
  Bitbucket with the `git-branch` icon, INTG-13 maps entries back to Projects by (host, canonical path) whatever form
  the Project's address is in, and rendering asks nothing.
"""
import os
import socket
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

from tests import pg_support
from tests.integrations.recorder import Answer, Recorder

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

API_TOKEN = 'ATATT3xFfGF0INTG08DfakeApiToken0123456789abcdefghijklmnopqrstuvwxyz=D1E2F3A4'
DC_TOKEN = 'BBDC-INTG08DfakeHttpAccessToken0123456789abcdefghijklmnopqrstuvwxyzDD'
PUBLIC_ADDRESS = '203.0.113.29'
CLOUD_WEB = 'https://bitbucket.org/octo-corp'
DC_HOST = 'git.corp.example'
DC_WEB = f'https://{DC_HOST}/bitbucket'
CLOUD_REPO = 'octo-corp/payments-api'
CLOUD_REPO_2 = 'octo-corp/web.portal'
CLOUD_PULLS = '/2.0/repositories/octo-corp/payments-api/pullrequests'
CLOUD_PULLS_2 = '/2.0/repositories/octo-corp/web.portal/pullrequests'
DC_REPO = 'PAY/ledger'
DC_PULLS = '/bitbucket/rest/api/latest/projects/PAY/repos/ledger/pull-requests'
LEGACY_ENV = ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN',
              'AZURE_DEVOPS_TOKEN')
CLOUD_FIELDS = ('next,values.id,values.title,values.state,values.draft,values.created_on,values.author.display_name,'
                'values.author.nickname,values.source.branch.name')


def _moment(days_old):
    return datetime.now(timezone.utc) - timedelta(days=days_old, hours=1)


def cloud_pr(number, title, days_old, *, branch='feature/x', author='Alice Example', nickname='alice', state='OPEN',
             draft=False):
    return {'id': number, 'title': title, 'state': state, 'draft': draft,
            'created_on': _moment(days_old).isoformat(),
            'author': {'display_name': author, 'nickname': nickname,
                       'links': {'html': {'href': 'https://evil.example/user'}}},
            'source': {'branch': {'name': branch}},
            'links': {'html': {'href': f'https://evil.example/pull-requests/{number}'}}}


def cloud_page(*items, next_url=None):
    body = {'pagelen': 50, 'values': list(items)}
    if next_url:
        body['next'] = next_url
    return body


def cloud_next(page, *, path=CLOUD_PULLS, origin='https://api.bitbucket.org'):
    return f'{origin}{path}?state=OPEN&pagelen=50&page={page}'


def dc_pr(number, title, days_old, *, branch='feature/x', author='Alice Example', name='alice', state='OPEN'):
    return {'id': number, 'title': title, 'state': state, 'open': state == 'OPEN',
            'createdDate': int(_moment(days_old).timestamp() * 1000),
            'fromRef': {'id': f'refs/heads/{branch}', 'displayId': branch},
            'toRef': {'id': 'refs/heads/main', 'displayId': 'main'},
            'author': {'user': {'name': name, 'displayName': author, 'slug': name}, 'role': 'AUTHOR'},
            'links': {'self': [{'href': f'https://evil.example/pull-requests/{number}'}]}}


def dc_page(*items, start=0, last=True, next_start=None):
    body = {'size': len(items), 'limit': 100, 'start': start, 'isLastPage': last, 'values': list(items)}
    if next_start is not None:
        body['nextPageStart'] = next_start
    return body


def cloud_connection(connection_id=831):
    api = 'https://api.bitbucket.org/2.0'
    return SimpleNamespace(provider='bitbucket', id=connection_id, key=str(connection_id), name='Octo Bitbucket',
                           edition='cloud', web_url=CLOUD_WEB, api_url=api, effective_api_url=api,
                           host='bitbucket.org', hosts=('bitbucket.org',), auth_kind='bitbucket_api_token',
                           ca_bundle_pem=None, legacy=False, username=None, updated_at=datetime(2026, 10, 5, 9, 0))


def dc_connection(connection_id=832, web_url=DC_WEB):
    api = f'{web_url}/rest/api/latest'
    return SimpleNamespace(provider='bitbucket', id=connection_id, key=str(connection_id), name='Corp Bitbucket',
                           edition='self_hosted', web_url=web_url, api_url=api, effective_api_url=api, host=DC_HOST,
                           hosts=(DC_HOST,), auth_kind='bitbucket_http_token', ca_bundle_pem=None, legacy=False,
                           username=None, updated_at=datetime(2026, 10, 5, 9, 0))


def _quiet(test_case):
    from services.integrations.scm import bitbucket, dependency_updates
    for reset in (bitbucket.reset_pacing, dependency_updates.reset):
        reset()
        test_case.addCleanup(reset)

    def resolve(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (PUBLIC_ADDRESS, port or 443))]
    for patcher in (patch.multiple('services.integrations.scm.bitbucket', CLOUD_MIN_INTERVAL_SECONDS=0,
                                   DC_MIN_INTERVAL_SECONDS=0),
                    patch('services.integrations.http.BACKOFF_SECONDS', (0, 0)),
                    patch('services.integrations.netcheck.socket.getaddrinfo', side_effect=resolve),
                    patch('services.integrations.http.time.sleep')):
        patcher.start()
        test_case.addCleanup(patcher.stop)


class BotRuleTest(unittest.TestCase):
    """D14, in order: branch prefix, author, title prefix; no label rule."""

    def rule(self, branch='feature/x', names=('Alice Example', 'alice'), title='Add a feature'):
        from services.integrations.scm.bitbucket import dependency_bot
        return dependency_bot(branch, names, title)

    def test_the_table(self):
        table = (
            ('renovate branch', dict(branch='renovate/axios-1.x'), (True, 'renovate')),
            ('dependabot branch', dict(branch='dependabot/npm_and_yarn/x'), (True, 'dependabot')),
            ('a full ref name', dict(branch='refs/heads/renovate/x'), (True, 'renovate')),
            ('prefix only at the start', dict(branch='feature/renovate/x'), (False, 'unknown')),
            ('prefix needs the slash', dict(branch='renovate-fix'), (False, 'unknown')),
            ('author display name', dict(names=('Renovate Bot', 'svc')), (True, 'renovate')),
            ('author nickname', dict(names=('Service', 'renovatebot')), (True, 'renovate')),
            ('author in capitals', dict(names=('RENOVATE',)), (True, 'renovate')),
            ('Mend', dict(names=('Mend', None)), (True, 'renovate')),
            ('Mend as a word', dict(names=('Mend Renovate App',)), (True, 'renovate')),
            ('mend inside a name is not Mend', dict(names=('Raymond Mendes', 'amendment')), (False, 'unknown')),
            ('branch wins over the author', dict(branch='dependabot/x', names=('Renovate Bot',)),
             (True, 'dependabot')),
            ('chore(deps) title', dict(title='chore(deps): update node to v22'), (True, 'unknown')),
            ('fix(deps) title', dict(title='fix(deps): update dependency x'), (True, 'unknown')),
            ('title prefix is a prefix', dict(title='Please chore(deps): later'), (False, 'unknown')),
            ('nothing', dict(), (False, 'unknown')),
        )
        for what, kwargs, expected in table:
            with self.subTest(what):
                self.assertEqual(self.rule(**kwargs), expected)

    def test_missing_parts_are_not_a_match(self):
        from services.integrations.scm.bitbucket import dependency_bot
        self.assertEqual(dependency_bot(None, None, None), (False, 'unknown'))
        self.assertEqual(dependency_bot(['x'], 'renovate', 3), (False, 'unknown'))

    def test_the_constants(self):
        from services.integrations.scm import bitbucket
        self.assertEqual((bitbucket.CLOUD_DEPENDENCY_PR_MAX_REQUESTS, bitbucket.DC_DEPENDENCY_PR_MAX_REQUESTS,
                          bitbucket.DEPENDENCY_PR_MAX_PAGES, bitbucket.NEAR_LIMIT_HOLD_SECONDS,
                          bitbucket.CLOUD_THROTTLE_COOLDOWN_SECONDS, bitbucket.DC_THROTTLE_COOLDOWN_SECONDS),
                         (100, 300, 3, 900, 300, 15))


class _Provider(unittest.TestCase):

    def setUp(self):
        _quiet(self)
        self.recorder = Recorder().install(self)
        self.sleeps = []
        self.clock = 1000.0

    def cloud(self, **kwargs):
        from services.integrations.scm.bitbucket import BitbucketScmProvider
        return BitbucketScmProvider(cloud_connection(**kwargs), None, secret=API_TOKEN, clock=lambda: self.clock,
                                    sleep=self.sleeps.append)

    def dc(self, **kwargs):
        from services.integrations.scm.bitbucket import BitbucketScmProvider
        return BitbucketScmProvider(dc_connection(**kwargs), None, secret=DC_TOKEN, clock=lambda: self.clock,
                                    sleep=self.sleeps.append)

    def calls_to(self, path):
        return [call for call in self.recorder.calls if call.path == path]


class CloudRequestTest(_Provider):

    def test_the_request_the_entries_and_the_address_from_the_connection(self):
        self.recorder.on('GET', CLOUD_PULLS, Answer(200, cloud_page(
            cloud_pr(11, 'Update dependency axios to v1.12.2', 12, branch='renovate/axios-1.x', draft=True),
            cloud_pr(12, 'Bump urllib3 from 2.2.1 to 2.5.0', 19, branch='dependabot/pip/urllib3-2.5.0'),
            cloud_pr(13, 'Update docker/login-action digest', 3, author='Mend', nickname='mend-bolt'),
            cloud_pr(14, 'chore(deps): update node to v22', 40),
            cloud_pr(15, 'Add a feature', 50),
            cloud_pr(16, 'Declined update', 5, branch='renovate/old', state='DECLINED'),
            {'id': 'x', 'title': 'chore(deps): broken', 'created_on': _moment(1).isoformat()},
            {'id': 17, 'title': 'chore(deps): no date'},
            {'id': 18, 'title': 'chore(deps): bad date', 'created_on': 'yesterday'},
            'not a pull request')))
        scm = self.cloud()
        found = scm.list_dependency_updates([CLOUD_REPO])
        (call,) = self.calls_to(CLOUD_PULLS)
        self.assertEqual(call.params, {'state': 'OPEN', 'pagelen': '50', 'fields': CLOUD_FIELDS})
        self.assertEqual(call.host, 'api.bitbucket.org')
        self.assertEqual(call.headers['accept'], 'application/json')
        self.assertTrue(call.credential_is('Authorization', f'Bearer {API_TOKEN}'))
        self.assertEqual([(d['id'], d['bot']) for d in found],
                         [(14, 'unknown'), (12, 'dependabot'), (11, 'renovate'), (13, 'renovate')])
        self.assertEqual(found[2], {
            'id': 11, 'title': 'Update dependency axios to v1.12.2', 'project_path': CLOUD_REPO,
            'project_name': 'payments-api', 'web_url': 'https://bitbucket.org/octo-corp/payments-api/pull-requests/11',
            'created_at': found[2]['created_at'], 'age_days': 12, 'author': 'Alice Example', 'labels': [],
            'provider': 'bitbucket', 'connection_name': 'Octo Bitbucket', 'host': 'bitbucket.org', 'bot': 'renovate'})
        self.assertEqual(scm.last_walk, {'repositories': 1, 'requests': 1, 'not_modified': 0, 'cut': False,
                                         'stopped': None})
        for entry in found:
            self.assertNotIn('evil.example', repr(entry))

    def test_only_this_workspaces_repositories_are_asked_once_each(self):
        self.recorder.on('GET', CLOUD_PULLS, Answer(200, cloud_page()))
        scm = self.cloud()
        found = scm.list_dependency_updates([
            CLOUD_REPO, 'Octo-Corp/Payments-API', 'https://bitbucket.org/octo-corp/payments-api',
            'other-ws/payments-api', 'octo-corp', '', None, '../x', 'octo-corp/payments-api/settings'])
        self.assertEqual(found, [])
        self.assertEqual([call.path for call in self.recorder.calls], [CLOUD_PULLS])
        self.assertEqual(scm.last_walk['repositories'], 1)

    def test_no_repository_no_request(self):
        scm = self.cloud()
        self.assertEqual(scm.list_dependency_updates([]), [])
        self.assertEqual(scm.list_dependency_updates(['nonsense']), [])
        self.assertEqual(self.recorder.calls, [])

    def test_three_pages_by_next_and_no_fourth(self):
        self.recorder.on('GET', CLOUD_PULLS,
                         Answer(200, cloud_page(cloud_pr(1, 'chore(deps): a', 1), next_url=cloud_next(2))),
                         Answer(200, cloud_page(cloud_pr(2, 'chore(deps): b', 1), next_url=cloud_next(3))),
                         Answer(200, cloud_page(cloud_pr(3, 'chore(deps): c', 1), next_url=cloud_next(4))))
        scm = self.cloud()
        with self.assertLogs('services.integrations.scm.bitbucket', level='INFO') as logs:
            found = scm.list_dependency_updates([CLOUD_REPO])
        calls = self.calls_to(CLOUD_PULLS)
        self.assertEqual([call.params.get('page') for call in calls], [None, '2', '3'])
        self.assertEqual(calls[1].params, {'state': 'OPEN', 'pagelen': '50', 'page': '2'})
        self.assertEqual(sorted(entry['id'] for entry in found), [1, 2, 3])
        self.assertEqual(scm.last_walk['requests'], 3)
        self.assertTrue(any('more than 3 pages' in line for line in logs.output))

    def test_a_next_on_another_origin_or_listing_or_seen_before_is_not_followed(self):
        for what, address in (('another origin', cloud_next(2, origin='https://evil.example')),
                              ('the web host', cloud_next(2, origin='https://bitbucket.org')),
                              ('another listing', cloud_next(2, path=CLOUD_PULLS_2)),
                              ('another repository', cloud_next(2, path='/2.0/repositories/other/x/pullrequests'))):
            with self.subTest(what):
                from services.integrations.scm import dependency_updates
                dependency_updates.reset()
                self.recorder.calls.clear()
                self.recorder.on('GET', CLOUD_PULLS,
                                 Answer(200, cloud_page(cloud_pr(1, 'chore(deps): a', 1), next_url=address)))
                with self.assertLogs('services.integrations.scm.bitbucket', level='WARNING') as logs:
                    found = self.cloud().list_dependency_updates([CLOUD_REPO])
                self.assertEqual([entry['id'] for entry in found], [1])
                self.assertEqual(len(self.recorder.calls), 1)
                self.assertTrue(any('next page' in line for line in logs.output))
        self.recorder.calls.clear()
        self.recorder.on('GET', CLOUD_PULLS,
                         Answer(200, cloud_page(cloud_pr(1, 'chore(deps): a', 1), next_url=cloud_next(2))),
                         Answer(200, cloud_page(cloud_pr(2, 'chore(deps): b', 1), next_url=cloud_next(2))))
        with self.assertLogs('services.integrations.scm.bitbucket', level='WARNING'):
            found = self.cloud().list_dependency_updates([CLOUD_REPO])
        self.assertEqual(sorted(entry['id'] for entry in found), [1, 2])
        self.assertEqual(len(self.recorder.calls), 2, 'a page seen before is not asked again')


class DataCenterRequestTest(_Provider):

    def test_the_request_the_entries_and_the_address_from_the_connection(self):
        self.recorder.on('GET', DC_PULLS, Answer(200, dc_page(
            dc_pr(7, 'Update dependency lodash to v4.17.21', 10, branch='renovate/lodash-4.x',
                  author='Renovate Bot', name='renovate-bot'),
            dc_pr(8, 'Add a feature', 20),
            dc_pr(9, 'Pin a library', 3, author='Service', name='renovate'),
            {'id': 10, 'title': 'chore(deps): bad date', 'createdDate': 'yesterday'},
            {'id': 11, 'title': 'chore(deps): bool date', 'createdDate': True})))
        scm = self.dc()
        found = scm.list_dependency_updates([DC_REPO])
        (call,) = self.calls_to(DC_PULLS)
        self.assertEqual(call.params, {'state': 'OPEN', 'limit': '100', 'withAttributes': 'false',
                                       'withProperties': 'false', 'start': '0'})
        self.assertEqual(call.host, DC_HOST)
        self.assertTrue(call.credential_is('Authorization', f'Bearer {DC_TOKEN}'))
        self.assertEqual([(d['id'], d['bot']) for d in found], [(7, 'renovate'), (9, 'renovate')])
        entry = found[0]
        self.assertEqual(entry['web_url'], f'{DC_WEB}/projects/PAY/repos/ledger/pull-requests/7')
        self.assertEqual((entry['project_path'], entry['project_name'], entry['host'], entry['author']),
                         (DC_REPO, 'ledger', DC_HOST, 'Renovate Bot'))
        self.assertEqual(entry['age_days'], 10)
        self.assertRegex(entry['created_at'], r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$')
        self.assertNotIn('evil.example', repr(found))

    def test_every_address_form_is_one_repository_and_a_personal_one_has_its_own_address(self):
        personal = '/bitbucket/rest/api/latest/projects/~john.smith/repos/notes/pull-requests'
        self.recorder.on('GET', DC_PULLS, Answer(200, dc_page()))
        self.recorder.on('GET', personal, Answer(200, dc_page(dc_pr(3, 'chore(deps): x', 1))))
        scm = self.dc()
        found = scm.list_dependency_updates([
            DC_REPO, 'pay/ledger', f'{DC_WEB}/scm/pay/ledger.git', 'bitbucket/projects/PAY/repos/ledger/browse',
            '~john.smith/notes', 'other/projects/PAY/repos/ledger'])
        self.assertEqual(sorted(call.path for call in self.recorder.calls), sorted([DC_PULLS, personal]))
        (entry,) = found
        self.assertEqual(entry['web_url'], f'{DC_WEB}/users/john.smith/repos/notes/pull-requests/3')
        self.assertEqual(entry['project_path'], '~john.smith/notes')

    def test_pages_by_next_page_start_and_at_most_three(self):
        self.recorder.on('GET', DC_PULLS,
                         Answer(200, dc_page(dc_pr(1, 'chore(deps): a', 1), last=False, next_start=100)),
                         Answer(200, dc_page(dc_pr(2, 'chore(deps): b', 1), start=100, last=False, next_start=200)),
                         Answer(200, dc_page(dc_pr(3, 'chore(deps): c', 1), start=200, last=False, next_start=300)))
        scm = self.dc()
        found = scm.list_dependency_updates([DC_REPO])
        self.assertEqual([call.params['start'] for call in self.calls_to(DC_PULLS)], ['0', '100', '200'])
        self.assertEqual(len(found), 3)

    def test_the_last_page_ends_the_repository_and_a_start_that_does_not_advance_stops_it(self):
        self.recorder.on('GET', DC_PULLS, Answer(200, dc_page(dc_pr(1, 'chore(deps): a', 1), last=True,
                                                              next_start=100)))
        self.assertEqual(len(self.dc().list_dependency_updates([DC_REPO])), 1)
        self.assertEqual(len(self.calls_to(DC_PULLS)), 1)
        self.recorder.calls.clear()
        from services.integrations.scm import dependency_updates
        dependency_updates.reset()
        self.recorder.on('GET', DC_PULLS, Answer(200, dc_page(dc_pr(1, 'chore(deps): a', 1), last=False,
                                                              next_start=0)))
        with self.assertLogs('services.integrations.scm.bitbucket', level='WARNING'):
            self.assertEqual(len(self.dc().list_dependency_updates([DC_REPO])), 1)
        self.assertEqual(len(self.recorder.calls), 1)


class BudgetTest(_Provider):

    def test_a_cloud_walk_stops_at_100_requests_and_resumes_where_it_stopped(self):
        names = [f'octo-corp/repo-{index:03d}' for index in range(103)]
        for name in names:
            self.recorder.on('GET', f'/2.0/repositories/{name}/pullrequests',
                             Answer(200, cloud_page(cloud_pr(int(name[-3:]) + 1, 'chore(deps): x', 1))))
        scm = self.cloud()
        with self.assertLogs('services.integrations.scm.bitbucket', level='INFO') as logs:
            found = scm.list_dependency_updates(names)
        self.assertEqual(len(self.recorder.calls), 100)
        self.assertEqual(len(found), 100)
        self.assertEqual(scm.last_walk['requests'], 100)
        self.assertTrue(scm.last_walk['cut'])
        self.assertEqual(scm.last_walk['stopped'], 'budget')
        self.assertTrue(any('budget of 100 requests' in line for line in logs.output))
        # The next walk starts at the 101st repository; the ones read before keep their list.
        for name in names[:97]:
            self.recorder.on('GET', f'/2.0/repositories/{name}/pullrequests', Answer(200, cloud_page()))
        again = self.cloud()
        found = again.list_dependency_updates(names)
        later = [call.path for call in self.recorder.calls[100:]]
        self.assertEqual(later[:3], [f'/2.0/repositories/{name}/pullrequests' for name in names[100:]])
        self.assertEqual(later[3], f'/2.0/repositories/{names[0]}/pullrequests')
        self.assertEqual(len(later), 100)
        self.assertEqual(again.last_walk['stopped'], 'budget')
        # 100 read empty now; the three repositories past the budget keep the list of the last walk.
        self.assertEqual(sorted(entry['id'] for entry in found), [98, 99, 100, 101, 102, 103])

    def test_the_budget_counts_pages_and_a_repository_cut_by_it_keeps_its_last_list(self):
        with patch('services.integrations.scm.bitbucket.CLOUD_DEPENDENCY_PR_MAX_REQUESTS', 2):
            self.recorder.on('GET', CLOUD_PULLS, Answer(200, cloud_page(cloud_pr(1, 'chore(deps): a', 1))))
            self.recorder.on('GET', CLOUD_PULLS_2,
                             Answer(200, cloud_page(cloud_pr(2, 'chore(deps): b', 1), next_url=cloud_next(
                                 2, path=CLOUD_PULLS_2))))
            scm = self.cloud()
            found = scm.list_dependency_updates([CLOUD_REPO, CLOUD_REPO_2])
        self.assertEqual([entry['id'] for entry in found], [1], 'a half-read repository is not kept')
        self.assertEqual(len(self.recorder.calls), 2)
        self.assertEqual(scm.last_walk['stopped'], 'budget')

    def test_a_data_center_walk_has_a_budget_of_its_own(self):
        with patch('services.integrations.scm.bitbucket.DC_DEPENDENCY_PR_MAX_REQUESTS', 1):
            self.recorder.on('GET', DC_PULLS, Answer(200, dc_page(dc_pr(1, 'chore(deps): a', 1))))
            scm = self.dc()
            found = scm.list_dependency_updates([DC_REPO, 'PAY/other'])
        self.assertEqual([entry['id'] for entry in found], [1])
        self.assertEqual([call.path for call in self.recorder.calls], [DC_PULLS])
        self.assertEqual(scm.last_walk['stopped'], 'budget')


class RateLimitTest(_Provider):

    def test_near_limit_stops_the_walk_and_holds_it_for_15_minutes(self):
        self.recorder.on('GET', CLOUD_PULLS, Answer(200, cloud_page(cloud_pr(1, 'chore(deps): a', 1)), {
            'X-RateLimit-Limit': '1000', 'X-RateLimit-Resource': 'repository', 'X-RateLimit-NearLimit': 'true'}))
        scm = self.cloud()
        with self.assertLogs('services.integrations.scm.bitbucket', level='INFO') as logs:
            found = scm.list_dependency_updates([CLOUD_REPO, CLOUD_REPO_2])
        self.assertEqual([entry['id'] for entry in found], [1])
        self.assertEqual([call.path for call in self.recorder.calls], [CLOUD_PULLS])
        self.assertEqual((scm.last_walk['cut'], scm.last_walk['stopped']), (True, 'near_limit'))
        self.assertTrue(any('hourly limit is near' in line for line in logs.output))
        # Within the hold no walk asks anything, and the first repository keeps its list.
        self.clock += 899
        held = self.cloud()
        self.assertEqual([entry['id'] for entry in held.list_dependency_updates([CLOUD_REPO, CLOUD_REPO_2])], [1])
        self.assertEqual(len(self.recorder.calls), 1)
        self.assertEqual(held.last_walk['stopped'], 'near_limit')
        # After it, the walk starts where it stopped.
        self.clock += 2
        self.recorder.on('GET', CLOUD_PULLS_2, Answer(200, cloud_page(cloud_pr(2, 'chore(deps): b', 1))))
        self.recorder.on('GET', CLOUD_PULLS, Answer(200, cloud_page(cloud_pr(1, 'chore(deps): a', 1))))
        resumed = self.cloud()
        found = resumed.list_dependency_updates([CLOUD_REPO, CLOUD_REPO_2])
        self.assertEqual(sorted(entry['id'] for entry in found), [1, 2])
        self.assertEqual([call.path for call in self.recorder.calls], [CLOUD_PULLS, CLOUD_PULLS_2, CLOUD_PULLS])
        self.assertFalse(resumed.last_walk['cut'])

    def test_near_limit_between_pages_keeps_nothing_half_read(self):
        self.recorder.on('GET', CLOUD_PULLS, Answer(200, cloud_page(cloud_pr(1, 'chore(deps): a', 1),
                                                                    next_url=cloud_next(2)),
                                                    {'X-RateLimit-NearLimit': 'true'}))
        scm = self.cloud()
        self.assertEqual(scm.list_dependency_updates([CLOUD_REPO]), [])
        self.assertEqual(len(self.recorder.calls), 1)
        self.assertTrue(scm.last_walk['cut'])

    def test_near_limit_false_changes_nothing(self):
        self.recorder.on('GET', CLOUD_PULLS, Answer(200, cloud_page(), {'X-RateLimit-NearLimit': 'false'}))
        self.recorder.on('GET', CLOUD_PULLS_2, Answer(200, cloud_page()))
        scm = self.cloud()
        scm.list_dependency_updates([CLOUD_REPO, CLOUD_REPO_2])
        self.assertEqual(len(self.recorder.calls), 2)
        self.assertFalse(scm.last_walk['cut'])

    def test_a_429_with_retry_after_starts_that_cooldown_and_asks_nothing(self):
        # A `Retry-After` past the client's own retry budget is not waited for there: one request, one 429.
        self.recorder.on('GET', CLOUD_PULLS, Answer(429, {'type': 'error'}, {'Retry-After': '120'}))
        scm = self.cloud()
        with self.assertLogs('services.integrations.scm.bitbucket', level='INFO'):
            self.assertEqual(scm.list_dependency_updates([CLOUD_REPO, CLOUD_REPO_2]), [])
        self.assertEqual([call.path for call in self.recorder.calls], [CLOUD_PULLS])
        self.assertEqual((scm.last_walk['cut'], scm.last_walk['stopped']), (True, 'rate_limited'))
        again = self.cloud()
        self.assertEqual(again.list_dependency_updates([CLOUD_REPO, CLOUD_REPO_2]), [])
        self.assertEqual(len(self.recorder.calls), 1, 'the cool-down makes no request')
        self.assertEqual(again._pacer.cooldown_left(), 120)
        self.clock += 121
        self.recorder.on('GET', CLOUD_PULLS, Answer(200, cloud_page()))
        self.recorder.on('GET', CLOUD_PULLS_2, Answer(200, cloud_page()))
        self.cloud().list_dependency_updates([CLOUD_REPO, CLOUD_REPO_2])
        self.assertEqual(len(self.recorder.calls), 3)

    def test_a_429_without_retry_after_is_five_minutes_on_cloud_and_15_seconds_on_data_center(self):
        # The client retries a bare 429 itself (twice) before the walk sees it.
        self.recorder.on('GET', CLOUD_PULLS, *[Answer(429, {'type': 'error'}) for _ in range(3)])
        scm = self.cloud()
        scm.list_dependency_updates([CLOUD_REPO])
        self.assertEqual(scm._pacer.cooldown_left(), 300)
        self.recorder.on('GET', DC_PULLS, *[Answer(429, 'Too many requests', {'Content-Type': 'text/plain'})
                                            for _ in range(3)])
        dc = self.dc()
        dc.list_dependency_updates([DC_REPO])
        self.assertEqual(dc._pacer.cooldown_left(), 15)
        self.assertTrue(dc.last_walk['cut'])


class SkippedRepositoriesTest(_Provider):

    def test_a_repository_that_refuses_is_skipped_and_the_others_are_read(self):
        self.recorder.on('GET', CLOUD_PULLS, Answer(404, {'type': 'error', 'error': {'message': 'not found'}}))
        self.recorder.on('GET', CLOUD_PULLS_2, Answer(200, cloud_page(cloud_pr(2, 'chore(deps): b', 1))))
        scm = self.cloud()
        with self.assertLogs('services.integrations.scm.bitbucket', level='WARNING') as logs:
            found = scm.list_dependency_updates([CLOUD_REPO, CLOUD_REPO_2])
        self.assertEqual([entry['id'] for entry in found], [2])
        self.assertTrue(any('skipped' in line for line in logs.output))
        self.assertFalse(scm.last_walk['cut'])

    def test_a_forbidden_repository_a_sign_in_page_and_a_non_list_are_skipped(self):
        for body in (Answer(403, {'type': 'error'}), Answer(302, '', {'Location': 'https://evil.example/login'}),
                     Answer(200, '<html>Sign in</html>', {'Content-Type': 'text/html'}),
                     Answer(200, {'values': 'nope'}), Answer(200, ['not', 'an', 'object']), Answer(200, 'not json')):
            with self.subTest(status=body.status, kind=type(body.body).__name__):
                self.recorder.on('GET', DC_PULLS, body)
                with self.assertLogs('services.integrations.scm.bitbucket', level='WARNING'):
                    self.assertEqual(self.dc().list_dependency_updates([DC_REPO]), [])

    def test_the_token_never_reaches_a_log_line(self):
        self.recorder.on('GET', CLOUD_PULLS, Answer(401, {'error': {'message': f'bad token {API_TOKEN}'}}))
        with self.assertLogs('services.integrations.scm.bitbucket', level='WARNING') as logs:
            self.cloud().list_dependency_updates([CLOUD_REPO])
        self.assertNotIn(API_TOKEN, '\n'.join(logs.output))
        self.assertNotIn(API_TOKEN, repr(self.recorder.calls))


# -- the page: refresh, INTG-13 scope, chips -------------------------------------------------------------------------

def entry(number, path, age=10, *, host='bitbucket.org', provider='bitbucket', bot='renovate'):
    return {'id': number, 'title': f'chore(deps): update thing{number}', 'project_path': path,
            'project_name': path.rsplit('/', 1)[-1], 'web_url': f'https://{host}/{path}/pull-requests/{number}',
            'created_at': '2026-09-01T00:00:00Z', 'age_days': age, 'author': 'Renovate Bot', 'labels': [],
            'provider': provider, 'connection_name': 'Octo Bitbucket', 'host': host, 'bot': bot}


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
            user = User(id=f'intg08d-{uid}', name=uid, email=f'intg08d-{uid}@test.example')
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

    def bitbucket_connection(self, edition='cloud', enabled=True):
        from models import SystemSetting
        from models.native import NativeIntegrationConnection
        if edition == 'cloud':
            fields = dict(name='Octo Bitbucket', web_url=CLOUD_WEB, host='bitbucket.org',
                          auth_kind='bitbucket_api_token')
            secret = API_TOKEN
        else:
            fields = dict(name='Corp Bitbucket', web_url=DC_WEB, host=DC_HOST, auth_kind='bitbucket_http_token')
            secret = DC_TOKEN
        row = NativeIntegrationConnection(provider='bitbucket', edition=edition, enabled=enabled, scm_enabled=True,
                                          issues_enabled=False, **fields)
        self.db.session.add(row)
        self.db.session.flush()
        row.secret_setting_key = f'INTEGRATION_CONNECTION_{row.id}_SECRET'
        self.db.session.add(SystemSetting(key=row.secret_setting_key, value=secret, is_secret=True))
        self.db.session.commit()
        return row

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

    def bitbucket_connections(self):
        from services.integrations import connections
        return connections.enabled('scm', provider='bitbucket')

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

    def test_every_form_of_a_projects_address_maps_to_the_entrys_canonical_key(self):
        from routes.renovate import _canonical_hosts, project_repository_map
        self.bitbucket_connection()
        self.bitbucket_connection('self_hosted')
        cloud_forms = ('https://bitbucket.org/octo-corp/payments-api', 'https://bitbucket.org/Octo-Corp/Payments-API.git',
                       'https://bitbucket.org/octo-corp/payments-api/src/main/')
        dc_forms = (f'{DC_WEB}/projects/PAY/repos/ledger', f'{DC_WEB}/scm/pay/ledger.git',
                    f'{DC_WEB}/projects/pay/repos/ledger/browse')
        for index, uri in enumerate(cloud_forms):
            self.project(f'cloud{index}', uri)
        for index, uri in enumerate(dc_forms):
            self.project(f'dc{index}', uri)
        self.project('elsewhere', 'https://bitbucket.org/other-ws/payments-api')
        repository_map = project_repository_map(self.products(), _canonical_hosts(), self.bitbucket_connections())
        self.assertEqual(repository_map[('bitbucket.org', CLOUD_REPO)],
                         {self.projects[f'cloud{i}'] for i in range(len(cloud_forms))})
        self.assertEqual(repository_map[(DC_HOST, DC_REPO)], {self.projects[f'dc{i}'] for i in range(len(dc_forms))})
        self.assertNotIn(self.projects['elsewhere'], repository_map.get(('bitbucket.org', CLOUD_REPO), set()))

    def test_repository_paths_for_the_walk_are_canonical_and_only_the_connections_own(self):
        from routes.renovate import connection_repository_paths
        cloud = self.bitbucket_connection()
        self.project('a', 'https://bitbucket.org/Octo-Corp/Payments-API.git')
        self.project('b', 'https://bitbucket.org/octo-corp/web.portal/src/main/')
        self.project('c', 'https://bitbucket.org/other-ws/payments-api')
        self.project('d', 'https://github.com/octo/beta')
        self.project('e', f'{DC_WEB}/scm/pay/ledger.git')
        self.assertEqual(connection_repository_paths(self.products(), cloud), {CLOUD_REPO, CLOUD_REPO_2})

    def test_entries_are_scoped_by_host_and_canonical_path(self):
        from routes.renovate import _canonical_hosts, project_repository_map, scope_dependency_updates
        self.bitbucket_connection('self_hosted')
        alpha = self.project('alpha', f'{DC_WEB}/scm/pay/ledger.git')
        mrs = [entry(1, DC_REPO, host=DC_HOST), entry(2, 'PAY/other', host=DC_HOST),
               entry(3, DC_REPO, host='bitbucket.org')]
        repository_map = project_repository_map(self.products(), _canonical_hosts(), self.bitbucket_connections())

        def ids(scope):
            return sorted(m['id'] for m in scope_dependency_updates(mrs, scope, repository_map, None,
                                                                    _canonical_hosts()))
        self.assertEqual(ids(None), [1, 2, 3])
        self.assertEqual(ids([alpha]), [1])
        self.assertEqual(ids([]), [])


class PageTest(_App):
    """The refresh and the page, end to end; the page asks nothing."""

    def setUp(self):
        super().setUp()
        self.recorder = Recorder().install(self)
        self.cloud = self.bitbucket_connection()
        self.dc = self.bitbucket_connection('self_hosted')
        self.project('payments', 'https://bitbucket.org/octo-corp/payments-api', member='dev')
        self.project('ledger', f'{DC_WEB}/scm/pay/ledger.git')
        self.recorder.on('GET', CLOUD_PULLS, Answer(200, cloud_page(
            cloud_pr(11, 'Update dependency axios to v1.12.2', 12, branch='renovate/axios-1.x'),
            cloud_pr(12, 'Add a feature', 3))))
        self.recorder.on('GET', DC_PULLS, Answer(200, dc_page(
            dc_pr(21, 'Bump lodash', 20, branch='dependabot/npm_and_yarn/lodash'))))

    def refresh(self):
        from routes.renovate import refresh_renovate_cache
        self.assertTrue(refresh_renovate_cache(self.app))

    def test_the_refresh_reads_the_connections_repositories_and_fills_the_cache(self):
        with self.assertLogs('routes.renovate', level='INFO') as logs:
            self.refresh()
        self.assertEqual(sorted(call.path for call in self.recorder.calls), sorted([CLOUD_PULLS, DC_PULLS]))
        cached = self.cache.get(self.cache_key)
        self.assertEqual(sorted((m['id'], m['provider'], m['bot'], m['host']) for m in cached['mrs']),
                         [(11, 'bitbucket', 'renovate', 'bitbucket.org'), (21, 'bitbucket', 'dependabot', DC_HOST)])
        self.assertEqual(cached['projects'], sorted([CLOUD_REPO, DC_REPO]))
        self.assertNotIn('partial', cached)
        self.assertTrue(any("Bitbucket connection 'Octo Bitbucket': 1 repositories, 1 requests" in line
                            for line in logs.output))

    def test_the_page_has_the_provider_chip_the_icon_and_asks_nothing(self):
        self.refresh()
        asked = len(self.recorder.calls)
        body = self.page('admin')
        self.assertIn('data-provider-count="bitbucket"', body)
        self.assertIn('Bitbucket 2', body)
        self.assertIn('data-bot-count="renovate"', body)
        self.assertIn('data-bot-count="dependabot"', body)
        self.assertIn('href="https://bitbucket.org/octo-corp/payments-api/pull-requests/11"', body)
        self.assertIn(f'href="{DC_WEB}/projects/PAY/repos/ledger/pull-requests/21"', body)
        self.assertIn('data-provider="bitbucket"', body)
        start = body.index('data-provider-count="bitbucket"')
        self.assertIn('#git-branch"', body[start:start + 300])
        start = body.index('data-provider="bitbucket"')
        self.assertIn('#git-branch"', body[start:start + 1500])
        self.assertEqual(len(self.recorder.calls), asked, 'rendering asks nothing')

    def test_a_member_sees_only_their_projects_entries_and_nobody_sees_none(self):
        self.refresh()
        asked = len(self.recorder.calls)
        body = self.page('dev')
        self.assertIn('pull-requests/11"', body)
        self.assertNotIn('pull-requests/21"', body)
        body = self.page('nobody')
        self.assertNotIn('pull-requests/11"', body)
        self.assertNotIn('pull-requests/21"', body)
        self.assertEqual(len(self.recorder.calls), asked)

    def test_the_source_counts_put_bitbucket_last(self):
        from routes.renovate import _source_counts
        mrs = [dict(entry(1, CLOUD_REPO)), dict(entry(2, 'o/r', provider='github', host='github.com')),
               dict(entry(3, 'f/P/_git/r', provider='azure_devops', host='dev.azure.com')),
               dict(entry(4, 'g/p', provider='gitlab', host='code.example.com', bot='unknown'))]
        providers, _bots = _source_counts(mrs)
        self.assertEqual([(name, label) for name, label, _ in providers],
                         [('gitlab', 'GitLab'), ('github', 'GitHub'), ('azure_devops', 'Azure DevOps'),
                          ('bitbucket', 'Bitbucket')])

    def test_disabled_connections_are_not_read(self):
        for row in (self.cloud, self.dc):
            row.enabled = False
        self.db.session.commit()
        from routes.renovate import refresh_renovate_cache
        refresh_renovate_cache(self.app)
        self.assertEqual(self.recorder.calls, [])
        self.recorder._script.clear()

    def test_the_outbound_row_names_the_bitbucket_api_addresses(self):
        from services.outbound_registry import _dependency_update_addresses
        addresses = _dependency_update_addresses(self.settings)
        self.assertIn('https://api.bitbucket.org/2.0', addresses)
        self.assertIn(f'{DC_WEB}/rest/api/latest', addresses)
        self.recorder._script.clear()


if __name__ == '__main__':
    unittest.main()
