"""INTG-08 part B: repository discovery on Bitbucket Cloud and Data Center (plan §3.4, D16, D17, D18).

- Cloud: `GET /2.0/repositories/{workspace}?pagelen=100`, then the answer's own `next` -- only when it is on the
  connection's API origin and names the same listing (never a page number built here, never another host, never a
  repeated page); cut at `DISCOVERY_MAX_PAGES`; `X-RateLimit-NearLimit: true` stops the remaining pages. The id is the
  repository's `{uuid}`; the address is built from the connection; `links.*` is never read or requested.
- Data Center: `GET repos?limit=1000&start=n`, following `nextPageStart` (which must advance); a repository whose
  `state` is not `AVAILABLE` is counted and not listed; a personal repository (`~user`) is a chip; `defaultBranch`
  missing is filled from `default-branch` for the chosen repositories only.
- `get_repository`: Cloud by `{uuid}` (or `workspace/slug`), Data Center by `KEY/slug` or the connection's own address;
  anything else asks nothing.
- Ids are validated per edition before any request (`parse_ids`: a lower-case `{uuid}` on Cloud, digits on Data
  Center and on GitLab/GitHub).
- Names (D16): product = `cigen_slug(project name)`, project = `cigen_slug(project-repository)`, once when the
  repository is named like its project.
- The page: Project column, source band, visibility chips, personal-repository chip, unavailable-repository note;
  review and import read each chosen repository by id (Cloud by uuid, no list; Data Center one list and one read each);
  a repository an environment carries by id is `imported` (same address) or `renamed`; a path match works for every
  address shape of both editions; one transaction and one `scm_discovery_import` audit row whose target fits its column.
"""
import copy
import logging
import os
import socket
import unittest
from types import SimpleNamespace
from unittest.mock import patch

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support  # noqa: E402
from tests.integrations.fake_bitbucket import FakeBitbucketServer  # noqa: E402
from tests.integrations.recorder import Answer, Recorder  # noqa: E402

API_TOKEN = 'ATATT3xFfGF0INTG08BdiscoveryApiToken0123456789abcdefghijklmnopqrstuvwx=A1B2C3D4'
DC_TOKEN = 'BBDC-INTG08BdiscoveryHttpAccessToken0123456789abcdefghijklmnopqrstuvwxyz'
TOKENS = {API_TOKEN: 'api', DC_TOKEN: 'http'}
PUBLIC_ADDRESS = '203.0.113.58'
LEGACY_ENV = ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN',
              'AZURE_DEVOPS_TOKEN')
HOSTILE = 'https://evil.example/hostile/never-requested'
CLOUD_LIST = '/2.0/repositories/octo-corp'
DC_PREFIX = '/bitbucket/rest/api/latest'
DC_WEB = 'https://git.corp.example/bitbucket'


def cuuid(number):
    """A Cloud repository uuid in Bitbucket's shape: braces, lower case."""
    return '{%08x-0000-4000-8000-%012x}' % (number, number)


def encoded(uuid_text):
    return uuid_text.replace('{', '%7B').replace('}', '%7D')


def cloud_repo(number, slug, *, key='PAY', project='Payments', private=True, branch='main', links=True):
    """A Bitbucket Cloud repository object (shape of `cloud_repositories.json`); its `links` are hostile, to show they
    are never used."""
    body = {'type': 'repository', 'uuid': cuuid(number), 'full_name': f'octo-corp/{slug}', 'name': slug.title(),
            'slug': slug, 'is_private': private, 'scm': 'git'}
    body['mainbranch'] = {'type': 'branch', 'name': branch} if branch else None
    if project is not None:
        body['project'] = {'type': 'project', 'key': key, 'name': project, 'uuid': cuuid(900 + number)}
    if links:
        body['links'] = {'html': {'href': HOSTILE},
                         'clone': [{'name': 'https', 'href': f'https://x@{HOSTILE[8:]}.git'}],
                         'self': {'href': HOSTILE}}
    return body


def dc_repo(number, slug, *, key='PAY', project='Payments', public=False, branch='main', state='AVAILABLE',
            personal=False, endpoint_branch=None):
    """A Bitbucket Data Center repository object (shape of `dc_repos.json`); hostile `links`."""
    body = {'slug': slug, 'id': number, 'name': slug, 'scmId': 'git', 'state': state, 'statusMessage': state.title(),
            'forkable': True, 'public': public,
            'project': {'key': key, 'id': 1000 + number, 'name': project, 'public': False,
                        'type': 'PERSONAL' if personal else 'NORMAL'},
            'links': {'clone': [{'href': f'{HOSTILE}.git', 'name': 'http'}], 'self': [{'href': HOSTILE}]}}
    if branch:
        body['defaultBranch'] = f'refs/heads/{branch}'
    if endpoint_branch:
        body['_default_branch'] = f'refs/heads/{endpoint_branch}'
    return body


def cloud_connection(api_url, *, workspace='octo-corp', connection_id=811):
    return SimpleNamespace(provider='bitbucket', id=connection_id, key=str(connection_id), name='Bitbucket test',
                           edition='cloud', web_url=f'https://bitbucket.org/{workspace}', api_url=api_url,
                           effective_api_url=api_url, host='bitbucket.org', hosts=('bitbucket.org',),
                           auth_kind='bitbucket_api_token', ca_bundle_pem=None, legacy=False, username=None)


def dc_connection(web_url, *, connection_id=812, host='127.0.0.1'):
    api_url = f'{web_url}/rest/api/latest'
    return SimpleNamespace(provider='bitbucket', id=connection_id, key=str(connection_id), name='Bitbucket DC test',
                           edition='self_hosted', web_url=web_url, api_url=api_url, effective_api_url=api_url,
                           host=host, hosts=(host,), auth_kind='bitbucket_http_token', ca_bundle_pem=None,
                           legacy=False, username=None)


def resolving_to(*addresses):
    def resolve(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (a, port or 443)) for a in addresses]
    return resolve


def quiet_proxies(test_case):
    """No proxy from the developer's shell: the fake server is on loopback."""
    values = {name: '' for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy',
                                    'all_proxy', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE')}
    values.update(NO_PROXY='127.0.0.1,localhost', no_proxy='127.0.0.1,localhost')
    patcher = patch.dict(os.environ, values)
    patcher.start()
    test_case.addCleanup(patcher.stop)


class _State(unittest.TestCase):
    """No pacing pause, cool-down or near-limit hold before or after a test."""

    def setUp(self):
        from services.integrations.scm import bitbucket
        bitbucket.reset_pacing()
        self.addCleanup(bitbucket.reset_pacing)
        pacing = patch.multiple('services.integrations.scm.bitbucket', CLOUD_MIN_INTERVAL_SECONDS=0,
                                DC_MIN_INTERVAL_SECONDS=0)
        pacing.start()
        self.addCleanup(pacing.stop)


class _Served(_State):

    def setUp(self):
        super().setUp()
        quiet_proxies(self)

    def serve(self, **kwargs):
        kwargs.setdefault('tokens', TOKENS)
        fake = FakeBitbucketServer(**kwargs)
        fake.__enter__()
        self.addCleanup(fake.__exit__, None, None, None)
        return fake

    def provider(self, connection, token):
        from services.integrations import connections
        from services.integrations.scm.bitbucket import BitbucketScmProvider
        http = connections.http_for(connection, secret=token)
        self.addCleanup(http.close)
        return BitbucketScmProvider(connection, http, secret=token)

    def cloud(self, repos, **kwargs):
        fake = self.serve(cloud_repositories=repos, **kwargs)
        return fake, self.provider(cloud_connection(fake.cloud_api_url), API_TOKEN)

    def dc(self, repos, **kwargs):
        fake = self.serve(dc_repositories=repos, **kwargs)
        return fake, self.provider(dc_connection(fake.dc_web_url), DC_TOKEN)


class CloudListingTest(_Served):

    def test_the_first_request_and_what_a_row_becomes(self):
        repos = [cloud_repo(1, 'payments-api'), cloud_repo(2, 'web.portal', key='WEB', project='Web Portal',
                                                           branch='develop'),
                 cloud_repo(3, 'design-tokens', key='OSS', project='Open Source', private=False)]
        fake, scm = self.cloud(repos)
        found, truncated = scm.list_repositories()
        self.assertFalse(truncated)
        self.assertEqual(len(fake.seen), 1)
        call = fake.seen[0]
        self.assertEqual((call.method, call.path), ('GET', CLOUD_LIST))
        self.assertEqual(call.query.get('pagelen'), '100')
        self.assertEqual(call.query.get('sort'), 'full_name')
        self.assertNotIn('page', call.query, 'a page number is never built here')
        fields = call.query.get('fields', '')
        for wanted in ('next', 'values.uuid', 'values.slug', 'values.is_private', 'values.mainbranch.name',
                       'values.project.key', 'values.project.name'):
            self.assertIn(wanted, fields.split(','))
        self.assertNotIn('links', fields, 'links.* is never requested')
        self.assertEqual(call.headers.get('authorization'), f'Bearer {API_TOKEN}')
        self.assertEqual(call.headers.get('accept'), 'application/json')
        by_id = {r.id: r for r in found}
        self.assertEqual(sorted(by_id), [cuuid(1), cuuid(2), cuuid(3)])
        web = by_id[cuuid(2)]
        self.assertEqual((web.full_path, web.namespace, web.name, web.default_branch, web.project_key, web.provider),
                         ('octo-corp/web.portal', 'Web Portal', 'web.portal', 'develop', 'WEB', 'bitbucket'))
        self.assertEqual((web.private, web.visibility, web.archived, web.personal), (True, 'private', False, False))
        # The address is the connection's own plus the slug, never the answer's `links.html.href`.
        self.assertEqual(web.web_url, 'https://bitbucket.org/octo-corp/web.portal')
        self.assertTrue(all('evil.example' not in (r.web_url or '') for r in found))
        public = by_id[cuuid(3)]
        self.assertEqual((public.private, public.visibility), (False, 'public'))
        self.assertEqual(scm.last_listing['source'], '/repositories/octo-corp')
        self.assertEqual((scm.last_listing['pages'], scm.last_listing['listed'], scm.last_listing['skipped']),
                         (1, 3, 0))

    def test_the_next_link_is_followed_and_no_page_number_is_built(self):
        repos = [cloud_repo(n, f'service-{n}') for n in range(1, 8)]
        fake, scm = self.cloud(repos, page_size=3)
        found, truncated = scm.list_repositories()
        self.assertFalse(truncated)
        self.assertEqual(len(found), 7)
        self.assertEqual(len(fake.seen), 3)
        self.assertNotIn('page', fake.seen[0].query)
        # The later requests are exactly the addresses the answers carried.
        self.assertEqual([seen.target for seen in fake.seen[1:]],
                         [link[len(fake.url):] for link in fake.issued_next])
        self.assertEqual(fake.seen[1].query.get('page'), '2')
        self.assertEqual(scm.last_listing['pages'], 3)
        self.assertEqual({seen.headers.get('authorization') for seen in fake.seen}, {f'Bearer {API_TOKEN}'})

    def test_a_next_on_another_host_is_refused_and_nothing_is_sent_there(self):
        from services.integrations.scm.bitbucket import BitbucketCallError
        fake, scm = self.cloud([cloud_repo(1, 'a')])
        fake.on('GET', CLOUD_LIST, 200, {
            'pagelen': 1, 'values': [cloud_repo(1, 'a')],
            'next': 'https://evil.example/2.0/repositories/octo-corp?page=2'})
        with self.assertRaises(BitbucketCallError) as caught:
            scm.list_repositories()
        self.assertEqual(caught.exception.failure.error_class, 'rejected')
        self.assertNotIn('evil.example', str(caught.exception))
        self.assertEqual(len(fake.seen), 1, 'the credential did not go to the second host')

    def test_a_next_that_names_another_listing_is_refused(self):
        from services.integrations.scm.bitbucket import BitbucketCallError
        for nxt in ('{url}/2.0/repositories/other-workspace?page=2',
                    '{url}/2.0/workspaces/octo-corp?page=2',
                    '{url}/other/2.0/repositories/octo-corp?page=2',
                    '{url}/2.0/repositories/octo-corp/x?page=2',
                    'ftp://127.0.0.1/2.0/repositories/octo-corp',
                    '//evil.example/2.0/repositories/octo-corp',
                    '/2.0/repositories/octo-corp?page=2'):
            with self.subTest(next=nxt):
                fake, scm = self.cloud([cloud_repo(1, 'a')])
                body = {'pagelen': 1, 'values': [cloud_repo(1, 'a')], 'next': nxt.format(url=fake.url)}
                fake.on('GET', CLOUD_LIST, 200, body, times=None)
                with self.assertRaises(BitbucketCallError):
                    scm.list_repositories()
                self.assertEqual({seen.path for seen in fake.seen}, {CLOUD_LIST})
                self.assertEqual(len(fake.seen), 1, 'the refused address was not requested')

    def test_a_next_that_repeats_a_page_is_refused(self):
        from services.integrations.scm.bitbucket import BitbucketCallError
        fake, scm = self.cloud([cloud_repo(1, 'a')])
        body = {'pagelen': 1, 'values': [cloud_repo(1, 'a')],
                'next': f'{fake.url}{CLOUD_LIST}?pagelen=1&page=2'}
        fake.on('GET', CLOUD_LIST, 200, body, times=None)
        with self.assertRaises(BitbucketCallError):
            scm.list_repositories()
        self.assertEqual(len(fake.seen), 2, 'the first page, the second page, then the loop is refused')

    def test_an_empty_or_non_text_next_is_no_next_page(self):
        for nxt in ('', None, 42, [], False):
            with self.subTest(next=nxt):
                fake, scm = self.cloud([cloud_repo(1, 'a')])
                fake.on('GET', CLOUD_LIST, 200, {'pagelen': 1, 'values': [cloud_repo(1, 'a')], 'next': nxt},
                        times=None)
                found, truncated = scm.list_repositories()
                self.assertEqual((len(found), truncated, len(fake.seen)), (1, False, 1))

    def test_the_list_is_cut_at_the_page_maximum_and_says_so(self):
        from services.integrations.scm import bitbucket
        self.assertEqual((bitbucket.DISCOVERY_MAX_PAGES, bitbucket.CLOUD_PAGELEN, bitbucket.DC_PAGE_LIMIT),
                         (50, 100, 1000))
        repos = [cloud_repo(n, f'service-{n:02d}') for n in range(1, 8)]
        fake, scm = self.cloud(repos, page_size=3)
        with patch('services.integrations.scm.bitbucket.DISCOVERY_MAX_PAGES', 2):
            found, truncated = scm.list_repositories()
        self.assertTrue(truncated)
        self.assertEqual((len(found), len(fake.seen), scm.last_listing['stopped']), (6, 2, 'page_cap'))
        found, truncated = scm.list_repositories(max_pages=3)
        self.assertEqual((len(found), truncated, scm.last_listing['stopped']), (7, False, None))

    def test_a_near_limit_answer_stops_the_remaining_pages(self):
        repos = [cloud_repo(n, f'service-{n}') for n in range(1, 8)]
        fake, scm = self.cloud(repos, page_size=3, near_limit=True)
        found, truncated = scm.list_repositories()
        self.assertTrue(truncated)
        self.assertEqual((len(found), len(fake.seen), scm.last_listing['stopped']), (3, 1, 'rate_limit_reserve'))
        self.assertGreater(scm.near_limit_left(), 0)
        # The first page of a later listing is still asked (an interactive request); the rest waits.
        fake.seen.clear()
        found, truncated = scm.list_repositories()
        self.assertEqual((len(found), truncated, len(fake.seen)), (3, True, 1))

    def test_a_row_that_is_not_a_repository_is_skipped_and_counted(self):
        good = cloud_repo(1, 'payments-api')
        bad_uuid = cloud_repo(2, 'bad-uuid')
        bad_uuid['uuid'] = '3e7a9b20-0000-4000-8000-000000000003'          # no braces
        bad_slug = cloud_repo(3, 'ignored')
        bad_slug['slug'] = 'Has Space/slash'
        other_ws = cloud_repo(4, 'other-ws')
        other_ws['full_name'] = 'someone-else/other-ws'
        no_uuid = cloud_repo(5, 'no-uuid')
        no_uuid.pop('uuid')
        fake, scm = self.cloud([good, bad_uuid, bad_slug, other_ws, no_uuid, 'text', None, 7])
        found, _ = scm.list_repositories()
        self.assertEqual([r.name for r in found], ['payments-api'])
        self.assertEqual((scm.last_listing['skipped'], scm.last_listing['listed']), (7, 1))

    def test_a_repository_without_a_project_or_a_branch(self):
        fake, scm = self.cloud([cloud_repo(1, 'loose', project=None, branch=None)])
        (repo,), _ = scm.list_repositories()
        self.assertEqual((repo.namespace, repo.project_key, repo.default_branch), ('octo-corp', None, None))

    def test_the_uuid_is_lower_cased_and_the_list_is_in_a_stable_order(self):
        upper = cloud_repo(1, 'b-repo')
        upper['uuid'] = upper['uuid'].upper().replace('{', '{')
        fake, scm = self.cloud([upper, cloud_repo(2, 'a-repo')])
        found, _ = scm.list_repositories()
        self.assertEqual([(r.full_path, r.id) for r in found],
                         [('octo-corp/a-repo', cuuid(2)), ('octo-corp/b-repo', cuuid(1))])

    def test_a_refused_or_unreadable_answer_raises_with_a_reference(self):
        from services.integrations.scm.bitbucket import BitbucketCallError
        cases = ((401, 'auth'), (403, 'forbidden'), (404, 'not_found'), (500, 'transient'))
        for status, expected in cases:
            with self.subTest(status=status):
                fake, scm = self.cloud([cloud_repo(1, 'a')])
                fake.on('GET', CLOUD_LIST, status, {'type': 'error', 'error': {'message': 'INTG08B-PROVIDER-TEXT'}},
                        times=None)
                with self.assertLogs('services.integrations.scm.bitbucket', level=logging.WARNING):
                    with self.assertRaises(BitbucketCallError) as caught:
                        scm.list_repositories()
                self.assertEqual(caught.exception.failure.error_class, expected)
                self.assertIn('reference', str(caught.exception))
                self.assertNotIn('INTG08B-PROVIDER-TEXT', str(caught.exception))
                self.assertNotIn(API_TOKEN, str(caught.exception))
        fake, scm = self.cloud([cloud_repo(1, 'a')])
        fake.on('GET', CLOUD_LIST, 200, '<html>Sign in</html>', headers={'Content-Type': 'text/html'}, times=None)
        with self.assertRaises(BitbucketCallError) as caught:
            scm.list_repositories()
        self.assertEqual(caught.exception.failure.error_class, 'rejected')
        fake, scm = self.cloud([cloud_repo(1, 'a')])
        fake.on('GET', CLOUD_LIST, 200, {'unexpected': True}, times=None)
        with self.assertRaises(BitbucketCallError) as caught:
            scm.list_repositories()
        self.assertEqual(caught.exception.failure.error_class, 'rejected')

    def test_a_throttled_answer_starts_the_cool_down_and_the_next_call_sends_nothing(self):
        from services.integrations.scm.bitbucket import BitbucketCallError
        fake, scm = self.cloud([cloud_repo(1, 'a')], throttle=1, retry_after=90)
        with self.assertLogs('services.integrations.scm.bitbucket', level=logging.WARNING):
            with self.assertRaises(BitbucketCallError) as caught:
                scm.list_repositories()
        self.assertEqual(caught.exception.failure.error_class, 'rate_limited')
        self.assertEqual(len(fake.seen), 1)
        with self.assertRaises(BitbucketCallError) as caught:
            scm.list_repositories()
        self.assertEqual(caught.exception.failure.error_class, 'rate_limited')
        self.assertEqual(len(fake.seen), 1, 'no request while the connection is cooling down')

    def test_nothing_but_the_connections_api_is_requested(self):
        fake, scm = self.cloud([cloud_repo(n, f's{n}') for n in range(1, 5)], page_size=2)
        scm.list_repositories()
        self.assertEqual({seen.path for seen in fake.seen}, {CLOUD_LIST})
        self.assertFalse([seen for seen in fake.seen if 'evil' in seen.target])


class CloudGetRepositoryTest(_Served):

    def test_a_uuid_is_read_in_the_workspace_with_its_braces_encoded(self):
        fake, scm = self.cloud([cloud_repo(7, 'web.portal', key='WEB', project='Web Portal')])
        repo = scm.get_repository(cuuid(7).upper())
        self.assertEqual((repo.id, repo.full_path, repo.web_url),
                         (cuuid(7), 'octo-corp/web.portal', 'https://bitbucket.org/octo-corp/web.portal'))
        self.assertEqual(len(fake.seen), 1)
        self.assertEqual(fake.seen[0].path, f'{CLOUD_LIST}/{encoded(cuuid(7))}')
        self.assertNotIn('links', fake.seen[0].query.get('fields', ''))

    def test_a_path_and_an_address_of_this_connection_are_read_by_slug(self):
        fake, scm = self.cloud([cloud_repo(7, 'web.portal')])
        for value in ('octo-corp/web.portal', 'https://bitbucket.org/octo-corp/web.portal',
                      'https://bitbucket.org/octo-corp/web.portal.git', 'octo-corp/web.portal/src/main'):
            with self.subTest(value=value):
                fake.seen.clear()
                self.assertEqual(scm.get_repository(value).id, cuuid(7))
                self.assertEqual(fake.seen[0].path, f'{CLOUD_LIST}/web.portal')

    def test_not_found_is_none_and_a_value_that_is_not_ours_asks_nothing(self):
        fake, scm = self.cloud([cloud_repo(7, 'web.portal')])
        self.assertIsNone(scm.get_repository(cuuid(8)))
        self.assertEqual(len(fake.seen), 1)
        fake.seen.clear()
        for value in ('nothing', '', None, 'other-ws/web.portal', '../x', 'https://evil.example/octo-corp/x',
                      'https://bitbucket.org/other/x', '{not-a-uuid}', 42, '12'):
            self.assertIsNone(scm.get_repository(value), value)
        self.assertEqual(fake.seen, [])

    def test_another_refusal_raises(self):
        from services.integrations.scm.bitbucket import BitbucketCallError
        fake, scm = self.cloud([cloud_repo(7, 'web.portal')])
        fake.on('GET', f'{CLOUD_LIST}/{encoded(cuuid(7))}', 403, {'type': 'error', 'error': {'message': 'denied'}})
        with self.assertLogs('services.integrations.scm.bitbucket', level=logging.WARNING):
            with self.assertRaises(BitbucketCallError):
                scm.get_repository(cuuid(7))


class DcListingTest(_Served):

    def repos(self):
        return [dc_repo(11, 'payments-api'),
                dc_repo(12, 'web.portal', key='WEB', project='Web Portal', branch='develop'),
                dc_repo(13, 'design-tokens', key='OSS', project='Open Source', public=True),
                dc_repo(14, 'zombie', state='INITIALISATION_FAILED'),
                dc_repo(15, 'dotfiles', key='~JDOE', project='John Doe', personal=True),
                dc_repo(16, 'no-branch', branch=None, endpoint_branch='trunk')]

    def test_the_first_request_and_what_a_row_becomes(self):
        fake, scm = self.dc(self.repos())
        found, truncated = scm.list_repositories()
        self.assertFalse(truncated)
        self.assertEqual(len(fake.seen), 1)
        call = fake.seen[0]
        self.assertEqual((call.method, call.path), ('GET', f'{DC_PREFIX}/repos'))
        self.assertEqual((call.query.get('limit'), call.query.get('start')), ('1000', '0'))
        self.assertEqual(call.headers.get('authorization'), f'Bearer {DC_TOKEN}')
        by_id = {r.id: r for r in found}
        self.assertEqual(sorted(by_id, key=int), ['11', '12', '13', '15', '16'], 'ids are text; the zombie is out')
        web = by_id['12']
        self.assertEqual((web.full_path, web.namespace, web.name, web.default_branch, web.project_key),
                         ('WEB/web.portal', 'Web Portal', 'web.portal', 'develop', 'WEB'))
        self.assertEqual(web.web_url, f'{fake.dc_web_url}/projects/WEB/repos/web.portal')
        self.assertEqual((web.private, web.visibility, web.provider), (True, 'private', 'bitbucket'))
        public = by_id['13']
        self.assertEqual((public.private, public.visibility), (False, 'public'))
        self.assertTrue(all('evil.example' not in (r.web_url or '') for r in found))
        self.assertEqual((scm.last_listing['unavailable'], scm.last_listing['listed'], scm.last_listing['pages']),
                         (1, 5, 1))

    def test_a_personal_repository_is_listed_with_its_own_address_and_a_flag(self):
        fake, scm = self.dc(self.repos())
        found, _ = scm.list_repositories()
        personal = {r.id: r for r in found}['15']
        self.assertTrue(personal.personal)
        self.assertEqual((personal.full_path, personal.project_key, personal.namespace),
                         ('~jdoe/dotfiles', '~jdoe', 'John Doe'))
        self.assertEqual(personal.web_url, f'{fake.dc_web_url}/users/jdoe/repos/dotfiles')
        self.assertEqual(scm.last_listing['personal'], 1)

    def test_a_missing_default_branch_is_none_in_the_list(self):
        fake, scm = self.dc(self.repos())
        found, _ = scm.list_repositories()
        self.assertIsNone({r.id: r for r in found}['16'].default_branch)
        self.assertEqual([seen.path for seen in fake.seen if seen.path.endswith('default-branch')], [],
                         'the list does not ask for it; the review of a chosen repository does')

    def test_next_page_start_is_followed(self):
        repos = [dc_repo(n, f'service-{n}') for n in range(1, 8)]
        fake, scm = self.dc(repos, page_size=3)
        found, truncated = scm.list_repositories()
        self.assertFalse(truncated)
        self.assertEqual(len(found), 7)
        self.assertEqual([(s.query['start'], s.query['limit']) for s in fake.seen],
                         [('0', '1000'), ('3', '1000'), ('6', '1000')])
        self.assertEqual(scm.last_listing['pages'], 3)

    def test_a_next_page_start_that_does_not_advance_is_refused(self):
        from services.integrations.scm.bitbucket import BitbucketCallError
        for bad in (0, 'x', None, -1, True):
            with self.subTest(next_page_start=bad):
                fake, scm = self.dc([dc_repo(1, 'a')])
                fake.on('GET', f'{DC_PREFIX}/repos', 200, {
                    'size': 1, 'limit': 1000, 'isLastPage': False, 'start': 0, 'nextPageStart': bad,
                    'values': [dc_repo(1, 'a')]}, times=None)
                with self.assertRaises(BitbucketCallError):
                    scm.list_repositories()
                self.assertLessEqual(len(fake.seen), 1)

    def test_the_list_is_cut_at_the_page_maximum_and_says_so(self):
        fake, scm = self.dc([dc_repo(n, f'service-{n:02d}') for n in range(1, 8)], page_size=3)
        with patch('services.integrations.scm.bitbucket.DISCOVERY_MAX_PAGES', 2):
            found, truncated = scm.list_repositories()
        self.assertEqual((truncated, len(found), len(fake.seen), scm.last_listing['stopped']),
                         (True, 6, 2, 'page_cap'))

    def test_a_row_that_is_not_a_repository_is_skipped_and_counted(self):
        bad_id = dc_repo(2, 'bad-id')
        bad_id['id'] = 'x'
        bad_key = dc_repo(3, 'bad-key', key='1 bad')
        bad_slug = dc_repo(4, 'x')
        bad_slug['slug'] = 'A B/c'
        no_project = dc_repo(5, 'no-project')
        no_project.pop('project')
        fake, scm = self.dc([dc_repo(1, 'good'), bad_id, bad_key, bad_slug, no_project, 'text', None])
        found, _ = scm.list_repositories()
        self.assertEqual([r.name for r in found], ['good'])
        self.assertEqual(scm.last_listing['skipped'], 6)

    def test_a_refused_answer_raises_with_a_reference(self):
        from services.integrations.scm.bitbucket import BitbucketCallError
        for status, expected in ((401, 'auth'), (403, 'forbidden'), (404, 'not_found')):
            with self.subTest(status=status):
                fake, scm = self.dc([dc_repo(1, 'a')])
                fake.on('GET', f'{DC_PREFIX}/repos', status, {'errors': [{'message': 'INTG08B-DC-TEXT'}]},
                        times=None)
                with self.assertLogs('services.integrations.scm.bitbucket', level=logging.WARNING):
                    with self.assertRaises(BitbucketCallError) as caught:
                        scm.list_repositories()
                self.assertEqual(caught.exception.failure.error_class, expected)
                self.assertNotIn('INTG08B-DC-TEXT', str(caught.exception))
                self.assertNotIn(DC_TOKEN, str(caught.exception))

    def test_data_center_answers_that_are_not_the_api_raise(self):
        from services.integrations.scm.bitbucket import BitbucketCallError
        fake, scm = self.dc([dc_repo(1, 'a')])
        fake.on('GET', f'{DC_PREFIX}/repos', 200, '<html>login</html>', headers={'Content-Type': 'text/html'})
        with self.assertRaises(BitbucketCallError):
            scm.list_repositories()
        fake.on('GET', f'{DC_PREFIX}/repos', 200, {'values': 'nope'})
        with self.assertRaises(BitbucketCallError):
            scm.list_repositories()


class DcGetRepositoryTest(_Served):

    def setUp(self):
        super().setUp()
        self.fake, self.scm = self.dc([dc_repo(11, 'payments-api'),
                                       dc_repo(12, 'web.portal', key='WEB', project='Web Portal', branch=None,
                                               endpoint_branch='develop'),
                                       dc_repo(13, 'nada', branch=None),
                                       dc_repo(15, 'dotfiles', key='~JDOE', project='John Doe', personal=True)])

    def test_key_and_slug_and_the_connections_own_addresses(self):
        for value in ('PAY/payments-api', 'pay/payments-api', f'{self.fake.dc_web_url}/projects/PAY/repos/payments-api',
                      'bitbucket/scm/pay/payments-api.git', 'bitbucket/projects/PAY/repos/payments-api/browse/x'):
            with self.subTest(value=value):
                self.fake.seen.clear()
                repo = self.scm.get_repository(value)
                self.assertEqual((repo.id, repo.full_path), ('11', 'PAY/payments-api'))
                self.assertEqual([s.path for s in self.fake.seen], [f'{DC_PREFIX}/projects/PAY/repos/payments-api'])

    def test_a_personal_repository_is_read_under_its_tilde_key(self):
        repo = self.scm.get_repository('~jdoe/dotfiles')
        self.assertEqual((repo.id, repo.personal), ('15', True))
        self.assertEqual(self.fake.seen[0].path, f'{DC_PREFIX}/projects/~jdoe/repos/dotfiles')

    def test_a_numeric_id_and_a_value_that_is_not_ours_ask_nothing(self):
        for value in ('12', 12, 'nothing', '', None, '../x', 'a/b/c', 'https://evil.example/projects/PAY/repos/x',
                      'PAY/bad slug'):
            self.assertIsNone(self.scm.get_repository(value), value)
        self.assertEqual(self.fake.seen, [])

    def test_not_found_is_none(self):
        self.assertIsNone(self.scm.get_repository('PAY/nothing'))
        self.assertEqual(len(self.fake.seen), 1)

    def test_the_default_branch_is_read_for_one_repository(self):
        repo = self.scm.get_repository('WEB/web.portal')
        self.assertIsNone(repo.default_branch)
        self.fake.seen.clear()
        self.assertEqual(self.scm.default_branch(repo), 'develop')
        self.assertEqual([s.path for s in self.fake.seen],
                         [f'{DC_PREFIX}/projects/WEB/repos/web.portal/default-branch'])
        nada = self.scm.get_repository('PAY/nada')
        self.assertIsNone(self.scm.default_branch(nada), 'a repository without a branch answers 204')

    def test_a_default_branch_that_cannot_be_read_is_none_not_an_error(self):
        repo = self.scm.get_repository('WEB/web.portal')
        self.fake.on('GET', f'{DC_PREFIX}/projects/WEB/repos/web.portal/default-branch', 500, {'errors': []},
                     times=None)
        with self.assertLogs('services.integrations.scm.bitbucket', level=logging.WARNING):
            self.assertIsNone(self.scm.default_branch(repo))


class IdsTest(unittest.TestCase):

    def cloud(self):
        from services import scm_discovery_service as discovery
        return discovery.BitbucketSource(SimpleNamespace(), cloud_connection('https://api.bitbucket.org/2.0'))

    def dc(self):
        from services import scm_discovery_service as discovery
        return discovery.BitbucketSource(SimpleNamespace(), dc_connection(DC_WEB, host='git.corp.example'))

    def test_cloud_ids_are_braced_lower_case_uuids(self):
        source = self.cloud()
        self.assertEqual(source.parse_ids([cuuid(2), cuuid(1).upper(), cuuid(2), f'  {cuuid(3)} ']),
                         [cuuid(1), cuuid(2), cuuid(3)])
        for bad in ('12', '3e7a9b20-0000-4000-8000-000000000003', '{3e7a9b20-0000-4000-8000-00000000000}',
                    '{3e7a9b20-0000-4000-8000-00000000000g}', "{x'; DROP TABLE y;--}", '', '../x',
                    cuuid(1) + 'x', 'abc', '١٢٣'):
            with self.subTest(bad=bad):
                self.assertEqual(source.parse_ids([bad]), [])

    def test_data_center_ids_are_numbers(self):
        source = self.dc()
        self.assertEqual(source.parse_ids(['12', '3', '12', ' 7 ']), ['3', '7', '12'])
        for bad in (cuuid(1), 'abc', '-1', '1.5', '0x10', '', '١٢٣', "1; DROP", '9' * 40, '0'):
            with self.subTest(bad=bad):
                self.assertEqual(source.parse_ids([bad]), [])

    def test_the_other_sources_keep_their_rules(self):
        from services import scm_discovery_service as discovery
        for source in (discovery.GitLabSource(SimpleNamespace(), 'token'),
                       discovery.GitHubSource(SimpleNamespace(), SimpleNamespace())):
            self.assertEqual(source.parse_ids(['12', '3', 'abc', '١٢٣', cuuid(1)]), ['3', '12'])
        ado = discovery.AzureDevOpsSource(SimpleNamespace(), SimpleNamespace())
        self.assertEqual(ado.parse_ids(['12', '00000000-0000-4000-8000-000000000001']),
                         ['00000000-0000-4000-8000-000000000001'])


class NamesTest(unittest.TestCase):

    def identity(self, project, name, key='PAY'):
        from services.integrations.scm.base import RepositoryInfo
        from services.scm_discovery_service import ci_identity
        repo = RepositoryInfo(id=cuuid(1), full_path=f'octo-corp/{name}', namespace=project, name=name,
                              provider='bitbucket', project_key=key)
        return ci_identity(repo)

    def test_the_suggestion_table(self):
        cases = [
            ('Payments', 'payments-api', 'payments', 'payments-payments-api'),
            ('Payments', 'payments', 'payments', 'payments'),
            ('Payments', 'Payments', 'payments', 'payments'),
            ('Web Portal', 'web.portal', 'web-portal', 'web-portal-web-portal'),
            ('Web Portal', 'web-portal', 'web-portal', 'web-portal-web-portal'),
            ('Open Source', 'design_tokens', 'open-source', 'open-source-design-tokens'),
        ]
        from services.ci_generator import _slug
        for project, name, portfolio, project_name in cases:
            with self.subTest(project=project, name=name):
                self.assertEqual(self.identity(project, name),
                                 {'portfolio': portfolio, 'project': project_name, 'environment': 'Development'})
                self.assertEqual(portfolio, _slug(project))

    def test_the_workspace_is_not_the_product(self):
        """One workspace holds every project: the product comes from the project's name, never from `full_path`'s
        first segment (the workspace on Cloud, the key on Data Center)."""
        self.assertNotEqual(self.identity('Payments', 'x')['portfolio'], 'octo-corp')

    def test_data_center_names_come_from_the_project_name_too(self):
        from services.integrations.scm.base import RepositoryInfo
        from services.scm_discovery_service import ci_identity
        repo = RepositoryInfo(id='12', full_path='WEB/web.portal', namespace='Web Portal', name='web.portal',
                              provider='bitbucket', project_key='WEB')
        self.assertEqual(ci_identity(repo), {'portfolio': 'web-portal', 'project': 'web-portal-web-portal',
                                             'environment': 'Development'})

    def test_the_provider_is_a_discovery_provider_and_the_others_still_are(self):
        from services import scm_discovery_service as discovery
        self.assertEqual(discovery.DISCOVERY_PROVIDERS, ('gitlab', 'github', 'azure_devops', 'bitbucket'))
        self.assertIn('BitbucketSource', discovery.__all__)


class MatchingTest(unittest.TestCase):
    """`imported_status` on ids and on every address shape either edition's environment may carry."""

    def setUp(self):
        pg_support.reset_schema()
        env = patch.dict(os.environ, {})
        env.start()
        self.addCleanup(env.stop)
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, CACHE=None)
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db
        self.addCleanup(self._teardown)

    def _teardown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def environment(self, name, uri, repository_id=None):
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        owner = self.db.session.query(NativeProduct).first() or NativeProduct(name='owner')
        self.db.session.add(owner)
        self.db.session.flush()
        project = NativeProject(name=name, prod_type_id=owner.id, dedup_enabled=True)
        self.db.session.add(project)
        self.db.session.flush()
        self.db.session.add(NativeEnvironment(product_id=project.id, name='Development',
                                              source_code_management_uri=uri, scm_repository_id=repository_id))
        self.db.session.commit()

    def cloud_repo(self, number, slug):
        from services.integrations.scm.bitbucket import repository_info
        return repository_info(cloud_repo(number, slug), cloud_connection('https://api.bitbucket.org/2.0'))

    def dc_repo(self, number, slug, **kwargs):
        from services.integrations.scm.bitbucket import repository_info
        return repository_info(dc_repo(number, slug, **kwargs), dc_connection(DC_WEB, host='git.corp.example'))

    def status(self, repos, hosts):
        from services import scm_discovery_service as discovery
        return discovery.imported_status(self.db.session, repos, hosts=hosts)

    def test_cloud_by_uuid_and_by_address(self):
        self.environment('p1', 'https://bitbucket.org/octo-corp/payments-api', cuuid(1))
        self.environment('p2', 'https://bitbucket.org/octo-corp/old-name', cuuid(2))
        self.environment('p3', 'https://bitbucket.org/octo-corp/web.portal.git')
        self.environment('p4', 'https://octo-bot@bitbucket.org/octo-corp/design-tokens.git')
        self.environment('p5', 'https://bitbucket.org/octo-corp/legacy-billing', cuuid(99))   # another repository
        self.environment('p6', 'https://gitlab.example/gl/other', cuuid(6))
        repos = [self.cloud_repo(1, 'payments-api'), self.cloud_repo(2, 'new-name'),
                 self.cloud_repo(3, 'web.portal'), self.cloud_repo(4, 'design-tokens'),
                 self.cloud_repo(5, 'legacy-billing'), self.cloud_repo(6, 'elsewhere'),
                 self.cloud_repo(7, 'brand-new')]
        status = self.status(repos, ('bitbucket.org',))
        self.assertEqual(status.get(cuuid(1)), 'imported')
        self.assertEqual(status.get(cuuid(2)), 'renamed')
        self.assertEqual(status.get(cuuid(3)), 'imported')
        self.assertEqual(status.get(cuuid(4)), 'imported')
        self.assertNotIn(cuuid(5), status, 'the same address with another uuid is another repository')
        self.assertNotIn(cuuid(6), status, 'an id on another host is not this connection')
        self.assertNotIn(cuuid(7), status)

    def test_data_center_by_id_and_by_every_address_shape_without_case(self):
        base = DC_WEB
        self.environment('d1', f'{base}/projects/PAY/repos/payments-api', '11')
        self.environment('d2', f'{base}/scm/pay/old-slug.git', '12')
        self.environment('d3', f'{base}/scm/pay/hand-written')                          # typed by hand, lower case
        self.environment('d4', f'{base}/projects/WEB/repos/web.portal/browse')
        self.environment('d5', f'{base}/users/jdoe/repos/dotfiles')
        self.environment('d6', f'{base}/scm/~jdoe/other.git')
        self.environment('d7', f'{base}/scm/oss/design-tokens.git', '99')                # another repository
        repos = [self.dc_repo(11, 'payments-api'), self.dc_repo(12, 'new-slug'), self.dc_repo(13, 'hand-written'),
                 self.dc_repo(14, 'web.portal', key='WEB', project='Web Portal'),
                 self.dc_repo(15, 'dotfiles', key='~JDOE', project='John Doe', personal=True),
                 self.dc_repo(16, 'other', key='~JDOE', project='John Doe', personal=True),
                 self.dc_repo(17, 'design-tokens', key='OSS', project='Open Source'),
                 self.dc_repo(18, 'fresh')]
        status = self.status(repos, ('git.corp.example',))
        self.assertEqual(status.get('11'), 'imported')
        self.assertEqual(status.get('12'), 'renamed')
        self.assertEqual(status.get('13'), 'imported', 'scm/pay/x written by hand is the repository PAY/x')
        self.assertEqual(status.get('14'), 'imported')
        self.assertEqual(status.get('15'), 'imported')
        self.assertEqual(status.get('16'), 'imported')
        self.assertNotIn('17', status)
        self.assertNotIn('18', status)

    def test_a_path_match_on_another_host_is_host_differs(self):
        self.environment('d1', 'https://old-git.corp.example/bitbucket/projects/PAY/repos/payments-api')
        status = self.status([self.dc_repo(11, 'payments-api')], ('git.corp.example',))
        self.assertEqual(status.get('11'), 'host_differs')

    def test_a_context_path_that_differs_is_not_the_repository(self):
        self.environment('d1', 'https://git.corp.example/other-context/projects/PAY/repos/payments-api')
        status = self.status([self.dc_repo(11, 'payments-api')], ('git.corp.example',))
        self.assertNotEqual(status.get('11'), 'imported')


class _PageCase(_State):
    """The discovery page with a saved Bitbucket connection (its names resolve to a public address, and Recorder
    answers for the host). `edition` is `cloud` or `dc` in the subclasses."""

    edition = None

    def setUp(self):
        super().setUp()
        resolver = patch('services.integrations.netcheck.socket.getaddrinfo',
                         side_effect=resolving_to(PUBLIC_ADDRESS))
        resolver.start()
        self.addCleanup(resolver.stop)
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
        admin = User(id='disc-b8-admin', name='Disc B8 Admin', email='disc-b8-admin@test.example')
        admin.role, admin.locale = 'admin', 'en'
        db.session.add(admin)
        db.session.commit()
        self.admin = admin
        self.addCleanup(self._teardown)
        self.recorder = Recorder().install(self)
        self.bodies = self.make_bodies()
        self.conn = self.connect()

    def _teardown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    # -- per edition -------------------------------------------------------------------------------------------

    def save(self, values, secret):
        from services.integrations import connections
        from utils.audit import human_actor
        return connections.save_bitbucket(values, secret, actor=human_actor(self.admin)).connection

    def client(self):
        from flask import g
        g.pop('_settings_request_memo', None)
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 'disc-b8-admin'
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
        from services.integrations.scm.bitbucket import repository_info
        by_id = {self.rid_of(b): b for b in self.bodies}
        repos = [repository_info(by_id[i], self.conn) for i in ids if i in by_id]
        form = {'step': 'import', 'project_ids': list(ids)}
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

    def lists(self):
        return len([c for c in self.recorder.calls if c.path == self.list_path])

    def reads(self, rid):
        return len([c for c in self.recorder.calls if c.path == self.read_path(rid)])


class CloudPageCase(_PageCase):
    edition = 'cloud'
    list_path = CLOUD_LIST
    per_step_lists = 0          # review and import read by uuid; Cloud needs no list for them
    label_chip = 'Bitbucket'

    def make_bodies(self):
        return [cloud_repo(1, 'payments-api'), cloud_repo(2, 'payments'),
                cloud_repo(3, 'web.portal', key='WEB', project='Web Portal', branch='develop'),
                cloud_repo(4, 'design-tokens', key='OSS', project='Open Source', private=False),
                cloud_repo(5, 'legacy-billing', branch='master'), cloud_repo(6, 'payments-api-v1')]

    def connect(self):
        return self.save({'edition': 'cloud', 'name': 'Octo Bitbucket', 'web_url': 'https://bitbucket.org/octo-corp',
                          'api_url': '', 'auth_kind': 'bitbucket_api_token', 'ca_bundle_pem': '',
                          'scm_enabled': True, 'issues_enabled': False, 'enabled': True}, API_TOKEN)

    @staticmethod
    def rid_of(body):
        return body['uuid']

    def rid(self, number):
        return cuuid(number)

    def read_path(self, rid):
        return f'{CLOUD_LIST}/{encoded(rid)}'

    def address(self, slug):
        return f'https://bitbucket.org/octo-corp/{slug}'

    def host_alias(self):
        return 'bitbucket.org'

    def script(self, times=6):
        self.recorder.on('GET', CLOUD_LIST, *[Answer(200, {'pagelen': 100, 'values': self.bodies})
                                             for _ in range(times)])
        for body in self.bodies:
            self.recorder.on('GET', self.read_path(body['uuid']), *[Answer(200, body) for _ in range(times)])

    def audit_name(self):
        return 'Octo Bitbucket (bitbucket.org)'


class DcPageCase(_PageCase):
    edition = 'dc'
    list_path = f'{DC_PREFIX}/repos'
    per_step_lists = 1          # Data Center has no read by id: each step lists, then reads by key and slug
    label_chip = 'Bitbucket'

    def make_bodies(self):
        return [dc_repo(11, 'payments-api'), dc_repo(12, 'payments'),
                dc_repo(13, 'web.portal', key='WEB', project='Web Portal', branch='develop'),
                dc_repo(14, 'design-tokens', key='OSS', project='Open Source', public=True),
                dc_repo(15, 'legacy-billing', branch='master'), dc_repo(16, 'payments-api-v1'),
                dc_repo(19, 'zombie', state='INITIALISATION_FAILED'),
                dc_repo(18, 'dotfiles', key='~JDOE', project='John Doe', personal=True),
                dc_repo(20, 'no-branch', branch=None, endpoint_branch='trunk')]

    def connect(self):
        return self.save({'edition': 'self_hosted', 'name': 'Corp Bitbucket', 'web_url': DC_WEB, 'api_url': '',
                          'auth_kind': 'bitbucket_http_token', 'ca_bundle_pem': '', 'scm_enabled': True,
                          'issues_enabled': False, 'enabled': True}, DC_TOKEN)

    @staticmethod
    def rid_of(body):
        return str(body['id'])

    def rid(self, number):
        return str(number + 10)

    def read_path(self, rid):
        body = next(b for b in self.bodies if str(b['id']) == str(rid))
        return f"{DC_PREFIX}/projects/{body['project']['key'].lower() if body['project']['key'].startswith('~') else body['project']['key']}/repos/{body['slug']}"

    def address(self, slug, key='PAY'):
        return f'{DC_WEB}/projects/{key}/repos/{slug}'

    def host_alias(self):
        return 'git.corp.example'

    def script(self, times=6):
        self.recorder.on('GET', self.list_path, *[
            Answer(200, {'size': len(self.bodies), 'limit': 1000, 'isLastPage': True, 'start': 0,
                         'values': self.bodies}) for _ in range(times)])
        for body in self.bodies:
            self.recorder.on('GET', self.read_path(body['id']), *[Answer(200, body) for _ in range(times)])
            branch = body.get('_default_branch')
            self.recorder.on('GET', self.read_path(body['id']) + '/default-branch', *[
                Answer(200, {'id': branch, 'displayId': branch.rsplit('/', 1)[-1]}) if branch else Answer(204)
                for _ in range(times)])

    def audit_name(self):
        return 'Corp Bitbucket (git.corp.example)'


class _CommonPageTests:
    """What both editions' discovery pages do the same."""

    def test_the_list_has_the_project_column_visibility_and_the_band(self):
        self.script()
        resp = self.client().get('/config/discover-projects')
        html = resp.data.decode()
        self.assertEqual(resp.status_code, 200, html[:800])
        self.assertEqual(self.lists(), 1)
        self.assertNotIn('data-discovery-connection', html)          # one connection: no picker
        self.assertIn('data-discovery-list="bitbucket"', html)
        self.assertIn('<th scope="col">Project</th>', html)
        self.assertIn('<th scope="col">Visibility</th>', html)
        self.assertIn('data-status-band="discovery-source"', html)
        row = self.row_html(html, self.rid(3))
        self.assertIn('Web Portal', row)
        self.assertIn('(WEB)', row)
        self.assertIn('data-project-key="WEB"', row)
        self.assertIn('develop', row)
        self.assertIn('Private', row)
        self.assertIn('data-status="new"', row)
        public = self.row_html(html, self.rid(4))
        self.assertIn('data-visibility="public"', public)
        self.assertIn('Public · issues are not opened here', public)
        self.assertNotIn('Public project', html)
        self.assertNotIn('evil.example', html)
        self.assertNotIn(API_TOKEN, html + DC_TOKEN)

    def test_matching_on_the_id_and_on_the_address(self):
        self.environment('payments', 'payments-legacy-billing', 'Development', self.address('legacy-billing'),
                         self.rid(5))
        self.environment('payments', 'payments-old', 'Development', self.address('payments-api'), self.rid(6))
        self.environment('payments', 'payments', 'Development', self.address('payments'))
        self.environment('gl', 'gl-other', 'Development', 'https://gitlab.example/gl/other', self.rid(4))
        self.script()
        html = self.client().get('/config/discover-projects').data.decode()
        imported = self.row_html(html, self.rid(5))
        self.assertIn('data-status="imported"', imported)
        self.assertRegex(imported, r'aria-label="[^"]*"\s+disabled')
        renamed = self.row_html(html, self.rid(6))
        self.assertIn('data-status="renamed"', renamed)
        self.assertIn('renamed on Bitbucket (matched by repository id)', renamed)
        self.assertNotRegex(renamed, r'aria-label="[^"]*"\s+disabled')
        self.assertIn('data-status="imported"', self.row_html(html, self.rid(2)))
        self.assertIn('data-status="new"', self.row_html(html, self.rid(1)))
        self.assertIn('data-status="new"', self.row_html(html, self.rid(4)))

    def test_a_cut_list_names_the_limit(self):
        self.script(times=1)
        with patch('services.integrations.scm.bitbucket.DISCOVERY_MAX_PAGES', 1):
            self.recorder._script[('GET', self.list_path)] = [self.cut_answer()]
            html = self.client().get('/config/discover-projects').data.decode()
        self.assertIn('data-discovery-truncated', html)
        self.assertIn('Bitbucket has more repositories than the first 1 pages show', html)

    def test_two_connections_offer_a_picker_that_names_the_provider(self):
        os.environ['GITLAB_URL'] = 'https://gitlab.example.com'
        self.app.config['GITLAB_SERVICE'] = SimpleNamespace()
        self.script(times=1)
        client = self.client()
        with patch('utils.auth.get_gitlab_token', return_value='glpat-test'):
            html = client.get(f'/config/discover-projects?connection={self.conn.id}').data.decode()
        self.assertIn('data-discovery-connection', html)
        self.assertRegex(html, r'Bitbucket · [A-Za-z ]+ \(' + self.host_alias().replace('.', r'\.') + r'\)')

    def test_a_connection_that_is_off_is_refused(self):
        self.conn.scm_enabled = False
        self.db.session.commit()
        resp = self.client().get(f'/config/discover-projects?connection={self.conn.id}')
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(self.recorder.calls, [])

    def test_a_failed_listing_shows_a_fixed_sentence(self):
        self.recorder.on('GET', self.list_path, Answer(500, {'error': {'message': 'INTG08B-PROVIDER-TEXT'}}),
                         Answer(500, {}), Answer(500, {}))
        with self.assertLogs('utils.errors', level=logging.WARNING):
            html = self.client().get('/config/discover-projects').data.decode()
        self.assertIn('Could not fetch the repositories from Bitbucket.', html)
        self.assertNotIn('INTG08B-PROVIDER-TEXT', html)

    def test_review_and_import_read_each_repository_and_write_id_and_visibility(self):
        from models.dashboard import AuditLog
        from models.native import NativeEnvironment
        self.script()
        client = self.client()
        ids = [self.rid(3), self.rid(4), self.rid(2)]
        resp = client.post('/config/discover-projects', data={'step': 'review', 'project_ids': ids})
        html = resp.data.decode()
        self.assertEqual(resp.status_code, 200, html[:800])
        self.assertEqual((self.lists(), self.reads(ids[0]), self.reads(ids[1]), self.reads(ids[2])),
                         (self.per_step_lists, 1, 1, 1), 'the review step reads each chosen repository')
        self.assertIn('value="web-portal"', html)
        self.assertIn('value="web-portal-web-portal"', html)
        self.assertIn('value="open-source-design-tokens"', html)
        self.assertIn('value="payments"', html)                     # Payments / payments: named once
        self.assertIn('data-cigen-note', html)
        self.assertIn('its job carries these names as fixed values', html)
        self.assertIn('Public · issues are not opened here', html)
        self.assertIn(self.address('web.portal', 'WEB') if self.edition == 'dc' else self.address('web.portal'), html)
        self.assertIn('Project: Web Portal (WEB)', html)
        self.assertNotIn('evil.example', html)

        resp = client.post('/config/discover-projects', data=self.import_form(ids))
        html = resp.data.decode()
        self.assertEqual(resp.status_code, 200, html[:800])
        self.assertIn('CI integration wizard', html)
        self.assertEqual((self.lists(), self.reads(ids[0])), (2 * self.per_step_lists, 2))
        self.db.session.expire_all()
        envs = {e.scm_repository_id: e for e in self.db.session.query(NativeEnvironment)}
        web_uri = self.address('web.portal', 'WEB') if self.edition == 'dc' else self.address('web.portal')
        self.assertEqual((envs[ids[0]].source_code_management_uri, envs[ids[0]].scm_repository_private,
                          envs[ids[0]].name), (web_uri, True, 'Development'))
        self.assertEqual(envs[ids[1]].scm_repository_private, False)
        self.assertEqual(self.counts(), (3, 3, 3))
        rows = self.db.session.query(AuditLog).filter_by(action='scm_discovery_import').all()
        self.assertEqual(len(rows), 1, 'one audit row for the whole import')
        row = rows[0]
        self.assertEqual((row.target_type, row.target_id), ('scm_discovery', ','.join(sorted(ids))))
        self.assertIn('(Bitbucket)', row.detail)
        self.assertIn(f'-> web-portal / web-portal-web-portal / Development', row.detail)
        self.assertIn(f'Connection: {self.audit_name()}.', row.detail)
        self.assertEqual(self.db.session.query(AuditLog).filter_by(action='gitlab_discovery_import').count(), 0)

    def test_many_repositories_fit_the_audit_row(self):
        """A uuid is 38 characters: seven of them joined are longer than `audit_log.target_id` (255)."""
        from models.dashboard import AuditLog
        self.bodies = self.many_bodies(9)
        self.script(times=2)
        ids = sorted(self.rid_of(b) for b in self.bodies)
        resp = self.client().post('/config/discover-projects', data=self.import_form(ids))
        self.assertEqual(resp.status_code, 200, resp.data.decode()[:800])
        self.assertEqual(self.counts(), (1, 9, 9))
        self.db.session.expire_all()
        row = self.db.session.query(AuditLog).filter_by(action='scm_discovery_import').one()
        self.assertLessEqual(len(row.target_id), 255)
        self.assertRegex(row.target_id, r',\+\d+ more$' if len(','.join(ids)) > 255 else r'.')
        for rid in ids:
            self.assertIn(rid, row.detail, 'every id is in the detail')

    def test_a_repository_gone_is_named_and_nothing_is_written(self):
        self.script(times=2)
        gone = self.rid(30) if self.edition == 'cloud' else '999'
        if self.edition == 'cloud':
            self.recorder.on('GET', self.read_path(gone), Answer(404, {'type': 'error', 'error': {'message': 'x'}}))
        form = self.import_form([self.rid(3)])
        form['project_ids'] = [self.rid(3), gone]
        resp = self.client().post('/config/discover-projects', data=form)
        self.assertEqual(resp.status_code, 400)
        self.assertIn(f'Bitbucket no longer returns repository id(s) {gone}', resp.data.decode())
        self.assertEqual(self.counts(), (0, 0, 0))

    def test_an_unavailable_or_changed_repository_cannot_be_imported(self):
        self.script(times=2)
        other = self.make_other_id_body(self.rid(3))
        self.recorder._script[('GET', self.read_path(self.rid(3)))] = [Answer(200, other)]
        resp = self.client().post('/config/discover-projects', data=self.import_form([self.rid(3)]))
        self.assertEqual(resp.status_code, 400)
        self.assertIn(f'repository id(s) {self.rid(3)}', resp.data.decode())
        self.assertEqual(self.counts(), (0, 0, 0))

    def test_a_failure_part_way_writes_nothing(self):
        from models.dashboard import AuditLog
        from services import scan_stream_service
        self.script(times=3)
        real = scan_stream_service.get_or_create_environment
        calls = {'n': 0}

        def second_fails(*args, **kwargs):
            calls['n'] += 1
            if calls['n'] == 2:
                raise RuntimeError('disk full')
            return real(*args, **kwargs)
        with patch.object(scan_stream_service, 'get_or_create_environment', side_effect=second_fails):
            resp = self.client().post('/config/discover-projects',
                                      data=self.import_form([self.rid(1), self.rid(3)]))
        html = resp.data.decode()
        self.assertEqual(resp.status_code, 500)
        self.assertIn('web.portal', html)
        self.assertNotIn('disk full', html)
        self.assertEqual(self.counts(), (0, 0, 0))
        self.assertEqual(self.db.session.query(AuditLog).filter_by(action='scm_discovery_import').count(), 0)

    def test_a_renamed_repository_updates_its_environment_instead_of_adding_a_project(self):
        from models.native import NativeEnvironment, NativeProject
        env = self.environment('payments', 'payments-payments-api', 'Development', self.address('payments-api'),
                               self.rid(6))
        self.script(times=3)
        resp = self.client().post('/config/discover-projects', data={'step': 'review', 'project_ids': [self.rid(6)]})
        html = resp.data.decode()
        self.assertIn('data-renamed-from', html)
        self.assertIn('value="payments-payments-api"', html)
        self.assertRegex(html, r'name="update_scm_' + __import__('re').escape(self.rid(6)) + r'" value="1" checked')
        resp = self.client().post('/config/discover-projects', data=self.import_form([self.rid(6)]))
        self.assertEqual(resp.status_code, 200, resp.data.decode()[:800])
        self.db.session.expire_all()
        self.assertEqual(self.db.session.query(NativeProject).count(), 1)
        env = self.db.session.get(NativeEnvironment, env.id)
        self.assertEqual((env.source_code_management_uri, env.scm_repository_id, env.scm_repository_private),
                         (self.address('payments-api-v1'), self.rid(6), True))

    def test_posted_ids_must_be_this_editions_ids(self):
        resp = self.client().post('/config/discover-projects', data={
            'step': 'review', 'project_ids': ['abc', "x'; DROP TABLE y;--", '{not-a-uuid}', '', '١٢٣',
                                              self.wrong_edition_id()]})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self.recorder.calls, [], 'no id that is not this edition\'s reaches Bitbucket')


class CloudDiscoveryPageTest(_CommonPageTests, CloudPageCase):

    def cut_answer(self):
        return Answer(200, {'pagelen': 100, 'values': self.bodies[:1],
                            'next': 'https://api.bitbucket.org/2.0/repositories/octo-corp?pagelen=1&page=2'})

    def many_bodies(self, count):
        return [cloud_repo(n, f'service-{n}') for n in range(1, count + 1)]

    def make_other_id_body(self, rid):
        return cloud_repo(77, 'web.portal', key='WEB', project='Web Portal')

    def wrong_edition_id(self):
        return '12'

    def test_the_source_band_names_the_token_and_the_workspace(self):
        self.script(times=1)
        html = self.client().get('/config/discover-projects').data.decode()
        self.assertIn('API token', html)
        self.assertIn('octo-corp', html)
        self.assertIn('Issues are never opened in Bitbucket', html)

    def test_the_list_follows_the_next_link_and_sends_the_token_only_to_the_api(self):
        second = [cloud_repo(7, 'more-one')]
        self.recorder.on('GET', CLOUD_LIST,
                         Answer(200, {'pagelen': 100, 'values': self.bodies,
                                      'next': 'https://api.bitbucket.org/2.0/repositories/octo-corp?page=2'}),
                         Answer(200, {'pagelen': 100, 'values': second}))
        html = self.client().get('/config/discover-projects').data.decode()
        self.assertIn('more-one', html)
        self.assertEqual({c.host for c in self.recorder.calls}, {'api.bitbucket.org'})
        self.assertEqual(self.recorder.calls[1].params, {'page': '2'})
        self.assertTrue(all(c.credential_is('Authorization', f'Bearer {API_TOKEN}') for c in self.recorder.calls))

    def test_digits_posted_to_a_cloud_connection_are_dropped(self):
        resp = self.client().post('/config/discover-projects', data={'step': 'review', 'project_ids': ['12', '7']})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self.recorder.calls, [])

    def test_uuid_ids_are_no_longer_dropped_by_the_route(self):
        """`routes/config.py` kept only digits (`isdigit`) and so lost every Cloud uuid (plan §1.1, D17)."""
        self.script(times=2)
        resp = self.client().post('/config/discover-projects',
                                  data={'step': 'review', 'project_ids': [self.rid(1).upper()]})
        self.assertEqual(resp.status_code, 200, resp.data.decode()[:500])
        self.assertIn('payments-payments-api', resp.data.decode())

    def test_the_footer_note_says_where_the_list_comes_from(self):
        self.script(times=1)
        html = self.client().get('/config/discover-projects').data.decode()
        self.assertIn('data-discovery-note', html)
        self.assertIn('GET /2.0/repositories/octo-corp', html)


class DcDiscoveryPageTest(_CommonPageTests, DcPageCase):

    def cut_answer(self):
        return Answer(200, {'size': 1, 'limit': 1, 'isLastPage': False, 'start': 0, 'nextPageStart': 1,
                            'values': self.bodies[:1]})

    def many_bodies(self, count):
        return [dc_repo(n, f'service-{n}') for n in range(1, count + 1)]

    def make_other_id_body(self, rid):
        return dc_repo(777, 'web.portal', key='WEB', project='Web Portal')

    def wrong_edition_id(self):
        return cuuid(1)

    def test_the_source_band_names_the_http_token(self):
        self.script(times=1)
        html = self.client().get('/config/discover-projects').data.decode()
        self.assertIn('HTTP access token', html)
        self.assertIn('Issues are never opened in Bitbucket', html)

    def test_unavailable_repositories_are_counted_and_a_personal_one_has_a_chip(self):
        self.script(times=1)
        html = self.client().get('/config/discover-projects').data.decode()
        self.assertIn('data-discovery-unavailable', html)
        self.assertIn('1 repository that Bitbucket does not report as available is not listed', html)
        self.assertNotIn('zombie', html)
        personal = self.row_html(html, '18')
        self.assertIn('data-personal', personal)
        self.assertIn('Personal repository', personal)
        self.assertIn('John Doe', personal)
        self.assertIn('(~jdoe)', personal)

    def test_the_review_fills_a_missing_default_branch_for_the_chosen_repository_only(self):
        self.script(times=2)
        resp = self.client().post('/config/discover-projects', data={'step': 'review', 'project_ids': ['20', '11']})
        html = resp.data.decode()
        self.assertEqual(resp.status_code, 200, html[:500])
        branch_reads = [c.path for c in self.recorder.calls if c.path.endswith('/default-branch')]
        self.assertEqual(branch_reads, [f'{DC_PREFIX}/projects/PAY/repos/no-branch/default-branch'])
        self.assertIn('Branch: trunk', html)
        self.assertIn('Branch: main', html)

    def test_the_list_follows_next_page_start(self):
        self.bodies = [dc_repo(n, f'service-{n}') for n in range(1, 6)]
        self.recorder.on('GET', self.list_path,
                         Answer(200, {'size': 3, 'limit': 1000, 'isLastPage': False, 'start': 0, 'nextPageStart': 3,
                                      'values': self.bodies[:3]}),
                         Answer(200, {'size': 2, 'limit': 1000, 'isLastPage': True, 'start': 3,
                                      'values': self.bodies[3:]}))
        html = self.client().get('/config/discover-projects').data.decode()
        self.assertIn('service-5', html)
        self.assertEqual([c.params.get('start') for c in self.recorder.calls], ['0', '3'])

    def test_the_company_address_is_the_connections_not_the_answers(self):
        self.script(times=1)
        html = self.client().get('/config/discover-projects').data.decode()
        self.assertIn(f'{DC_WEB}/projects/WEB/repos/web.portal', html)
        self.assertIn(f'{DC_WEB}/users/jdoe/repos/dotfiles', html)
        self.assertEqual({c.host for c in self.recorder.calls}, {'git.corp.example'})

    def test_a_hand_written_clone_address_is_matched_without_case(self):
        self.environment('payments', 'payments-hand', 'Development', f'{DC_WEB}/scm/pay/payments-api.git')
        self.script(times=1)
        html = self.client().get('/config/discover-projects').data.decode()
        self.assertIn('data-status="imported"', self.row_html(html, '11'))


if __name__ == '__main__':
    unittest.main()
