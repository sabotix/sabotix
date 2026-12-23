"""INTG-08 part C: refs, trees and files from Bitbucket, and the paths that read them (plan §3.3, §3.5, D9, D10, D12).

Recorded at `Session.send` (`tests/integrations/recorder.py`); nothing leaves the process. Every request goes to the
connection's own API address with `Authorization: Bearer <token>` and follows no redirect; an address in an answer is
requested only when it is the same listing on the API's own origin (a tree's `next`).

- `resolve_ref`: Cloud asks `refs/branches/{name}` (a `/` in the name is encoded in its segment), then
  `refs/tags/{name}` (`target.hash`), and a 40-hex SHA at `commit/{sha}`. Data Center asks
  `branches?filterText=<ref>` and takes the exact `displayId` (`main` is not `main-2`; pages followed, at most
  `DC_BRANCH_MAX_PAGES`), then `tags/{name}` and its `latestCommit` (an annotated tag's `hash` is the tag object, never
  used), and a SHA at `commits/{sha}` (Data Center refuses ref names there). A missing ref is None; a refusal is None
  with a log line under a reference.
- `list_tree`: Cloud `src/{sha}/?max_depth=16&pagelen=100` with its own `next` (same listing, same origin), files only;
  a directory at the depth limit, the page cap (`CLOUD_TREE_MAX_PAGES`), the entry cap, the time budget and
  `X-RateLimit-NearLimit` cut the list and say so (the walk's own tests: `tests/test_bitbucket_tree_walk.py`).
  Data Center `files?at=<sha>&limit=1000&start=n` with `nextPageStart`. A refusal is `([], True)`.
- `get_file`: Cloud `src/{ref}/{path}` raw, without `Accept: application/json`; an LFS file's 301 is not followed and
  is None; a directory listing is None. Data Center `raw/{path}?at=<ref>`; a sign-in page is None. Both streamed and
  cut at 1 MiB; 404, 403 and 5xx are None; a path with a `..` segment is not asked.
- The path rule: Cloud `<workspace>/<repository>` of the connection's workspace; Data Center `<KEY>/<slug>` under the
  connection's context path, a personal repository `~<user>/<slug>` (`~john.smith` included).
- Both AI review paths read a Bitbucket file through the Environment's address on a Bitbucket connection: one request.
- A manual scan of a Bitbucket repository resolves its ref and reads its tree there.
"""
import logging
import os
import socket
import unittest
from datetime import date, datetime
from types import SimpleNamespace
from unittest.mock import patch

from tests import pg_support
from tests.integrations.recorder import Answer, Recorder
from tests.manual_scan_test_utils import ManualScanTestBase, db

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

API_TOKEN = 'ATATT3xFfGF0INTG08CfakeApiToken0123456789abcdefghijklmnopqrstuvwxyz=C1D2E3F4'
DC_TOKEN = 'BBDC-INTG08CfakeHttpAccessToken0123456789abcdefghijklmnopqrstuvwxyzCD'
PUBLIC_ADDRESS = '203.0.113.28'
CLOUD_HOST = 'api.bitbucket.org'
DC_HOST = 'git.corp.example'
CLOUD_REPO = 'octo-corp/payments-api'
CLOUD_BASE = '/2.0/repositories/octo-corp/payments-api'
DC_WEB = f'https://{DC_HOST}/bitbucket'
DC_REPO = 'PAY/payments-api'
DC_BASE = '/bitbucket/rest/api/latest/projects/PAY/repos/payments-api'
SHA = 'C0FFEE' + 'a' * 34
OTHER_SHA = 'b' * 40
TAG_OBJECT = 'd' * 40
FILE_BODY = "def handler(request):\n    return run(request.args['q'])  # INTG08C-FILE-BODY\n"
TEXT = {'Content-Type': 'text/plain; charset=utf-8'}
LEGACY_ENV = {name: '' for name in ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL',
                                    'JIRA_API_TOKEN', 'AZURE_DEVOPS_TOKEN')}


def cloud_connection(*, workspace='octo-corp', connection_id=821):
    api = 'https://api.bitbucket.org/2.0'
    return SimpleNamespace(provider='bitbucket', id=connection_id, key=str(connection_id), name='Bitbucket',
                           edition='cloud', web_url=f'https://bitbucket.org/{workspace}', api_url=api,
                           effective_api_url=api, host='bitbucket.org', hosts=('bitbucket.org',),
                           auth_kind='bitbucket_api_token', ca_bundle_pem=None, legacy=False, username=None,
                           updated_at=datetime(2026, 10, 4, 9, 0))


def dc_connection(*, web_url=DC_WEB, connection_id=822):
    api = f'{web_url}/rest/api/latest'
    return SimpleNamespace(provider='bitbucket', id=connection_id, key=str(connection_id), name='Bitbucket DC',
                           edition='self_hosted', web_url=web_url, api_url=api, effective_api_url=api, host=DC_HOST,
                           hosts=(DC_HOST,), auth_kind='bitbucket_http_token', ca_bundle_pem=None, legacy=False,
                           username=None, updated_at=datetime(2026, 10, 4, 9, 0))


def resolving_to(*addresses):
    def resolve(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (a, port or 443)) for a in addresses]
    return resolve


def _no_pacing_and_a_public_address(test_case):
    from services.integrations.scm import bitbucket
    bitbucket.reset_pacing()
    test_case.addCleanup(bitbucket.reset_pacing)
    for patcher in (patch.multiple('services.integrations.scm.bitbucket', CLOUD_MIN_INTERVAL_SECONDS=0,
                                   DC_MIN_INTERVAL_SECONDS=0),
                    patch('services.integrations.http.BACKOFF_SECONDS', (0, 0)),
                    patch('services.integrations.netcheck.socket.getaddrinfo',
                          side_effect=resolving_to(PUBLIC_ADDRESS))):
        patcher.start()
        test_case.addCleanup(patcher.stop)


def branch(name, sha):
    return {'type': 'branch', 'name': name, 'target': {'type': 'commit', 'hash': sha},
            'links': {'html': {'href': 'https://evil.example/branch'}}}


def dc_branches(*pairs, last=True, next_start=None):
    values = [{'id': f'refs/heads/{name}', 'displayId': name, 'type': 'BRANCH', 'latestCommit': sha,
               'isDefault': False} for name, sha in pairs]
    body = {'size': len(values), 'limit': 100, 'isLastPage': last, 'start': 0, 'values': values}
    if next_start is not None:
        body['nextPageStart'] = next_start
    return body


def cloud_entries(*paths, directories=(), next_url=None):
    values = [{'type': 'commit_file', 'path': p, 'size': 10, 'commit': {'hash': SHA.lower()},
               'links': {'self': {'href': 'https://evil.example/x'}}} for p in paths]
    values += [{'type': 'commit_directory', 'path': p, 'commit': {'hash': SHA.lower()}} for p in directories]
    body = {'pagelen': 100, 'page': 1, 'values': values}
    if next_url:
        body['next'] = next_url
    return body


def cloud_next(page, *, origin='https://api.bitbucket.org', path=None):
    path = path or f'/2.0/repositories/octo-corp/payments-api/src/{SHA.lower()}/'
    return f'{origin}{path}?max_depth=16&pagelen=100&page={page}'


class _ProviderCase(unittest.TestCase):

    def setUp(self):
        _no_pacing_and_a_public_address(self)
        self.recorder = Recorder().install(self)

    def cloud(self, **kwargs):
        from services.integrations.scm.bitbucket import BitbucketScmProvider
        return BitbucketScmProvider(cloud_connection(**kwargs), None, secret=API_TOKEN)

    def dc(self, **kwargs):
        from services.integrations.scm.bitbucket import BitbucketScmProvider
        return BitbucketScmProvider(dc_connection(**kwargs), None, secret=DC_TOKEN)

    def assert_cloud_calls(self):
        for call in self.recorder.calls:
            self.assertEqual(call.host, CLOUD_HOST)
            self.assertTrue(call.credential_is('Authorization', f'Bearer {API_TOKEN}'))
            self.assertEqual(call.options.get('allow_redirects'), False)

    def assert_dc_calls(self):
        for call in self.recorder.calls:
            self.assertEqual(call.host, DC_HOST)
            self.assertTrue(call.path.startswith('/bitbucket/rest/api/latest/'), call.path)
            self.assertTrue(call.credential_is('Authorization', f'Bearer {DC_TOKEN}'))
            self.assertEqual(call.options.get('allow_redirects'), False)


# -- refs: Cloud ------------------------------------------------------------------------------------------------------

class CloudResolveRefTest(_ProviderCase):

    def test_a_branch(self):
        self.recorder.on('GET', f'{CLOUD_BASE}/refs/branches/main', Answer(200, branch('main', SHA)))
        self.assertEqual(self.cloud().resolve_ref(CLOUD_REPO, 'main'), SHA.lower())
        self.assertEqual(self.recorder.paths(), [('GET', f'{CLOUD_BASE}/refs/branches/main')])
        self.assert_cloud_calls()

    def test_a_branch_with_a_slash_is_one_encoded_segment(self):
        self.recorder.on('GET', f'{CLOUD_BASE}/refs/branches/feature%2Flogin', Answer(200, branch('feature/login',
                                                                                                    SHA)))
        self.assertEqual(self.cloud().resolve_ref(CLOUD_REPO, 'feature/login'), SHA.lower())

    def test_without_a_branch_the_tag_is_asked(self):
        self.recorder.on('GET', f'{CLOUD_BASE}/refs/branches/v1.0', Answer(404, {'type': 'error'}))
        self.recorder.on('GET', f'{CLOUD_BASE}/refs/tags/v1.0',
                         Answer(200, {'type': 'tag', 'name': 'v1.0', 'target': {'type': 'commit', 'hash': SHA}}))
        self.assertEqual(self.cloud().resolve_ref(CLOUD_REPO, 'v1.0'), SHA.lower())
        self.assertEqual([path for _m, path in self.recorder.paths()],
                         [f'{CLOUD_BASE}/refs/branches/v1.0', f'{CLOUD_BASE}/refs/tags/v1.0'])

    def test_refs_prefixes_ask_one_kind_only(self):
        self.recorder.on('GET', f'{CLOUD_BASE}/refs/tags/v2', Answer(200, {'target': {'hash': OTHER_SHA}}))
        self.recorder.on('GET', f'{CLOUD_BASE}/refs/branches/dev', Answer(404, {'type': 'error'}))
        scm = self.cloud()
        self.assertEqual(scm.resolve_ref(CLOUD_REPO, 'refs/tags/v2'), OTHER_SHA)
        self.assertIsNone(scm.resolve_ref(CLOUD_REPO, 'refs/heads/dev'))
        self.assertEqual(len(self.recorder.calls), 2)

    def test_a_sha_is_asked_at_commit(self):
        self.recorder.on('GET', f'{CLOUD_BASE}/commit/{SHA.lower()}', Answer(200, {'hash': SHA.lower(),
                                                                                   'type': 'commit'}))
        self.recorder.on('GET', f'{CLOUD_BASE}/commit/{OTHER_SHA}', Answer(404, {'type': 'error'}))
        scm = self.cloud()
        self.assertEqual(scm.resolve_ref(CLOUD_REPO, SHA), SHA.lower())
        self.assertIsNone(scm.resolve_ref(CLOUD_REPO, OTHER_SHA))
        self.assertEqual(len(self.recorder.calls), 2)

    def test_a_missing_ref_is_none(self):
        self.recorder.on('GET', f'{CLOUD_BASE}/refs/branches/nope', Answer(404, {'type': 'error'}))
        self.recorder.on('GET', f'{CLOUD_BASE}/refs/tags/nope', Answer(404, {'type': 'error'}))
        self.assertIsNone(self.cloud().resolve_ref(CLOUD_REPO, 'nope'))
        self.assertEqual(len(self.recorder.calls), 2)

    def test_a_refusal_or_an_odd_answer_is_none(self):
        self.recorder.on('GET', f'{CLOUD_BASE}/refs/branches/main',
                         Answer(403, {'type': 'error', 'error': {'message': f'INTG08C {API_TOKEN}'}}),
                         Answer(200, branch('main', 'not-a-sha')))
        scm = self.cloud()
        with self.assertLogs('services.integrations.scm.bitbucket', level='WARNING') as logs:
            self.assertIsNone(scm.resolve_ref(CLOUD_REPO, 'main'))
        self.assertNotIn(API_TOKEN, '\n'.join(logs.output))
        self.assertIsNone(scm.resolve_ref(CLOUD_REPO, 'main'))

    def test_nothing_is_asked_outside_the_path_rule_or_without_a_ref(self):
        scm = self.cloud()
        for repo, ref in (('another-ws/payments-api', 'main'), (CLOUD_REPO, ''), (CLOUD_REPO, 'a/../b'),
                          (CLOUD_REPO, None), ('octo-corp', 'main')):
            with self.subTest(repo=repo, ref=ref):
                self.assertIsNone(scm.resolve_ref(repo, ref))
        self.assertEqual(self.recorder.calls, [])


# -- refs: Data Center ------------------------------------------------------------------------------------------------

class DataCenterResolveRefTest(_ProviderCase):

    def test_the_exact_branch_name_not_the_one_it_starts(self):
        self.recorder.on('GET', f'{DC_BASE}/branches',
                         Answer(200, dc_branches(('main-2', OTHER_SHA), ('main', SHA))))
        self.assertEqual(self.dc().resolve_ref(DC_REPO, 'main'), SHA.lower())
        (call,) = self.recorder.calls
        self.assertEqual(call.params, {'filterText': 'main', 'limit': '100', 'start': '0'})
        self.assert_dc_calls()

    def test_branch_pages_are_followed(self):
        self.recorder.on('GET', f'{DC_BASE}/branches',
                         Answer(200, dc_branches(('main-2', OTHER_SHA), last=False, next_start=100)),
                         Answer(200, dc_branches(('main', SHA))))
        self.assertEqual(self.dc().resolve_ref(DC_REPO, 'main'), SHA.lower())
        self.assertEqual([call.params['start'] for call in self.recorder.calls], ['0', '100'])

    def test_branch_pages_stop_at_their_cap(self):
        pages = [Answer(200, dc_branches(('main-%d' % n, OTHER_SHA), last=False, next_start=100 * (n + 1)))
                 for n in range(3)]
        self.recorder.on('GET', f'{DC_BASE}/branches', *pages)
        self.recorder.on('GET', f'{DC_BASE}/tags/main', Answer(404, {'errors': []}))
        with patch('services.integrations.scm.bitbucket.DC_BRANCH_MAX_PAGES', 2):
            self.assertIsNone(self.dc().resolve_ref(DC_REPO, 'main'))
        self.assertEqual([path.rsplit('/', 1)[-1] for _m, path in self.recorder.paths()],
                         ['branches', 'branches', 'main'])

    def test_a_tag_is_its_commit_never_the_tag_object(self):
        self.recorder.on('GET', f'{DC_BASE}/branches', Answer(200, dc_branches()))
        self.recorder.on('GET', f'{DC_BASE}/tags/v1.0', Answer(200, {
            'id': 'refs/tags/v1.0', 'displayId': 'v1.0', 'type': 'TAG', 'latestCommit': SHA, 'hash': TAG_OBJECT}))
        self.assertEqual(self.dc().resolve_ref(DC_REPO, 'v1.0'), SHA.lower())

    def test_a_sha_is_asked_at_commits(self):
        self.recorder.on('GET', f'{DC_BASE}/commits/{SHA.lower()}', Answer(200, {'id': SHA.lower(),
                                                                                 'displayId': SHA[:11]}))
        self.recorder.on('GET', f'{DC_BASE}/commits/{OTHER_SHA}', Answer(404, {'errors': []}))
        scm = self.dc()
        self.assertEqual(scm.resolve_ref(DC_REPO, SHA), SHA.lower())
        self.assertIsNone(scm.resolve_ref(DC_REPO, OTHER_SHA))

    def test_a_missing_ref_is_none(self):
        self.recorder.on('GET', f'{DC_BASE}/branches', Answer(200, dc_branches(('nope-2', OTHER_SHA))))
        self.recorder.on('GET', f'{DC_BASE}/tags/nope', Answer(404, {'errors': [{'message': 'No such tag'}]}))
        self.assertIsNone(self.dc().resolve_ref(DC_REPO, 'nope'))
        self.assertEqual(len(self.recorder.calls), 2)

    def test_a_sign_in_page_is_none(self):
        self.recorder.on('GET', f'{DC_BASE}/branches',
                         Answer(200, '<!DOCTYPE html><html>Log in</html>', {'Content-Type': 'text/html'}))
        with self.assertLogs('services.integrations.scm.bitbucket', level='WARNING'):
            self.assertIsNone(self.dc().resolve_ref(DC_REPO, 'main'))
        self.assertEqual(len(self.recorder.calls), 1)

    def test_a_personal_repository_with_a_dotted_user(self):
        base = '/bitbucket/rest/api/latest/projects/~john.smith/repos/sandbox'
        self.recorder.on('GET', f'{base}/branches', Answer(200, dc_branches(('main', SHA))))
        self.assertEqual(self.dc().resolve_ref('~john.smith/sandbox', 'main'), SHA.lower())


# -- trees ------------------------------------------------------------------------------------------------------------

class CloudListTreeTest(_ProviderCase):

    def src(self):
        return f'{CLOUD_BASE}/src/{SHA.lower()}/'

    def test_files_over_pages_on_the_api_origin(self):
        self.recorder.on('GET', self.src(),
                         Answer(200, cloud_entries('package-lock.json', 'src/app.py', directories=('src',),
                                                   next_url=cloud_next(2))),
                         Answer(200, cloud_entries('src/lib/requirements.txt')))
        paths, truncated = self.cloud().list_tree(CLOUD_REPO, SHA)
        self.assertEqual((paths, truncated), (['package-lock.json', 'src/app.py', 'src/lib/requirements.txt'], False))
        first, second = self.recorder.calls
        self.assertEqual(first.params, {'max_depth': '16', 'pagelen': '100'})
        self.assertEqual(second.params, {'max_depth': '16', 'pagelen': '100', 'page': '2'})
        self.assert_cloud_calls()

    def test_a_next_elsewhere_is_not_followed(self):
        for hostile in (cloud_next(2, origin='https://evil.example'),
                        cloud_next(2, path='/2.0/repositories/other-ws/x/src/abc/'),
                        cloud_next(2, origin='https://user@api.bitbucket.org')):
            with self.subTest(next=hostile):
                self.recorder.calls.clear()
                self.recorder.on('GET', self.src(), Answer(200, cloud_entries('a.txt', next_url=hostile)))
                with self.assertLogs('services.integrations.scm.bitbucket', level='WARNING'):
                    self.assertEqual(self.cloud().list_tree(CLOUD_REPO, SHA), (['a.txt'], True))
                self.assertEqual(len(self.recorder.calls), 1)

    def test_a_directory_at_the_depth_limit_cuts_the_list(self):
        deep = '/'.join(f'd{n}' for n in range(16))
        self.recorder.on('GET', self.src(), Answer(200, cloud_entries('a.txt', directories=(deep, 'src'))))
        self.assertEqual(self.cloud().list_tree(CLOUD_REPO, SHA), (['a.txt'], True))

    def test_the_page_and_entry_caps(self):
        # The second page still names a next one: the cap stops before it.
        self.recorder.on('GET', self.src(), *[Answer(200, cloud_entries(f'f{n}.txt', next_url=cloud_next(n + 2)))
                                              for n in range(2)])
        with patch('services.integrations.scm.bitbucket.CLOUD_TREE_MAX_PAGES', 2):
            self.assertEqual(self.cloud().list_tree(CLOUD_REPO, SHA), (['f0.txt', 'f1.txt'], True))
        self.assertEqual(len(self.recorder.calls), 2)
        self.recorder.on('GET', self.src(), Answer(200, cloud_entries('a', 'b', 'c', 'd')))
        with patch('services.integrations.scm.bitbucket.TREE_MAX_ENTRIES', 3):
            self.assertEqual(self.cloud().list_tree(CLOUD_REPO, SHA), (['a', 'b', 'c'], True))

    def test_near_the_hourly_limit_the_walk_stops(self):
        self.recorder.on('GET', self.src(), Answer(200, cloud_entries('a.txt', next_url=cloud_next(2)),
                                                   {'X-RateLimit-NearLimit': 'true'}))
        self.assertEqual(self.cloud().list_tree(CLOUD_REPO, SHA), (['a.txt'], True))
        self.assertEqual(len(self.recorder.calls), 1)

    def test_a_refusal_or_no_sha_is_an_empty_cut_list(self):
        self.recorder.on('GET', self.src(), Answer(404, {'type': 'error'}), Answer(200, {'unexpected': True}))
        scm = self.cloud()
        with self.assertLogs('services.integrations.scm.bitbucket', level='WARNING'):
            self.assertEqual(scm.list_tree(CLOUD_REPO, SHA), ([], True))
            self.assertEqual(scm.list_tree(CLOUD_REPO, SHA), ([], True))
        calls = len(self.recorder.calls)
        self.assertEqual(scm.list_tree(CLOUD_REPO, 'main'), ([], True))
        self.assertEqual(scm.list_tree('another-ws/x', SHA), ([], True))
        self.assertEqual(len(self.recorder.calls), calls)


class DataCenterListTreeTest(_ProviderCase):

    def page(self, *paths, start=0, next_start=None):
        body = {'size': len(paths), 'limit': 1000, 'start': start, 'isLastPage': next_start is None,
                'values': list(paths)}
        if next_start is not None:
            body['nextPageStart'] = next_start
        return body

    def test_every_path_over_pages(self):
        self.recorder.on('GET', f'{DC_BASE}/files', Answer(200, self.page('pom.xml', 'src/a.py', next_start=2)),
                         Answer(200, self.page('web/package.json', start=2)))
        self.assertEqual(self.dc().list_tree(DC_REPO, SHA), (['pom.xml', 'src/a.py', 'web/package.json'], False))
        self.assertEqual([call.params for call in self.recorder.calls],
                         [{'at': SHA.lower(), 'limit': '1000', 'start': '0'},
                          {'at': SHA.lower(), 'limit': '1000', 'start': '2'}])
        self.assert_dc_calls()

    def test_a_page_that_does_not_advance_or_the_caps_cut_the_list(self):
        self.recorder.on('GET', f'{DC_BASE}/files', Answer(200, self.page('a', next_start=0)))
        self.assertEqual(self.dc().list_tree(DC_REPO, SHA), (['a'], True))
        self.recorder.on('GET', f'{DC_BASE}/files', *[Answer(200, self.page(f'f{n}', start=n, next_start=n + 1))
                                                      for n in range(2)])
        with patch('services.integrations.scm.bitbucket.TREE_MAX_PAGES', 2):
            self.assertEqual(self.dc().list_tree(DC_REPO, SHA), (['f0', 'f1'], True))
        self.recorder.on('GET', f'{DC_BASE}/files', Answer(200, self.page('a', 'b', 'c')))
        with patch('services.integrations.scm.bitbucket.TREE_MAX_ENTRIES', 2):
            self.assertEqual(self.dc().list_tree(DC_REPO, SHA), (['a', 'b'], True))

    def test_a_refusal_is_an_empty_cut_list(self):
        self.recorder.on('GET', f'{DC_BASE}/files', Answer(401, {'errors': []}))
        with self.assertLogs('services.integrations.scm.bitbucket', level='WARNING'):
            self.assertEqual(self.dc().list_tree(DC_REPO, SHA), ([], True))


# -- files ------------------------------------------------------------------------------------------------------------

class CloudGetFileTest(_ProviderCase):

    def path(self, ref=None, file_path='app/views.py'):
        return f'{CLOUD_BASE}/src/{ref or SHA.lower()}/{file_path}'

    def test_the_raw_text_at_a_commit(self):
        self.recorder.on('GET', self.path(), Answer(200, FILE_BODY, {'Content-Type': 'text/x-python'}))
        self.assertEqual(self.cloud().get_file(CLOUD_REPO, 'app/views.py', SHA), FILE_BODY)
        (call,) = self.recorder.calls
        self.assertNotEqual(call.headers.get('accept'), 'application/json')
        self.assertEqual(call.params, {})
        self.assert_cloud_calls()

    def test_a_json_file_is_its_text_a_directory_listing_is_none(self):
        listing = cloud_entries('app/a.py', directories=('app/sub',))
        self.recorder.on('GET', self.path(file_path='package.json'),
                         Answer(200, '{"name": "x", "values": [1]}', {'Content-Type': 'application/json'}))
        self.recorder.on('GET', self.path(file_path='app'), Answer(200, listing))
        scm = self.cloud()
        self.assertEqual(scm.get_file(CLOUD_REPO, 'package.json', SHA), '{"name": "x", "values": [1]}')
        self.assertIsNone(scm.get_file(CLOUD_REPO, 'app', SHA))

    def test_the_text_is_cut_at_one_mebibyte(self):
        self.recorder.on('GET', self.path(file_path='big.txt'), Answer(200, 'x' * (1024 * 1024 + 4096), TEXT))
        self.assertEqual(len(self.cloud().get_file(CLOUD_REPO, 'big.txt', SHA)), 1024 * 1024)

    def test_an_lfs_redirect_is_not_followed(self):
        self.recorder.on('GET', self.path(file_path='model.bin'), Answer(301, '', {
            'Location': 'https://media-api.atlassian.com/file/x/binary?token=abc'}))
        self.assertIsNone(self.cloud().get_file(CLOUD_REPO, 'model.bin', SHA))
        self.assertEqual(len(self.recorder.calls), 1)

    def test_missing_refused_and_failed_are_none(self):
        self.recorder.on('GET', self.path(file_path='a.py'), Answer(404, {'type': 'error'}),
                         Answer(403, {'type': 'error'}), Answer(500, {'type': 'error'}))
        scm = self.cloud()
        self.assertIsNone(scm.get_file(CLOUD_REPO, 'a.py', SHA))
        with self.assertLogs('services.integrations.scm.bitbucket', level='WARNING'):
            self.assertIsNone(scm.get_file(CLOUD_REPO, 'a.py', SHA))
            self.assertIsNone(scm.get_file(CLOUD_REPO, 'a.py', SHA))

    def test_the_ref_is_one_segment_and_head_is_the_default_branch(self):
        self.recorder.on('GET', self.path('feature%2Flogin', 'a.py'), Answer(200, FILE_BODY, TEXT))
        self.recorder.on('GET', self.path('HEAD', 'a.py'), Answer(200, FILE_BODY, TEXT), Answer(200, FILE_BODY, TEXT))
        scm = self.cloud()
        self.assertEqual(scm.get_file(CLOUD_REPO, 'a.py', 'feature/login'), FILE_BODY)
        self.assertEqual(scm.get_file(CLOUD_REPO, 'a.py', 'HEAD'), FILE_BODY)
        self.assertEqual(scm.get_file(CLOUD_REPO, '/a.py', None), FILE_BODY)

    def test_names_are_encoded_per_segment(self):
        self.recorder.on('GET', self.path(file_path='docs/read%20me%23.md'), Answer(200, FILE_BODY, TEXT))
        self.assertEqual(self.cloud().get_file(CLOUD_REPO, 'docs/read me#.md', SHA), FILE_BODY)

    def test_a_path_that_cannot_be_pointed_at_is_not_asked(self):
        scm = self.cloud()
        for path in ('', '../etc/passwd', 'a/../b', 'https://evil.example/x'):
            with self.subTest(path=path):
                self.assertIsNone(scm.get_file(CLOUD_REPO, path, SHA))
        self.assertIsNone(scm.get_file('another-ws/payments-api', 'a.py', SHA))
        self.assertIsNone(scm.get_file(CLOUD_REPO, 'a.py', 'a/../b'))
        self.assertEqual(self.recorder.calls, [])


class DataCenterGetFileTest(_ProviderCase):

    def test_the_raw_text_at_a_ref(self):
        self.recorder.on('GET', f'{DC_BASE}/raw/app/views.py', Answer(200, FILE_BODY, TEXT),
                         Answer(200, FILE_BODY, TEXT))
        scm = self.dc()
        self.assertEqual(scm.get_file(DC_REPO, '/app/views.py', SHA), FILE_BODY)
        self.assertEqual(scm.get_file(DC_REPO, 'app/views.py', 'release/1.2'), FILE_BODY)
        self.assertEqual([call.params for call in self.recorder.calls],
                         [{'at': SHA.lower()}, {'at': 'release/1.2'}])
        self.assertNotEqual(self.recorder.calls[0].headers.get('accept'), 'application/json')
        self.assert_dc_calls()

    def test_the_default_branch_has_no_at(self):
        self.recorder.on('GET', f'{DC_BASE}/raw/a.py', Answer(200, FILE_BODY, TEXT))
        self.assertEqual(self.dc().get_file(DC_REPO, 'a.py', 'HEAD'), FILE_BODY)
        self.assertEqual(self.recorder.calls[0].params, {})

    def test_the_cut_a_sign_in_page_and_a_missing_file(self):
        self.recorder.on('GET', f'{DC_BASE}/raw/big.txt', Answer(200, 'y' * (1024 * 1024 + 1), TEXT))
        self.recorder.on('GET', f'{DC_BASE}/raw/a.py', Answer(200, '<!DOCTYPE html><html>Log in</html>',
                                                               {'Content-Type': 'text/html;charset=UTF-8'}),
                         Answer(302, '', {'Location': f'{DC_WEB}/login'}), Answer(404, {'errors': []}))
        scm = self.dc()
        self.assertEqual(len(scm.get_file(DC_REPO, 'big.txt', SHA)), 1024 * 1024)
        with self.assertLogs('services.integrations.scm.bitbucket', level='WARNING'):
            self.assertIsNone(scm.get_file(DC_REPO, 'a.py', SHA))
            self.assertIsNone(scm.get_file(DC_REPO, 'a.py', SHA))
        self.assertIsNone(scm.get_file(DC_REPO, 'a.py', SHA))
        self.assertEqual(len(self.recorder.calls), 4)


# -- the path rule ----------------------------------------------------------------------------------------------------

class CanonicalPathTest(unittest.TestCase):
    """`bitbucket.canonical_path`: the one form a scan and AI review keep (Cloud `<ws>/<repo>`, Data Center
    `<KEY>/<slug>`, a personal repository `~<user>/<slug>`)."""

    def test_cloud(self):
        from services.integrations.scm.bitbucket import canonical_path
        cloud = cloud_connection()
        for path, expected in (('octo-corp/payments-api', CLOUD_REPO), ('Octo-Corp/Payments-API.git', CLOUD_REPO),
                               ('octo-corp/payments-api/src/main/app.py', CLOUD_REPO),
                               ('another-ws/payments-api', None), ('octo-corp', None),
                               ('octo-corp/payments-api/wiki', None)):
            with self.subTest(path=path):
                self.assertEqual(canonical_path(cloud, path), expected)
        self.assertIsNone(canonical_path(cloud, CLOUD_REPO, 'api.bitbucket.org'))

    def test_data_center(self):
        from services.integrations.scm.bitbucket import canonical_path
        dc = dc_connection()
        for path, expected in (('bitbucket/projects/PAY/repos/payments-api', DC_REPO),
                               ('bitbucket/projects/pay/repos/payments-api/browse/src', DC_REPO),
                               ('bitbucket/scm/pay/payments-api.git', DC_REPO),
                               ('bitbucket/users/john.smith/repos/sandbox', '~john.smith/sandbox'),
                               ('bitbucket/scm/~john.smith/sandbox.git', '~john.smith/sandbox'),
                               ('bitbucket/users/j-doe_2/repos/sandbox', '~j-doe_2/sandbox'),
                               ('bitbucket/scm/~JOHN.SMITH/sandbox', '~john.smith/sandbox'),
                               ('bitbucket/users/../repos/x', None), ('bitbucket/scm/~../x', None),
                               ('bitbucket/scm/~a b/x', None), ('projects/PAY/repos/payments-api', None),
                               ('other/scm/pay/payments-api', None), ('bitbucket/projects/9AY/repos/x', None)):
            with self.subTest(path=path):
                self.assertEqual(canonical_path(dc, path), expected)
        self.assertIsNone(canonical_path(dc, 'bitbucket/scm/pay/payments-api', 'elsewhere.example'))

    def test_a_dotted_personal_key_is_a_discovered_repository(self):
        from services.integrations.scm.bitbucket import repository_info
        body = {'slug': 'sandbox', 'id': 15, 'name': 'sandbox', 'state': 'AVAILABLE', 'public': False,
                'project': {'key': '~JOHN.SMITH', 'name': 'John Smith', 'type': 'PERSONAL'}}
        info = repository_info(body, dc_connection())
        self.assertEqual((info.full_path, info.personal, info.web_url),
                         ('~john.smith/sandbox', True, f'{DC_WEB}/users/john.smith/repos/sandbox'))

    def test_the_provider_reads_the_canonical_form(self):
        from services.integrations.scm.bitbucket import BitbucketScmProvider
        dc = BitbucketScmProvider(dc_connection(), None, secret=DC_TOKEN)
        self.assertEqual(dc.clone_url(DC_REPO), f'{DC_WEB}/scm/pay/payments-api.git')
        self.assertEqual(dc.clone_url('~john.smith/sandbox'), f'{DC_WEB}/scm/~john.smith/sandbox.git')
        cloud = BitbucketScmProvider(cloud_connection(), None, secret=API_TOKEN)
        self.assertEqual(cloud.clone_url(CLOUD_REPO), 'https://bitbucket.org/octo-corp/payments-api.git')


# -- AI review: both paths read the file through the Bitbucket connection -----------------------------------------------

class AiReviewReadsFromBitbucketTest(unittest.TestCase):
    """`_perform_review` and `_perform_batch_review` with a saved Bitbucket connection: the Environment's address is
    on bitbucket.org (or a Data Center installation), the file is read at the scanned commit, in exactly one request."""

    PRODUCT = 'payments-payments-api'
    COMMIT = '0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c'

    def setUp(self):
        patcher = patch.dict(os.environ, LEGACY_ENV)
        patcher.start()
        self.addCleanup(patcher.stop)
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        from models import db as database
        self.db = database
        self.addCleanup(database.session.remove)
        from services.migration_service import run_migrations
        run_migrations(self.app)
        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('OPENAI_API_KEY', 'fake-key-for-test')
        settings.set('AI_REVIEW_ENABLED', '1')
        import services.ai_review_service as ai_review
        ai_review._sweep_in_progress = False
        _no_pacing_and_a_public_address(self)
        self.rec = Recorder().install(self)

    def saved(self, edition='cloud'):
        from models import SystemSetting
        from models.native import NativeIntegrationConnection
        if edition == 'cloud':
            fields = dict(web_url='https://bitbucket.org/octo-corp', host='bitbucket.org',
                          auth_kind='bitbucket_api_token')
            secret = API_TOKEN
        else:
            fields = dict(web_url=DC_WEB, host=DC_HOST, auth_kind='bitbucket_http_token')
            secret = DC_TOKEN
        row = NativeIntegrationConnection(provider='bitbucket', edition=edition, name=f'Bitbucket {edition}',
                                          enabled=True, scm_enabled=True, issues_enabled=False, **fields)
        self.db.session.add(row)
        self.db.session.flush()
        row.secret_setting_key = f'INTEGRATION_CONNECTION_{row.id}_SECRET'
        self.db.session.add(SystemSetting(key=row.secret_setting_key, value=secret, is_secret=True))
        self.db.session.commit()
        return row

    def finding(self, uri, product=None):
        from models.native import (NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeScanTool,
                                   NativeTest)
        product = product or self.PRODUCT
        portfolio = NativeProduct(name=f'{product} portfolio')
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name=product, prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(name='main', product_id=project.id, source_code_management_uri=uri)
        tool = NativeScanTool(name=f'intg08c SARIF {product}')
        self.db.session.add_all([env, tool])
        self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today(),
                          commit_hash=self.COMMIT)
        self.db.session.add(test)
        self.db.session.flush()
        finding = NativeFinding(test_id=test.id, title='SQLi', severity='High', date=date.today(), active=True,
                                risk_level='medium', file_path='/workspace/src/app/views.py', line=2)
        self.db.session.add(finding)
        self.db.session.commit()
        return finding.id

    def review(self, finding_id, *, batch=False):
        from services import ai_review_service
        prompts = []

        def model(prompt, **kwargs):
            prompts.append(prompt)
            return ai_review_service.LLMReviewResult('confirmed', 'Looks real.', 'test-model')

        with patch.object(ai_review_service, '_call_llm', side_effect=model), \
                patch.object(ai_review_service, '_send_result_email', return_value=True):
            if batch:
                ai_review_service._perform_batch_review(self.app, [{'id': finding_id}], self.PRODUCT)
            else:
                ai_review_service._perform_review(self.app, finding_id, 'false_p', 'user@example.com', 'User',
                                                  'not reachable', False)
        return prompts

    def test_the_resolved_repository_is_the_bitbucket_connection_and_its_path(self):
        cloud, dc = self.saved('cloud'), self.saved('self_hosted')
        service = self.app.config['FINDINGS_SERVICE']
        for number, (uri, row, path) in enumerate((
                ('https://bitbucket.org/octo-corp/payments-api', cloud, CLOUD_REPO),
                ('https://bitbucket.org/octo-corp/payments-api.git', cloud, CLOUD_REPO),
                (f'{DC_WEB}/projects/PAY/repos/payments-api', dc, DC_REPO),
                (f'{DC_WEB}/scm/pay/payments-api.git', dc, DC_REPO),
                (f'{DC_WEB}/users/john.smith/repos/sandbox', dc, '~john.smith/sandbox'))):
            with self.subTest(uri=uri):
                product = f'bitbucket-{number}'
                self.finding(uri, product=product)
                repository = service.resolve_repository(product)
                self.assertEqual((repository.connection.id, repository.path), (row.id, path))
        self.assertEqual(self.rec.calls, [])

    def test_another_workspace_or_context_path_is_no_repository(self):
        self.saved('cloud')
        self.saved('self_hosted')
        for number, uri in enumerate(('https://bitbucket.org/other-ws/payments-api',
                                      'https://bitbucket.org/octo-corp/payments-api/wiki/Home',
                                      f'https://{DC_HOST}/other/projects/PAY/repos/payments-api',
                                      f'{DC_WEB}/projects/PAY')):
            with self.subTest(uri=uri):
                product = f'elsewhere-{number}'
                self.finding(uri, product=product)
                self.assertIsNone(self.app.config['FINDINGS_SERVICE'].resolve_repository(product))
        self.assertEqual(self.rec.calls, [])

    def test_the_interactive_review_reads_a_cloud_file_in_one_request(self):
        self.saved('cloud')
        fid = self.finding('https://bitbucket.org/octo-corp/payments-api')
        self.rec.on('GET', f'{CLOUD_BASE}/src/{self.COMMIT}/app/views.py', Answer(200, FILE_BODY, TEXT))
        prompts = self.review(fid)
        (call,) = self.rec.calls
        self.assertEqual((call.method, call.host), ('GET', CLOUD_HOST))
        self.assertTrue(call.credential_is('Authorization', f'Bearer {API_TOKEN}'))
        (prompt,) = prompts
        self.assertIn('INTG08C-FILE-BODY', prompt)

    def test_the_batch_review_reads_a_data_center_file_in_one_request(self):
        self.saved('self_hosted')
        fid = self.finding(f'{DC_WEB}/projects/PAY/repos/payments-api')
        self.rec.on('GET', f'{DC_BASE}/raw/app/views.py', Answer(200, FILE_BODY, TEXT))
        prompts = self.review(fid, batch=True)
        (call,) = self.rec.calls
        self.assertEqual((call.method, call.host, call.params), ('GET', DC_HOST, {'at': self.COMMIT}))
        self.assertTrue(call.credential_is('Authorization', f'Bearer {DC_TOKEN}'))
        self.assertEqual(len(prompts), 1)
        self.assertIn('INTG08C-FILE-BODY', prompts[0])


# -- manual scans --------------------------------------------------------------------------------------------------

class ManualScanOnBitbucketTest(ManualScanTestBase):

    def setUp(self):
        patcher = patch.dict(os.environ, LEGACY_ENV)
        patcher.start()
        self.addCleanup(patcher.stop)
        super().setUp()
        _no_pacing_and_a_public_address(self)
        self.enable_manual_scans(GITLAB_URL='', MANUAL_SCAN_CLONE_TOKEN='')
        self.cloud_row = self.saved('cloud')
        self.dc_row = self.saved('self_hosted')
        self.recorder = Recorder().install(self)

    def saved(self, edition):
        from models import SystemSetting
        from models.native import NativeIntegrationConnection
        if edition == 'cloud':
            fields = dict(web_url='https://bitbucket.org/octo-corp', host='bitbucket.org',
                          auth_kind='bitbucket_api_token')
            secret = API_TOKEN
        else:
            fields = dict(web_url=DC_WEB, host=DC_HOST, auth_kind='bitbucket_http_token')
            secret = DC_TOKEN
        row = NativeIntegrationConnection(provider='bitbucket', edition=edition, name=f'Bitbucket {edition}',
                                          enabled=True, scm_enabled=True, issues_enabled=False, **fields)
        db.session.add(row)
        db.session.flush()
        row.secret_setting_key = f'INTEGRATION_CONNECTION_{row.id}_SECRET'
        db.session.add(SystemSetting(key=row.secret_setting_key, value=secret, is_secret=True))
        db.session.commit()
        return row

    def point_at(self, uri):
        self.environment.source_code_management_uri = uri
        db.session.commit()

    def test_addresses_outside_the_path_rule_are_refused_before_anything_is_sent(self):
        from services import manual_scan_service as ms
        for uri in ('https://bitbucket.org/other-ws/payments-api',
                    'https://bitbucket.org/octo-corp/payments-api/wiki/Home',
                    f'https://{DC_HOST}/other/projects/PAY/repos/payments-api',
                    f'{DC_WEB}/projects/PAY/settings'):
            with self.subTest(uri=uri):
                self.point_at(uri)
                with self.assertRaises(ms.ScmTargetError) as caught:
                    ms.resolve_scm_target(self.environment, settings=ms.get_settings())
                self.assertIn('Bitbucket', str(caught.exception))
        self.assertEqual(self.recorder.calls, [])

    def test_the_addresses_are_kept_in_one_form(self):
        from services import manual_scan_service as ms
        for uri, host, path, row in (
                ('https://bitbucket.org/octo-corp/payments-api', 'bitbucket.org', CLOUD_REPO, self.cloud_row),
                ('https://bitbucket.org/octo-corp/payments-api.git', 'bitbucket.org', CLOUD_REPO, self.cloud_row),
                (f'{DC_WEB}/projects/PAY/repos/payments-api', DC_HOST, DC_REPO, self.dc_row),
                (f'{DC_WEB}/projects/pay/repos/payments-api/browse', DC_HOST, DC_REPO, self.dc_row),
                (f'{DC_WEB}/scm/pay/payments-api.git', DC_HOST, DC_REPO, self.dc_row),
                (f'{DC_WEB}/users/john.smith/repos/sandbox', DC_HOST, '~john.smith/sandbox', self.dc_row)):
            with self.subTest(uri=uri):
                self.point_at(uri)
                target = ms.resolve_scm_target(self.environment, settings=ms.get_settings())
                self.assertEqual((target['uri'], target['host'], target['project_path'], target['connection_id']),
                                 (uri, host, path, row.id))

    def test_the_ref_is_resolved_and_the_tree_read_from_data_center(self):
        from models.manual_scan import ManualScanJob
        self.point_at(f'{DC_WEB}/projects/PAY/repos/payments-api')
        self.recorder.on('GET', f'{DC_BASE}/branches', Answer(200, dc_branches(('main', SHA))))
        self.recorder.on('GET', f'{DC_BASE}/files', Answer(200, {
            'size': 2, 'isLastPage': True, 'values': ['package-lock.json', 'src/app.js']}))
        job = self.enqueue(scanners=['Trivy'], gitlab_service=None)
        self.assertIsInstance(job, ManualScanJob)
        self.assertEqual((job.commit_sha, job.scm_host, job.scm_project_path, job.scm_uri),
                         (SHA.lower(), DC_HOST, DC_REPO, f'{DC_WEB}/projects/PAY/repos/payments-api'))
        self.assertEqual([path for _m, path in self.recorder.paths()], [f'{DC_BASE}/branches', f'{DC_BASE}/files'])

    def test_the_ref_is_resolved_and_the_tree_read_from_cloud(self):
        self.point_at('https://bitbucket.org/octo-corp/payments-api')
        self.recorder.on('GET', f'{CLOUD_BASE}/refs/branches/main', Answer(200, branch('main', SHA)))
        self.recorder.on('GET', f'{CLOUD_BASE}/src/{SHA.lower()}/', Answer(200, cloud_entries('package-lock.json')))
        job = self.enqueue(scanners=['Trivy'], gitlab_service=None)
        self.assertEqual((job.commit_sha, job.scm_project_path), (SHA.lower(), CLOUD_REPO))

    def test_an_unknown_ref_is_refused_with_a_bitbucket_sentence(self):
        from services import manual_scan_scm_service as scm
        self.point_at('https://bitbucket.org/octo-corp/payments-api')
        self.recorder.on('GET', f'{CLOUD_BASE}/refs/branches/nope', Answer(404, {'type': 'error'}))
        self.recorder.on('GET', f'{CLOUD_BASE}/refs/tags/nope', Answer(404, {'type': 'error'}))
        with self.assertRaises(scm.ScmLookupError) as caught:
            self.enqueue(scanners=['Trivy'], ref='nope', gitlab_service=None)
        self.assertIn('Bitbucket connection', str(caught.exception))
        self.assertNotIn('GitLab', str(caught.exception))

    def test_a_disabled_connection_reads_nothing(self):
        from services import manual_scan_scm_service as scm
        with patch('services.integrations.connections.usable', return_value=False):
            with self.assertRaises(scm.ScmLookupError):
                scm._gitlab_client(None, host='bitbucket.org')
        self.assertIsInstance(scm._gitlab_client(None, host=DC_HOST), scm.ProviderScmClient)
        self.assertEqual(self.recorder.calls, [])


if __name__ == '__main__':
    logging.basicConfig()
    unittest.main()
