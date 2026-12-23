"""sec-082b, the integration transport part of the 0.8.2 train review (review082b): each finding with the test that
failed before its fix.

- L3: an Environment address on plain http (not loopback) or on another port than its connection's was cloned with
  the connection's token. `resolve_scm_target` refuses both; an Azure DevOps scan clones the connection's own address
  (`CLONE_URL_PROVIDERS`), so an Environment on `<org>.visualstudio.com` is cloned from `dev.azure.com` (L8).
- L5: `IntegrationHttp` read any answer whole. It reads at most `RESPONSE_MAX_BYTES` (a caller may name more),
  `ERROR_BODY_MAX_BYTES` of a refusal, and gives each attempt `REQUEST_DEADLINE_SECONDS` to its last byte. The
  urllib legacy paths read capped too.
- L6: discovery fetched every posted repository id. More than `DISCOVERY_MAX_SELECTED` is refused before a request.
- L7: the dependency walk's cursor, kept lists and hold, and a connection's cool-down and loop hold, lived in one
  process. They are in the shared cache (Valkey in production) now, with a TTL; without an application context they
  stay in the process, as before.
- L9: the legacy GitHub tracker followed redirects with its token.
- I5, I6, I11, I12: the Entra token client's redactor, a cool-down after a token failure, queries out of transport
  log lines, no CA bundle on a Jira Cloud connection.

Nothing leaves the machine: requests are recorded at `Session.send`, DNS is a stub.
"""
import io
import os
import sys
import time
import unittest
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import patch

import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support
from tests.integrations.recorder import Answer, Recorder

TOKEN = 'glpat-SEC082B-TRANSPORT-TOKEN'
API = 'https://gitlab.example.com/api/v4'
PROXY_VARIABLES = ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY', 'http_proxy', 'https_proxy', 'all_proxy',
                   'no_proxy', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE')
PUBLIC_ADDRESS = '203.0.113.29'


def _no_proxies(test_case):
    patcher = patch.dict(os.environ, {name: '' for name in PROXY_VARIABLES})
    patcher.start()
    test_case.addCleanup(patcher.stop)


def _connection(api_url=API, *, provider='gitlab', id=3, auth_kind='private_token'):  # noqa: A002
    return SimpleNamespace(provider=provider, id=id, api_url=api_url, auth_kind=auth_kind, ca_bundle_pem=None,
                           legacy=False)


def _http(connection=None, **kwargs):
    from services.integrations.http import IntegrationHttp
    kwargs.setdefault('secret', TOKEN)
    kwargs.setdefault('sleep', lambda seconds: None)
    return IntegrationHttp(connection or _connection(), **kwargs)


class _SlowBody:
    """A response body that hands out `chunks` one read at a time, moving `clock` on by `step` seconds per read."""

    def __init__(self, chunks, clock, step):
        self.chunks, self.clock, self.step = list(chunks), clock, step

    def read(self, size=-1, **kwargs):
        self.clock[0] += self.step
        return self.chunks.pop(0) if self.chunks else b''

    def close(self):
        pass


# -- L3: the Environment address ------------------------------------------------------------------------------------

class ScanTargetAddressTest(unittest.TestCase):
    """No database: the address check alone, with one GitLab connection on the given address."""

    def resolve(self, uri, gitlab_host='https://gitlab.example.com'):
        from services import manual_scan_service as ms
        return ms.resolve_scm_target(SimpleNamespace(source_code_management_uri=uri), gitlab_host=gitlab_host)

    def refusal(self, uri, **kwargs):
        from services.manual_scan_service import ScmTargetError
        with self.assertRaises(ScmTargetError) as caught:
            self.resolve(uri, **kwargs)
        return str(caught.exception)

    def test_plain_http_to_a_host_that_is_not_loopback_is_refused(self):
        sentence = self.refusal('http://gitlab.example.com/ns/proj')
        self.assertIn('https', sentence)

    def test_another_port_than_the_connections_is_refused(self):
        for uri in ('https://gitlab.example.com:8443/ns/proj', 'https://gitlab.example.com:80/ns/proj'):
            with self.subTest(uri=uri):
                self.assertIn('port', self.refusal(uri))

    def test_the_connections_own_port_written_out_is_the_same_address(self):
        self.assertEqual(self.resolve('https://gitlab.example.com:443/ns/proj')['project_path'], 'ns/proj')
        self.assertEqual(self.resolve('https://gitlab.example.com/ns/proj')['project_path'], 'ns/proj')

    def test_a_connection_on_another_port_takes_that_port_only(self):
        host = 'https://gitlab.example.com:8443'
        self.assertEqual(self.resolve('https://gitlab.example.com:8443/ns/proj', gitlab_host=host)['host'],
                         'gitlab.example.com')
        self.assertIn('port', self.refusal('https://gitlab.example.com/ns/proj', gitlab_host=host))

    def test_loopback_may_be_plain_http_on_the_connections_port(self):
        host = 'http://127.0.0.1:8929'
        self.assertEqual(self.resolve('http://127.0.0.1:8929/ns/proj', gitlab_host=host)['project_path'], 'ns/proj')
        self.assertIn('port', self.refusal('http://127.0.0.1:9000/ns/proj', gitlab_host=host))

    def test_azure_devops_clones_the_connections_own_address(self):
        from services.scan_runner_service import CLONE_URL_PROVIDERS
        self.assertEqual(CLONE_URL_PROVIDERS, {'bitbucket', 'azure_devops'})


# -- L5: what is read of an answer ----------------------------------------------------------------------------------

class ResponseCapTest(unittest.TestCase):

    def setUp(self):
        _no_proxies(self)
        self.rec = Recorder().install(self)

    def http(self, **kwargs):
        http = _http(**kwargs)
        self.addCleanup(http.close)
        return http

    def test_the_constants(self):
        from services.integrations import http
        self.assertEqual((http.RESPONSE_MAX_BYTES, http.ERROR_BODY_MAX_BYTES, http.REQUEST_DEADLINE_SECONDS),
                         (8 * 1024 * 1024, 64 * 1024, 60))

    def test_an_answer_over_the_cap_is_refused_not_cut(self):
        from services.integrations.http import IntegrationRequestError
        self.rec.on('GET', '/api/v4/big', Answer(200, b'x' * 2049))
        self.rec.on('GET', '/api/v4/fits', Answer(200, b'y' * 2048))
        with patch('services.integrations.http.RESPONSE_MAX_BYTES', 2048):
            http = self.http()
            with self.assertLogs('services.integrations.http', level='WARNING') as logs:
                with self.assertRaises(IntegrationRequestError) as caught:
                    http.get('/big')
            self.assertEqual(http.get('/fits').content, b'y' * 2048)
        self.assertRegex(str(caught.exception), r'\(reference [0-9a-f]{12}\)\.$')
        self.assertNotIn('xxxx', str(caught.exception))
        self.assertTrue(any('2048' in line for line in logs.output), logs.output)

    def test_a_caller_may_name_a_larger_limit(self):
        self.rec.on('GET', '/api/v4/tree', Answer(200, b'z' * 4096))
        with patch('services.integrations.http.RESPONSE_MAX_BYTES', 2048):
            self.assertEqual(len(self.http().get('/tree', max_bytes=8192).content), 4096)

    def test_a_refusals_body_is_read_up_to_64_kib(self):
        from services.integrations.http import ERROR_BODY_MAX_BYTES
        self.rec.on('GET', '/api/v4/err', Answer(500, b'e' * (ERROR_BODY_MAX_BYTES * 3)))
        http = self.http()
        response = http.get('/err')
        self.assertEqual(len(response.content), ERROR_BODY_MAX_BYTES)
        with self.assertLogs('services.integrations.http', level='WARNING'):
            failure = http.failure(response, 'SEC082B')
        self.assertEqual(failure.status, 500)

    def test_a_streamed_refusal_is_read_up_to_64_kib_and_a_streamed_200_is_left_to_the_caller(self):
        from services.integrations.http import ERROR_BODY_MAX_BYTES
        clock = [0.0]

        def send(session, request, **kwargs):
            response = requests.Response()
            response.status_code = 404 if request.url.endswith('/missing') else 200
            response.raw = _SlowBody([b'n' * 65536] * 4, clock, 0)
            response.request, response.url = request, request.url
            return response
        with patch('requests.sessions.Session.send', new=send):
            http = self.http()
            refused = http.get('/missing', stream=True)
            self.assertEqual(len(refused.content), ERROR_BODY_MAX_BYTES)
            ok = http.get('/file', stream=True)
            self.assertFalse(ok._content_consumed)
            ok.close()

    def test_a_body_that_drips_past_the_deadline_is_given_up(self):
        from services.integrations.http import IntegrationRequestError
        clock = [100.0]

        def send(session, request, **kwargs):
            response = requests.Response()
            response.status_code = 200
            response.raw = _SlowBody([b'{"a": 1'] * 100, clock, 15)
            response.request, response.url = request, request.url
            return response
        with patch('requests.sessions.Session.send', new=send):
            http = self.http(clock=lambda: clock[0])
            with self.assertLogs('services.integrations.http', level='WARNING'):
                with self.assertRaises(IntegrationRequestError):
                    http.get('/slow')
        self.assertLess(clock[0], 100.0 + 60 + 2 * 15)

    def test_body_text_reads_a_streamed_answer_capped(self):
        from services.integrations.http import ERROR_BODY_MAX_BYTES, body_text
        clock = [0.0]
        response = requests.Response()
        response.status_code = 200
        response.raw = _SlowBody([b'<html>' + b'h' * 70000], clock, 0)
        response.encoding = 'utf-8'
        self.assertEqual(len(body_text(response)), ERROR_BODY_MAX_BYTES)

    def test_read_capped_has_the_deadline_too(self):
        from services.integrations.http import IntegrationRequestError
        from services.integrations.scm._common import read_capped
        clock = [0.0]
        response = requests.Response()
        response.status_code = 200
        response.raw = _SlowBody([b'f' * 10] * 100, clock, 30)
        with self.assertLogs('services.integrations.http', level='WARNING'):
            with self.assertRaises(IntegrationRequestError):
                read_capped(response, 1024 * 1024, clock=lambda: clock[0])

    def test_the_legacy_urllib_read_is_capped(self):
        from services.issue_tracker import no_redirect
        data, over = no_redirect.read_capped(io.BytesIO(b'a' * 100), 64)
        self.assertEqual((len(data), over), (64, True))
        data, over = no_redirect.read_capped(io.BytesIO(b'a' * 64), 64)
        self.assertEqual((len(data), over), (64, False))


# -- L6: discovery's posted ids ---------------------------------------------------------------------------------------

class _CountingGitLab:
    DISCOVERY_MAX_PAGES = 50
    gitlab_url = 'https://gitlab.sec082b.test'

    def __init__(self):
        self.reads = 0

    def list_project_details(self, token):
        return [], False

    def get_project_detail(self, token, project_id):
        self.reads += 1
        pid = int(project_id)
        return {'id': pid, 'path_with_namespace': f'grp/p{pid}', 'namespace_full_path': 'grp', 'name': f'p{pid}',
                'web_url': f'https://gitlab.sec082b.test/grp/p{pid}', 'default_branch': 'main'}


class DiscoveryCapTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, CACHE=None)
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import User, db
        self.db = db
        admin = User(id='sec082b-admin', name='Sec Admin', email='sec082b-admin@test.example')
        admin.role, admin.locale = 'admin', 'en'
        db.session.add(admin)
        db.session.commit()
        token = patch('utils.auth.get_gitlab_token', return_value='glpat-test')
        token.start()
        self.addCleanup(token.stop)
        self.gitlab = _CountingGitLab()
        self.app.config['GITLAB_SERVICE'] = self.gitlab
        with self.client.session_transaction() as session:
            session['_user_id'] = 'sec082b-admin'
            session['_fresh'] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def test_more_than_the_cap_is_refused_before_a_request(self):
        from services.scm_discovery_service import DISCOVERY_MAX_SELECTED
        self.assertEqual(DISCOVERY_MAX_SELECTED, 100)
        response = self.client.post('/config/discover-projects',
                                    data={'project_ids': [str(i) for i in range(1, DISCOVERY_MAX_SELECTED + 2)]},
                                    follow_redirects=True)
        self.assertEqual(self.gitlab.reads, 0)
        self.assertIn('at most 100 repositories', response.get_data(as_text=True))

    def test_the_cap_itself_is_read(self):
        response = self.client.post('/config/discover-projects',
                                    data={'project_ids': [str(i) for i in range(1, 101)]})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.gitlab.reads, 100)


class DataCenterListsOncePerRequestTest(unittest.TestCase):

    def test_a_data_center_fetch_lists_once(self):
        from services.integrations.scm.base import RepositoryInfo
        from services.scm_discovery_service import BitbucketSource

        class Scm:
            lists = 0

            def list_repositories(self):
                Scm.lists += 1
                repos = [RepositoryInfo(id=str(i), full_path=f'PAY/r{i}', namespace='PAY', name=f'r{i}',
                                        web_url=f'https://bb/r{i}', default_branch='main') for i in (1, 2, 3)]
                return repos, False

            def get_repository(self, path):
                index = path.rsplit('r', 1)[-1]
                return RepositoryInfo(id=index, full_path=path, namespace='PAY', name=f'r{index}',
                                      web_url=f'https://bb/r{index}', default_branch='main')

        scm = Scm()
        scm.last_listing = {}
        source = BitbucketSource(scm, SimpleNamespace(edition='self_hosted'))
        found = source.fetch(['1', '2', '3'])
        self.assertEqual([repo.id for repo in found], ['1', '2', '3'])
        self.assertEqual(Scm.lists, 1)


# -- L7: walk state and pacing across processes ---------------------------------------------------------------------

class _FakeCache:
    """The few Flask-Caching calls the shared state makes, with the timeout each `set` was given."""

    def __init__(self):
        self.values, self.timeouts = {}, {}

    def get(self, key):
        return self.values.get(key)

    def set(self, key, value, timeout=None):
        self.values[key], self.timeouts[key] = value, timeout
        return True

    def delete(self, key):
        self.values.pop(key, None)
        return True

    def inc(self, key, delta=1):
        self.values[key] = int(self.values.get(key) or 0) + delta
        return self.values[key]


class _SharedCase(unittest.TestCase):
    """A bare application whose `CACHE` is shared by the "processes" of a test. Another process is simulated by
    clearing this module's in-process state."""

    def setUp(self):
        from flask import Flask
        from services.integrations.scm import _common, dependency_updates
        self.cache = _FakeCache()
        self.app = Flask('sec082b')
        self.app.config['CACHE'] = self.cache
        ctx = self.app.app_context()
        ctx.push()
        self.addCleanup(ctx.pop)
        for reset in (dependency_updates.reset, _common.reset_pacing):
            reset()
            self.addCleanup(reset)

    def other_process(self):
        from services.integrations.scm import _common, dependency_updates
        for state in (dependency_updates._PAGES, dependency_updates._ITEMS, dependency_updates._CURSORS,
                      dependency_updates._HOLDS, _common._PACE):
            state.clear()


class SharedWalkStateTest(_SharedCase):

    def test_cursor_items_and_hold_reach_another_process(self):
        from services.integrations.scm import dependency_updates as deps
        deps.set_cursor('41', 'grp/b')
        deps.keep_items('41', 'grp/a', [{'id': 1}])
        deps.set_hold('41', 4_102_444_800)
        self.other_process()
        self.assertEqual(deps.cursor('41'), 'grp/b')
        self.assertEqual(deps.last_items('41', 'grp/a'), [{'id': 1}])
        self.assertEqual(deps.hold_until('41'), 4_102_444_800)
        self.assertIsNone(deps.cursor('42'), 'keyed by connection')
        deps.forget('41', 'grp/a')
        deps.clear_cursor('41')
        deps.set_hold('41', None)
        self.other_process()
        self.assertEqual((deps.cursor('41'), deps.last_items('41', 'grp/a'), deps.hold_until('41')),
                         (None, None, None))

    def test_every_entry_has_a_ttl(self):
        from services.integrations.scm import dependency_updates as deps
        deps.set_cursor('41', 'grp/b')
        deps.keep_items('41', 'grp/a', [{'id': 1}])
        deps.set_hold('41', time.time() + 600)
        self.assertTrue(self.cache.values)
        for key, timeout in self.cache.timeouts.items():
            with self.subTest(key=key):
                self.assertIsInstance(timeout, int)
                self.assertGreater(timeout, 0)

    def test_reset_forgets_the_shared_state(self):
        from services.integrations.scm import dependency_updates as deps
        deps.set_cursor('41', 'grp/b')
        deps.keep_items('41', 'grp/a', [{'id': 1}])
        deps.reset('41')
        self.assertEqual((deps.cursor('41'), deps.last_items('41', 'grp/a')), (None, None))
        deps.keep_items('41', 'grp/a', [{'id': 2}])
        deps.reset()
        self.assertIsNone(deps.last_items('41', 'grp/a'))

    def test_without_a_cache_the_process_keeps_it_as_before(self):
        from services.integrations.scm import dependency_updates as deps
        before = dict(self.cache.values)
        self.app.config['CACHE'] = None
        deps.set_cursor('41', 'grp/b')
        self.assertEqual(deps.cursor('41'), 'grp/b')
        self.assertEqual(self.cache.values, before)

    def test_a_cache_that_fails_falls_back_to_the_process(self):
        from services.integrations.scm import dependency_updates as deps

        class Broken(_FakeCache):
            def get(self, key):
                raise ConnectionError('valkey is down')

            def set(self, key, value, timeout=None):
                raise ConnectionError('valkey is down')
        self.app.config['CACHE'] = Broken()
        deps.set_cursor('41', 'grp/b')
        self.assertEqual(deps.cursor('41'), 'grp/b')


class SharedPacingTest(_SharedCase):

    def test_a_cooldown_and_a_loop_hold_reach_another_process(self):
        from services.integrations.scm._common import Pacer
        Pacer('41').start_cooldown(120)
        Pacer('41').hold_loops(900)
        self.other_process()
        pacer = Pacer('41')
        self.assertGreaterEqual(pacer.cooldown_left(), 119)
        self.assertGreaterEqual(pacer.loops_held_left(), 899)
        self.assertEqual(Pacer('42').cooldown_left(), 0)
        for key, timeout in self.cache.timeouts.items():
            self.assertGreater(timeout, 0, key)

    def test_a_bitbucket_walk_cut_by_its_budget_resumes_in_another_process(self):
        from tests.test_intg_08_bitbucket_dependency_prs import API_TOKEN, _quiet, cloud_connection, cloud_page, \
            cloud_pr
        from services.integrations.scm.bitbucket import BitbucketScmProvider
        _quiet(self)
        recorder = Recorder().install(self)
        names = [f'octo-corp/repo-{index}' for index in range(3)]
        for index, name in enumerate(names):
            recorder.on('GET', f'/2.0/repositories/{name}/pullrequests',
                        Answer(200, cloud_page(cloud_pr(index + 1, 'chore(deps): x', 1))))
        with patch('services.integrations.scm.bitbucket.CLOUD_DEPENDENCY_PR_MAX_REQUESTS', 2):
            first = BitbucketScmProvider(cloud_connection(), None, secret=API_TOKEN, sleep=lambda s: None)
            self.assertEqual(len(first.list_dependency_updates(names)), 2)
            self.other_process()
            recorder.on('GET', f'/2.0/repositories/{names[0]}/pullrequests', Answer(200, cloud_page()))
            second = BitbucketScmProvider(cloud_connection(), None, secret=API_TOKEN, sleep=lambda s: None)
            found = second.list_dependency_updates(names)
        later = [call.path for call in recorder.calls[2:]]
        self.assertEqual(later[0], f'/2.0/repositories/{names[2]}/pullrequests', 'resumes at the cursor')
        # repo-1 was not reached this time: it keeps the list the first process read.
        self.assertEqual(sorted(entry['id'] for entry in found), [2, 3])


# -- L9: the legacy GitHub tracker ------------------------------------------------------------------------------------

class LegacyGitHubRedirectTest(unittest.TestCase):

    def test_a_redirect_is_not_followed_with_the_token(self):
        from services.issue_tracker import github, no_redirect
        tracker = github.GitHubTrackerService.__new__(github.GitHubTrackerService)
        tracker._connection = SimpleNamespace(api_url='https://api.github.com', legacy=True, id=None,
                                              provider='github')
        tracker._settings = None
        tracker._clock = time.time
        opened = []

        def refuse(request, timeout=None):
            opened.append(request.full_url)
            raise no_redirect.RedirectRefused(302)
        with patch('services.integrations.connections.secret_of', return_value='ghp_sec082bLegacyToken0000'), \
                patch.object(no_redirect, 'urlopen', side_effect=refuse), \
                patch('urllib.request.urlopen', side_effect=AssertionError('urllib.request.urlopen used')):
            answer = tracker._legacy_send('GET', '/repos/o/r/issues/1', 'o/r', 'SEC082B')
        self.assertEqual(opened, ['https://api.github.com/repos/o/r/issues/1'])
        self.assertEqual(answer.status, 302)
        self.assertIn('redirect', str(answer.failure))


# -- I5, I6: the Entra token client -----------------------------------------------------------------------------------

TENANT_ID = '72f988bf-86f1-41af-91ab-2d7cd011db47'
CLIENT_ID = '6731de76-14a6-49ae-97bc-6eba6914391e'
CLIENT_SECRET = 'Qx08Q~SEC082BfakeClientSecret.abcdefghijklmnop'
JWT = 'eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJzZWMwODJiIjoidG9rZW4ifQ.c2VjMDgyYnNpZ25hdHVyZQ'
TOKEN_PATH = f'/{TENANT_ID}/oauth2/v2.0/token'


def _entra(connection_id=781):
    return SimpleNamespace(provider='azure_devops', id=connection_id, key=str(connection_id), name='ADO',
                           edition='cloud', web_url='https://dev.azure.com/fabrikam', api_url=None,
                           effective_api_url='https://dev.azure.com/fabrikam', host='dev.azure.com',
                           auth_kind='entra_secret', tenant_id=TENANT_ID, app_id=CLIENT_ID, api_version=None,
                           ca_bundle_pem=None, legacy=False, updated_at=datetime(2026, 10, 5, 9, 0))


class EntraTokenClientTest(unittest.TestCase):

    def setUp(self):
        _no_proxies(self)
        from services.integrations import azure_devops_auth
        azure_devops_auth.forget_tokens()
        self.addCleanup(azure_devops_auth.forget_tokens)
        self.rec = Recorder().install(self)
        patcher = patch('services.integrations.http.time.sleep')
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_redactor_knows_the_client_secret_and_a_bearer(self):
        from services.integrations import azure_devops_auth
        error = requests.ConnectionError(f'pool said client_secret={CLIENT_SECRET} and Bearer {JWT}')
        self.rec.on('POST', TOKEN_PATH, error, error, error)
        with self.assertLogs(level='DEBUG') as logs:
            with self.assertRaises(azure_devops_auth.EntraTokenError):
                azure_devops_auth.access_token(_entra(), CLIENT_SECRET)
        text = '\n'.join(logs.output)
        self.assertNotIn(CLIENT_SECRET, text)
        self.assertNotIn(JWT, text)
        self.assertIn('***', text)

    def test_a_failure_holds_the_next_token_request_for_a_while(self):
        from services.integrations import azure_devops_auth
        self.assertEqual(azure_devops_auth.TOKEN_FAILURE_COOLDOWN_SECONDS, 60)
        now = [1_800_000_000.0]
        self.rec.on('POST', TOKEN_PATH, Answer(401, {'error': 'invalid_client', 'error_codes': [7000215]}))
        with self.assertLogs(level='WARNING'):
            with self.assertRaises(azure_devops_auth.EntraTokenError) as first:
                azure_devops_auth.access_token(_entra(), CLIENT_SECRET, clock=lambda: now[0])
            now[0] += 59
            with self.assertRaises(azure_devops_auth.EntraTokenError) as held:
                azure_devops_auth.access_token(_entra(), CLIENT_SECRET, clock=lambda: now[0])
        self.assertEqual(len(self.rec.calls), 1, 'the cool-down asks nothing')
        self.assertEqual(held.exception.failure.error_class, first.exception.failure.error_class)
        self.assertEqual(held.exception.failure.retry_after, 1)
        self.rec.on('POST', TOKEN_PATH, Answer(200, {'access_token': JWT, 'expires_in': 3599}))
        other = azure_devops_auth.access_token(_entra(782), CLIENT_SECRET, clock=lambda: now[0])
        self.assertEqual(other.token, JWT, 'another connection is not held')
        now[0] += 2
        self.rec.on('POST', TOKEN_PATH, Answer(200, {'access_token': JWT, 'expires_in': 3599}))
        self.assertEqual(azure_devops_auth.access_token(_entra(), CLIENT_SECRET, clock=lambda: now[0]).token, JWT)

    def test_a_429_holds_for_its_retry_after(self):
        from services.integrations import azure_devops_auth
        now = [1_800_000_000.0]
        self.rec.on('POST', TOKEN_PATH, *[Answer(429, {'error': 'temporarily_unavailable'}, {'Retry-After': '120'})
                                          for _ in range(3)])
        with self.assertLogs(level='WARNING'):
            with self.assertRaises(azure_devops_auth.EntraTokenError):
                azure_devops_auth.access_token(_entra(), CLIENT_SECRET, clock=lambda: now[0])
            calls = len(self.rec.calls)
            now[0] += 100
            with self.assertRaises(azure_devops_auth.EntraTokenError) as held:
                azure_devops_auth.access_token(_entra(), CLIENT_SECRET, clock=lambda: now[0])
        self.assertEqual(len(self.rec.calls), calls)
        self.assertEqual(held.exception.failure.retry_after, 20)

    def test_forget_tokens_ends_the_hold(self):
        from services.integrations import azure_devops_auth
        self.rec.on('POST', TOKEN_PATH, Answer(401, {'error': 'invalid_client'}))
        with self.assertLogs(level='WARNING'):
            with self.assertRaises(azure_devops_auth.EntraTokenError):
                azure_devops_auth.access_token(_entra(), CLIENT_SECRET)
        azure_devops_auth.forget_tokens(781)
        self.rec.on('POST', TOKEN_PATH, Answer(200, {'access_token': JWT, 'expires_in': 3599}))
        self.assertEqual(azure_devops_auth.access_token(_entra(), CLIENT_SECRET).token, JWT)


# -- I11: queries out of transport log lines --------------------------------------------------------------------------

class TransportLogQueryTest(unittest.TestCase):

    def test_the_query_of_an_address_in_the_exception_is_not_logged(self):
        from services.integrations.http import transport_failure
        exc = requests.ConnectionError(
            "HTTPSConnectionPool(host='jira.example', port=443): Max retries exceeded with url: "
            "/rest/api/3/user/assignable/search?project=SEC&query=alice%40example.com (Caused by x)")
        with self.assertLogs('services.integrations.http', level='WARNING') as logs:
            transport_failure('Jira', 'SEC082B', exc)
        text = '\n'.join(logs.output)
        self.assertNotIn('alice', text)
        self.assertIn('/rest/api/3/user/assignable/search', text)


# -- L3 and L8: an Azure DevOps scan clones the connection's address ------------------------------------------------

def _ado_clone_case():
    from tests.test_intg_07_ado_clone import _Case
    return _Case


class AzureDevOpsCloneAddressTest(_ado_clone_case()):

    def test_an_environment_on_the_legacy_host_is_cloned_from_the_connection(self):
        from tests.test_intg_07_ado_clone import PAT, checkout_args
        self.saved('azure_devops', 'dev.azure.com', PAT)
        job = self.enqueued('https://fabrikam.visualstudio.com/Payments/_git/payments-api')
        result = self.dispatch(job)
        self.assertTrue(result['dispatched'], result)
        _manifest, checkout = self.manifest_and_checkout()
        self.assertEqual(checkout['args'], checkout_args('https://dev.azure.com/fabrikam/Payments/_git/payments-api',
                                                         '--username', 'pat'))
        self.assertNotIn('visualstudio.com', repr(_manifest))


# -- I12: no CA bundle on a Jira Cloud connection -------------------------------------------------------------------

def _jira_page_case():
    from tests.test_intg_06_jira_scoped import _PageCase
    return _PageCase


class JiraCloudCaBundleTest(_jira_page_case()):

    def test_a_cloud_connection_keeps_no_bundle_site_or_gateway(self):
        self.tenant_info()
        gateway = self.save(ca_bundle_pem='-----BEGIN CERTIFICATE-----\nnot one\n-----END CERTIFICATE-----')
        self.assertIsNone(gateway.connection.ca_bundle_pem)
        site = self.save(name='Acme site', web_url='https://acme-two.atlassian.net', token_scope='site',
                         ca_bundle_pem='-----BEGIN CERTIFICATE-----\nnot one\n-----END CERTIFICATE-----')
        self.assertIsNone(site.connection.ca_bundle_pem)


if __name__ == '__main__':
    unittest.main()
