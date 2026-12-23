"""INTG-03 part A: the integrations' HTTP layer (`services/integrations/http.py`) and the shared error classes.

Nothing in production calls `IntegrationHttp` yet (part C2 moves the GitLab paths onto it); these tests pin what it
will do when something does:

- one `requests.Session` per connection, `trust_env` on (the pod's proxy and CA bundle), TLS always verified, the
  connection's own CA bundle when it has one, no redirect followed, `.netrc` never read;
- the credential header by the connection's `auth_kind` (GitLab's `auto` is today's guess from the token's form);
- the timeouts on every request (`CONNECT_TIMEOUT`, `READ_TIMEOUT`);
- retries off by default (D6); when on, reads retry 429/502/503/504 and transport failures, a POST only a 429 or a
  connection that was never made, `Retry-After` honoured within the budget;
- no credential in a log line, an error sentence or a repr (SEC-10); the provider's refusal body in the log under a
  reference, with the credential masked out of it;
- `services/issue_tracker/errors.py` re-exports the moved classes under their old names, and `provider_error` keeps
  its sentence, its class and its logger.

The socket tests run against `tests/integrations/fake_gitlab.FakeGitLabServer` on 127.0.0.1; the rest record at
`Session.send`. Nothing reaches another host.
"""
import logging
import os
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests.integrations.fake_gitlab import FakeGitLabServer
from tests.integrations.recorder import Answer, Recorder

TOKEN = 'glpat-INTG03-HTTP'
SECRET_TEXT = 'INTG03-HTTP-PROVIDER-TEXT'
REFERENCE = re.compile(r'\(reference ([0-9a-f]{12})\)\.$')
API = 'https://gitlab.example.com/api/v4'

#: The proxy variables a test sets or clears; everything else in the environment is left alone.
PROXY_VARIABLES = ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY', 'http_proxy', 'https_proxy', 'all_proxy',
                   'no_proxy', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE')


def _connection(api_url=API, *, id=3, auth_kind='private_token', ca_bundle_pem=None, legacy=False):  # noqa: A002
    return SimpleNamespace(provider='gitlab', id=id, api_url=api_url, auth_kind=auth_kind,
                           ca_bundle_pem=ca_bundle_pem, legacy=legacy)


def _http(connection=None, **kwargs):
    from services.integrations.http import IntegrationHttp
    kwargs.setdefault('secret', TOKEN)
    kwargs.setdefault('sleep', lambda seconds: None)
    return IntegrationHttp(connection or _connection(), **kwargs)


def _clean_proxy_environment(test_case, **values):
    """No proxy or CA bundle from the developer's shell, plus `values`; `NO_PROXY` for loopback unless given."""
    environment = {name: '' for name in PROXY_VARIABLES}
    environment.setdefault('NO_PROXY', '127.0.0.1,localhost')
    environment['no_proxy'] = environment['NO_PROXY']
    environment.update(values)
    patcher = patch.dict(os.environ, environment)
    patcher.start()
    test_case.addCleanup(patcher.stop)


class ErrorsMoveTest(unittest.TestCase):
    """D1, plan part A: the classes live in `services/integrations/errors.py`; the old module re-exports them."""

    OLD_NAMES = ('AUTH', 'FORBIDDEN', 'NOT_FOUND', 'ISSUE_MISSING', 'TARGET_MISSING', 'RATE_LIMITED', 'TRANSIENT',
                 'REJECTED', 'UNSUPPORTED', 'TARGET_REFUSED', 'NOT_CONFIGURED', 'UNKNOWN', 'TRACKER_WIDE',
                 'ORPHANING', 'PERMANENT_REFUSALS', 'STICKY', 'MAX_RETRY_AFTER_SECONDS', 'classify_status',
                 'parse_retry_after', 'TrackerFailure', 'error_class_of', 'retry_after_of', 'unsupported',
                 'not_configured', 'transient')

    def test_every_old_name_is_the_new_object(self):
        from services.integrations import errors as new
        from services.issue_tracker import errors as old
        for name in self.OLD_NAMES:
            with self.subTest(name=name):
                expected = new.IntegrationFailure if name == 'TrackerFailure' else getattr(new, name)
                self.assertIs(getattr(old, name), expected)

    def test_a_tracker_failure_is_an_integration_failure(self):
        from services.integrations.errors import IntegrationFailure
        from services.issue_tracker.errors import TrackerFailure, transient
        self.assertIs(TrackerFailure, IntegrationFailure)
        failure = TrackerFailure('GitLab returned HTTP 503 (reference abc).', status=503)
        self.assertIsInstance(failure, str)
        self.assertEqual((failure.status, failure.error_class, failure.retry_after), (503, 'transient', None))
        self.assertIsInstance(transient('x'), IntegrationFailure)

    def test_the_classes_and_sets_are_unchanged(self):
        from services.integrations import errors
        self.assertEqual([errors.classify_status(s) for s in (None, 'x', 401, 403, 404, 429, 400, 409, 422, 500,
                                                               503, 302, 200)],
                         [None, 'unknown', 'auth', 'forbidden', 'not_found', 'rate_limited', 'rejected', 'rejected',
                          'rejected', 'transient', 'transient', 'unknown', 'unknown'])
        self.assertEqual(errors.TRACKER_WIDE, {'auth', 'not_configured', 'rate_limited', 'transient'})
        self.assertEqual(errors.ORPHANING, {'issue_missing', 'target_missing'})
        self.assertEqual(errors.STICKY, {'unsupported', 'rejected'})
        self.assertEqual(errors.PERMANENT_REFUSALS, {'target_refused'})
        self.assertEqual([errors.parse_retry_after(v) for v in (None, '', '30', ' 7 ', '-1', 'Wed, 21 Oct',
                                                                str(10 ** 9))],
                         [None, None, 30, 7, None, None, errors.MAX_RETRY_AFTER_SECONDS])

    def test_provider_error_keeps_its_sentence_class_and_logger(self):
        from services.issue_tracker.base import provider_error
        with self.assertLogs('services.issue_tracker.base', level='WARNING') as logs:
            failure = provider_error('GitHub', 'GITHUB_ISSUE_CREATE', 403, {'message': SECRET_TEXT}, 'o/r',
                                     headers={'x-ratelimit-remaining': '0'})
        self.assertEqual((failure.status, failure.error_class), (403, 'rate_limited'))
        self.assertTrue(failure.startswith('GitHub returned HTTP 403 (reference '), failure)
        reference = REFERENCE.search(failure).group(1)
        self.assertEqual(len(logs.output), 1)
        self.assertIn(f'[GITHUB_ISSUE_CREATE] [correlation_id={reference}] HTTP 403: ', logs.output[0])
        self.assertIn(SECRET_TEXT, logs.output[0])
        with self.assertLogs('services.issue_tracker.base', level='WARNING'):
            self.assertTrue(provider_error('Jira', 'T', 401, 'x').startswith('Jira rejected the configured credential'))
            self.assertTrue(provider_error('Jira', 'T', 404, 'x', 'SEC').startswith('Jira could not find SEC'))
            self.assertTrue(provider_error('Jira', 'T', 403, 'x', 'SEC').startswith('Jira denied access to SEC'))
            self.assertEqual(provider_error('Jira', 'T', 429, 'x', headers={'Retry-After': '9'}).retry_after, 9)

    def test_an_integration_result_keeps_its_detail_out_of_its_repr(self):
        from services.integrations.errors import IntegrationResult
        result = IntegrationResult(ok=False, error_class='auth', message='GitLab rejected the credential.',
                                   status=401, latency_ms=12, detail=f'body: {SECRET_TEXT}')
        self.assertNotIn(SECRET_TEXT, repr(result))
        self.assertEqual(result.detail, f'body: {SECRET_TEXT}')


class ConstructionTest(unittest.TestCase):

    def test_https_or_loopback_http(self):
        for url in (API, 'http://127.0.0.1:8080/api/v4', 'http://[::1]:8080/api/v4', 'http://localhost/api/v4'):
            with self.subTest(url=url):
                _http(_connection(url)).close()
        for url in ('http://gitlab.example.com/api/v4', 'http://10.0.0.5/api/v4', 'ftp://gitlab.example.com',
                    'gitlab.example.com/api/v4', '', None):
            with self.subTest(url=url), self.assertRaises(ValueError):
                _http(_connection(url))

    def test_the_bridge_is_https_too(self):
        """U1 (user, 2026-10-04): https only, the bridge's legacy connection included (production's GITLAB_URL is
        https). Plain http stays allowed to loopback only, for the tests' own server."""
        with self.assertRaises(ValueError):
            _http(_connection('http://gitlab.internal/api/v4', id=None, legacy=True))
        _http(_connection('http://127.0.0.1:8080/api/v4', id=None, legacy=True)).close()

    def test_the_key_and_the_label(self):
        http = _http()
        self.addCleanup(http.close)
        legacy = _http(_connection(id=None, legacy=True))
        self.addCleanup(legacy.close)
        self.assertEqual((http.key, http.label), ('3', 'gitlab#3'))
        self.assertEqual((legacy.key, legacy.label), ('legacy:gitlab', 'gitlab#legacy'))

    def test_retries_are_off_by_default_and_bounded(self):
        from services.integrations.http import MAX_ATTEMPTS_READ
        self.assertEqual(_http().retries, 0)
        self.assertEqual(_http(retries=1).retries, 1)
        self.assertEqual(_http(retries=10).retries, MAX_ATTEMPTS_READ - 1)
        with self.assertRaises(ValueError):
            _http(retries=-1)

    def test_an_unknown_credential_kind_or_a_malformed_secret_is_refused(self):
        with self.assertRaises(ValueError):
            _http(_connection(auth_kind='cookie'))
        for secret in ('two words', 'line\nbreak', 'x' * 513):
            with self.subTest(secret=secret[:12]), self.assertRaises(ValueError):
                _http(secret=secret)

    def test_no_repr_or_str_shows_the_secret(self):
        http = _http(_connection(auth_kind='bearer'))
        self.addCleanup(http.close)
        for text in (repr(http), str(http), repr(vars(http)), repr(http._session.auth), str(http._session.auth),
                     repr(vars(http._session))):
            self.assertNotIn(TOKEN, text)

    def test_the_module_reaches_out_in_one_function_and_connected_features_lists_it(self):
        """AIR-01: the session is made in one function, and the GitLab row names it (the intel feed's pattern)."""
        from services.outbound_registry import BY_KEY
        from tests.test_air_01_outbound_drift import outbound_call_sites
        sites = {site: kinds for site, kinds in outbound_call_sites().items()
                 if site.startswith('services/integrations/')}
        self.assertEqual(sites, {'services/integrations/http.py:IntegrationHttp._new_session': {'requests.Session'}})
        self.assertIn('services/integrations/http.py:IntegrationHttp._new_session', BY_KEY['gitlab'].callers)

    def test_the_constants(self):
        from services.integrations import http
        self.assertEqual((http.CONNECT_TIMEOUT, http.READ_TIMEOUT), (5, 20))
        self.assertEqual(http.MAX_ATTEMPTS_READ, 3)
        self.assertEqual(http.BACKOFF_SECONDS, (0.5, 2.0))
        self.assertEqual(http.RETRY_BUDGET_SECONDS, 10)
        self.assertEqual(http.RETRY_STATUSES, {429, 502, 503, 504})


class RecordedRequestTest(unittest.TestCase):
    """Requests recorded at `Session.send`: what is sent, and how answers are handled."""

    def setUp(self):
        _clean_proxy_environment(self)
        self.rec = Recorder().install(self)
        self.sleeps = []

    def http(self, connection=None, **kwargs):
        kwargs.setdefault('sleep', self.sleeps.append)
        kwargs.setdefault('jitter', lambda: 1.0)
        http = _http(connection, **kwargs)
        self.addCleanup(http.close)
        return http

    def test_a_request_carries_the_timeouts_the_agent_and_no_redirect(self):
        self.rec.on('GET', '/api/v4/projects', Answer(200, []))
        response = self.http().get('/projects', params={'per_page': 1, 'membership': 'true'})
        self.assertEqual(response.status_code, 200)
        (call,) = self.rec.calls
        self.assertEqual(call.url, f'{API}/projects?per_page=1&membership=true')
        self.assertEqual(call.timeout, (5, 20))
        self.assertIs(call.options.get('allow_redirects'), False)
        self.assertIs(call.options.get('verify'), True)
        # The User-Agent is requests' own (organizer, 2026-10-04: no product name until one is chosen).
        self.assertTrue(call.headers['user-agent'].startswith('python-requests/'), call.headers['user-agent'])

    def test_the_credential_header_follows_the_kind(self):
        long_token = 'L' * 45
        cases = [('private_token', TOKEN, 'PRIVATE-TOKEN', TOKEN),
                 ('bearer', TOKEN, 'Authorization', f'Bearer {TOKEN}'),
                 ('auto', TOKEN, 'PRIVATE-TOKEN', TOKEN),
                 ('auto', 'short-token', 'PRIVATE-TOKEN', 'short-token'),
                 ('auto', 'gloas-' + 'g' * 50, 'PRIVATE-TOKEN', 'gloas-' + 'g' * 50),
                 ('auto', long_token, 'Authorization', f'Bearer {long_token}')]
        for kind, secret, header, value in cases:
            with self.subTest(kind=kind, secret=secret[:8]):
                self.rec.on('GET', '/api/v4/user', Answer(200, {}))
                self.http(_connection(auth_kind=kind), secret=secret).get('/user')
                self.assertTrue(self.rec.calls[-1].credential_is(header, value))

    def test_basic_email_token_sends_the_e_mail_and_the_token(self):
        """INTG-05 part C (C-1): Jira Cloud's `basic_email_token` is `Authorization: Basic <e-mail:token>`, the e-mail
        from the connection's `username`. Without one, or with a colon or a space in it, no client is made; neither
        the token nor the encoded value reaches a repr or the log."""
        import base64
        from services.integrations.http import credential_header
        email = 'bot@example.com'
        encoded = base64.b64encode(f'{email}:{TOKEN}'.encode()).decode()
        connection = SimpleNamespace(provider='jira', id=7, api_url='https://acme.atlassian.net/rest/api/3',
                                     auth_kind='basic_email_token', ca_bundle_pem=None, legacy=False, username=email)
        self.rec.on('GET', '/rest/api/3/myself', Answer(200, {'accountId': 'a'}),
                    Answer(400, {'errorMessages': [f'{SECRET_TEXT} {TOKEN} {encoded}']}))
        http = self.http(connection)
        http.get('/myself')
        self.assertTrue(self.rec.calls[-1].credential_is('Authorization', f'Basic {encoded}'))
        self.assertEqual(credential_header('basic_email_token', TOKEN, email), ('Authorization', f'Basic {encoded}'))
        for text in (repr(http), repr(vars(http)), repr(http._session.auth)):
            self.assertNotIn(TOKEN, text)
            self.assertNotIn(encoded, text)
        response = http.get('/myself')
        with self.assertLogs('services.integrations.http', level='WARNING') as logs:
            failure = http.failure(response, 'T')
        self.assertNotIn(TOKEN, '\n'.join(logs.output))
        self.assertNotIn(encoded, '\n'.join(logs.output))
        self.assertIn(SECRET_TEXT, '\n'.join(logs.output))
        self.assertNotIn(SECRET_TEXT, failure)
        for username in (None, '', 'a:b@example.com', 'two words@example.com', 'x' * 256):
            with self.subTest(username=str(username)[:12]), self.assertRaises(ValueError):
                _http(SimpleNamespace(**dict(vars(connection), username=username)))
        # Another kind never reads the user name.
        self.assertEqual(credential_header('bearer', TOKEN, email), ('Authorization', f'Bearer {TOKEN}'))

    def test_http_for_carries_the_user_name(self):
        from services.integrations.connections import http_for
        connection = SimpleNamespace(provider='jira', id=7, effective_api_url='https://acme.atlassian.net/rest/api/3',
                                     auth_kind='basic_email_token', ca_bundle_pem=None, legacy=False,
                                     username='bot@example.com')
        http = http_for(connection, secret=TOKEN)
        self.addCleanup(http.close)
        self.assertEqual(http.connection.username, 'bot@example.com')
        self.assertEqual(http.api_url, 'https://acme.atlassian.net/rest/api/3')

    def test_no_secret_or_kind_none_sends_no_credential(self):
        self.rec.on('GET', '/api/v4/user', Answer(200, {}), Answer(200, {}))
        self.http(secret=None).get('/user')
        self.http(_connection(auth_kind='none')).get('/user')
        self.assertEqual([call.credential_header() for call in self.rec.calls], [None, None])

    def test_paths_join_the_api_address_and_another_origin_is_refused(self):
        self.rec.on('POST', '/api/v4/projects/grp%2Fapp/issues', Answer(201, {'iid': 1}))
        self.rec.on('GET', '/api/v4/projects/grp%2Fapp', Answer(200, {}))
        http = self.http()
        http.post('projects/grp%2Fapp/issues', json={'title': 'T'})
        http.get(f'{API}/projects/grp%2Fapp')
        for other in ('https://evil.example.com/api/v4/projects', 'http://gitlab.example.com/api/v4/projects',
                      'https://gitlab.example.com:8443/api/v4/projects'):
            with self.subTest(other=other), self.assertRaises(ValueError):
                http.get(other)
        self.assertEqual(self.rec.paths(), [('POST', '/api/v4/projects/grp%2Fapp/issues'),
                                            ('GET', '/api/v4/projects/grp%2Fapp')])
        self.assertEqual(self.rec.calls[0].json, {'title': 'T'})

    def test_retries_are_off_by_default(self):
        self.rec.on('GET', '/api/v4/projects', Answer(503, {}))
        self.assertEqual(self.http().get('/projects').status_code, 503)
        self.assertEqual((len(self.rec.calls), self.sleeps), (1, []))

    def test_a_read_retries_the_listed_statuses_with_backoff(self):
        for status in (429, 502, 503, 504):
            with self.subTest(status=status):
                self.rec.calls.clear()
                self.sleeps.clear()
                self.rec.on('GET', '/api/v4/projects', Answer(status, {}), Answer(status, {}), Answer(200, []))
                self.assertEqual(self.http(retries=2).get('/projects').status_code, 200)
                self.assertEqual((len(self.rec.calls), self.sleeps), (3, [0.5, 2.0]))

    def test_a_read_does_not_retry_other_refusals(self):
        for status in (400, 401, 403, 404, 422, 500):
            with self.subTest(status=status):
                self.rec.calls.clear()
                self.rec.on('GET', '/api/v4/projects', Answer(status, {}))
                self.assertEqual(self.http(retries=2).get('/projects').status_code, status)
                self.assertEqual(len(self.rec.calls), 1)

    def test_put_and_patch_retry_like_a_read(self):
        self.rec.on('PUT', '/api/v4/x', Answer(503, {}), Answer(200, {}))
        self.rec.on('PATCH', '/api/v4/y', Answer(502, {}), Answer(200, {}))
        http = self.http(retries=2)
        self.assertEqual((http.put('/x').status_code, http.patch('/y').status_code), (200, 200))
        self.assertEqual(len(self.rec.calls), 4)

    def test_a_post_retries_only_a_rate_limit(self):
        self.rec.on('POST', '/api/v4/issues', Answer(503, {}))
        self.assertEqual(self.http(retries=2).post('/issues', json={}).status_code, 503)
        self.assertEqual(len(self.rec.calls), 1)
        self.rec.on('POST', '/api/v4/issues', Answer(429, {}, {'Retry-After': '1'}), Answer(201, {}))
        self.assertEqual(self.http(retries=2).post('/issues', json={}).status_code, 201)
        self.assertEqual(len(self.rec.calls), 3)
        self.assertEqual(self.sleeps, [1])

    def test_retry_after_is_honoured_within_the_budget(self):
        self.rec.on('GET', '/api/v4/a', Answer(429, {}, {'Retry-After': '3'}), Answer(200, {}))
        self.assertEqual(self.http(retries=2).get('/a').status_code, 200)
        self.assertEqual(self.sleeps, [3])
        self.sleeps.clear()
        self.rec.on('GET', '/api/v4/b', Answer(429, {}, {'Retry-After': '60'}))
        response = self.http(retries=2).get('/b')
        self.assertEqual((response.status_code, response.headers['Retry-After'], self.sleeps), (429, '60', []))

    def test_a_read_retries_a_transport_failure_and_then_names_it(self):
        from services.integrations.http import IntegrationRequestError
        self.rec.on('GET', '/api/v4/a', requests.ConnectionError('reset'), Answer(200, {}))
        self.assertEqual(self.http(retries=2).get('/a').status_code, 200)
        self.rec.on('GET', '/api/v4/b', *[requests.ReadTimeout('slow')] * 3)
        with self.assertLogs('services.integrations.http', level='WARNING'), \
                self.assertRaises(IntegrationRequestError) as caught:
            self.http(retries=2).get('/b')
        self.assertEqual(caught.exception.failure.error_class, 'transient')
        self.assertTrue(str(caught.exception).startswith('The request to GitLab failed (reference '),
                        str(caught.exception))
        self.assertEqual(len(self.rec.calls), 5)

    def test_a_post_retries_only_a_connection_never_made(self):
        from urllib3.exceptions import MaxRetryError, NewConnectionError
        from services.integrations.http import IntegrationRequestError
        never_connected = requests.ConnectionError(MaxRetryError(None, '/', NewConnectionError(None, 'refused')))
        self.rec.on('POST', '/api/v4/a', never_connected, requests.ConnectTimeout('connect'), Answer(201, {}))
        self.assertEqual(self.http(retries=2).post('/a', json={}).status_code, 201)
        self.assertEqual(len(self.rec.calls), 3)
        for exc in (requests.ReadTimeout('read'), requests.ConnectionError('reset by peer')):
            with self.subTest(exc=type(exc).__name__):
                self.rec.calls.clear()
                self.rec.on('POST', '/api/v4/b', exc)
                with self.assertLogs('services.integrations.http', level='WARNING'), \
                        self.assertRaises(IntegrationRequestError):
                    self.http(retries=2).post('/b', json={})
                self.assertEqual(len(self.rec.calls), 1)

    def test_rate_limit_headers_are_kept_in_memory(self):
        self.rec.on('GET', '/api/v4/a', Answer(200, {}, {'RateLimit-Remaining': '17', 'RateLimit-Reset': '1700'}))
        self.rec.on('GET', '/api/v4/b', Answer(200, {}, {'X-RateLimit-Remaining': '4', 'X-RateLimit-Reset': '99'}))
        self.rec.on('GET', '/api/v4/c', Answer(200, {}))
        http = self.http()
        self.assertEqual(http.rate_limit, {})
        http.get('/a')
        self.assertEqual(http.rate_limit, {'remaining': 17, 'reset': 1700})
        http.get('/b')
        self.assertEqual(http.rate_limit, {'remaining': 4, 'reset': 99})
        http.get('/c')
        self.assertEqual(http.rate_limit, {'remaining': 4, 'reset': 99})

    def test_a_refusal_is_a_failure_with_the_providers_sentence(self):
        cases = [(401, None, 'auth', 'GitLab rejected the configured credential'),
                 (403, 'grp/app', 'forbidden', 'GitLab denied access to grp/app'),
                 (404, 'grp/app', 'not_found', 'GitLab could not find grp/app'),
                 (503, None, 'transient', 'GitLab returned HTTP 503')]
        http = self.http()
        for status, ref, error_class, start in cases:
            with self.subTest(status=status):
                self.rec.on('GET', '/api/v4/x', Answer(status, {'message': SECRET_TEXT}))
                response = http.get('/x')
                with self.assertLogs('services.integrations.http', level='WARNING') as logs:
                    failure = http.failure(response, 'GITLAB_TEST', project_ref=ref)
                self.assertEqual((failure.status, failure.error_class), (status, error_class))
                self.assertTrue(failure.startswith(start), failure)
                self.assertNotIn(SECRET_TEXT, failure)
                reference = REFERENCE.search(failure).group(1)
                self.assertTrue(any(reference in line and SECRET_TEXT in line for line in logs.output))

    def test_the_credential_never_reaches_a_log_or_a_sentence(self):
        from services.integrations.http import IntegrationRequestError
        self.rec.on('GET', '/api/v4/echo', Answer(500, {'message': f'token {TOKEN} is wrong', 'auth': TOKEN}))
        self.rec.on('GET', '/api/v4/boom', requests.ConnectionError(
            f'HTTPSConnectionPool: proxy http://user:proxy-pass@proxy.local:3128 said {TOKEN}'))
        http = self.http(_connection(auth_kind='bearer'))
        with self.assertLogs(level='DEBUG') as logs:
            failure = http.failure(http.get('/echo', params={'search': 'x'}), 'GITLAB_TEST')
            with self.assertRaises(IntegrationRequestError) as caught:
                http.get('/boom')
        texts = logs.output + [str(failure), str(caught.exception), repr(caught.exception)]
        for text in texts:
            self.assertNotIn(TOKEN, text)
            self.assertNotIn('proxy-pass', text)
        self.assertTrue(any('***' in line for line in logs.output))
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)

    def test_the_request_log_line_names_the_call_and_nothing_else(self):
        self.rec.on('GET', '/api/v4/projects/grp%2Fapp/issues', Answer(200, [{'description': SECRET_TEXT}]))
        with self.assertLogs('services.integrations.http', level='DEBUG') as logs:
            self.http().get('/projects/grp%2Fapp/issues', params={'search': 'secops-finding:12'})
        (line,) = logs.output
        self.assertIn('[INTEGRATION_HTTP] gitlab#3 GET https://gitlab.example.com/api/v4/projects/grp%2Fapp/issues '
                      '-> 200 (', line)
        for absent in (TOKEN, SECRET_TEXT, 'secops-finding', 'search='):
            self.assertNotIn(absent, line)


class SocketTest(unittest.TestCase):
    """Real requests to the fake GitLab on 127.0.0.1: TLS, the proxy variables, redirects, `.netrc`."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='intg03-http-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def serve(self, **kwargs):
        server = FakeGitLabServer(**kwargs)
        server.__enter__()
        self.addCleanup(server.__exit__, None, None, None)
        return server

    def http(self, url, **kwargs):
        http = _http(_connection(url + '/api/v4', **kwargs.pop('connection', {})), **kwargs)
        self.addCleanup(http.close)
        return http

    def certificates(self):
        from tests.intel_feed_http_support import make_certificates
        return make_certificates(self.tmp)

    def test_the_server_gets_the_credential_and_the_agent(self):
        _clean_proxy_environment(self)
        server = self.serve().on('GET', '/api/v4/user', 200, {'id': 1})
        self.assertEqual(self.http(server.url).get('/user').json(), {'id': 1})
        (seen,) = server.seen
        self.assertEqual(seen.headers['private-token'], TOKEN)
        self.assertTrue(seen.headers['user-agent'].startswith('python-requests/'), seen.headers['user-agent'])
        self.assertNotIn('authorization', seen.headers)

    def test_tls_is_verified_against_the_connections_own_bundle(self):
        from services.integrations.http import IntegrationRequestError
        _clean_proxy_environment(self)
        ca_file, cert_file, key_file = self.certificates()
        server = self.serve(tls=(cert_file, key_file)).on('GET', '/api/v4/user', 200, {'id': 1}, times=None)
        with self.assertLogs('services.integrations.http', level='WARNING'), \
                self.assertRaises(IntegrationRequestError) as caught:
            self.http(server.url).get('/user')
        self.assertEqual(caught.exception.failure.error_class, 'transient')
        pem = Path(ca_file).read_text()
        self.assertEqual(self.http(server.url, connection={'ca_bundle_pem': pem}).get('/user').status_code, 200)

    def test_without_its_own_bundle_the_pods_bundle_is_used(self):
        ca_file, cert_file, key_file = self.certificates()
        _clean_proxy_environment(self, REQUESTS_CA_BUNDLE=ca_file)
        server = self.serve(tls=(cert_file, key_file)).on('GET', '/api/v4/user', 200, {'id': 1})
        self.assertEqual(self.http(server.url).get('/user').status_code, 200)

    def test_a_bundle_that_is_not_pem_is_refused(self):
        for pem in ('not a certificate', '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n',
                    'x' * (64 * 1024 + 1)):
            with self.subTest(pem=pem[:16]), self.assertRaises(ValueError):
                _http(_connection(ca_bundle_pem=pem))

    def test_plain_http_goes_through_the_proxy_the_environment_names(self):
        proxy = self.serve().on('GET', '/api/v4/user', 200, {'via': 'proxy'})
        server = self.serve()
        _clean_proxy_environment(self, HTTP_PROXY=proxy.url, http_proxy=proxy.url, NO_PROXY='', no_proxy='')
        self.assertEqual(self.http(server.url).get('/user').json(), {'via': 'proxy'})
        (seen,) = proxy.seen
        self.assertTrue(seen.proxied)
        self.assertEqual(seen.target, f'{server.url}/api/v4/user')
        self.assertEqual(server.seen, [])

    def test_https_through_the_proxy_is_a_connect_and_its_credentials_stay_out_of_the_error(self):
        from services.integrations.http import IntegrationRequestError
        proxy = self.serve()
        server = self.serve(tls=self.certificates()[1:])
        proxy_url = f'http://user:proxy-pass@{proxy.authority}'
        _clean_proxy_environment(self, HTTPS_PROXY=proxy_url, https_proxy=proxy_url, NO_PROXY='', no_proxy='')
        with self.assertLogs('services.integrations.http', level='WARNING') as logs, \
                self.assertRaises(IntegrationRequestError) as caught:
            self.http(server.url).get('/user')
        (seen,) = proxy.seen
        self.assertEqual((seen.method, seen.target), ('CONNECT', server.authority))
        self.assertEqual(server.seen, [])
        for text in logs.output + [str(caught.exception)]:
            self.assertNotIn('proxy-pass', text)
            self.assertNotIn(TOKEN, text)

    def test_no_proxy_goes_direct(self):
        proxy = self.serve()
        server = self.serve().on('GET', '/api/v4/user', 200, {'via': 'direct'})
        _clean_proxy_environment(self, HTTP_PROXY=proxy.url, http_proxy=proxy.url, NO_PROXY='127.0.0.1',
                                 no_proxy='127.0.0.1')
        self.assertEqual(self.http(server.url).get('/user').json(), {'via': 'direct'})
        self.assertEqual(proxy.seen, [])

    def test_a_redirect_is_not_followed(self):
        _clean_proxy_environment(self)
        server = self.serve().on('GET', '/api/v4/old', 302, '', headers={'Location': '/api/v4/new'})
        server.on('GET', '/api/v4/new', 200, {'followed': True})
        response = self.http(server.url).get('/old')
        self.assertEqual((response.status_code, response.headers['Location']), (302, '/api/v4/new'))
        self.assertEqual([seen.path for seen in server.seen], ['/api/v4/old'])

    def test_a_netrc_is_never_read(self):
        server = self.serve().on('GET', '/api/v4/user', 200, {})
        netrc = self.tmp / 'netrc'
        netrc.write_text('machine 127.0.0.1 login netrc-user password netrc-pass\n')
        _clean_proxy_environment(self, NETRC=str(netrc))
        self.http(server.url, secret=None).get('/user')
        (seen,) = server.seen
        self.assertNotIn('authorization', seen.headers)

    def test_a_refused_connection_is_transient(self):
        from services.integrations.http import IntegrationRequestError
        from tests.intel_feed_http_support import free_port
        _clean_proxy_environment(self)
        with self.assertLogs('services.integrations.http', level='WARNING'), \
                self.assertRaises(IntegrationRequestError) as caught:
            self.http(f'http://127.0.0.1:{free_port()}').get('/user')
        self.assertEqual(caught.exception.failure.error_class, 'transient')


if __name__ == '__main__':
    logging.basicConfig()
    unittest.main()
