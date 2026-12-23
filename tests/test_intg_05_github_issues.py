"""INTG-05 part B: GitHub Issues through a connection (services/issue_tracker/github.py, plan §3.3).

Against a GitHub-shaped server on 127.0.0.1 (`tests/integrations/fake_github.py`), in its Enterprise Server shape, so
every request goes to `<address>/api/v3` (the GHES address rule) through the connection's `IntegrationHttp`:

- create, close (`completed` for a fixed finding, `not_planned` for a false positive, a duplicate, an out-of-scope or a
  risk-accepted one; D5), reopen (`reopened`), comment and read back, with GitHub's headers; the issue's address is
  built from the connection's web address, not taken from the answer;
- K10: a public repository gets no issue and cannot be bound; a repository without push access is bound with a
  warning; Issues off and archived repositories are refused;
- the marker search matches the whole token (`41` is not `412`), at most `MARKER_SEARCH_PER_RUN` times per adapter;
- a 403 with `x-ratelimit-remaining: 0`, a 429 with `retry-after` and a 422 keep their classes and keep GitHub's text
  out of the sentence;
- a personal access token is a Bearer token; a GitHub App connection's calls use an installation token narrowed to
  Issues and Metadata on the one repository, and the App's private key never leaves (no request, no `IntegrationHttp`,
  no log line carries it);
- the delivery's hourly window (`WRITES_PER_HOUR`, 480 for GitHub) stops a connection's run and hands its work back
  with `retry_after`; the sync sends the close reason; a link without a saved connection keeps the legacy
  `GITHUB_API_TOKEN` request.
Nothing here reaches another host.
"""
import logging
import os
import sys
import time
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.integrations.fake_github import FakeGitHubServer, app_key  # noqa: E402
from tests.intg02c_support import FakeSettings, FakeUrlopen, PartCCase  # noqa: E402

PAT = 'github_pat_11INTG05BFAKE000000000_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRS'
APP_ID = '7654321'
INSTALLATION_ID = 55001122
REPO = 'octo/app'
SECRET_BODY = 'INTG05B-GITHUB-BODY-TEXT'
SECRET_KEY = 'INTEGRATION_CONNECTION_401_SECRET'


def _quiet_proxies(test_case):
    """No proxy from the developer's shell: the server is on loopback."""
    values = {name: '' for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy',
                                    'all_proxy', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE')}
    values.update(NO_PROXY='127.0.0.1,localhost', no_proxy='127.0.0.1,localhost')
    patcher = patch.dict(os.environ, values)
    patcher.start()
    test_case.addCleanup(patcher.stop)


def _fresh_github_state(test_case):
    from services.integrations import github_app
    from services.integrations.scm import github
    github_app.forget_tokens()
    github.reset_pacing()
    test_case.addCleanup(github_app.forget_tokens)
    test_case.addCleanup(github.reset_pacing)
    patcher = patch('services.integrations.scm.github.MIN_INTERVAL_SECONDS', 0)
    patcher.start()
    test_case.addCleanup(patcher.stop)


def _connection(server, *, auth_kind='pat', connection_id=401):
    """A saved GitHub Enterprise Server connection (its shape, without a database row)."""
    return SimpleNamespace(provider='github', id=connection_id, key=str(connection_id), edition='self_hosted',
                           web_url=server.url, api_url=None, effective_api_url=server.api_url, auth_kind=auth_kind,
                           app_id=APP_ID if auth_kind == 'github_app' else None,
                           installation_id=INSTALLATION_ID if auth_kind == 'github_app' else None,
                           ca_bundle_pem=None, legacy=False, secret_setting_key=SECRET_KEY,
                           updated_at=datetime(2026, 10, 4, 9, 0), name='GHES', host='127.0.0.1',
                           enabled=True, issues_enabled=True, scm_enabled=True)


def _pem_lines(pem):
    return [line for line in pem.splitlines() if line and not line.startswith('-----')]


class _ServerCase(unittest.TestCase):
    """A fake GitHub Enterprise Server with one private repository, and a PAT connection to it."""

    def setUp(self):
        _quiet_proxies(self)
        _fresh_github_state(self)
        self.server = FakeGitHubServer(mode='self_hosted', pats={PAT})
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.server.add_repository(REPO)
        self.connection = _connection(self.server)

    def tracker(self, connection=None, secret=PAT):
        from services.issue_tracker.github import GitHubTrackerService
        return GitHubTrackerService(FakeSettings({SECRET_KEY: secret}), connection=connection or self.connection)

    def requests_of(self, method):
        return [seen for seen in self.server.seen if seen.method == method]


class IssueLifecycleTest(_ServerCase):

    def test_create_close_reopen_comment_and_read_back(self):
        tracker = self.tracker()
        ok, created = tracker.create_issue(REPO, 'SQLi in login', 'Body <!-- secops-finding:41 -->',
                                           labels=['Vulnerability', 'Security', 'High', 'Status: Open'])
        self.assertTrue(ok, created)
        self.assertEqual((created['number'], created['issue_id']), ('1', '7000001'))
        # The address is the connection's web address, never the answer's `html_url`.
        self.assertEqual(created['url'], f'{self.server.url}/{REPO}/issues/1')
        self.assertEqual(self.server.issue(REPO, 1)['labels'],
                         [{'name': 'Vulnerability'}, {'name': 'Security'}, {'name': 'High'}, {'name': 'Status: Open'}])

        self.assertEqual(tracker.close_issue(REPO, '1', reason='mitigated'), (True, ''))
        self.assertEqual((self.server.issue(REPO, 1)['state'], self.server.issue(REPO, 1)['state_reason']),
                         ('closed', 'completed'))
        # INTG-09 part A1: the state dict also carries GitHub's `state_reason` and the time of the change.
        ok, state = tracker.get_issue_state(REPO, '1')
        self.assertEqual((ok, state['state'], state['detail']), (True, 'closed', 'completed'))
        self.assertIsNotNone(state['changed_at'])

        self.assertEqual(tracker.reopen_issue(REPO, '1'), (True, ''))
        self.assertEqual((self.server.issue(REPO, 1)['state'], self.server.issue(REPO, 1)['state_reason']),
                         ('open', 'reopened'))
        ok, state = tracker.get_issue_state(REPO, '1')
        self.assertEqual((ok, state['state'], state['detail']), (True, 'opened', 'reopened'))

        self.assertEqual(tracker.close_issue(REPO, '1', reason='false_p'), (True, ''))
        self.assertEqual(self.server.issue(REPO, 1)['state_reason'], 'not_planned')
        # `not_planned` is closed too.
        ok, state = tracker.get_issue_state(REPO, '1')
        self.assertEqual((ok, state['state'], state['detail']), (True, 'closed', 'not_planned'))

        self.assertEqual(tracker.add_comment(REPO, '1', '**Auto-closed**'), (True, ''))
        self.assertEqual(self.server.comments, [(REPO, 1, '**Auto-closed**')])

        patches = [seen.json for seen in self.requests_of('PATCH')]
        self.assertEqual(patches, [{'state': 'closed', 'state_reason': 'completed'},
                                   {'state': 'open', 'state_reason': 'reopened'},
                                   {'state': 'closed', 'state_reason': 'not_planned'}])

    def test_every_close_reason(self):
        from services.issue_tracker.github import state_reason_for
        self.assertEqual({reason: state_reason_for(reason) for reason in
                          ('mitigated', 'false_p', 'duplicate', 'out_of_scope', 'risk_accepted', None, 'other')},
                         {'mitigated': 'completed', 'false_p': 'not_planned', 'duplicate': 'not_planned',
                          'out_of_scope': 'not_planned', 'risk_accepted': 'not_planned', None: 'completed',
                          'other': 'completed'})
        self.server.issues[REPO][1] = {'id': 1, 'number': 1, 'state': 'open', 'body': ''}
        self.assertEqual(self.tracker().close_issue(REPO, '1'), (True, ''))
        self.assertEqual(self.requests_of('PATCH')[0].json, {'state': 'closed', 'state_reason': 'completed'})

    def test_every_request_goes_to_the_enterprise_servers_api_v3_with_githubs_headers(self):
        tracker = self.tracker()
        tracker.create_issue(REPO, 'T', 'B')
        tracker.get_issue_state(REPO, '1')
        self.assertTrue(self.server.seen)
        for seen in self.server.seen:
            with self.subTest(path=seen.path):
                self.assertTrue(seen.path.startswith('/api/v3/'), seen.path)
                self.assertEqual(seen.headers.get('accept'), 'application/vnd.github+json')
                self.assertEqual(seen.headers.get('x-github-api-version'), '2022-11-28')
                self.assertTrue(seen.headers.get('authorization') == f'Bearer {PAT}', 'a PAT is a Bearer token')
        self.assertEqual([seen.path for seen in self.server.seen],
                         ['/api/v3/repos/octo/app', '/api/v3/repos/octo/app/issues', '/api/v3/repos/octo/app/issues/1'])
        from services.integrations.providers import api_url
        self.assertEqual(api_url('github', 'self_hosted', 'https://ghe.corp.example'),
                         'https://ghe.corp.example/api/v3')
        self.assertEqual(tracker.build_issue_url(REPO, 9), f'{self.server.url}/octo/app/issues/9')

    def test_an_assignee_is_found_by_public_e_mail(self):
        self.server.users['dev@example.com'] = 'devlogin'
        ok, _created = self.tracker().create_issue(REPO, 'T', 'B', assignee_email='dev@example.com')
        self.assertTrue(ok)
        (search,) = [seen for seen in self.server.seen if seen.path == '/api/v3/search/users']
        self.assertEqual(search.query, {'q': 'dev@example.com in:email'})
        self.assertEqual(self.requests_of('POST')[0].json['assignees'], ['devlogin'])

    def test_without_push_access_labels_are_dropped_and_logged_once(self):
        self.server.add_repository('octo/nopush', push=False)
        with self.assertLogs('services.issue_tracker.github', level='INFO') as logs:
            ok, _created = self.tracker().create_issue('octo/nopush', 'T', 'B', labels=['Vulnerability', 'High'])
        self.assertTrue(ok, 'still a creation, not a refusal')
        self.assertEqual(len(logs.output), 1)
        self.assertIn('without 2 of its 2 labels', logs.output[0])

    def test_no_issue_goes_to_a_public_repository(self):
        self.server.add_repository('octo/public', visibility='public')
        ok, result = self.tracker().create_issue('octo/public', 'T', 'B')
        self.assertFalse(ok)
        self.assertEqual(result['error'].error_class, 'target_refused')
        self.assertEqual([seen.method for seen in self.server.seen], ['GET'], 'nothing is created')

    def test_a_ref_that_is_not_owner_repo_is_refused_without_a_request(self):
        tracker = self.tracker()
        for ref in ('octo', 'octo/app/extra', 'octo/..', '../app', 'oc to/app'):
            with self.subTest(ref=ref):
                ok, result = tracker.create_issue(ref, 'T', 'B')
                self.assertFalse(ok)
                self.assertEqual(result['error'].error_class, 'rejected')
        self.assertEqual(self.server.seen, [])

    def test_a_disabled_or_unconfigured_adapter_calls_nobody(self):
        from services.issue_tracker.errors import not_configured
        from services.issue_tracker.github import GitHubTrackerService
        off = GitHubTrackerService(unavailable=not_configured('off'))
        self.assertEqual(off.close_issue(REPO, '1')[1].error_class, 'not_configured')
        self.assertFalse(off.is_configured())
        unset = self.tracker(secret='')
        self.assertFalse(unset.is_configured())
        self.assertEqual(unset.create_issue(REPO, 'T', 'B')[1]['error'].error_class, 'not_configured')
        self.assertEqual(self.server.seen, [])


class RefusalsTest(_ServerCase):

    def _create_with(self, status, headers):
        self.server.on('POST', '/api/v3/repos/octo/app/issues', status, {'message': SECRET_BODY}, headers=headers)
        with self.assertLogs('services.issue_tracker.base', level='WARNING') as logs:
            ok, result = self.tracker().create_issue(REPO, 'T', 'B')
        self.assertFalse(ok)
        error = result['error']
        self.assertNotIn(SECRET_BODY, error)
        self.assertRegex(error, r'\(reference [0-9a-f]{12}\)\.$')
        self.assertIn(SECRET_BODY, '\n'.join(logs.output), 'the body is in the log, under the reference')
        return error

    def test_a_spent_rate_limit_waits_until_its_reset(self):
        reset = int(time.time()) + 120
        error = self._create_with(403, {'x-ratelimit-remaining': '0', 'x-ratelimit-reset': str(reset)})
        self.assertEqual(error.error_class, 'rate_limited')
        self.assertTrue(100 <= error.retry_after <= 121, error.retry_after)

    def test_a_429_keeps_its_retry_after(self):
        error = self._create_with(429, {'retry-after': '30'})
        self.assertEqual((error.error_class, error.retry_after), ('rate_limited', 30))

    def test_a_422_is_rejected(self):
        error = self._create_with(422, {})
        self.assertEqual(error.error_class, 'rejected')
        self.assertTrue(error.startswith('GitHub returned HTTP 422'), error)

    def test_a_plain_403_is_a_refused_permission(self):
        error = self._create_with(403, {'x-ratelimit-remaining': '4000'})
        self.assertEqual(error.error_class, 'forbidden')


class MarkerSearchTest(_ServerCase):

    def setUp(self):
        super().setUp()
        tracker = self.tracker()
        for marker in ('secops-finding:412', 'secops-finding:41', 'secops-finding:4'):
            tracker.create_issue(REPO, 'T', f'Body\n\n<!-- {marker} -->')
        self.server.seen.clear()

    def test_the_whole_token_matches(self):
        ok, found = self.tracker().find_issues_by_marker(REPO, 'secops-finding:41')
        self.assertTrue(ok)
        self.assertEqual([issue['number'] for issue in found], ['2'])
        self.assertEqual(found[0]['url'], f'{self.server.url}/{REPO}/issues/2')
        (search,) = self.server.seen
        self.assertEqual(search.path, '/api/v3/search/issues')
        self.assertIn('"secops-finding:41"', search.query['q'])
        self.assertIn(f'repo:{REPO}', search.query['q'])
        self.assertIn('in:body', search.query['q'])

    def test_nothing_found_reads_the_issues_since_the_claim_once(self):
        self.server.on('GET', '/api/v3/search/issues', 200, {'total_count': 0, 'items': []})
        since = datetime.now(timezone.utc) - timedelta(minutes=5)
        ok, found = self.tracker().find_issues_by_marker(REPO, 'secops-finding:4', created_after=since)
        self.assertTrue(ok)
        self.assertEqual([issue['number'] for issue in found], ['3'])
        self.assertEqual([seen.path for seen in self.server.seen],
                         ['/api/v3/search/issues', '/api/v3/repos/octo/app/issues'])
        self.assertEqual(self.server.seen[1].query['since'], since.strftime('%Y-%m-%dT%H:%M:%SZ'))

    def test_at_most_ten_searches_per_adapter(self):
        from services.issue_tracker.github import MARKER_SEARCH_PER_RUN
        tracker = self.tracker()
        self.assertEqual(MARKER_SEARCH_PER_RUN, 10)
        for _ in range(MARKER_SEARCH_PER_RUN):
            self.assertTrue(tracker.find_issues_by_marker(REPO, 'secops-finding:9')[0])
        ok, sentence = tracker.find_issues_by_marker(REPO, 'secops-finding:9')
        self.assertFalse(ok)
        self.assertIn('next one', sentence)
        self.assertEqual(len(self.server.seen), MARKER_SEARCH_PER_RUN, 'the eleventh asks nothing')
        self.assertTrue(self.tracker().find_issues_by_marker(REPO, 'secops-finding:9')[0], 'a new run, a new budget')


class GitHubAppTest(unittest.TestCase):
    """A GitHub App connection: installation tokens for the one repository, and the private key never leaves."""

    def setUp(self):
        _quiet_proxies(self)
        _fresh_github_state(self)
        self.pem, public_key = app_key()
        self.server = FakeGitHubServer(mode='self_hosted', public_key=public_key, issuer=int(APP_ID),
                                       installation_id=INSTALLATION_ID)
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.server.add_repository(REPO, push=None)
        self.connection = _connection(self.server, auth_kind='github_app')

    def tracker(self):
        from services.issue_tracker.github import GitHubTrackerService
        return GitHubTrackerService(FakeSettings({SECRET_KEY: self.pem}), connection=self.connection)

    def test_the_issue_calls_use_an_installation_token_for_the_one_repository(self):
        from services.integrations import http as http_module
        secrets_given = []
        real_init = http_module.IntegrationHttp.__init__

        def recording_init(client, connection, *, secret=None, **kwargs):
            secrets_given.append(secret)
            return real_init(client, connection, secret=secret, **kwargs)

        with patch.object(http_module.IntegrationHttp, '__init__', recording_init), \
                self.assertNoLogs('services.issue_tracker.base', level='WARNING'):
            tracker = self.tracker()
            ok, created = tracker.create_issue(REPO, 'T', 'B', labels=['Vulnerability'])
            self.assertTrue(ok, created)
            self.assertEqual(tracker.close_issue(REPO, created['number'], reason='duplicate'), (True, ''))
        self.assertEqual(self.server.issue(REPO, 1)['state_reason'], 'not_planned')
        # One token, minted once, narrowed to Issues and Metadata on `app`.
        self.assertEqual(self.server.token_requests,
                         [{'permissions': {'issues': 'write', 'metadata': 'read'}, 'repositories': ['app']}])
        (token,) = self.server.tokens
        issue_calls = [seen for seen in self.server.seen if seen.path.startswith('/api/v3/repos/')]
        self.assertEqual(len(issue_calls), 3)
        for seen in issue_calls:
            self.assertTrue(seen.headers.get('authorization') == f'Bearer {token}')
        # The private key reached no client, no request and no header.
        for secret in secrets_given:
            self.assertNotIn('PRIVATE KEY', str(secret or ''))
        lines = _pem_lines(self.pem)
        for seen in self.server.seen:
            text = f'{seen.target} {seen.headers} {seen.body!r}'
            for line in lines[:5]:
                self.assertNotIn(line, text)

    def test_a_repository_the_app_is_not_installed_on_is_refused(self):
        self.server.on('POST', f'/api/v3/app/installations/{INSTALLATION_ID}/access_tokens', 422,
                       {'message': 'There is at least one repository that does not exist or is not accessible'})
        ok, result = self.tracker().create_issue('octo/elsewhere', 'T', 'B')
        self.assertFalse(ok)
        error = result['error']
        self.assertEqual(error.error_class, 'rejected')
        self.assertIn('Issues permission', error)
        for line in _pem_lines(self.pem)[:5]:
            self.assertNotIn(line, error)
        self.assertFalse([seen for seen in self.server.seen if seen.path.startswith('/api/v3/repos/')])

    def test_no_log_line_carries_the_key(self):
        self.server.on('POST', '/api/v3/repos/octo/app/issues', 422, {'message': self.pem})
        with self.assertLogs(level='DEBUG') as logs:
            ok, _result = self.tracker().create_issue(REPO, 'T', 'B')
        self.assertFalse(ok)
        joined = '\n'.join(logs.output)
        for line in _pem_lines(self.pem)[:5]:
            self.assertNotIn(line, joined)


class LegacyTokenTest(unittest.TestCase):
    """A link without a saved connection keeps `GITHUB_API_TOKEN`'s request: urllib, api.github.com, Bearer."""

    def test_the_legacy_close_carries_its_state_reason(self):
        from services.issue_tracker.github import GitHubTrackerService
        http = FakeUrlopen([(200, {'state': 'closed'}), (200, {'state': 'open'})])
        with patch('services.issue_tracker.no_redirect.urlopen', http):
            tracker = GitHubTrackerService(settings_service=FakeSettings({'GITHUB_API_TOKEN': 'ghp-legacy'}))
            self.assertEqual(tracker.close_issue('o/r', '5', reason='out_of_scope'), (True, ''))
            self.assertEqual(tracker.reopen_issue('o/r', '5'), (True, ''))
        self.assertEqual([(r['method'], r['url'], r['json']) for r in http.requests],
                         [('PATCH', 'https://api.github.com/repos/o/r/issues/5',
                           {'state': 'closed', 'state_reason': 'not_planned'}),
                          ('PATCH', 'https://api.github.com/repos/o/r/issues/5',
                           {'state': 'open', 'state_reason': 'reopened'})])
        self.assertIsNone(tracker.connection_id)
        self.assertEqual(tracker.connection_key, 'github')
        self.assertEqual(tracker.build_issue_url('o/r', 5), 'https://github.com/o/r/issues/5')

    def test_no_token_no_call(self):
        from services.issue_tracker.github import GitHubTrackerService
        http = FakeUrlopen([])
        with patch('services.issue_tracker.no_redirect.urlopen', http):
            tracker = GitHubTrackerService(settings_service=FakeSettings({}))
            self.assertFalse(tracker.is_configured())
            self.assertEqual(tracker.close_issue('o/r', '5')[1].error_class, 'not_configured')
        self.assertEqual(http.requests, [])


class HourlyPacerTest(unittest.TestCase):

    def test_the_window_holds_480_github_writes_an_hour_per_connection(self):
        from services import issue_delivery_service as delivery
        from tests.test_intg_02_outbox_delivery import FakeClock
        clock = FakeClock()
        pacer = delivery.Pacer(clock=clock, sleep=clock.sleep)
        self.assertEqual(delivery.WRITES_PER_HOUR, {'github': 480})
        started = clock.now
        for _ in range(480):
            pacer.wait('github#5')
        self.assertEqual(pacer.hour_wait('gitlab#5'), 0, 'GitLab has no hourly limit')
        self.assertEqual(pacer.hour_wait('github#6'), 0, 'another connection has its own window')
        expected = int(started + 3600 - clock.now) + (1 if (started + 3600 - clock.now) % 1 else 0)
        self.assertEqual(pacer.hour_wait('github#5'), expected)
        clock.now = started + 3600.5
        self.assertEqual(pacer.hour_wait('github#5'), 0, 'the oldest write has left the window')

    def test_a_paced_github_adapter_refuses_a_write_over_the_window_without_calling(self):
        from services import issue_delivery_service as delivery
        from tests.test_intg_02_outbox_delivery import FakeClock, RecordingTracker
        clock = FakeClock()
        pacer = delivery.Pacer(hourly_limits={'github': 2}, clock=clock, sleep=clock.sleep)
        tracker = RecordingTracker()
        paced = delivery.PacedTracker(tracker, 'github#5', pacer)
        paced.close_issue('o/r', '1')
        paced.add_comment('o/r', '1', 'x')
        ok, failure = paced.close_issue('o/r', '2')
        self.assertFalse(ok)
        self.assertEqual(failure.error_class, 'rate_limited')
        self.assertGreater(failure.retry_after, 3500)
        ok, result = paced.create_issue('o/r', 'T', 'B')
        self.assertEqual((ok, result['error'].error_class), (False, 'rate_limited'))
        self.assertEqual(tracker.names(), ['close_issue', 'add_comment'])


# -- with a database ----------------------------------------------------------------------------------------------------

class _BoundCase(PartCCase):
    """A saved GitHub Enterprise Server connection (PAT, Issues on) to the fake server, and a project."""

    def setUp(self):
        super().setUp()
        _quiet_proxies(self)
        _fresh_github_state(self)
        self.server = FakeGitHubServer(mode='self_hosted', pats={PAT})
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.server.add_repository(REPO)
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.github = self.make_connection()
        self.ensure_project()

    def make_connection(self, *, name='Company GHES', issues=True, enabled=True, host='127.0.0.1'):
        from models.native import NativeIntegrationConnection
        from services.integrations.connections import secret_key_for
        row = NativeIntegrationConnection(provider='github', edition='self_hosted', name=name,
                                          web_url=self.server.url if host == '127.0.0.1' else f'https://{host}',
                                          host=host, auth_kind='pat',
                                          enabled=enabled, issues_enabled=issues, scm_enabled=True)
        self.db.session.add(row)
        self.db.session.flush()
        row.secret_setting_key = secret_key_for(row.id)
        self.db.session.commit()
        self.settings.set(row.secret_setting_key, PAT)
        return row

    def bind(self, ref=REPO, labels=None):
        from models.native import NativeIssueTrackerBinding
        row = NativeIssueTrackerBinding(project_id=self.project_id, connection_id=self.github.id, target_ref=ref,
                                        enabled=True, labels=labels)
        self.db.session.add(row)
        self.db.session.commit()
        return row


class BindingTest(_BoundCase):

    def save(self, ref=REPO, labels=None):
        from services.issue_binding_service import save_binding
        return save_binding(self.project_id, self.github.id, ref, labels=labels)

    def test_a_github_connection_with_issues_on_can_be_bound(self):
        from services.issue_binding_service import connection_choices, takes_issues
        self.assertTrue(takes_issues(self.github))
        self.assertIn((self.github, True), connection_choices())
        off = self.make_connection(name='SCM only', issues=False, host='ghe-two.example')
        self.assertFalse(takes_issues(off))
        self.assertNotIn(off.id, [row.id for row, _selectable in connection_choices()])

    def test_a_private_repository_is_bound_with_its_id_name_and_labels(self):
        binding, validation, created = self.save(labels=' team-a, Team-A ,backend,, ')
        self.assertTrue(created and validation.ok)
        self.assertEqual(validation.warnings, ())
        self.assertEqual((binding.target_ref, binding.target_name, binding.labels), (REPO, REPO, 'team-a, backend'))
        self.assertEqual(dict(validation.facts)['visibility'], 'private')
        self.assertEqual([seen.path for seen in self.server.seen], ['/api/v3/repos/octo/app'])

    def test_no_push_access_saves_with_a_warning(self):
        self.server.add_repository('octo/readonly', push=False)
        binding, validation, _created = self.save('octo/readonly')
        self.assertTrue(validation.ok)
        self.assertEqual(validation.warnings, ('no_push',))
        self.assertIsNotNone(binding.id)

    def test_definite_refusals_block_the_save(self):
        from services.issue_binding_service import BindingRefused, binding_for
        self.server.add_repository('octo/public', visibility='public')
        self.server.add_repository('octo/noissues', has_issues=False)
        self.server.add_repository('octo/old', archived=True)
        cases = {'octo/public': ('target_refused', 'public_repository'),
                 'octo/noissues': ('rejected', 'repository_issues_disabled'),
                 'octo/old': ('rejected', 'archived'),
                 'octo/missing': ('target_missing', 'target_missing')}
        for ref, (error_class, reason) in cases.items():
            with self.subTest(ref=ref):
                with self.assertRaises(BindingRefused) as refused:
                    self.save(ref)
                self.db.session.rollback()
                self.assertEqual((refused.exception.validation.error_class, refused.exception.validation.reason),
                                 (error_class, reason))
        self.assertIsNone(binding_for(self.project_id))

    def test_a_repository_made_public_later_is_refused_at_delivery(self):
        from services.issue_creation_service import FAILED, create_issue_for_finding
        self.use_fake_findings_service()
        self.save()
        self.server.repositories[REPO]['visibility'] = 'public'
        self.server.repositories[REPO]['private'] = False
        outcome = create_issue_for_finding(self.finding(), REPO, 'github')
        self.assertEqual(outcome.status, FAILED)
        self.assertEqual(outcome.error.error_class, 'target_refused')
        self.assertEqual(self.server.issues[REPO], {})

    def test_a_bound_projects_issue_goes_through_the_connection_with_the_extra_labels(self):
        from services.issue_creation_service import CREATED, create_issue_for_finding
        self.use_fake_findings_service()
        self.bind(labels='team-a, High')
        fid = self.finding()
        outcome = create_issue_for_finding(fid, REPO, 'github')
        self.assertEqual(outcome.status, CREATED, outcome)
        link = self.link_of(fid)
        self.assertEqual((link.tracker_type, link.tracker_project_ref, link.connection_id, link.issue_number),
                         ('github', REPO, self.github.id, '1'))
        self.assertEqual(link.issue_url, f'{self.server.url}/{REPO}/issues/1')
        self.assertEqual([label['name'] for label in self.server.issue(REPO, 1)['labels']],
                         ['Vulnerability', 'Security', 'High', 'Status: Open', 'team-a'])

    def test_a_disabled_connection_answers_not_configured_and_calls_nobody(self):
        from services.issue_tracker.registry import get_tracker
        self.github.issues_enabled = False
        self.db.session.commit()
        tracker = get_tracker('github', connection_id=self.github.id)
        self.assertEqual(tracker.close_issue(REPO, '1')[1].error_class, 'not_configured')
        self.assertEqual(self.server.seen, [])

    def test_the_connected_features_row_names_the_connections_api_address(self):
        from services.outbound_registry import evaluate
        row = next(r for r in evaluate() if r['key'] == 'github_issues')
        self.assertEqual(row['state'], 'on')
        self.assertIn(self.server.api_url.split('://', 1)[1], row['destination'])


class SyncTest(_BoundCase):

    def setUp(self):
        super().setUp()
        self.use_fake_findings_service()

    def linked(self, fid, status='opened'):
        from models.dashboard import IssueLink
        number = len(self.server.issues[REPO]) + 1
        self.server.issues[REPO][number] = {'id': number, 'number': number, 'body': '',
                                            'state': 'open' if status == 'opened' else 'closed'}
        self.db.session.add(IssueLink(finding_id=fid, tracker_type='github', issue_number=str(number),
                                      tracker_project_ref=REPO, status=status, link_state='linked',
                                      connection_id=self.github.id, issue_url=f'{self.server.url}/{REPO}/issues/1',
                                      closed_at=datetime.now(timezone.utc) if status == 'closed' else None))
        self.db.session.commit()
        return number

    def test_the_sync_says_why_the_issue_closes_and_reopens_it(self):
        from services.issue_sync_service import SYNC_CLOSED, SYNC_REOPENED, sync_single_finding
        fixed, false_positive = self.finding('fixed', mitigated=True), self.finding('fp', false_p=True)
        fixed_issue, fp_issue = self.linked(fixed), self.linked(false_positive)
        self.assertEqual(sync_single_finding(self.app, fixed), SYNC_CLOSED)
        self.assertEqual(sync_single_finding(self.app, false_positive), SYNC_CLOSED)
        self.assertEqual(self.server.issue(REPO, fixed_issue)['state_reason'], 'completed')
        self.assertEqual(self.server.issue(REPO, fp_issue)['state_reason'], 'not_planned')

        again = self.finding('active again')
        reopened = self.linked(again, status='closed')
        self.assertEqual(sync_single_finding(self.app, again), SYNC_REOPENED)
        self.assertEqual((self.server.issue(REPO, reopened)['state'], self.server.issue(REPO, reopened)['state_reason']),
                         ('open', 'reopened'))
        self.assertEqual(self.link_of(again).status, 'opened')
        self.assertIsNone(self.link_of(again).last_error_class, 'a reopen is no longer "unsupported" on GitHub')

    def test_a_full_hour_holds_the_connections_work_with_retry_after(self):
        from services import issue_delivery_service as delivery
        from tests.test_intg_02_outbox_delivery import FakeClock
        clock = FakeClock()
        pacer = delivery.Pacer(clock=clock, sleep=clock.sleep)
        key = f'github#{self.github.id}'
        for _ in range(delivery.WRITES_PER_HOUR['github']):
            pacer.wait(key)
        fid = self.finding('fixed', mitigated=True)
        number = self.linked(fid)
        delivery.stage_issue_sync(fid)
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        counts = delivery.deliver_issue_obligations(self.app, now=now, pacer=pacer, clock=clock, recover=False)
        self.assertEqual(counts['stopped'], {key: 'rate_limited'})
        self.assertEqual((counts['held'], counts['failed'], counts['synced']), (1, 0, 0))
        self.assertEqual(self.server.issue(REPO, number)['state'], 'open')
        self.assertFalse([seen for seen in self.server.seen if seen.method == 'PATCH'], 'nothing was sent')
        (row,) = self.rows(destination=delivery.DESTINATION)
        self.assertEqual((row.status, row.attempts), ('pending', 0))
        self.assertGreaterEqual(row.next_attempt_at, now + timedelta(seconds=3000))

    def test_a_link_without_a_saved_connection_keeps_the_legacy_token(self):
        from models.dashboard import IssueLink
        from services.issue_sync_service import SYNC_CLOSED, sync_single_finding
        self.settings.set('GITHUB_API_TOKEN', 'ghp-legacy-token')
        fid = self.finding('fixed', mitigated=True)
        self.db.session.add(IssueLink(finding_id=fid, tracker_type='github', issue_number='7', tracker_project_ref='o/r',
                                      status='opened', link_state='linked',
                                      issue_url='https://github.com/o/r/issues/7'))
        self.db.session.commit()
        http = FakeUrlopen([(200, {'state': 'closed'}), (201, {'id': 1})])
        with patch('services.issue_tracker.no_redirect.urlopen', http):
            self.assertEqual(sync_single_finding(self.app, fid), SYNC_CLOSED)
        self.assertEqual([(r['method'], r['url']) for r in http.requests],
                         [('PATCH', 'https://api.github.com/repos/o/r/issues/7'),
                          ('POST', 'https://api.github.com/repos/o/r/issues/7/comments')])
        self.assertEqual(http.requests[0]['json'], {'state': 'closed', 'state_reason': 'completed'})
        self.assertEqual(self.server.seen, [], 'the saved connection is not used for it')


if __name__ == '__main__':
    unittest.main()
