"""INTG-05 part E: one scenario, every tracker (plan §6 Parça E, §7 item 9).

The same steps run against each adapter over a saved connection to a provider-shaped server on 127.0.0.1 (GitLab,
GitHub Enterprise Server, Jira Cloud, Jira Data Center, Azure DevOps Services):

 1. create (the body as `issue_creation_service.create_issue_for_finding` builds it: the default body with the
    finding's marker, and the binding's fields for a tracker whose capabilities name `issue_type`);
 2. read back `opened`;  3. close (with the close reason, as `issue_sync_service._close` sends it);  4. read back
    `closed`;  5. reopen;  6. read back `opened`;  7. comment;  8. find the issue by its marker;
 8b. (INTG-09 part A2) the batch read: `get_issue_states` answers `opened` for the issue and leaves out a number the
    tracker does not know (Jira Cloud `bulkfetch`, Jira Data Center `key in`, Azure `workitemsbatch`); a tracker
    without `batch_read` loops the single read;
 9. a 401 is `auth`, a class that stops the tracker's run (`TRACKER_WIDE`);
10. a 404 on an issue whose target answers resolves to `issue_missing`;
11. a 404 on an issue whose target is gone resolves to `target_missing`;
12. a 429 is `rate_limited` with its `Retry-After`;
13. no secret in a body: neither the credential (nor its encoded header value), nor a connection's secret setting name,
    nor the tracker's own host, nor `localhost` or a cluster service name, reaches a request body; the provider's error
    text never reaches a failure sentence.

Jira Data Center (INTG-06 part D) is the fifth tracker: the same `JiraTrackerService`, its Data Center dialect (REST v2
under a context path, a personal access token as `Bearer`, wiki markup, `username=` and `startAt` searches), against
`FakeJiraServer(mode='data_center')`. Its body is wiki markup, so the scenario also holds it to the same promises
(the dashboard link and the marker in the body, no secret, no host).

Nothing here reaches another host.
"""
import base64
import json
import os
import re
import sys
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qsl, unquote, urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.integrations.fake_azure_devops import FakeAzureDevOpsServer  # noqa: E402
from tests.integrations.fake_github import FakeGitHubServer  # noqa: E402
from tests.integrations.fake_gitlab import FakeGitLabServer, Seen  # noqa: E402
from tests.integrations.fake_jira import FakeJiraServer  # noqa: E402
from tests.intg02c_support import FakeSettings  # noqa: E402

DASHBOARD = 'https://dash.example.com'
FINDING_ID = 41
MARKER = f'secops-finding:{FINDING_ID}'
LABELS = ['Vulnerability', 'Security', 'High', 'Status: Open']
FINDING = {'title': 'SQLi in login', 'severity': 'High', 'component_name': 'flask', 'component_version': '2.0.1',
           'description': 'User input reaches the query.', 'mitigation': 'Use bound parameters.',
           'refs': 'https://nvd.nist.gov/vuln/detail/CVE-2026-0001'}
#: What a provider's error body says; it must never reach a failure's sentence.
PROVIDER_TEXT = 'INTG05E-PROVIDER-ERROR-TEXT'
#: Text no body may carry, whatever the tracker (plus each tracker's own credential and host).
NEVER_IN_A_BODY = ('INTEGRATION_CONNECTION_', 'localhost', '.svc.cluster.local', '.svc:')

GITLAB_TOKEN = 'glpat-INTG05E-CON-0123'
GITHUB_PAT = 'github_pat_11INTG05EFAKE000000000_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRS'
JIRA_EMAIL = 'security-bot@example.com'
JIRA_TOKEN = 'ATATT3xFfGF0INTG05EFAKETOKEN0000000000aaaaaaaaaaaa'
JIRA_DC_PAT = 'NjE2ODQyNzk4MjE0OklOVEcwNUVGQUtFUEFUMDAwMDAwMDAwMDAw'
ADO_PAT = 'INTG05EboardsPersonalAccessToken0123456789abcdefghijklmnopqrstuvwxyzABCDEFG' + 'AZDO' + 'q7Zt'


def _quiet_proxies(test_case):
    """No proxy from the developer's shell: the servers are on loopback."""
    values = {name: '' for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy',
                                    'all_proxy', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE')}
    values.update(NO_PROXY='127.0.0.1,localhost', no_proxy='127.0.0.1,localhost')
    patcher = patch.dict(os.environ, values)
    patcher.start()
    test_case.addCleanup(patcher.stop)


# -- a GitLab with issues ----------------------------------------------------------------------------------------------

class _GitLabIssues(FakeGitLabServer):
    """`FakeGitLabServer` with an issue store, so the GitLab adapter runs the same scenario as the others. Every
    request needs `PRIVATE-TOKEN` (else GitLab's 401); a scripted rule (`on`) wins over the built-in answer."""

    _PATH = re.compile(r'^/api/v4/projects/([^/]+)(/issues(?:/(\d+)(/notes)?)?)?$')

    def __init__(self, token, projects):
        super().__init__()
        self.token = token
        self.projects = {name: {} for name in projects}

    def _builtin(self, method, path, query, headers, body):
        if headers.get('private-token') != self.token:
            return 401, {'message': '401 Unauthorized'}
        match = self._PATH.match(path)
        if match is None:
            return 404, {'message': '404 Not Found'}
        project = unquote(match.group(1))
        issues = self.projects.get(project)
        if issues is None:
            return 404, {'message': '404 Project Not Found'}
        listing, number, notes = match.group(2), match.group(3), match.group(4)
        payload = json.loads(body) if body else {}
        if listing is None:
            return (200, {'id': 77, 'path_with_namespace': project}) if method == 'GET' else (404, {})
        if number is None:
            if method == 'POST':
                iid = max(issues, default=0) + 1
                issues[iid] = {'iid': iid, 'id': 9000 + iid, 'project_id': 77, 'state': 'opened',
                               'title': payload.get('title'), 'description': payload.get('description'),
                               'web_url': f'{self.url}/{project}/-/issues/{iid}',
                               'created_at': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}
                return 201, issues[iid]
            if method == 'GET':
                phrase = query.get('search') or ''
                return 200, [issue for issue in issues.values() if phrase in (issue.get('description') or '')]
            return 404, {}
        issue = issues.get(int(number))
        if issue is None:
            return 404, {'message': '404 Not found'}
        if notes:
            return (201, {'id': 1, 'body': payload.get('body')}) if method == 'POST' else (404, {})
        if method == 'PUT':
            event = query.get('state_event')
            if event == 'close':
                issue['state'] = 'closed'
            elif event == 'reopen':
                issue['state'] = 'opened'
            return 200, issue
        if method == 'GET':
            return 200, issue
        return 404, {}

    def _serve(self, handler):
        method = handler.command
        parts = urlsplit(handler.path)
        with self._lock:
            scripted = any(rule.method == method and rule.path == parts.path and rule.times != 0
                           for rule in self._rules)
        if scripted or method == 'CONNECT':
            return super()._serve(handler)
        length = int(handler.headers.get('Content-Length') or 0)
        body = handler.rfile.read(length) if length else b''
        headers = {name.lower(): value for name, value in handler.headers.items()}
        query = dict(parse_qsl(parts.query, keep_blank_values=True))
        with self._lock:
            self.seen.append(Seen(method, handler.path, parts.path, query, headers, body))
            status, payload = self._builtin(method, parts.path, query, headers, body)
        return self._send(handler, status, json.dumps(payload).encode(), {'Content-Type': 'application/json'})


# -- the scenario ------------------------------------------------------------------------------------------------------

class TrackerScenario:
    """The scenario; a tracker's class below gives the hooks: `tracker()`, `TARGET`, `MISSING_TARGET`,
    `missing_issue()`, `refuse_close(number, status, headers)` (the close's first request answers `status`),
    `secrets()` and `server`."""

    TARGET = MISSING_TARGET = None
    #: Whether this scenario's server answers the batch read (GitLab's `iids[]` is tested with the poll, where the
    #: INTG-02 part C stand-in serves it).
    BATCH_SERVER = True

    def bodies(self):
        """Every request body the adapter sent (writes and searches)."""
        return [seen.body.decode('utf-8', 'replace') for seen in self.server.seen if seen.body]

    def state_of(self, tracker, number):
        """The read-back's state word; the dict may also carry the poll's `detail`, `changed_at` and `moved_to`
        (INTG-09 part A1), which GitLab and GitHub fill."""
        ok, state = tracker.get_issue_state(self.TARGET, number)
        self.assertTrue(ok, state)
        return state['state']

    def create(self, tracker):
        """The issue as `create_issue_for_finding` creates it (part E: the default body is `IssueBody` + render)."""
        from services.issue_creation_service import default_description, issue_fields_for
        from services.issue_tracker.render import IssueBody
        body = tracker.embed_marker(default_description(FINDING, FINDING_ID, DASHBOARD), MARKER)
        extra = {}
        if 'issue_type' in tracker.capabilities:
            model = IssueBody.from_finding(FINDING, FINDING_ID, DASHBOARD, marker=MARKER)
            extra['issue_fields'] = issue_fields_for(None, FINDING, FINDING_ID, None, DASHBOARD, body=model)
        return tracker.create_issue(self.TARGET, FINDING['title'], body, labels=list(LABELS), **extra)

    def test_the_scenario(self):
        from services.issue_link_health_service import resolve_not_found
        from services.issue_sync_service import _close
        from services.issue_tracker import errors
        tracker = self.tracker()
        self.assertTrue({'reopen', 'read_back', 'marker_lookup'} <= tracker.capabilities, tracker.capabilities)

        # 1-8: the lifecycle.
        ok, created = self.create(tracker)
        self.assertTrue(ok, created)
        number = created['number']
        self.assertTrue(number and created['url'] and created['issue_id'], created)
        self.assertEqual(self.state_of(tracker, number), 'opened')
        self.assertEqual(_close(tracker, self.TARGET, number, 'mitigated'), (True, ''))
        self.assertEqual(self.state_of(tracker, number), 'closed')
        self.assertEqual(tracker.reopen_issue(self.TARGET, number), (True, ''))
        self.assertEqual(self.state_of(tracker, number), 'opened')
        self.assertEqual(tracker.add_comment(self.TARGET, number, 'Still open after the rescan.'), (True, ''))
        ok, found = tracker.find_issues_by_marker(self.TARGET, MARKER)
        self.assertTrue(ok, found)
        self.assertEqual([issue['number'] for issue in found], [number])

        # 8b: the batch read.
        if 'batch_read' in tracker.capabilities and self.BATCH_SERVER:
            ok, states = tracker.get_issue_states(self.TARGET, [number, self.missing_issue()])
            self.assertTrue(ok, states)
            self.assertEqual(list(states), [number], 'the number the tracker does not know is absent')
            self.assertEqual(states[number]['state'], 'opened')
        else:
            ok, states = tracker.get_issue_states(self.TARGET, [number])
            self.assertTrue(ok, states)
            self.assertEqual(states[number]['state'], 'opened')

        # 9: a rejected credential stops the tracker's run.
        self.refuse_close(number, 401)
        ok, failure = _close(tracker, self.TARGET, number, 'mitigated')
        self.assertFalse(ok)
        self.assertEqual(errors.error_class_of(failure), errors.AUTH)
        self.assertIn(errors.error_class_of(failure), errors.TRACKER_WIDE)
        self.assertNotIn(PROVIDER_TEXT, str(failure))

        # 10: the issue is gone, its target answers.
        ok, failure = _close(tracker, self.TARGET, self.missing_issue(), 'mitigated')
        self.assertFalse(ok)
        self.assertEqual(errors.error_class_of(failure), errors.NOT_FOUND)
        self.assertEqual(resolve_not_found(tracker, self.TARGET), errors.ISSUE_MISSING)

        # 11: the target is gone.
        ok, failure = _close(tracker, self.MISSING_TARGET, self.missing_target_issue(), 'mitigated')
        self.assertFalse(ok)
        self.assertEqual(errors.error_class_of(failure), errors.NOT_FOUND)
        self.assertEqual(resolve_not_found(tracker, self.MISSING_TARGET), errors.TARGET_MISSING)

        # 12: a rate limit keeps its Retry-After.
        self.refuse_close(number, 429, {'Retry-After': '30'})
        ok, failure = _close(tracker, self.TARGET, number, 'mitigated')
        self.assertFalse(ok)
        self.assertEqual((errors.error_class_of(failure), errors.retry_after_of(failure)), (errors.RATE_LIMITED, 30))
        self.assertNotIn(PROVIDER_TEXT, str(failure))

        # 13: no secret and no internal host in any body; the finding's page is the body's link.
        bodies = self.bodies()
        self.assertTrue(bodies)
        self.assertTrue(any(f'{DASHBOARD}/finding/{FINDING_ID}' in body for body in bodies))
        self.assertTrue(any(MARKER in body for body in bodies))
        for body in bodies:
            for text in NEVER_IN_A_BODY + tuple(self.secrets()) + (self.server.authority, '127.0.0.1'):
                self.assertNotIn(text, body)


class GitLabContractTest(TrackerScenario, unittest.TestCase):

    TARGET = 'grp/app'
    MISSING_TARGET = 'grp/gone'
    SECRET_KEY = 'INTEGRATION_CONNECTION_301_SECRET'
    BATCH_SERVER = False

    def setUp(self):
        _quiet_proxies(self)
        self.server = _GitLabIssues(GITLAB_TOKEN, [self.TARGET]).__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.connection = SimpleNamespace(
            provider='gitlab', id=301, key='301', name='Corp GitLab', host='127.0.0.1', edition='self_hosted',
            web_url=self.server.url, api_url=f'{self.server.url}/api/v4', effective_api_url=f'{self.server.url}/api/v4',
            auth_kind='private_token', username=None, ca_bundle_pem=None, legacy=False,
            secret_setting_key=self.SECRET_KEY, enabled=True, issues_enabled=True, scm_enabled=True)

    def tracker(self):
        from services.issue_tracker.gitlab import GitLabTrackerService
        return GitLabTrackerService(FakeSettings({self.SECRET_KEY: GITLAB_TOKEN}), connection=self.connection)

    def missing_issue(self):
        return '999'

    def missing_target_issue(self):
        return '1'

    def refuse_close(self, number, status, headers=None):
        self.server.on('PUT', f"/api/v4/projects/{self.TARGET.replace('/', '%2F')}/issues/{number}", status,
                       {'message': f'{status} {PROVIDER_TEXT}'}, headers=headers, times=1 if status == 401 else None)

    def secrets(self):
        return (GITLAB_TOKEN,)


class GitHubContractTest(TrackerScenario, unittest.TestCase):

    TARGET = 'octo/app'
    MISSING_TARGET = 'octo/gone'
    SECRET_KEY = 'INTEGRATION_CONNECTION_401_SECRET'

    def setUp(self):
        _quiet_proxies(self)
        from services.integrations import github_app
        from services.integrations.scm import github
        github_app.forget_tokens()
        github.reset_pacing()
        self.addCleanup(github_app.forget_tokens)
        self.addCleanup(github.reset_pacing)
        self.server = FakeGitHubServer(mode='self_hosted', pats={GITHUB_PAT})
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.server.add_repository(self.TARGET)
        self.connection = SimpleNamespace(
            provider='github', id=401, key='401', edition='self_hosted', web_url=self.server.url, api_url=None,
            effective_api_url=self.server.api_url, auth_kind='pat', app_id=None, installation_id=None,
            ca_bundle_pem=None, legacy=False, secret_setting_key=self.SECRET_KEY,
            updated_at=datetime(2026, 10, 4, 9, 0), name='GHES', host='127.0.0.1', enabled=True,
            issues_enabled=True, scm_enabled=True)

    def tracker(self):
        from services.issue_tracker.github import GitHubTrackerService
        return GitHubTrackerService(FakeSettings({self.SECRET_KEY: GITHUB_PAT}), connection=self.connection)

    def missing_issue(self):
        return '999'

    def missing_target_issue(self):
        return '1'

    def refuse_close(self, number, status, headers=None):
        self.server.on('PATCH', f'/api/v3/repos/{self.TARGET}/issues/{number}', status,
                       {'message': f'{status} {PROVIDER_TEXT}'}, headers=headers, times=1 if status == 401 else None)

    def secrets(self):
        return (GITHUB_PAT,)


class JiraCloudContractTest(TrackerScenario, unittest.TestCase):

    TARGET = 'SEC'
    MISSING_TARGET = 'GONE'
    SECRET_KEY = 'INTEGRATION_CONNECTION_501_SECRET'

    def setUp(self):
        _quiet_proxies(self)
        self.server = FakeJiraServer(accounts={JIRA_EMAIL: JIRA_TOKEN})
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.server.add_project(self.TARGET)
        self.connection = SimpleNamespace(
            provider='jira', id=501, key='501', edition='cloud', web_url=self.server.url, api_url=None,
            effective_api_url=self.server.api_url, auth_kind='basic_email_token', username=JIRA_EMAIL,
            ca_bundle_pem=None, legacy=False, secret_setting_key=self.SECRET_KEY, name='Acme Jira', host='127.0.0.1',
            enabled=True, issues_enabled=True, scm_enabled=False)

    def tracker(self):
        from services.issue_tracker.jira import JiraTrackerService
        return JiraTrackerService(FakeSettings({self.SECRET_KEY: JIRA_TOKEN}), connection=self.connection)

    def missing_issue(self):
        return f'{self.TARGET}-999'

    def missing_target_issue(self):
        return f'{self.MISSING_TARGET}-1'

    def refuse_close(self, number, status, headers=None):
        # A Jira close reads the issue's status first (C-4).
        self.server.on('GET', f'/rest/api/3/issue/{number}', status,
                       {'errorMessages': [f'{status} {PROVIDER_TEXT}'], 'errors': {}}, headers=headers,
                       times=1 if status == 401 else None)

    def secrets(self):
        return (JIRA_TOKEN, base64.b64encode(f'{JIRA_EMAIL}:{JIRA_TOKEN}'.encode()).decode())


class JiraDataCenterContractTest(TrackerScenario, unittest.TestCase):

    TARGET = 'SEC'
    MISSING_TARGET = 'GONE'
    SECRET_KEY = 'INTEGRATION_CONNECTION_601_SECRET'

    def setUp(self):
        _quiet_proxies(self)
        self.server = FakeJiraServer(mode='data_center', context_path='/jira', pats=(JIRA_DC_PAT,))
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.server.add_project(self.TARGET)
        self.connection = SimpleNamespace(
            provider='jira', id=601, key='601', edition='self_hosted', web_url=self.server.web_url, api_url=None,
            effective_api_url=self.server.api_url, auth_kind='pat', username=None, ca_bundle_pem=None, legacy=False,
            secret_setting_key=self.SECRET_KEY, name='Corp Jira', host='127.0.0.1', enabled=True,
            issues_enabled=True, scm_enabled=False)

    def tracker(self):
        from services.issue_tracker.jira import JiraTrackerService
        return JiraTrackerService(FakeSettings({self.SECRET_KEY: JIRA_DC_PAT}), connection=self.connection)

    def missing_issue(self):
        return f'{self.TARGET}-999'

    def missing_target_issue(self):
        return f'{self.MISSING_TARGET}-1'

    def refuse_close(self, number, status, headers=None):
        # A Jira close reads the issue's status first (C-4), here under the context path and REST v2.
        self.server.on('GET', f'/jira/rest/api/2/issue/{number}', status,
                       {'errorMessages': [f'{status} {PROVIDER_TEXT}'], 'errors': {}}, headers=headers,
                       times=1 if status == 401 else None)

    def secrets(self):
        return (JIRA_DC_PAT,)

    def test_the_body_is_wiki_markup_with_one_link(self):
        """Data Center's body is text, not an ADF document, and the finding's page is its only link."""
        ok, created = self.create(self.tracker())
        self.assertTrue(ok, created)
        posted = [json.loads(seen.body) for seen in self.server.seen
                  if seen.method == 'POST' and seen.path == '/jira/rest/api/2/issue']
        self.assertEqual(len(posted), 1)
        description = posted[0]['fields']['description']
        self.assertIsInstance(description, str)
        self.assertIn(f'[Dashboard|{DASHBOARD}/finding/{FINDING_ID}]', description)
        self.assertEqual(len(re.findall(r'\[[^\]]*\|https?://', description)), 1)


class AzureBoardsContractTest(TrackerScenario, unittest.TestCase):

    TARGET = 'Payments'
    MISSING_TARGET = 'Gone'
    SECRET_KEY = 'INTEGRATION_CONNECTION_705_SECRET'

    def setUp(self):
        _quiet_proxies(self)
        from services.integrations import azure_devops_auth
        azure_devops_auth.forget_tokens()
        self.addCleanup(azure_devops_auth.forget_tokens)
        self.server = FakeAzureDevOpsServer(pats=(ADO_PAT,))
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.server.add_project(self.TARGET, process='agile')
        self.connection = SimpleNamespace(
            provider='azure_devops', id=705, key='705', edition='cloud', web_url=self.server.web_url, api_url=None,
            effective_api_url=self.server.web_url, auth_kind='basic_pat', tenant_id=None, app_id=None,
            api_version=None, ca_bundle_pem=None, legacy=False, secret_setting_key=self.SECRET_KEY, name='Fabrikam',
            host='127.0.0.1', enabled=True, issues_enabled=True, scm_enabled=False, updated_at=None)

    def tracker(self):
        from services.issue_tracker.azure_devops import AzureDevOpsTrackerService
        return AzureDevOpsTrackerService(FakeSettings({self.SECRET_KEY: ADO_PAT}), connection=self.connection)

    def missing_issue(self):
        return '999'

    def missing_target_issue(self):
        return '1'

    def refuse_close(self, number, status, headers=None):
        # An Azure Boards close reads the work item first (D9).
        prefix = urlsplit(self.server.web_url).path.rstrip('/')
        self.server.on('GET', f'{prefix}/{self.TARGET}/_apis/wit/workitems/{number}', status,
                       {'message': f'{status} {PROVIDER_TEXT}'}, headers=headers, times=1 if status == 401 else None)

    def secrets(self):
        return (ADO_PAT, base64.b64encode(f':{ADO_PAT}'.encode()).decode())


if __name__ == '__main__':
    unittest.main()
