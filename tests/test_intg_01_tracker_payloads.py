"""INTG-01, H3, H5, H13 and H14: what the GitHub, Jira and Azure DevOps adapters send, and what they say when refused.

Every HTTP call goes to a fake `urllib.request.urlopen` that records the request and answers from a script; no
tracker is ever reached (the suite refuses outside connections anyway).

H3: Jira refuses a label with a space (`Status: Open` was sent as it is, so every Jira issue creation failed with a
400). The Jira adapter now normalises its labels: runs of whitespace and colons become one hyphen.

H5: the GitHub assignee search encoded `+` as `%2B`, so `email+in:email` reached GitHub as one word and the search
found nobody. The query is now form-encoded: a space between the terms, `in:email` as a qualifier.

H13 (SEC-10): the three adapters returned the provider's own error text, which the issue form flashed to the person.
They now return a fixed sentence with a reference and log the body under that reference.

H14: the Connected features row for Azure DevOps read `AZURE_DEVOPS_ORG`, a setting the adapter never reads: with
only the token set the page said "not configured" while the adapter made calls. The row reads the token now.

INTG-05 part D (on purpose): the legacy `AZURE_DEVOPS_TOKEN` path keeps its address, its Basic header and its
`Resolved` close, but its work item now carries an HTML body with the marker in the last `<code>`, the labels as
`System.Tags`, and its comments go through `7.1-preview.4` with `format=html` (`AzureDevOpsLegacyPayloadTest`); the
Connected features row names `dev.azure.com` for the token.
"""
import io
import json
import os
import re
import sys
import unittest
import urllib.error
from contextlib import contextmanager
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

REFERENCE = re.compile(r'\(reference [0-9a-f]{12}\)\.$')
SECRET_TEXT = 'INTG01-PROVIDER-SECRET-TEXT'


class FakeSettings:
    def __init__(self, values):
        self.values = values

    def get(self, key, default=None):
        return self.values.get(key, default)


class _Response:
    def __init__(self, status, body):
        self.status = status
        self._body = json.dumps(body).encode() if body is not None else b''

    def read(self, size=-1):
        # SEC-082b L5: the legacy urllib paths read a capped amount (`no_redirect.read_answer`).
        return self._body if size is None or size < 0 else self._body[:size]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@contextmanager
def _urlopen(http):
    """The fake in both places the adapters open a URL: `urllib.request.urlopen` and `no_redirect.urlopen`, which the
    legacy GitHub, Jira and Azure DevOps paths use (it follows no redirect: SEC-082, SEC-082b L9)."""
    with patch('urllib.request.urlopen', http), patch('services.issue_tracker.no_redirect.urlopen', http):
        yield


class FakeHttp:
    """`urlopen` stand-in: answers each request from `script` in order, recording it.

    A script entry is `(status, body)`; a status of 400 or more is raised as `HTTPError` with the body, the way
    urllib does it.
    """

    def __init__(self, script):
        self.script = list(script)
        self.requests = []

    def __call__(self, req, timeout=None):
        data = req.data.decode() if req.data else None
        self.requests.append({'method': req.get_method(), 'url': req.full_url,
                              'headers': dict(req.header_items()),
                              'json': json.loads(data) if data else None})
        status, body = self.script.pop(0)
        if status >= 400:
            raise urllib.error.HTTPError(req.full_url, status, 'refused', {}, io.BytesIO(json.dumps(body).encode()))
        return _Response(status, body)


def _github(script):
    from services.issue_tracker.github import GitHubTrackerService
    return GitHubTrackerService(settings_service=FakeSettings({'GITHUB_API_TOKEN': 'ghp-test'})), FakeHttp(script)


def _jira(script):
    from services.issue_tracker.jira import JiraTrackerService
    tracker = JiraTrackerService(settings_service=FakeSettings({
        'JIRA_URL': 'https://jira.example.com', 'JIRA_EMAIL': 'bot@example.com', 'JIRA_API_TOKEN': 'jira-test'}))
    return tracker, FakeHttp(script)


def _ado(script):
    from services.issue_tracker.azure_devops import AzureDevOpsTrackerService
    return AzureDevOpsTrackerService(settings_service=FakeSettings({'AZURE_DEVOPS_TOKEN': 'ado-test'})), FakeHttp(script)


LABELS = ['Vulnerability', 'Security', 'High', 'Status: Open']

#: The repository read GitHub's adapter makes before it creates an issue (INTG-02 part C, K10 a: no issue in a
#: public repository); every creation script starts with it.
PRIVATE_REPO = (200, {'private': True, 'visibility': 'private'})


class JiraLabelsTest(unittest.TestCase):

    def test_a_jira_issue_is_created_with_labels_jira_accepts(self):
        tracker, http = _jira([(201, {'key': 'SEC-9'})])
        with _urlopen(http):
            ok, result = tracker.create_issue('SEC', 'Title', 'Body', labels=LABELS)
        self.assertTrue(ok)
        self.assertEqual(result['number'], 'SEC-9')
        (create,) = http.requests
        self.assertEqual(create['json']['fields']['labels'], ['Vulnerability', 'Security', 'High', 'Status-Open'])
        for label in create['json']['fields']['labels']:
            self.assertNotRegex(label, r'[\s:]')
        # INTG-05 part C: the legacy JIRA_URL connection's address is unchanged (C-2: `/rest/api/3` is now part of its
        # API address), a target without a binding keeps `Bug`, and the body is an ADF document.
        self.assertEqual(create['url'], 'https://jira.example.com/rest/api/3/issue')
        self.assertEqual(create['json']['fields']['issuetype'], {'name': 'Bug'})
        self.assertEqual(create['json']['fields']['description']['type'], 'doc')

    def test_the_normalisation(self):
        from services.issue_tracker.jira import JiraTrackerService
        self.assertEqual(JiraTrackerService.normalise_labels(['Status: Open', 'Needs  review', ' a : b ', '', 'x']),
                         ['Status-Open', 'Needs-review', 'a-b', 'x'])
        self.assertEqual(JiraTrackerService.normalise_labels(['Same', 'Same', 'Sa me']), ['Same', 'Sa-me'])

    def test_other_trackers_send_their_labels_as_they_are(self):
        """GitLab and GitHub accept a space and a colon in a label (GitLab's scoped labels are `a::b`)."""
        from services.issue_tracker.base import BaseIssueTrackerService
        tracker, http = _github([PRIVATE_REPO, (201, {'number': 5, 'html_url': 'https://github.com/o/r/issues/5'})])
        with _urlopen(http):
            tracker.create_issue('o/r', 'Title', 'Body', labels=LABELS)
        self.assertEqual(http.requests[1]['json']['labels'], LABELS)
        self.assertEqual(BaseIssueTrackerService.normalise_labels(LABELS), LABELS)


class GitHubAssigneeTest(unittest.TestCase):

    def test_the_assignee_search_is_form_encoded(self):
        tracker, http = _github([
            PRIVATE_REPO,
            (200, {'total_count': 1, 'items': [{'login': 'devlogin'}]}),
            (201, {'number': 5, 'html_url': 'https://github.com/o/r/issues/5'}),
        ])
        with _urlopen(http):
            ok, result = tracker.create_issue('o/r', 'Title', 'Body', labels=LABELS,
                                              assignee_email='dev@example.com')
        self.assertTrue(ok)
        _repository, search, create = http.requests
        self.assertEqual(search['method'], 'GET')
        self.assertEqual(search['url'], 'https://api.github.com/search/users?q=dev%40example.com+in%3Aemail')
        self.assertEqual(create['json']['assignees'], ['devlogin'])

    def test_nobody_found_means_no_assignee(self):
        tracker, http = _github([
            PRIVATE_REPO,
            (200, {'total_count': 0, 'items': []}),
            (201, {'number': 6, 'html_url': 'https://github.com/o/r/issues/6'}),
        ])
        with _urlopen(http):
            ok, _ = tracker.create_issue('o/r', 'Title', 'Body', assignee_email='dev@example.com')
        self.assertTrue(ok)
        self.assertNotIn('assignees', http.requests[2]['json'])


class GitHubCloseReasonTest(unittest.TestCase):
    """INTG-05 part B (D5): a close says why the finding closed (`state_reason`); a reopen says `reopened`. The legacy
    `GITHUB_API_TOKEN` path sends them too."""

    def test_the_close_and_the_reopen_carry_their_state_reason(self):
        tracker, http = _github([(200, {'state': 'closed'}), (200, {'state': 'closed'}), (200, {'state': 'open'})])
        with _urlopen(http):
            self.assertEqual(tracker.close_issue('o/r', '5', reason='mitigated'), (True, ''))
            self.assertEqual(tracker.close_issue('o/r', '6', reason='risk_accepted'), (True, ''))
            self.assertEqual(tracker.reopen_issue('o/r', '6'), (True, ''))
        self.assertEqual([(r['method'], r['url'], r['json']) for r in http.requests],
                         [('PATCH', 'https://api.github.com/repos/o/r/issues/5',
                           {'state': 'closed', 'state_reason': 'completed'}),
                          ('PATCH', 'https://api.github.com/repos/o/r/issues/6',
                           {'state': 'closed', 'state_reason': 'not_planned'}),
                          ('PATCH', 'https://api.github.com/repos/o/r/issues/6',
                           {'state': 'open', 'state_reason': 'reopened'})])


class AzureDevOpsLegacyPayloadTest(unittest.TestCase):
    """INTG-05 part D: what the legacy `AZURE_DEVOPS_TOKEN` path (a link without a connection) sends now."""

    def test_create_close_and_comment(self):
        tracker, http = _ado([(200, {'id': 7}), (200, {'id': 7}), (200, {'id': 1})])
        with _urlopen(http):
            ok, created = tracker.create_issue('org/proj', 'Title', '# Heading\n\n<b>x</b>\n\nsecops-finding:7',
                                               labels=LABELS)
            self.assertTrue(ok, created)
            self.assertEqual(tracker.close_issue('org/proj', '7'), (True, ''))
            self.assertEqual(tracker.add_comment('org/proj', '7', '**Auto-closed**'), (True, ''))
        create, close, comment = http.requests
        self.assertEqual((create['method'], create['url']),
                         ('POST', 'https://dev.azure.com/org/proj/_apis/wit/workitems/$Bug?api-version=7.1'))
        self.assertEqual(create['headers'].get('Content-type'), 'application/json-patch+json')
        self.assertTrue(create['headers'].get('Authorization', '').startswith('Basic '))
        ops = {op['path']: op['value'] for op in create['json']}
        self.assertEqual(ops['/fields/System.Title'], 'Title')
        self.assertIn('<h1>Heading</h1>', ops['/fields/System.Description'])
        self.assertIn('&lt;b&gt;x&lt;/b&gt;', ops['/fields/System.Description'])
        self.assertTrue(ops['/fields/System.Description'].endswith('<p><code>secops-finding:7</code></p>'))
        self.assertEqual(ops['/fields/System.Tags'], 'Vulnerability; Security; High; Status: Open')
        self.assertEqual(created['url'], 'https://dev.azure.com/org/proj/_workitems/edit/7')
        self.assertEqual(close['json'], [{'op': 'add', 'path': '/fields/System.State', 'value': 'Resolved'}])
        self.assertEqual(comment['url'], 'https://dev.azure.com/org/proj/_apis/wit/workitems/7/comments'
                                         '?format=html&api-version=7.1-preview.4')
        self.assertEqual(comment['json'], {'text': '<p><strong>Auto-closed</strong></p>'})

    def test_source_line_for_sca_sast_and_unknown_in_every_renderer(self):
        from services.issue_tracker.render import IssueBody, adf_text
        base = {'title': 'SQLi', 'severity': 'High', 'description': 'Desc', 'mitigation': 'Fix', 'refs': 'None'}
        sca = IssueBody.from_finding({**base, 'component_name': 'requests', 'component_version': '2.19.0'},
                                     41, 'https://dash.example.com', marker='secops-finding:41')
        self.assertIn('**Source:** requests 2.19.0', sca.to_markdown())
        self.assertIn('Source: requests 2.19.0', adf_text(sca.to_adf()))
        self.assertIn('*Source:* requests 2.19.0', sca.to_wiki())
        self.assertIn('<p><strong>Source:</strong> requests 2.19.0</p>', sca.to_html())

        sast = IssueBody.from_finding({**base, 'file_path': 'app/db.py', 'line': 42},
                                      41, 'https://dash.example.com', marker='secops-finding:41')
        self.assertIn('**Source:** app/db.py:42', sast.to_markdown())
        self.assertIn('Source: app/db.py:42', adf_text(sast.to_adf()))
        self.assertIn(r'*Source:* app/db.py\:42', sast.to_wiki())
        self.assertIn('<p><strong>Source:</strong> app/db.py:42</p>', sast.to_html())

        sast_no_line = IssueBody.from_finding({**base, 'file_path': 'app/@team/db.py'},
                                              41, 'https://dash.example.com', marker='secops-finding:41')
        self.assertEqual(sast_no_line.source, 'app/(at)team/db.py')
        self.assertIn('**Source:** app/(at)team/db.py', sast_no_line.to_markdown())

        neither = IssueBody.from_finding(base, 41, 'https://dash.example.com', marker='secops-finding:41')
        self.assertEqual(neither.source.strip(), 'Unknown')
        self.assertIn('**Source:** Unknown', neither.to_markdown())
        self.assertIn('Source: Unknown', adf_text(neither.to_adf()))
        self.assertIn('*Source:* Unknown', neither.to_wiki())
        self.assertIn('<p><strong>Source:</strong> Unknown', neither.to_html())


class ProviderErrorsStayInTheLogTest(unittest.TestCase):
    """SEC-10: the caller gets a fixed sentence and a reference; the provider's answer is in the log under it."""

    def _refused(self, tracker, http, call):
        with _urlopen(http), \
                self.assertLogs('services.issue_tracker.base', level='WARNING') as logs:
            ok, result = call(tracker)
        self.assertFalse(ok)
        text = result['error'] if isinstance(result, dict) else result
        self.assertNotIn(SECRET_TEXT, text)
        self.assertRegex(text, REFERENCE)
        reference = REFERENCE.search(text).group(0)[11:23]
        joined = '\n'.join(logs.output)
        self.assertIn(SECRET_TEXT, joined)
        self.assertIn(reference, joined)
        return text

    def test_github(self):
        tracker, http = _github([PRIVATE_REPO, (422, {'message': SECRET_TEXT, 'errors': [{'field': 'title'}]})])
        text = self._refused(tracker, http, lambda t: t.create_issue('o/r', 'Title', 'Body'))
        self.assertTrue(text.startswith('GitHub returned HTTP 422'), text)

    def test_jira(self):
        tracker, http = _jira([(400, {'errorMessages': [SECRET_TEXT], 'errors': {'labels': SECRET_TEXT}})])
        text = self._refused(tracker, http, lambda t: t.create_issue('SEC', 'Title', 'Body'))
        self.assertTrue(text.startswith('Jira returned HTTP 400'), text)

    def test_azure_devops(self):
        tracker, http = _ado([(400, {'message': SECRET_TEXT, 'typeKey': 'x'})])
        text = self._refused(tracker, http, lambda t: t.create_issue('org/proj', 'Title', 'Body'))
        self.assertTrue(text.startswith('Azure DevOps returned HTTP 400'), text)

    def test_the_three_answers_a_person_can_act_on_are_named(self):
        tracker, http = _github([PRIVATE_REPO, (401, {'message': SECRET_TEXT}), PRIVATE_REPO,
                                 (403, {'message': SECRET_TEXT}), PRIVATE_REPO, (404, {'message': SECRET_TEXT})])
        with _urlopen(http), self.assertLogs('services.issue_tracker.base', level='WARNING'):
            texts = [tracker.create_issue('o/r', 'T', 'B')[1]['error'] for _ in range(3)]
        self.assertTrue(texts[0].startswith('GitHub rejected the configured credential'), texts[0])
        self.assertTrue(texts[1].startswith('GitHub denied access to o/r'), texts[1])
        self.assertTrue(texts[2].startswith('GitHub could not find o/r'), texts[2])
        for text in texts:
            self.assertNotIn(SECRET_TEXT, text)
            self.assertRegex(text, REFERENCE)

    def test_close_and_comment_answers_are_fixed_too(self):
        # INTG-05 part C: a Jira close reads the issue's status (C-4) and its transitions before it posts one (D6).
        to_do = (200, {'key': 'SEC-9', 'fields': {'status': {'statusCategory': {'key': 'new'}}}})
        transitions = (200, {'transitions': [{'id': '31', 'name': 'Done', 'fields': {},
                                              'to': {'statusCategory': {'key': 'done'}}}]})
        tracker, http = _jira([to_do, transitions, (400, {'errorMessages': [SECRET_TEXT]}),
                               (500, {'errorMessages': [SECRET_TEXT]})])
        self._refused(tracker, http, lambda t: t.close_issue('SEC', 'SEC-9'))
        self._refused(tracker, http, lambda t: t.add_comment('SEC', 'SEC-9', 'hello'))
        self.assertEqual(http.requests[2]['json'], {'transition': {'id': '31'}})


class IssueFormFlashTest(unittest.TestCase):
    """The issue form flashes the adapter's fixed sentence, never the provider's text."""

    def setUp(self):
        from tests import pg_support
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, SESSION_PROTECTION=None)
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import User, db
        self.db = db
        db.create_all()
        admin = User(id='intg-flash-admin', name='admin', email='intg-flash-admin@example.com')
        admin.role = 'admin'
        db.session.add(admin)
        db.session.commit()
        self.app.config['SETTINGS_SERVICE'].set('GITHUB_API_TOKEN', 'ghp-test')

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _finding(self):
        from datetime import date
        from models.native import (NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeScanTool,
                                   NativeTest)
        portfolio = NativeProduct(name='flash portfolio')
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name='flash-project', prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.flush()
        # INTG-05 part A (K16 a): the administrator no longer types a target; `o/r` is the project's own (its
        # environment's GitHub repository, which the bridge offers until the project has a binding).
        env = NativeEnvironment(name='env', product_id=project.id, source_code_management_uri='https://github.com/o/r')
        self.db.session.add(env)
        self.db.session.flush()
        tool = NativeScanTool(name='flash tool')
        self.db.session.add(tool)
        self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test)
        self.db.session.flush()
        finding = NativeFinding(test_id=test.id, title='flash finding', severity='High', date=date.today(),
                                active=True, verified=False)
        self.db.session.add(finding)
        self.db.session.commit()
        return finding

    def test_a_refused_creation_flashes_the_fixed_sentence(self):
        finding = self._finding()
        http = FakeHttp([PRIVATE_REPO, (422, {'message': SECRET_TEXT})])
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 'intg-flash-admin'
            sess['_fresh'] = True
        with _urlopen(http), self.assertLogs('services.issue_tracker.base', level='WARNING'):
            response = client.post(f'/finding/{finding.id}/issue',
                                   data={'tracker_type': 'github', 'project_path': 'o/r', 'title': 'T',
                                         'description': 'B'})
        self.assertEqual(response.status_code, 302)
        with client.session_transaction() as sess:
            flashes = sess.get('_flashes', [])
        self.assertEqual(len(flashes), 1)
        category, message = flashes[0]
        self.assertEqual(category, 'danger')
        self.assertNotIn(SECRET_TEXT, str(message))
        self.assertIn('GitHub returned HTTP 422', str(message))
        self.assertRegex(str(message), r'reference [0-9a-f]{12}')


class ConnectedFeaturesRowsTest(unittest.TestCase):

    def setUp(self):
        from tests import pg_support
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

    def tearDown(self):
        from models import db
        db.session.remove()
        self.ctx.pop()

    def _row(self, key, values):
        from services.outbound_registry import evaluate
        return next(row for row in evaluate(FakeSettings(values)) if row['key'] == key)

    def test_the_azure_devops_row_reads_the_credential_the_adapter_uses(self):
        row = self._row('azure_devops', {'AZURE_DEVOPS_TOKEN': 'ado-test'})
        self.assertEqual(row['state'], 'on')
        self.assertEqual(row['switches'], ('AZURE_DEVOPS_TOKEN',))
        # INTG-05 part D: the host the legacy token's work items go to (a connection's address joins it).
        self.assertEqual(row['destination'], 'dev.azure.com')
        self.assertNotIn('ado-test', row['destination'])
        # The organisation setting the adapter never reads decides nothing.
        self.assertEqual(self._row('azure_devops', {'AZURE_DEVOPS_ORG': 'acme'})['state'], 'not_configured')
        self.assertEqual(self._row('azure_devops', {})['state'], 'not_configured')

    def test_the_github_row_is_as_it_was(self):
        self.assertEqual(self._row('github_issues', {'GITHUB_API_TOKEN': 'ghp-test'})['state'], 'on')
        row = self._row('github_issues', {})
        self.assertEqual((row['state'], row['destination'], row['switches']),
                         ('not_configured', 'api.github.com', ('GITHUB_API_TOKEN',)))


if __name__ == '__main__':
    unittest.main()
