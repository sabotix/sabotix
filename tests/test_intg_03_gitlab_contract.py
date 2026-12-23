"""INTG-03 part B: the provider contract, run against GitLab on a GitLab-shaped server (127.0.0.1, real sockets).

The scenarios are the provider's side of the interfaces, written once: `ScmContract` for `ScmProvider`
(`services/integrations/scm/base.py`), `TrackerContract` for `IssueTracker` (`services/issue_tracker/base.py`). A
provider takes part by answering the `script_*` hooks with its own API's shapes; INTG-04 adds GitHub's class next to
GitLab's and the scenarios run again unchanged.

What every provider must do:
- SCM: a ref resolves to its lower-case SHA, an unknown ref to None (a refusal, never "the ref as is"); a tree walk
  stops at its page cap and says it was cut; only blobs are listed; a missing file is None; a missing repository is
  None; the connection test is OK on a working credential, `auth` on a rejected one (with a reference, without the
  provider's text) and `rate_limited` with `retry_after` on a 429.
- Issues: create, close, reopen, comment and read back the state; a rejected credential is `auth`; a 404 on an issue
  whose target is gone resolves to `target_missing` (and to `issue_missing` while the target answers); a 429 is
  `rate_limited` with its `Retry-After`.

GitLab's SCM side runs over `IntegrationHttp` (part B); its tracker still over `GitLabService` until part C2, which
is why the tracker reads the address from `GITLAB_URL` here. Both sides run against the same server.
"""
import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from tests.integrations.fake_gitlab import FakeGitLabServer

TOKEN = 'glpat-INTG03B-CON-77ee'
SECRET_TEXT = 'INTG03B-CONTRACT-PROVIDER-TEXT'
SHA = 'A' * 40
REPO = 'grp/sub/proj'


def _quiet_proxies(test_case):
    """No proxy from the developer's shell: the server is on loopback."""
    values = {name: '' for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy',
                                    'all_proxy', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE')}
    values.update(NO_PROXY='127.0.0.1,localhost', no_proxy='127.0.0.1,localhost')
    patcher = patch.dict(os.environ, values)
    patcher.start()
    test_case.addCleanup(patcher.stop)


class _ServerCase(unittest.TestCase):

    def setUp(self):
        _quiet_proxies(self)
        self.server = FakeGitLabServer().__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)


# -- the scenarios -------------------------------------------------------------------------------------------------

class ScmContract:
    """The `ScmProvider` scenarios. A provider's test class mixes this in and implements the hooks."""

    def scm(self):
        raise NotImplementedError

    def test_a_ref_resolves_to_its_lower_case_sha(self):
        self.script_ref(REPO, 'main', SHA)
        self.assertEqual(self.scm().resolve_ref(REPO, 'main'), SHA.lower())
        self.assert_credential_sent()

    def test_an_unknown_ref_or_repository_is_a_refusal(self):
        self.script_ref(REPO, 'nope', None)
        self.assertIsNone(self.scm().resolve_ref(REPO, 'nope'))
        self.script_ref_status(REPO, 404)
        self.assertIsNone(self.scm().resolve_ref(REPO, 'main'))

    def test_a_tree_walk_stops_at_its_cap_and_says_so(self):
        self.script_tree_pages(REPO, full_pages=2, last_page=None)
        paths, truncated = self.scm().list_tree(REPO, SHA, max_pages=2)
        self.assertTrue(truncated)
        self.assertEqual(len(paths), 200)
        self.assertTrue(all(path.startswith('src/') for path in paths), 'only blobs are listed')

    def test_a_tree_that_ends_is_whole(self):
        self.script_tree_pages(REPO, full_pages=1, last_page=3)
        paths, truncated = self.scm().list_tree(REPO, SHA, max_pages=5)
        self.assertFalse(truncated)
        self.assertEqual(len(paths), 103)

    def test_a_file_is_read_and_a_missing_one_is_none(self):
        self.script_file(REPO, 'app/main.py', 'v1', 'print(1)\n')
        self.assertEqual(self.scm().get_file(REPO, '/workspace/src/app/main.py', 'v1'), 'print(1)\n')
        self.script_file(REPO, 'app/gone.py', 'v1', None)
        self.assertIsNone(self.scm().get_file(REPO, 'app/gone.py', 'v1'))

    def test_a_missing_repository_is_none(self):
        self.script_repository(REPO, None)
        self.assertIsNone(self.scm().get_repository(REPO))

    def test_the_connection_test_passes_on_a_working_credential(self):
        self.script_connection_test(200)
        result = self.scm().test_connection()
        self.assertTrue(result.ok)
        self.assertEqual(result.status, 200)
        self.assertEqual(result.info.get('projects'), 12)

    def test_a_rejected_credential_is_auth_with_a_reference_and_without_the_providers_text(self):
        self.script_connection_test(401)
        result = self.scm().test_connection()
        self.assertEqual((result.ok, result.error_class, result.status), (False, 'auth', 401))
        self.assertRegex(result.message, r'\(reference [0-9a-f]{12}\)\.$')
        self.assertNotIn(SECRET_TEXT, result.message)
        self.assertNotIn(TOKEN, repr(result))

    def test_a_rate_limit_is_rate_limited_with_its_retry_after(self):
        self.script_connection_test(429, retry_after=30)
        result = self.scm().test_connection()
        self.assertEqual((result.ok, result.error_class), (False, 'rate_limited'))
        self.assertEqual(result.info.get('retry_after'), 30)

    def test_the_clone_address_and_user_name(self):
        self.assertTrue(self.scm().clone_url(REPO).endswith(f'/{REPO}'))
        self.assertTrue(self.scm().clone_username())


class TrackerContract:
    """The `IssueTracker` scenarios."""

    def tracker(self):
        raise NotImplementedError

    def test_create_close_reopen_comment_and_read_back(self):
        self.script_issue_lifecycle(REPO, number='5')
        tracker = self.tracker()
        ok, created = tracker.create_issue(REPO, 'SQL injection', 'Body <!-- secops-finding:1 -->')
        self.assertTrue(ok, created)
        self.assertEqual(created['number'], '5')
        self.assertEqual(tracker.close_issue(REPO, '5'), (True, ''))
        ok, state = tracker.get_issue_state(REPO, '5')     # INTG-09 A1: the answer carries detail fields too
        self.assertEqual((ok, state['state']), (True, 'closed'))
        self.assertEqual(tracker.reopen_issue(REPO, '5'), (True, ''))
        self.assertEqual(tracker.add_comment(REPO, '5', 'Still open.'), (True, ''))
        ok, state = tracker.get_issue_state(REPO, '5')     # INTG-09 A1: the answer carries detail fields too
        self.assertEqual((ok, state['state']), (True, 'opened'))
        self.assert_lifecycle_requests(REPO, '5')

    def test_a_rejected_credential_is_auth(self):
        self.script_issue_refusal(REPO, '5', 401)
        ok, failure = self.tracker().close_issue(REPO, '5')
        self.assertFalse(ok)
        self.assertEqual(failure.error_class, 'auth')
        self.assertNotIn(SECRET_TEXT, str(failure))

    def test_a_404_on_a_gone_target_is_target_missing(self):
        from services.issue_link_health_service import resolve_not_found
        self.script_issue_refusal(REPO, '5', 404)
        self.script_target(REPO, exists=False)
        tracker = self.tracker()
        ok, failure = tracker.close_issue(REPO, '5')
        self.assertEqual((ok, failure.error_class), (False, 'not_found'))
        self.assertEqual(resolve_not_found(tracker, REPO), 'target_missing')

    def test_a_404_on_a_gone_issue_is_issue_missing(self):
        from services.issue_link_health_service import resolve_not_found
        self.script_issue_refusal(REPO, '5', 404)
        self.script_target(REPO, exists=True)
        tracker = self.tracker()
        self.assertFalse(tracker.close_issue(REPO, '5')[0])
        self.assertEqual(resolve_not_found(tracker, REPO), 'issue_missing')

    def test_a_429_is_rate_limited_with_its_retry_after(self):
        self.script_issue_refusal(REPO, '5', 429, retry_after=30)
        ok, failure = self.tracker().close_issue(REPO, '5')
        self.assertEqual((ok, failure.error_class, failure.retry_after), (False, 'rate_limited', 30))


# -- GitLab --------------------------------------------------------------------------------------------------------

def _gitlab_path(repo):
    return '/api/v4/projects/' + repo.replace('/', '%2F')


class GitLabScmContractTest(ScmContract, _ServerCase):

    def scm(self):
        from services.integrations.http import IntegrationHttp
        from services.integrations.scm.gitlab import GitLabScmProvider
        connection = SimpleNamespace(provider='gitlab', id=11, api_url=f'{self.server.url}/api/v4',
                                     web_url=self.server.url, auth_kind='private_token', ca_bundle_pem=None,
                                     legacy=False)
        http = IntegrationHttp(connection, secret=TOKEN, sleep=lambda seconds: None)
        self.addCleanup(http.close)
        return GitLabScmProvider(connection, http)

    def assert_credential_sent(self):
        seen = self.server.seen[-1]
        self.assertTrue(seen.headers.get('private-token') == TOKEN)
        self.assertNotIn('authorization', seen.headers)

    def script_ref(self, repo, ref, sha):
        self.server.on('GET', f'{_gitlab_path(repo)}/repository/commits', 200, [{'id': sha}] if sha else [])

    def script_ref_status(self, repo, status):
        self.server.on('GET', f'{_gitlab_path(repo)}/repository/commits', status, {'message': '404 Project Not Found'})

    def script_tree_pages(self, repo, full_pages, last_page):
        path = f'{_gitlab_path(repo)}/repository/tree'
        for page in range(full_pages):
            self.server.on('GET', path, 200, [{'type': 'blob', 'path': f'src/{page}/{n}.py'} for n in range(100)])
        if last_page is not None:
            self.server.on('GET', path, 200, [{'type': 'blob', 'path': f'src/end/{n}.py'} for n in range(last_page)]
                           + [{'type': 'tree', 'path': 'src/end'}])

    def script_file(self, repo, path, ref, content):
        url = f"{_gitlab_path(repo)}/repository/files/{path.replace('/', '%2F')}/raw"
        if content is None:
            self.server.on('GET', url, 404, {'message': '404 File Not Found'})
        else:
            self.server.on('GET', url, 200, content, headers={'Content-Type': 'text/plain'})

    def script_repository(self, repo, document):
        self.server.on('GET', _gitlab_path(repo), 404 if document is None else 200,
                       document or {'message': '404 Project Not Found'})

    def script_connection_test(self, status, retry_after=None):
        headers = {'X-Total': '12'} if status == 200 else {}
        if retry_after is not None:
            headers['Retry-After'] = str(retry_after)
        body = [{'id': 1}] if status == 200 else {'message': f'{status} {SECRET_TEXT}'}
        self.server.on('GET', '/api/v4/projects', status, body, headers=headers)

    def test_the_requests_are_gitlabs(self):
        self.script_ref(REPO, 'main', SHA)
        self.scm().resolve_ref(REPO, 'main')
        (seen,) = self.server.requests_to(f'{_gitlab_path(REPO)}/repository/commits')
        self.assertEqual(seen.query, {'ref_name': 'main', 'per_page': '1'})
        self.script_connection_test(200)
        self.scm().test_connection()
        (seen,) = self.server.requests_to('/api/v4/projects')
        self.assertEqual(seen.query, {'per_page': '1', 'membership': 'true'})
        self.assertFalse(seen.headers['user-agent'].startswith('SecOps'), 'requests\' own User-Agent')


class GitLabTrackerContractTest(TrackerContract, _ServerCase):

    def tracker(self):
        from services.issue_tracker.gitlab import GitLabTrackerService
        values = {'GITLAB_URL': self.server.url, 'GITLAB_API_TOKEN': TOKEN}
        return GitLabTrackerService(SimpleNamespace(get=lambda key, default=None: values.get(key, default)))

    def script_issue_lifecycle(self, repo, number):
        base = _gitlab_path(repo)
        issue = {'iid': int(number), 'id': 9005, 'project_id': 77, 'web_url': f'{self.server.url}/{repo}/-/issues/5'}
        self.server.on('POST', f'{base}/issues', 201, dict(issue, state='opened'))
        self.server.on('PUT', f'{base}/issues/{number}', 200, dict(issue, state='closed'))
        self.server.on('GET', f'{base}/issues/{number}', 200, dict(issue, state='closed'))
        self.server.on('PUT', f'{base}/issues/{number}', 200, dict(issue, state='opened'))
        self.server.on('POST', f'{base}/issues/{number}/notes', 201, {'id': 1})
        self.server.on('GET', f'{base}/issues/{number}', 200, dict(issue, state='opened'))

    def assert_lifecycle_requests(self, repo, number):
        base = _gitlab_path(repo)
        self.assertEqual([(seen.method, seen.path) for seen in self.server.seen],
                         [('POST', f'{base}/issues'), ('PUT', f'{base}/issues/{number}'),
                          ('GET', f'{base}/issues/{number}'), ('PUT', f'{base}/issues/{number}'),
                          ('POST', f'{base}/issues/{number}/notes'), ('GET', f'{base}/issues/{number}')])
        create, close, _read, reopen, note, _read2 = self.server.seen
        self.assertIs(create.json['confidential'], True)
        self.assertEqual((close.query, reopen.query), ({'state_event': 'close'}, {'state_event': 'reopen'}))
        self.assertEqual(note.json, {'body': 'Still open.'})
        self.assertTrue(all(seen.headers.get('private-token') == TOKEN for seen in self.server.seen))

    def script_issue_refusal(self, repo, number, status, retry_after=None):
        headers = {'Retry-After': str(retry_after)} if retry_after is not None else {}
        self.server.on('PUT', f'{_gitlab_path(repo)}/issues/{number}', status,
                       {'message': f'{status} {SECRET_TEXT}'}, headers=headers)

    def script_target(self, repo, exists):
        self.server.on('GET', _gitlab_path(repo), 200 if exists else 404,
                       {'id': 77} if exists else {'message': '404 Project Not Found'})


if __name__ == '__main__':
    unittest.main()
