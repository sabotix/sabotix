"""ISSUE-TITLE-FOLD: the title GitHub and GitLab are sent is folded and capped (`services.issue_tracker.base.fold_title`).

A finding's title may be 511 characters and may hold line breaks. GitHub refuses a title over 256 characters and GitLab
one over 255, so a long-titled finding was refused on every manual create and every issue-rule delivery; Jira and Azure
DevOps already fold and cap their own. GitHub is faked at `urlopen`, GitLab on a server on 127.0.0.1; Jira and Azure
DevOps (one case each) are faked at `urlopen`. Nothing leaves the process.
"""
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.integrations.fake_gitlab import FakeGitLabServer  # noqa: E402
from tests.intg02c_support import FakeSettings, FakeUrlopen  # noqa: E402

REPO = 'grp/proj'
LONG = ('A very long finding title ' * 25)[:511]
MULTILINE = 'SQL injection\r\nin   login\tform\n\n(second line)\x00\x0b'
FOLDED_MULTILINE = 'SQL injection in login form (second line)'
PRIVATE_REPO = (200, {'private': True, 'visibility': 'private'})
GITHUB_CREATED = (201, {'number': 5, 'html_url': 'https://github.com/o/r/issues/5'})


class FoldTitleTest(unittest.TestCase):

    def test_a_short_clean_title_is_byte_identical(self):
        from services.issue_tracker.base import fold_title
        for title in ('SQL injection in login', 'CVE-2026-0001: <b>x</b> & "y" üğ', 'x' * 250):
            self.assertEqual(fold_title(title), title)

    def test_whitespace_and_control_characters_fold_to_single_spaces(self):
        from services.issue_tracker.base import fold_title
        self.assertEqual(fold_title(MULTILINE), FOLDED_MULTILINE)
        self.assertEqual(fold_title('  a b c\x1b[0md  '), 'a b c [0md')

    def test_a_long_title_is_cut_to_250_with_an_ellipsis(self):
        from services.issue_tracker.base import fold_title
        folded = fold_title(LONG)
        self.assertEqual(len(folded), 250)
        self.assertTrue(folded.endswith('…'))
        self.assertTrue(LONG.startswith(folded[:-1]))

    def test_an_empty_title_gets_a_name(self):
        from services.issue_tracker.base import fold_title
        self.assertEqual((fold_title(''), fold_title(None), fold_title(' \n\t ')), ('Finding',) * 3)


class GitHubTitleTest(unittest.TestCase):

    def _sent(self, title):
        from services.issue_tracker.github import GitHubTrackerService
        http = FakeUrlopen([PRIVATE_REPO, GITHUB_CREATED]).install(self)
        tracker = GitHubTrackerService(settings_service=FakeSettings({'GITHUB_API_TOKEN': 'ghp-test'}))
        ok, result = tracker.create_issue('o/r', title, 'Body')
        self.assertTrue(ok, result)
        return http.requests[1]['json']['title']

    def test_a_511_character_title_is_cut(self):
        sent = self._sent(LONG)
        self.assertEqual(len(sent), 250)
        self.assertTrue(sent.endswith('…'))

    def test_a_multi_line_title_is_one_line(self):
        self.assertEqual(self._sent(MULTILINE), FOLDED_MULTILINE)

    def test_a_short_title_is_unchanged(self):
        self.assertEqual(self._sent('SQLi in login'), 'SQLi in login')


class GitLabTitleTest(unittest.TestCase):

    def setUp(self):
        values = {name: '' for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy',
                                        'all_proxy', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE')}
        values.update(NO_PROXY='127.0.0.1,localhost', no_proxy='127.0.0.1,localhost')
        patcher = patch.dict(os.environ, values)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.server = FakeGitLabServer().__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)

    def _sent(self, title):
        from services.issue_tracker.gitlab import GitLabTrackerService
        path = '/api/v4/projects/' + REPO.replace('/', '%2F') + '/issues'
        self.server.on('POST', path, 201, {'iid': 5, 'id': 9005, 'project_id': 77,
                                           'web_url': f'{self.server.url}/{REPO}/-/issues/5', 'state': 'opened'})
        values = {'GITLAB_URL': self.server.url, 'GITLAB_API_TOKEN': 'glpat-title-fold'}
        tracker = GitLabTrackerService(SimpleNamespace(get=lambda key, default=None: values.get(key, default)))
        ok, result = tracker.create_issue(REPO, title, 'Body')
        self.assertTrue(ok, result)
        (seen,) = self.server.requests_to(path)
        return seen.json['title']

    def test_a_511_character_title_is_cut(self):
        sent = self._sent(LONG)
        self.assertEqual(len(sent), 250)
        self.assertTrue(sent.endswith('…'))

    def test_a_multi_line_title_is_one_line(self):
        self.assertEqual(self._sent(MULTILINE), FOLDED_MULTILINE)

    def test_a_short_title_is_unchanged(self):
        self.assertEqual(self._sent('SQLi in login'), 'SQLi in login')


class JiraAndAzureUnchangedTest(unittest.TestCase):
    """Their own fold and cap (255) are untouched."""

    def test_jira_summary(self):
        from services.issue_tracker.jira import JiraTrackerService
        http = FakeUrlopen([(201, {'key': 'SEC-9'})]).install(self)
        tracker = JiraTrackerService(settings_service=FakeSettings({
            'JIRA_URL': 'https://jira.example.com', 'JIRA_EMAIL': 'bot@example.com', 'JIRA_API_TOKEN': 'jira-test'}))
        ok, result = tracker.create_issue('SEC', 'Line one\nline  two', 'Body')
        self.assertTrue(ok, result)
        self.assertEqual(http.requests[0]['json']['fields']['summary'], 'Line one line two')

    def test_azure_title(self):
        from services.issue_tracker.azure_devops import AzureDevOpsTrackerService
        http = FakeUrlopen([(200, {'id': 7})]).install(self)
        tracker = AzureDevOpsTrackerService(settings_service=FakeSettings({'AZURE_DEVOPS_TOKEN': 'ado-test'}))
        ok, result = tracker.create_issue('org/proj', 'Line one\nline  two', 'Body')
        self.assertTrue(ok, result)
        ops = {op['path']: op['value'] for op in http.requests[0]['json']}
        self.assertEqual(ops['/fields/System.Title'], 'Line one line two')


if __name__ == '__main__':
    unittest.main()
