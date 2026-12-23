"""Security review L3: every GitLab issue call puts the project, and the issue number, in its URL percent-encoded.

`services/gitlab_service.py` encoded a project reference only when it had a `/` in it, so a reference typed as `123?x`
went out as `/projects/123?x/issues`: the project's own document, with `/issues` in the query string, and `%2F` or `%3F`
passed through as typed. Now one helper, `_path_segment`, always encodes. Checked for create, the marker lookup, a
note, update, close, reopen and the due date: `group/sub` and `123?x` arrive as one path segment, a numeric id as it
is, and an issue number is encoded the same way. No GitLab is contacted: the HTTP session's `request` is replaced by a recorder (INTG-03
part C2: `GitLabService` sends through `IntegrationHttp`, no `requests.get/post/put` of its own).
"""
import os
import re
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services.gitlab_service import GitLabService, _path_segment

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROJECTS = 'https://gitlab.example/api/v4/projects/'

#: A project reference -> how it must appear in the URL. GitLab decodes the segment once, so it reads what was typed.
REFS = {
    '123?x': '123%3Fx',
    'group/sub': 'group%2Fsub',
    'group/sub/project': 'group%2Fsub%2Fproject',
    'group/sub?x=1#y': 'group%2Fsub%3Fx%3D1%23y',
    'a%2Fb': 'a%252Fb',
    123: '123',
    '123': '123',
}

#: name -> (requests method, success status, body, the call, the URL after the project segment).
CALLS = {
    'create_issue': ('post', 201, {'iid': 1}, lambda gl, ref: gl.create_issue('tok', ref, 'Title', 'Body'), '/issues'),
    'find_issues_by_marker': ('get', 200, [], lambda gl, ref: gl.find_issues_by_marker('tok', ref, 'secops-finding:1'),
                              '/issues'),
    'create_issue_note': ('post', 201, {}, lambda gl, ref: gl.create_issue_note('tok', ref, 7, 'Note'),
                          '/issues/7/notes'),
    'update_issue': ('put', 200, {}, lambda gl, ref: gl.update_issue('tok', ref, 7, labels='Security'), '/issues/7'),
    'close_issue': ('put', 200, {}, lambda gl, ref: gl.close_issue('tok', ref, 7), '/issues/7'),
    'reopen_issue': ('put', 200, {}, lambda gl, ref: gl.reopen_issue('tok', ref, 7), '/issues/7'),
    'update_issue_due_date': ('put', 200, {}, lambda gl, ref: gl.update_issue_due_date('tok', ref, 7, '2026-12-31'),
                              '/issues/7'),
}


class _Recorder:
    """A `requests.Session.request` stand-in: records the method and the URL and answers `status` with `body`."""

    def __init__(self, status, body):
        self.status, self.body, self.urls, self.methods = status, body, [], []

    def __call__(self, method, url, **kwargs):
        self.methods.append(method.lower())
        self.urls.append(url)
        response = MagicMock(status_code=self.status, text='')
        response.json.return_value = self.body
        return response


def _service():
    return GitLabService(default_url='https://gitlab.example')


class PathSegmentTest(unittest.TestCase):

    def test_the_helper_always_encodes(self):
        self.assertEqual(_path_segment('123?x'), '123%3Fx')
        self.assertEqual(_path_segment('group/sub'), 'group%2Fsub')
        self.assertEqual(_path_segment(123), '123')
        self.assertEqual(_path_segment('123'), '123')
        self.assertEqual(_path_segment('a b&c'), 'a%20b%26c')
        self.assertEqual(_path_segment('..'), '..')        # a whole segment: nothing in it can add another


class IssueUrlTest(unittest.TestCase):

    def test_every_issue_call_sends_the_project_as_one_encoded_segment(self):
        for name, (method, status, body, call, tail) in CALLS.items():
            for ref, encoded in REFS.items():
                with self.subTest(call=name, ref=ref):
                    recorder = _Recorder(status, body)
                    with patch('requests.sessions.Session.request', recorder):
                        ok, _result = call(_service(), ref)
                    self.assertTrue(ok)
                    self.assertEqual(recorder.urls, [PROJECTS + encoded + tail])
                    self.assertEqual(recorder.methods, [method])

    def test_the_issue_number_is_encoded_too(self):
        calls = {
            'post': lambda gl: gl.create_issue_note('tok', 'g/p', '7?x', 'Note'),
            'put': lambda gl: gl.close_issue('tok', 'g/p', '7/../8'),
        }
        expected = {'post': PROJECTS + 'g%2Fp/issues/7%3Fx/notes', 'put': PROJECTS + 'g%2Fp/issues/7%2F..%2F8'}
        for method, call in calls.items():
            with self.subTest(method=method):
                recorder = _Recorder(201 if method == 'post' else 200, {})
                with patch('requests.sessions.Session.request', recorder):
                    call(_service())
                self.assertEqual(recorder.urls, [expected[method]])

    def test_no_project_url_in_the_service_takes_a_raw_value(self):
        """Every `/projects/{...}` in the GitLab modules is encoded by a helper, already encoded, or an integer. Since
        INTG-03 part C2 the repository reads are `GitLabScmProvider`'s (`_encode`), the issue calls the service's."""
        placeholders = []
        for parts in (('services', 'gitlab_service.py'), ('services', 'integrations', 'scm', 'gitlab.py')):
            with open(os.path.join(ROOT, *parts), encoding='utf-8') as handle:
                placeholders += re.findall(r'/projects/\{([^}]*)\}', handle.read())
        self.assertGreaterEqual(len(placeholders), 11)
        raw = [p for p in placeholders if not re.match(r'(?:_path_segment\(|_encode\(|int\(|encoded_\w+$)', p)]
        self.assertEqual(raw, [])


if __name__ == '__main__':
    unittest.main()
