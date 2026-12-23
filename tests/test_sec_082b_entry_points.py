"""SEC-082b: the review's parsing findings through their entry points (a request, not the bare function).

- M2/M3 through both doors of DAST-04: the Suggestions tab's load (`load_source`) and the CI submission
  (`POST /api/v3/dast-route-sources/`). A YAML alias and an over-long OpenAPI path key are refused there, with the
  parser's sentence, and nothing is written.
- I7: both doors bound the request body before parsing it (`dast_route_sources.limit_request`), so a chunked request
  with no Content-Length is cut at the limit too; a chunked request under it still works.
- I10: the routing page builds the suggestions only on the Suggestions tab; the other tabs keep the tab, without a
  count.
- M4: a tracker that renders Markdown gets at most `render.EDITED_SOURCE_MAX` of an edited description, through the
  single form and through the service; a Markdown tracker (GitLab, GitHub) keeps the whole edit.
"""
import io
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.test_dast_04_sources import SourceStorageSetup
from tests.test_dast_04_v3_sources import INGRESS, URL, V3SourcesSetup, k8s_list
from tests.test_intg_02_create_claim import RecordingTracker, _CreateCase, _created
from tests.test_sec_082b_parse_limits import INGRESS_WITH_ALIAS

BOUNDARY = 'sec082bBoundary'


def _openapi_with_long_key():
    from services.dast_route_sources import PATH_KEY_MAX
    return json.dumps({'openapi': '3.0.0', 'info': {'title': 'X'}, 'servers': [{'url': 'https://a.example.com'}],
                       'paths': {'/ok': {}, '/' + 'a' * PATH_KEY_MAX: {}}}).encode()


def _multipart(fields=(), files=()):
    """A multipart body by hand, so it can go out without a Content-Length."""
    out = io.BytesIO()
    for name, value in fields:
        out.write(f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode())
    for name, filename, data in files:
        out.write(f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="{name}"; filename="{filename}"\r\n'
                  f'Content-Type: application/octet-stream\r\n\r\n'.encode())
        out.write(data)
        out.write(b'\r\n')
    out.write(f'--{BOUNDARY}--\r\n'.encode())
    return out.getvalue()


def _chunked(client, url, body, headers=None):
    """POST `body` as a chunked request: no Content-Length, the server says the stream ends (gunicorn's case)."""
    return client.post(url, input_stream=io.BytesIO(body),
                       content_type=f'multipart/form-data; boundary={BOUNDARY}',
                       headers={'Transfer-Encoding': 'chunked', **(headers or {})},
                       environ_overrides={'wsgi.input_terminated': True})


class PageLoadTest(SourceStorageSetup, unittest.TestCase):
    """The Suggestions tab's load, as an admin."""

    def setUp(self):
        super().setUp()
        self._login('admin')

    def _refused_flash(self, response):
        self.assertEqual(response.status_code, 302)
        self.assertIn('tab=suggestions', response.headers['Location'])
        self.assertEqual(self._sources(), [])
        return ' '.join(self._flashes())

    def test_an_alias_is_refused_and_nothing_is_written(self):
        self.assertIn('alias', self._refused_flash(self._upload('x.yaml', INGRESS_WITH_ALIAS)))

    def test_an_over_long_path_key_is_refused_and_nothing_is_written(self):
        self.assertIn('2048', self._refused_flash(self._upload('o.json', _openapi_with_long_key())))

    def test_a_chunked_body_over_the_limit_is_cut_before_it_is_parsed(self):
        from services import dast_route_sources as sources
        body = _multipart(files=[('file', 'routes.json', k8s_list(INGRESS)),
                                 ('other', 'big.bin', b' ' * (sources.SOURCE_MAX_BYTES + 256 * 1024))])
        response = _chunked(self.client, f'{self._base()}/sources', body)
        self.assertIn('MiB', self._refused_flash(response))

    def test_a_chunked_body_under_the_limit_loads(self):
        body = _multipart(files=[('file', 'routes.json', k8s_list(INGRESS))])
        response = _chunked(self.client, f'{self._base()}/sources', body)
        self.assertEqual(response.status_code, 302)
        self.assertEqual([row.kind for row in self._sources()], ['ingress'])


class CiSubmissionTest(V3SourcesSetup):
    """`POST /api/v3/dast-route-sources/`."""

    def test_an_alias_is_a_400_and_nothing_is_written(self):
        _row, raw = self.token(all_projects=True)
        response = self.post(raw, content=INGRESS_WITH_ALIAS, filename='ingress.yaml')
        self.assertEqual(response.status_code, 400, response.get_json())
        self.assertIn('alias', response.get_json()['detail'])
        self.assertEqual(self.sources(), [])

    def test_an_over_long_path_key_is_a_400_and_nothing_is_written(self):
        _row, raw = self.token(all_projects=True)
        response = self.post(raw, content=_openapi_with_long_key(), filename='openapi.json')
        self.assertEqual(response.status_code, 400, response.get_json())
        self.assertIn('2048', response.get_json()['detail'])
        self.assertEqual(self.sources(), [])

    def test_a_chunked_body_over_the_limit_is_a_413_before_it_is_parsed(self):
        from services import dast_route_sources as sources
        _row, raw = self.token(all_projects=True)
        body = _multipart(fields=[('product_name', 'shop')],
                          files=[('file', 'routes.json', k8s_list(INGRESS)),
                                 ('other', 'big.bin', b' ' * (sources.SOURCE_MAX_BYTES + 256 * 1024))])
        response = _chunked(self.client, URL, body, headers={'Authorization': f'Token {raw}'})
        self.assertEqual(response.status_code, 413, response.get_json())
        self.assertIn('2 MiB', response.get_json()['detail'])
        self.assertEqual(self.sources(), [])

    def test_a_chunked_body_under_the_limit_is_stored(self):
        _row, raw = self.token(all_projects=True)
        body = _multipart(fields=[('product_name', 'shop')], files=[('file', 'routes.json', k8s_list(INGRESS))])
        response = _chunked(self.client, URL, body, headers={'Authorization': f'Token {raw}'})
        self.assertEqual(response.status_code, 201, response.get_json())
        self.assertEqual(len(self.sources()), 1)


class SuggestionsOnTheirTabTest(SourceStorageSetup, unittest.TestCase):
    """I10."""

    def setUp(self):
        super().setUp()
        self._login('admin')

    def _get(self, tab):
        from services import dast_route_suggestion_service as suggestions
        with mock.patch.object(suggestions, 'build_suggestions', wraps=suggestions.build_suggestions) as built:
            response = self.client.get(f'{self._base()}?tab={tab}')
        self.assertEqual(response.status_code, 200)
        return built.call_count, response.get_data(as_text=True)

    def test_the_other_tabs_do_not_build_them_and_still_offer_the_tab(self):
        for tab in ('unrouted', 'rules'):
            calls, html = self._get(tab)
            self.assertEqual(calls, 0, tab)
            self.assertIn('tab=suggestions', html, tab)

    def test_the_suggestions_tab_builds_them_once(self):
        calls, _html = self._get('suggestions')
        self.assertEqual(calls, 1)


class RenderingTracker(RecordingTracker):
    """A tracker that renders Markdown (its capabilities name `issue_type`, as Jira's and Azure Boards' do)."""
    capabilities = frozenset({'issue_type'})

    def create_issue(self, project_ref, title, description, labels=None, assignee_email=None, start_date=None,
                     due_date=None, issue_fields=None):
        return super().create_issue(project_ref, title, description, labels=labels, assignee_email=assignee_email,
                                    start_date=start_date, due_date=due_date)


class EditedDescriptionCapTest(_CreateCase):
    """M4: the edited description is capped before anything renders it."""

    def test_the_single_form_hands_a_rendering_tracker_at_most_the_render_limit(self):
        """The form field itself is bounded by Flask's MAX_FORM_MEMORY_SIZE (500 000 bytes); under that, the service
        cuts what a rendering tracker gets."""
        from services.issue_tracker.render import EDITED_SOURCE_MAX
        fid = self.finding()
        tracker = RenderingTracker([_created()])
        response = self.post(self.client(), fid, tracker, description='`' * 150_000)   # 450 000 bytes encoded
        self.assertEqual(response.status_code, 302)
        self.assertEqual(len(tracker.calls), 1)
        self.assertLess(len(tracker.calls[0]['description']), EDITED_SOURCE_MAX + 200)

    def test_a_rendering_tracker_gets_at_most_the_render_limit(self):
        from services.issue_creation_service import CREATED, create_issue_for_finding
        from services.issue_tracker.render import EDITED_SOURCE_MAX
        fid = self.finding()
        tracker = RenderingTracker([_created()])
        outcome = create_issue_for_finding(fid, 'g/p', 'gitlab', tracker=tracker,
                                           description='`' * (EDITED_SOURCE_MAX * 3))
        self.assertEqual(outcome.status, CREATED)
        sent = tracker.calls[0]['description']
        self.assertLess(len(sent), EDITED_SOURCE_MAX + 200)
        self.assertIn(f'secops-finding:{fid}', sent)

    def test_a_markdown_tracker_keeps_the_whole_edit(self):
        from services.issue_creation_service import CREATED, create_issue_for_finding
        from services.issue_tracker.render import EDITED_SOURCE_MAX
        fid = self.finding()
        tracker = RecordingTracker([_created()])
        outcome = create_issue_for_finding(fid, 'g/p', 'gitlab', tracker=tracker,
                                           description='y' * (EDITED_SOURCE_MAX * 2))
        self.assertEqual(outcome.status, CREATED)
        self.assertIn('y' * (EDITED_SOURCE_MAX * 2), tracker.calls[0]['description'])


if __name__ == '__main__':
    unittest.main()
