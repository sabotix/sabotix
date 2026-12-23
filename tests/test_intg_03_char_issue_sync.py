"""INTG-03 part C1-1, characterization: what the GitLab issue tracker sends today, and what it makes of each answer.

Pinned before part C2 moves `GitLabTrackerService` onto a connection and `IntegrationHttp`; the same tests must pass
unchanged after the move. Requests are recorded at `requests.sessions.Session.send` (`tests/integrations/recorder.py`),
which both today's `requests.get(...)` and the coming session see. The adapter is built the way production builds it
(`registry.get_tracker('gitlab')`), from `GITLAB_URL` and `GITLAB_API_TOKEN`.

What is pinned:
- `create_issue`: `POST /api/v4/projects/<encoded path>/issues`, JSON body (labels default `Vulnerability, Security`,
  `confidential: true`, dates as given, `assignee_ids` only when the user search found someone), the result dict;
  through `create_issue_for_finding`, the labels, the dates and the marker at the end of the body.
- `find_issues_by_marker`: the search (`search` + `in=description`), then the token user's own issues since the
  claim (`scope=created_by_me`, `created_after`, at most three pages), and the whole-token marker match.
- close / reopen (`PUT` with `state_event` in the query), comment (`POST .../notes`), due date (`PUT`, `due_date` in
  the query, empty to clear), read back (`GET`, `closed` or `opened`), `target_exists` (200, 404, anything else).
- The credential header chosen from the token's form.
- Refusals: 401/403/404/429/5xx and no answer, as `TrackerFailure` classes with `Retry-After`; the provider's body in
  the log under the reference and never in the sentence; the token in neither.
- `sync_single_finding`: closed, reopened and unchanged, each with its exact requests; a 404 on close settles the link
  as orphaned after one project read.
- `deliver_issue_obligations`: a sync that closes an issue is exactly two writes; a risk-acceptance comment with a
  due date is one comment and one due-date write.
"""
import logging
import os
import re
import sys
import unittest
from datetime import date, datetime
from unittest.mock import patch

import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.integrations.recorder import Answer, Recorder
from tests.intg02c_support import GITLAB_URL, PROJECT, NoSleepPacer, PartCCase

TOKEN = 'glpat-test-token'                # PartCCase's GITLAB_API_TOKEN
HOST = 'gitlab.example.com'
API = '/api/v4/projects/grp%2Fapp'        # PROJECT, encoded as one path segment
SECRET_TEXT = 'INTG03-PROVIDER-SECRET-TEXT'
REFERENCE = re.compile(r'\(reference ([0-9a-f]{12})\)\.$')


def _issue(iid, *, state='opened', description='', created_at='2026-10-04T10:00:00Z'):
    return {'iid': iid, 'id': 9000 + iid, 'project_id': 77, 'state': state, 'description': description,
            'created_at': created_at, 'web_url': f'{GITLAB_URL}/{PROJECT}/-/issues/{iid}'}


class _Case(PartCCase):

    def setUp(self):
        super().setUp()
        self.use_fake_findings_service()
        self.rec = Recorder().install(self)

    def tracker(self):
        from services.issue_tracker.registry import get_tracker
        return get_tracker('gitlab')

    def assert_gitlab_call(self, call, method, path, *, params=None, json=None):
        self.assertEqual((call.method, call.host, call.path), (method, HOST, path))
        self.assertEqual(call.params, params or {})
        self.assertEqual(call.json, json)
        self.assertTrue(call.credential_is('PRIVATE-TOKEN', TOKEN), 'the token went in PRIVATE-TOKEN')


class CreateIssueTest(_Case):

    def test_the_create_request_and_its_result(self):
        self.rec.on('POST', f'{API}/issues', Answer(201, _issue(7)))
        ok, result = self.tracker().create_issue(PROJECT, 'SQLi', 'Body text', start_date='2026-10-01',
                                                 due_date='2026-11-01')
        self.assertTrue(ok)
        (call,) = self.rec.calls
        self.assert_gitlab_call(call, 'POST', f'{API}/issues', json={
            'title': 'SQLi', 'description': 'Body text', 'labels': ['Vulnerability', 'Security'],
            'start_date': '2026-10-01', 'due_date': '2026-11-01', 'confidential': True})
        self.assertEqual(call.headers.get('content-type'), 'application/json')
        self.assertEqual({k: result[k] for k in ('number', 'issue_id', 'project_id', 'url')},
                         {'number': '7', 'issue_id': '9007', 'project_id': 77,
                          'url': f'{GITLAB_URL}/{PROJECT}/-/issues/7'})

    def test_given_labels_are_sent_as_a_list_and_no_dates_means_no_date_keys(self):
        self.rec.on('POST', f'{API}/issues', Answer(201, _issue(8)))
        self.tracker().create_issue(PROJECT, 'T', 'B', labels=['a', 'b'])
        self.assertEqual(self.rec.calls[0].json, {'title': 'T', 'description': 'B', 'labels': ['a', 'b'],
                                                  'confidential': True})

    def test_an_assignee_only_when_the_user_search_found_one(self):
        # ISSUE-ASSIGN-01: the user is the search result whose e-mail matches, not the first result.
        self.rec.on('GET', '/api/v4/users', Answer(200, [{'id': 41, 'username': 'dev.other', 'email': 'dev.other@example.com'},
                                                         {'id': 42, 'username': 'dev', 'email': 'Dev@Example.com'}]),
                    Answer(200, []))
        self.rec.on('POST', f'{API}/issues', Answer(201, _issue(1)), Answer(201, _issue(2)))
        tracker = self.tracker()
        tracker.create_issue(PROJECT, 'T', 'B', assignee_email='dev@example.com')
        tracker.create_issue(PROJECT, 'T', 'B', assignee_email='nobody@example.com')
        users, first, _users2, second = self.rec.calls
        self.assert_gitlab_call(users, 'GET', '/api/v4/users', params={'search': 'dev@example.com'})
        self.assertEqual(first.json['assignee_ids'], [42])
        self.assertNotIn('assignee_ids', second.json)

    def test_a_finding_issue_carries_its_labels_dates_and_marker(self):
        from services.issue_creation_service import CREATED, create_issue_for_finding
        fid = self.finding()
        self.rec.on('POST', f'{API}/issues', Answer(201, _issue(101)))
        outcome = create_issue_for_finding(fid, PROJECT, 'gitlab', dashboard_url='https://dash.example')
        self.assertEqual(outcome.status, CREATED)
        (call,) = self.rec.calls                      # no contact email: no user search
        self.assertEqual(call.json['labels'], ['Vulnerability', 'Security', 'High', 'Status: Open'])
        self.assertEqual(call.json['title'], 'SQLi in login')
        self.assertEqual(call.json['start_date'], date.today().isoformat())
        self.assertNotIn('due_date', call.json)
        self.assertIs(call.json['confidential'], True)
        self.assertTrue(call.json['description'].endswith(f'\n\n<!-- secops-finding:{fid} -->'),
                        call.json['description'][-60:])
        link = self.link_of(fid)
        self.assertEqual((link.issue_number, link.tracker_issue_id, link.tracker_project_ref),
                         ('101', '9101', PROJECT))


class MarkerLookupTest(_Case):

    MARKER = 'secops-finding:12'
    SINCE = datetime(2026, 10, 4, 10, 0, 0)
    SEARCH = {'search': 'secops-finding:12', 'in': 'description', 'state': 'all', 'order_by': 'created_at',
              'sort': 'asc', 'per_page': '50'}

    def listing(self, page):
        return {'scope': 'created_by_me', 'state': 'all', 'created_after': '2026-10-04T10:00:00Z',
                'order_by': 'created_at', 'sort': 'asc', 'per_page': '100', 'page': str(page)}

    def test_a_search_hit_is_the_answer_and_nothing_more_is_read(self):
        self.rec.on('GET', f'{API}/issues', Answer(200, [_issue(5, description='x <!-- secops-finding:12 -->')]))
        ok, found = self.tracker().find_issues_by_marker(PROJECT, self.MARKER, created_after=self.SINCE)
        self.assertTrue(ok)
        self.assertEqual([issue['number'] for issue in found], ['5'])
        (call,) = self.rec.calls
        self.assert_gitlab_call(call, 'GET', f'{API}/issues', params=self.SEARCH)

    def test_the_marker_is_a_whole_token_and_the_listing_reads_at_most_three_pages(self):
        longer = _issue(1, description='<!-- secops-finding:123 -->')     # a prefix match is not the marker
        full_page = [_issue(100 + n, description='other') for n in range(100)]
        self.rec.on('GET', f'{API}/issues', Answer(200, [longer]), Answer(200, full_page), Answer(200, full_page),
                    Answer(200, full_page))
        ok, found = self.tracker().find_issues_by_marker(PROJECT, self.MARKER, created_after=self.SINCE)
        self.assertEqual((ok, found), (True, []))
        self.assertEqual([call.params for call in self.rec.calls],
                         [self.SEARCH, self.listing(1), self.listing(2), self.listing(3)])

    def test_the_listing_stops_at_a_short_page_and_returns_the_carriers_oldest_first(self):
        carriers = [_issue(9, description='<!-- secops-finding:12 -->', created_at='2026-10-04T10:05:00Z'),
                    _issue(8, description='a\n<!-- secops-finding:12 -->', created_at='2026-10-04T10:01:00Z')]
        self.rec.on('GET', f'{API}/issues', Answer(200, []), Answer(200, carriers))
        ok, found = self.tracker().find_issues_by_marker(PROJECT, self.MARKER, created_after=self.SINCE)
        self.assertTrue(ok)
        self.assertEqual([issue['number'] for issue in found], ['8', '9'])
        self.assertEqual(len(self.rec.calls), 2)

    def test_without_a_claim_time_only_the_search_is_read(self):
        self.rec.on('GET', f'{API}/issues', Answer(200, []))
        self.assertEqual(self.tracker().find_issues_by_marker(PROJECT, self.MARKER), (True, []))
        self.assertEqual(len(self.rec.calls), 1)

    def test_a_refused_lookup_is_a_sentence_with_a_reference_and_the_body_stays_in_the_log(self):
        self.rec.on('GET', f'{API}/issues', Answer(500, {'message': SECRET_TEXT}))
        with self.assertLogs('services.gitlab_service', level='WARNING') as logs:
            ok, error = self.tracker().find_issues_by_marker(PROJECT, self.MARKER)
        self.assertFalse(ok)
        self.assertTrue(error.startswith('GitLab returned HTTP 500 (reference '), error)
        self.assertNotIn(SECRET_TEXT, error)
        reference = REFERENCE.search(error).group(1)
        self.assertTrue(any(reference in line and SECRET_TEXT in line for line in logs.output))


class IssueWritesAndReadsTest(_Case):

    def test_close_and_reopen_put_the_state_event_in_the_query(self):
        self.rec.on('PUT', f'{API}/issues/7', Answer(200, _issue(7, state='closed')),
                    Answer(200, _issue(7, state='opened')))
        tracker = self.tracker()
        self.assertEqual(tracker.close_issue(PROJECT, '7'), (True, ''))
        self.assertEqual(tracker.reopen_issue(PROJECT, '7'), (True, ''))
        close, reopen = self.rec.calls
        self.assert_gitlab_call(close, 'PUT', f'{API}/issues/7', params={'state_event': 'close'})
        self.assert_gitlab_call(reopen, 'PUT', f'{API}/issues/7', params={'state_event': 'reopen'})

    def test_a_comment_is_a_note(self):
        self.rec.on('POST', f'{API}/issues/7/notes', Answer(201, {'id': 1}))
        self.assertEqual(self.tracker().add_comment(PROJECT, '7', 'Hello **there**'), (True, ''))
        self.assert_gitlab_call(self.rec.calls[0], 'POST', f'{API}/issues/7/notes', json={'body': 'Hello **there**'})

    def test_the_due_date_goes_in_the_query_and_empty_clears_it(self):
        self.rec.on('PUT', f'{API}/issues/7', Answer(200, _issue(7)), Answer(200, _issue(7)))
        tracker = self.tracker()
        self.assertEqual(tracker.update_issue_due_date(PROJECT, '7', '2026-12-31'), (True, ''))
        self.assertEqual(tracker.update_issue_due_date(PROJECT, '7', None), (True, ''))
        self.assertEqual([call.params for call in self.rec.calls], [{'due_date': '2026-12-31'}, {'due_date': ''}])
        self.assertEqual([call.json for call in self.rec.calls], [None, None])

    def test_the_read_back_says_closed_or_opened(self):
        self.rec.on('GET', f'{API}/issues/7', Answer(200, _issue(7, state='closed')),
                    Answer(200, _issue(7, state='opened')), Answer(200, {'iid': 7, 'state': 'reopened'}))
        tracker = self.tracker()
        states = [tracker.get_issue_state(PROJECT, '7') for _ in range(3)]
        # INTG-09 part A1: the dict also carries `detail` (none on GitLab), `changed_at` and `moved_to`.
        self.assertEqual([(ok, state['state']) for ok, state in states],
                         [(True, 'closed'), (True, 'opened'), (True, 'opened')])
        self.assertEqual({state['detail'] for _ok, state in states}, {None})
        self.assert_gitlab_call(self.rec.calls[0], 'GET', f'{API}/issues/7')

    def test_target_exists_reads_the_project(self):
        self.rec.on('GET', API, Answer(200, {'id': 77}), Answer(404, {'message': '404 Project Not Found'}),
                    Answer(503, {}), requests.ConnectionError('refused'))
        tracker = self.tracker()
        self.assertEqual([tracker.target_exists(PROJECT) for _ in range(4)], [True, False, None, None])
        self.assert_gitlab_call(self.rec.calls[0], 'GET', API)

    def test_a_numeric_project_and_an_odd_issue_number_are_one_path_segment_each(self):
        self.rec.on('PUT', '/api/v4/projects/123/issues/7%3Fx', Answer(200, _issue(7)))
        self.assertEqual(self.tracker().close_issue('123', '7?x'), (True, ''))
        self.assertEqual(self.rec.calls[0].params, {'state_event': 'close'})


class CredentialHeaderTest(_Case):
    """The header follows the token's form (`GitLabService._get_auth_header`): GitLab's prefixes and anything
    shorter than 40 characters go in PRIVATE-TOKEN, anything else as a Bearer token."""

    def _sent_with(self, token):
        self.rec.on('PUT', f'{API}/issues/7', Answer(200, _issue(7)))
        self.set_token(token)
        self.tracker().close_issue(PROJECT, '7')
        return self.rec.calls[-1]

    def set_token(self, token):
        # The setting, not the process environment: the migrations have already copied the environment's value in.
        self.app.config['SETTINGS_SERVICE'].set('GITLAB_API_TOKEN', token)

    def test_the_header_for_each_form_of_token(self):
        long_token = 'x' * 45
        prefixed_long = 'gloas-' + 'y' * 50
        self.assertTrue(self._sent_with('glpat-abc').credential_is('PRIVATE-TOKEN', 'glpat-abc'))
        self.assertTrue(self._sent_with(prefixed_long).credential_is('PRIVATE-TOKEN', prefixed_long))
        self.assertTrue(self._sent_with('glptt-' + 'z' * 50).credential_is('PRIVATE-TOKEN', 'glptt-' + 'z' * 50))
        self.assertTrue(self._sent_with('short-token').credential_is('PRIVATE-TOKEN', 'short-token'))
        self.assertTrue(self._sent_with(long_token).credential_is('Authorization', f'Bearer {long_token}'))

    def test_no_token_means_no_request(self):
        self.set_token('')
        tracker = self.tracker()
        self.assertFalse(tracker.is_configured())
        ok, error = tracker.close_issue(PROJECT, '7')
        ok_create, result = tracker.create_issue(PROJECT, 'T', 'B')
        self.assertFalse(ok)
        self.assertEqual(error.error_class, 'not_configured')
        self.assertFalse(ok_create)
        self.assertEqual(result['error'].error_class, 'not_configured')
        self.assertEqual(self.rec.calls, [])


class RefusalTest(_Case):

    def _close_answered(self, answer):
        self.rec.on('PUT', f'{API}/issues/7', answer)
        with self.assertLogs(level='WARNING'):
            return self.tracker().close_issue(PROJECT, '7')

    def test_the_classes_of_a_refused_write(self):
        cases = [
            (Answer(401, {'message': '401 Unauthorized'}), 'auth', 401, 'GitLab rejected the configured credential'),
            (Answer(403, {'message': '403 Forbidden'}), 'forbidden', 403, f'GitLab denied access to {PROJECT}'),
            (Answer(404, {'message': '404 Not found'}), 'not_found', 404, f'GitLab could not find {PROJECT}'),
            (Answer(422, {'message': 'x'}), 'rejected', 422, 'GitLab returned HTTP 422'),
            (Answer(502, {'message': 'x'}), 'transient', 502, 'GitLab returned HTTP 502'),
        ]
        for answer, error_class, status, start in cases:
            with self.subTest(status=status):
                ok, error = self._close_answered(answer)
                self.assertFalse(ok)
                self.assertEqual((error.error_class, error.status, error.retry_after), (error_class, status, None))
                self.assertTrue(error.startswith(start), error)
                self.assertRegex(error, REFERENCE)

    def test_a_rate_limit_keeps_its_retry_after(self):
        ok, error = self._close_answered(Answer(429, {'message': 'slow down'}, {'Retry-After': '120'}))
        self.assertEqual((ok, error.error_class, error.status, error.retry_after), (False, 'rate_limited', 429, 120))
        ok, error = self._close_answered(Answer(403, {'message': 'x'}, {'Retry-After': '30'}))
        self.assertEqual((error.error_class, error.retry_after), ('rate_limited', 30))

    def test_no_answer_is_transient(self):
        self.rec.on('PUT', f'{API}/issues/7', requests.ConnectionError('connection refused'))
        with self.assertLogs(level='ERROR'):
            ok, error = self.tracker().close_issue(PROJECT, '7')
        self.assertFalse(ok)
        self.assertEqual(error.error_class, 'transient')
        self.assertTrue(error.startswith('The request to GitLab failed (reference '), error)

    def test_the_create_refusals_keep_their_own_sentences(self):
        self.rec.on('POST', f'{API}/issues', Answer(401, {}), Answer(403, {}), Answer(404, {}),
                    Answer(429, {'message': SECRET_TEXT}, {'Retry-After': '60'}), Answer(500, {'message': SECRET_TEXT}))
        tracker = self.tracker()
        with self.assertLogs(level='WARNING'):
            errors = [tracker.create_issue(PROJECT, 'T', 'B')[1]['error'] for _ in range(5)]
        self.assertEqual([(str(e) if i < 3 else None, e.error_class, e.status) for i, e in enumerate(errors)], [
            ('Unauthorized. Token may have expired.', 'auth', 401),
            ('Permission denied. You do not have access to create issues in this project.', 'forbidden', 403),
            (f'Project not found: {PROJECT}', 'not_found', 404),
            (None, 'rate_limited', 429),
            (None, 'transient', 500)])
        self.assertEqual(errors[3].retry_after, 60)
        for error in errors[3:]:
            self.assertTrue(error.startswith('GitLab returned HTTP'), error)
            self.assertNotIn(SECRET_TEXT, error)

    def test_the_providers_body_is_logged_under_the_reference_and_the_token_nowhere(self):
        self.rec.on('PUT', f'{API}/issues/7', Answer(500, {'message': SECRET_TEXT}))
        with self.assertLogs(level='DEBUG') as logs:
            ok, error = self.tracker().close_issue(PROJECT, '7')
        self.assertFalse(ok)
        self.assertNotIn(SECRET_TEXT, error)
        reference = REFERENCE.search(error).group(1)
        self.assertTrue(any(reference in line and SECRET_TEXT in line for line in logs.output))
        self.assertFalse(any(TOKEN in line for line in logs.output))
        self.assertNotIn(TOKEN, error)


class SyncSingleFindingTest(_Case):

    def sync(self, fid):
        from services.issue_sync_service import sync_single_finding
        return sync_single_finding(self.app, fid)

    def test_a_mitigated_finding_closes_its_issue_and_says_why(self):
        from services.issue_sync_service import SYNC_CLOSED
        fid = self.finding(mitigated=True)
        self.link(fid, number='7')
        self.rec.on('PUT', f'{API}/issues/7', Answer(200, _issue(7, state='closed')))
        self.rec.on('POST', f'{API}/issues/7/notes', Answer(201, {'id': 1}))
        self.assertEqual(self.sync(fid), SYNC_CLOSED)
        close, note = self.rec.calls
        self.assert_gitlab_call(close, 'PUT', f'{API}/issues/7', params={'state_event': 'close'})
        self.assert_gitlab_call(note, 'POST', f'{API}/issues/7/notes',
                                json={'body': f'**Auto-closed**: Finding #{fid} has been marked as **Mitigated**.'})
        self.assertEqual(self.link_of(fid).status, 'closed')

    def test_an_active_finding_reopens_its_closed_issue(self):
        from services.issue_sync_service import SYNC_REOPENED
        fid = self.finding()
        self.link(fid, number='7', status='closed')
        self.rec.on('PUT', f'{API}/issues/7', Answer(200, _issue(7)))
        self.rec.on('POST', f'{API}/issues/7/notes', Answer(201, {'id': 2}))
        self.assertEqual(self.sync(fid), SYNC_REOPENED)
        reopen, note = self.rec.calls
        self.assertEqual(reopen.params, {'state_event': 'reopen'})
        self.assertEqual(note.json, {'body': f'**Auto-reopened**: Finding #{fid} is active again.'})
        self.assertEqual(self.link_of(fid).status, 'opened')

    def test_an_issue_in_the_right_state_is_not_asked_anything(self):
        from services.issue_sync_service import SYNC_UNCHANGED
        fid = self.finding()
        self.link(fid, number='7')
        self.assertEqual(self.sync(fid), SYNC_UNCHANGED)
        self.assertEqual(self.rec.calls, [])

    def test_a_404_on_close_reads_the_project_once_and_orphans_the_link(self):
        from services.issue_sync_service import SYNC_ORPHANED
        fid = self.finding(mitigated=True)
        self.link(fid, number='7')
        self.rec.on('PUT', f'{API}/issues/7', Answer(404, {'message': '404 Not found'}))
        self.rec.on('GET', API, Answer(200, {'id': 77}))
        with self.assertLogs(level='WARNING'):
            self.assertEqual(self.sync(fid), SYNC_ORPHANED)
        self.assertEqual(self.rec.paths(), [('PUT', f'{API}/issues/7'), ('GET', API)])
        link = self.link_of(fid)
        self.assertEqual((link.link_state, link.last_error_class), ('orphaned', 'issue_missing'))


class DeliveryTest(_Case):

    def deliver(self):
        from services.issue_delivery_service import deliver_issue_obligations
        return deliver_issue_obligations(self.app, pacer=NoSleepPacer(), owner='intg03-c1')

    def test_one_sync_that_closes_an_issue_is_exactly_two_writes(self):
        from services.issue_delivery_service import stage_issue_sync
        fid = self.finding(mitigated=True)
        self.link(fid, number='7')
        stage_issue_sync(fid)
        self.rec.on('PUT', f'{API}/issues/7', Answer(200, _issue(7, state='closed')))
        self.rec.on('POST', f'{API}/issues/7/notes', Answer(201, {'id': 1}))
        counts = self.deliver()
        self.assertEqual(self.rec.paths(), [('PUT', f'{API}/issues/7'), ('POST', f'{API}/issues/7/notes')])
        self.assertEqual((counts['delivered'], counts['synced'], counts['failed']), (1, 1, 0))

    def test_a_risk_acceptance_comment_with_a_due_date_is_one_comment_and_one_due_date(self):
        from services.issue_sync_service import sync_risk_acceptance_issue_comment
        fid = self.finding()
        self.link(fid, number='7')
        self.assertEqual(sync_risk_acceptance_issue_comment(fid, 'Accepted until 2026-12-31', '2026-12-31'), 2)
        self.rec.on('POST', f'{API}/issues/7/notes', Answer(201, {'id': 1}))
        self.rec.on('PUT', f'{API}/issues/7', Answer(200, _issue(7)))
        self.deliver()
        self.assertEqual(sorted(self.rec.paths()), [('POST', f'{API}/issues/7/notes'), ('PUT', f'{API}/issues/7')])
        note = next(call for call in self.rec.calls if call.method == 'POST')
        due = next(call for call in self.rec.calls if call.method == 'PUT')
        self.assertEqual(note.json, {'body': 'Accepted until 2026-12-31'})
        self.assertEqual(due.params, {'due_date': '2026-12-31'})


if __name__ == '__main__':
    logging.basicConfig()
    unittest.main()
