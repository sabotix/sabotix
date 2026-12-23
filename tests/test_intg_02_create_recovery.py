"""INTG-02 part A, R1 and R12: a claim left behind by a crash is recovered from the issue's marker, or released.

A creation that dies between the tracker call and the link's completion (a killed pod, a lost worker) leaves an
`issue_link` row in `creating` and, maybe, an issue the table does not know. Once such a row is older than
`CLAIM_TIMEOUT`, `recover_claim` searches the tracker for the finding's marker (`secops-finding:<id>`, written
into every body): an issue that carries it is linked, never recreated; when none does the claim is released. The
20-minute sync sweep runs it over every stale claim, and the single form runs it at once when the person's click
meets a stale claim. The GitLab lookup itself is tested against a fake `requests.get`: it verifies the marker in
each answer, and falls back from the search to the token user's own issues since the claim.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support
from tests.test_intg_02_create_claim import RecordingTracker, _CreateCase, _created

SECRET_TEXT = 'INTG02-LOOKUP-SECRET-TEXT'


def _found(number='7', issue_id='700', project_id=5):
    return {'number': number, 'url': f'https://gitlab.example/g/p/-/issues/{number}',
            'issue_id': issue_id, 'project_id': project_id}


class LookupTracker(RecordingTracker):
    """A tracker that can be searched for the marker; `lookup` is what it answers."""

    SUPPORTS_MARKER_LOOKUP = True

    def __init__(self, results=None, lookup=(True, []), raise_lookup=None):
        super().__init__(results)
        self.lookup = lookup
        self.raise_lookup = raise_lookup
        self.lookups = []

    def find_issues_by_marker(self, project_ref, marker, created_after=None):
        self.lookups.append({'project_ref': project_ref, 'marker': marker, 'created_after': created_after})
        if self.raise_lookup is not None:
            raise self.raise_lookup
        return self.lookup

    def get_issue_state(self, project_ref, issue_number):
        """The issue sync sweep reads each linked issue back (INTG-02 part C); every one answers open here."""
        return True, {'state': 'opened'}


class StaleClaimOnTheFormTest(_CreateCase):

    def test_a_stale_claim_whose_issue_exists_is_linked_not_recreated(self):
        from services.issue_creation_service import finding_marker
        fid = self.finding()
        claim_id = self.claim(fid, age=timedelta(minutes=11))
        tracker = LookupTracker([_created()], lookup=(True, [_found()]))
        client = self.client()

        response = self.post(client, fid, tracker)

        self.assertEqual(response.status_code, 302)
        self.assertEqual(tracker.calls, [], 'the issue exists: nothing is created')
        self.assertEqual(len(tracker.lookups), 1)
        lookup = tracker.lookups[0]
        self.assertEqual((lookup['project_ref'], lookup['marker']), ('g/p', finding_marker(fid)))
        # The lookup is bounded by the claim's time (a minute of tolerance), not open-ended.
        self.assertIsNotNone(lookup['created_after'])
        self.assertLess(datetime.now(timezone.utc).replace(tzinfo=None) - lookup['created_after'],
                        timedelta(minutes=13))

        link = self.link(fid)
        self.assertEqual(link.id, claim_id, 'the claim row itself is completed')
        self.assertEqual((link.link_state, link.issue_number, link.tracker_issue_id, link.gitlab_project_id),
                         ('linked', '7', '700', 5))
        self.assertEqual(link.issue_url, 'https://gitlab.example/g/p/-/issues/7')
        category, message = self.flashes(client)[0]
        self.assertEqual(category, 'info')
        self.assertIn('already been created by an earlier attempt', message)
        self.assertIn('#7', message)
        rows = self.audit('issue_link_recovered', fid)
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0].actor_type, rows[0].user_id), ('human', self.admin.id))
        self.assertIn(finding_marker(fid), rows[0].detail)
        self.assertEqual(self.audit('issue_create', fid), [])

    def test_a_stale_claim_with_no_issue_is_released_and_the_creation_goes_ahead(self):
        fid = self.finding()
        claim_id = self.claim(fid, age=timedelta(minutes=11))
        tracker = LookupTracker([_created()], lookup=(True, []))
        client = self.client()

        response = self.post(client, fid, tracker)

        self.assertEqual(response.status_code, 302)
        self.assertEqual(len(tracker.lookups), 1)
        self.assertEqual(len(tracker.calls), 1)
        link = self.link(fid)
        self.assertNotEqual(link.id, claim_id, 'the stale claim was released; the creation took a new claim')
        self.assertEqual((link.link_state, link.issue_number), ('linked', '42'))
        self.assertIn('Issue created', self.flashes(client)[0][1])
        released = self.audit('issue_claim_released', fid)
        self.assertEqual(len(released), 1)
        self.assertIn('no issue there carries', released[0].detail)
        self.assertEqual(len(self.audit('issue_create', fid)), 1)

    def test_a_stale_claim_the_tracker_cannot_be_asked_about_stays(self):
        fid = self.finding()
        claim_id = self.claim(fid, age=timedelta(minutes=11))
        tracker = LookupTracker([_created()], lookup=(False, 'GitLab returned HTTP 500 (reference 0123456789ab).'))
        client = self.client()

        with self.assertLogs('services.issue_creation_service', level='WARNING'):
            response = self.post(client, fid, tracker)

        self.assertEqual(response.status_code, 302)
        self.assertEqual(tracker.calls, [])
        link = self.link(fid)
        self.assertEqual((link.id, link.link_state), (claim_id, 'creating'))
        category, message = self.flashes(client)[0]
        self.assertEqual(category, 'warning')
        self.assertIn('could not be checked with the tracker', message)
        self.assertEqual(self.audit('issue_claim_released', fid), [])

    def test_a_lookup_that_raises_keeps_the_claim_and_its_text_out_of_the_page(self):
        fid = self.finding()
        self.claim(fid, age=timedelta(minutes=11))
        tracker = LookupTracker([_created()], raise_lookup=RuntimeError(SECRET_TEXT))
        client = self.client()
        with self.assertLogs('utils.errors', level='ERROR'):
            self.post(client, fid, tracker)
        self.assertEqual(self.link(fid).link_state, 'creating')
        self.assertNotIn(SECRET_TEXT, self.flashes(client)[0][1])

    def test_a_claim_on_another_tracker_is_settled_on_that_tracker(self):
        """The stale claim was for GitLab; the person now asks for GitHub. The claim is settled with a GitLab
        adapter (the marker lives there), and only then is the GitHub issue created."""
        fid = self.finding()
        # INTG-05 part A (K16 a): the administrator no longer types a target; `o/r` is the project's own GitHub
        # repository (its environment's address, which the bridge offers until the project has a binding).
        from models.native import NativeEnvironment
        env = self.db.session.query(NativeEnvironment).filter_by(product_id=self.project_id).first()
        env.source_code_management_uri = 'https://github.com/o/r'
        self.db.session.commit()
        self.claim(fid, age=timedelta(minutes=11), tracker_type='gitlab', project_ref='g/p')
        gitlab = LookupTracker(lookup=(True, []))
        github = RecordingTracker([_created('9', '90', None)])
        trackers = {'gitlab': gitlab, 'github': github}
        client = self.client()

        with patch('services.issue_tracker.registry.get_tracker', side_effect=lambda t: trackers[t]):
            client.post(f'/finding/{fid}/issue', data={'tracker_type': 'github', 'project_path': 'o/r',
                                                       'title': 'T', 'description': 'B'})

        self.assertEqual(len(gitlab.lookups), 1)
        self.assertEqual(gitlab.calls, [])
        self.assertEqual(len(github.calls), 1)
        link = self.link(fid)
        self.assertEqual((link.tracker_type, link.tracker_project_ref, link.issue_number, link.gitlab_issue_iid),
                         ('github', 'o/r', '9', None))


class RecoveryServiceTest(_CreateCase):

    def test_a_tracker_without_marker_lookup_releases_and_says_so(self):
        from services.issue_creation_service import CLAIM_RELEASED, recover_claim
        fid = self.finding()
        self.claim(fid, age=timedelta(minutes=11), tracker_type='github', project_ref='o/r')
        tracker = RecordingTracker()   # no SUPPORTS_MARKER_LOOKUP, no find_issues_by_marker

        with self.assertLogs('services.issue_creation_service', level='WARNING'):
            settled = recover_claim(self.link(fid), tracker=tracker)

        self.assertEqual(settled, CLAIM_RELEASED)
        self.assertIsNone(self.link(fid))
        rows = self.audit('issue_claim_released', fid)
        self.assertEqual(len(rows), 1)
        self.assertIn('without a tracker lookup', rows[0].detail)
        self.assertEqual(rows[0].actor_type, 'system')

    def test_more_than_one_issue_with_the_marker_links_the_oldest_and_warns(self):
        from services.issue_creation_service import CLAIM_RECOVERED, recover_claim
        fid = self.finding()
        self.claim(fid, age=timedelta(minutes=11))
        tracker = LookupTracker(lookup=(True, [_found('7', '700'), _found('8', '800')]))

        with self.assertLogs('services.issue_creation_service', level='WARNING') as logs:
            settled = recover_claim(self.link(fid), tracker=tracker)

        self.assertEqual(settled, CLAIM_RECOVERED)
        self.assertEqual(self.link(fid).issue_number, '7')
        self.assertTrue(any('#7, #8' in line and 'duplicates' in line for line in logs.output))

    def test_the_sweep_settles_stale_claims_and_leaves_fresh_ones(self):
        from services.issue_creation_service import recover_stale_claims
        from services.job_health_service import JobOutcome
        recovered = self.finding('recovered')
        released = self.finding('released')
        unverified = self.finding('unverified')
        fresh = self.finding('fresh')
        self.claim(recovered, age=timedelta(minutes=11), project_ref='g/has-issue')
        self.claim(released, age=timedelta(minutes=12), project_ref='g/no-issue')
        self.claim(unverified, age=timedelta(minutes=13), project_ref='g/down')
        fresh_id = self.claim(fresh, age=timedelta(minutes=9))
        answers = {'g/has-issue': (True, [_found()]), 'g/no-issue': (True, []),
                   'g/down': (False, 'GitLab returned HTTP 502 (reference 0123456789ab).')}

        class ByProject(LookupTracker):
            def find_issues_by_marker(self, project_ref, marker, created_after=None):
                self.lookups.append(project_ref)
                return answers[project_ref]

        tracker = ByProject()
        outcome = JobOutcome()
        with patch('services.issue_tracker.registry.get_tracker', return_value=tracker), \
                self.assertLogs('services.issue_creation_service', level='WARNING'):
            counts = recover_stale_claims(outcome=outcome)

        self.assertEqual(counts, {'recovered': 1, 'released': 1, 'unverified': 1})
        self.assertEqual(sorted(tracker.lookups), ['g/down', 'g/has-issue', 'g/no-issue'])
        self.assertEqual((self.link(recovered).link_state, self.link(recovered).issue_number), ('linked', '7'))
        self.assertIsNone(self.link(released))
        self.assertEqual(self.link(unverified).link_state, 'creating')
        self.assertEqual((self.link(fresh).id, self.link(fresh).link_state), (fresh_id, 'creating'))
        self.assertEqual((outcome.processed, outcome.succeeded, outcome.failed), (3, 2, 1))

    def test_the_issue_sync_sweep_runs_the_recovery_and_walks_only_linked_rows(self):
        """`sync_issue_status` settles the stale claims first, then checks the linked rows (since INTG-02 part C it
        queues their differences and reads them back instead of syncing them itself); a fresh claim is neither
        checked nor counted as a failure (it has no issue number to fail on)."""
        from unittest.mock import MagicMock
        from models.dashboard import IssueLink
        from services.issue_sync_service import sync_issue_status
        from services.job_health_service import JobOutcome
        stale = self.finding('stale')
        fresh = self.finding('fresh')
        linked = self.finding('linked')
        self.claim(stale, age=timedelta(minutes=11))
        self.claim(fresh)
        self.db.session.add(IssueLink(finding_id=linked, tracker_type='gitlab', status='opened',
                                      issue_number='3', tracker_project_ref='g/p'))
        self.db.session.commit()
        active = {'active': True, 'mitigated_date': None, 'risk_accepted': False, 'false_p': False}
        self.app.config['DOJO_SERVICE'] = MagicMock(get_finding_by_id=MagicMock(return_value=dict(active)))
        self.app.config['GITLAB_SERVICE'] = MagicMock()
        tracker = LookupTracker(lookup=(True, [_found()]))
        outcome = JobOutcome()

        with patch('services.issue_tracker.registry.get_tracker', return_value=tracker):
            walked = sync_issue_status(self.app, outcome=outcome)

        # The recovered claim is a linked row by the time the walk starts, so it is synced in the same sweep.
        self.assertEqual(walked, 2, 'the linked row and the recovered one are walked; the fresh claim is not')
        self.assertEqual((self.link(stale).link_state, self.link(stale).issue_number), ('linked', '7'))
        self.assertEqual(self.link(fresh).link_state, 'creating')
        # One stale claim recovered (processed 1, succeeded 1) plus two linked rows in sync (processed 2,
        # succeeded 2); the fresh claim is neither processed nor failed.
        self.assertEqual((outcome.processed, outcome.succeeded, outcome.failed, outcome.skipped), (3, 3, 0, 0))
        self.assertEqual(outcome.status(False), 'success')

    def test_claim_is_stale_reads_the_timeout(self):
        from models.dashboard import IssueLink, LINK_CREATING, LINK_LINKED
        from services.issue_creation_service import CLAIM_TIMEOUT, claim_is_stale
        now = datetime(2026, 10, 1, 12, 0, 0)
        fresh = IssueLink(link_state=LINK_CREATING, created_at=now - CLAIM_TIMEOUT + timedelta(seconds=1))
        stale = IssueLink(link_state=LINK_CREATING, created_at=now - CLAIM_TIMEOUT - timedelta(seconds=1))
        linked = IssueLink(link_state=LINK_LINKED, created_at=now - timedelta(days=30))
        undated = IssueLink(link_state=LINK_CREATING, created_at=None)
        aware = IssueLink(link_state=LINK_CREATING,
                          created_at=(now - CLAIM_TIMEOUT - timedelta(seconds=1)).replace(tzinfo=timezone.utc))
        self.assertEqual([claim_is_stale(link, now=now) for link in (fresh, stale, linked, undated, aware, None)],
                         [False, True, False, True, True, False])


class CompletionAfterReleaseTest(_CreateCase):
    """A creation that outlives CLAIM_TIMEOUT: a sweep (or a person's retry) released its claim while the tracker
    was still answering. The issue exists when the answer comes."""

    def test_the_issue_is_adopted_under_a_fresh_row(self):
        from services.issue_creation_service import CREATED, create_issue_for_finding
        from services.issue_creation_service import _release
        from models.dashboard import IssueLink
        fid = self.finding()
        db = self.db

        class SlowTracker(RecordingTracker):
            def create_issue(self, *args, **kwargs):
                # While "the tracker answers", a sweep releases the claim.
                claim = db.session.query(IssueLink).filter_by(finding_id=fid).one()
                _release(claim.id)
                return super().create_issue(*args, **kwargs)

        outcome = create_issue_for_finding(fid, 'g/p', 'gitlab', tracker=SlowTracker([_created()]))

        self.assertEqual(outcome.status, CREATED)
        link = self.link(fid)
        self.assertEqual((link.link_state, link.issue_number), ('linked', '42'))
        rows = self.audit('issue_create', fid)
        self.assertEqual(len(rows), 1)
        self.assertIn('after its claim had been released', rows[0].detail)

    def test_a_finding_linked_meanwhile_leaves_the_issue_recorded_as_orphaned(self):
        from services.issue_creation_service import ORPHANED, create_issue_for_finding
        from services.issue_creation_service import _release
        from models.dashboard import IssueLink
        fid = self.finding()
        db = self.db

        class OvertakenTracker(RecordingTracker):
            def create_issue(self, *args, **kwargs):
                claim = db.session.query(IssueLink).filter_by(finding_id=fid).one()
                _release(claim.id)
                # A retry claimed the finding and finished first.
                db.session.add(IssueLink(finding_id=fid, tracker_type='gitlab', status='opened',
                                         issue_number='41', tracker_project_ref='g/p'))
                db.session.commit()
                return super().create_issue(*args, **kwargs)

        with self.assertLogs('services.issue_creation_service', level='ERROR'):
            outcome = create_issue_for_finding(fid, 'g/p', 'gitlab', tracker=OvertakenTracker([_created()]))

        self.assertEqual(outcome.status, ORPHANED)
        self.assertEqual((outcome.issue_number, outcome.issue_url), ('42', 'https://gitlab.example/g/p/-/issues/42'))
        self.assertEqual(self.link(fid).issue_number, '41', 'the earlier link stands')
        rows = self.audit('issue_orphaned', fid)
        self.assertEqual(len(rows), 1)
        self.assertIn('issues/42', rows[0].detail)


class _Answer:
    def __init__(self, status, body):
        self.status_code = status
        self._body = body
        self.text = str(body)
        self.headers = {}       # a response always has them; the HTTP layer reads its rate limit from them

    def json(self):
        return self._body


class GitLabLookupTest(unittest.TestCase):
    """`GitLabService.find_issues_by_marker` against a fake session `request` (INTG-03 part C2: the service sends
    through the connection's `IntegrationHttp`, no `requests.get` of its own)."""

    def setUp(self):
        from services.gitlab_service import GitLabService
        self.service = GitLabService(default_url='https://gitlab.example')
        self.calls = []

    def _get(self, answers):
        def fake_get(method, url, params=None, **kwargs):
            self.calls.append({'method': method, 'url': url, 'params': dict(params or {})})
            return answers.pop(0)
        return fake_get

    def test_the_search_answer_is_verified_and_a_near_miss_is_not_taken(self):
        marker = 'secops-finding:123'
        answers = [_Answer(200, [
            {'id': 1, 'iid': 1, 'project_id': 5, 'web_url': 'u1', 'created_at': '2026-10-01T10:00:00Z',
             'description': 'body\n\n<!-- secops-finding:1230 -->'},
            {'id': 2, 'iid': 2, 'project_id': 5, 'web_url': 'u2', 'created_at': '2026-10-01T09:00:00Z',
             'description': 'body\n\n<!-- secops-finding:123 -->'},
        ])]
        with patch('requests.sessions.Session.request', side_effect=self._get(answers)):
            ok, found = self.service.find_issues_by_marker('tok', 'g/p', marker,
                                                           created_after=datetime(2026, 10, 1, 9, 30))
        self.assertTrue(ok)
        self.assertEqual([issue['iid'] for issue in found], [2])
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.calls[0]['url'], 'https://gitlab.example/api/v4/projects/g%2Fp/issues')
        self.assertEqual((self.calls[0]['params']['search'], self.calls[0]['params']['in'],
                          self.calls[0]['params']['state']), (marker, 'description', 'all'))

    def test_when_the_search_finds_nothing_the_token_users_issues_since_the_claim_are_read(self):
        marker = 'secops-finding:123'
        answers = [
            _Answer(200, []),
            _Answer(200, [{'id': 9, 'iid': 9, 'project_id': 5, 'web_url': 'u9',
                           'created_at': '2026-10-01T09:40:00Z', 'description': f'x <!-- {marker} -->'}]),
        ]
        with patch('requests.sessions.Session.request', side_effect=self._get(answers)):
            ok, found = self.service.find_issues_by_marker('tok', '5', marker,
                                                           created_after=datetime(2026, 10, 1, 9, 30))
        self.assertTrue(ok)
        self.assertEqual([issue['iid'] for issue in found], [9])
        self.assertEqual(len(self.calls), 2)
        listing = self.calls[1]['params']
        self.assertEqual((listing['scope'], listing['created_after'], listing['order_by'], listing['sort'],
                          listing['page']), ('created_by_me', '2026-10-01T09:30:00Z', 'created_at', 'asc', 1))
        self.assertEqual(self.calls[1]['url'], 'https://gitlab.example/api/v4/projects/5/issues')

    def test_the_listing_stops_at_a_short_page_and_at_the_page_limit(self):
        from services.gitlab_service import GitLabService
        marker = 'secops-finding:123'
        full = [{'id': i, 'iid': i, 'description': 'other'} for i in range(GitLabService.MARKER_LISTING_PER_PAGE)]
        answers = [_Answer(200, [])] + [_Answer(200, list(full))
                                        for _ in range(GitLabService.MARKER_LISTING_MAX_PAGES + 2)]
        with patch('requests.sessions.Session.request', side_effect=self._get(answers)):
            ok, found = self.service.find_issues_by_marker('tok', '5', marker, created_after=datetime(2026, 10, 1))
        self.assertEqual((ok, found), (True, []))
        self.assertEqual(len(self.calls), 1 + GitLabService.MARKER_LISTING_MAX_PAGES)
        self.calls.clear()
        answers = [_Answer(200, []), _Answer(200, [{'id': 1, 'iid': 1, 'description': 'other'}])]
        with patch('requests.sessions.Session.request', side_effect=self._get(answers)):
            ok, found = self.service.find_issues_by_marker('tok', '5', marker, created_after=datetime(2026, 10, 1))
        self.assertEqual((ok, found), (True, []))
        self.assertEqual(len(self.calls), 2)

    def test_without_a_claim_time_only_the_search_is_read(self):
        with patch('requests.sessions.Session.request', side_effect=self._get([_Answer(200, [])])):
            ok, found = self.service.find_issues_by_marker('tok', '5', 'secops-finding:1')
        self.assertEqual((ok, found, len(self.calls)), (True, [], 1))

    def test_a_refusal_is_a_sentence_with_a_reference_and_the_body_stays_in_the_log(self):
        with patch('requests.sessions.Session.request', side_effect=self._get([_Answer(500, {'message': SECRET_TEXT})])), \
                self.assertLogs('services.gitlab_service', level='WARNING') as logs:
            ok, error = self.service.find_issues_by_marker('tok', '5', 'secops-finding:1')
        self.assertFalse(ok)
        self.assertNotIn(SECRET_TEXT, error)
        self.assertRegex(error, r'^GitLab returned HTTP 500 \(reference [0-9a-f]{12}\)\.$')
        self.assertTrue(any(SECRET_TEXT in line for line in logs.output))

    def test_a_failed_request_is_a_sentence_with_a_reference(self):
        def boom(*args, **kwargs):
            raise ConnectionError(SECRET_TEXT)
        with patch('requests.sessions.Session.request', side_effect=boom), self.assertLogs('utils.errors', level='ERROR'):
            ok, error = self.service.find_issues_by_marker('tok', '5', 'secops-finding:1')
        self.assertFalse(ok)
        self.assertNotIn(SECRET_TEXT, error)
        self.assertRegex(error, r'reference [0-9a-f]{12}')

    def test_no_token_is_refused_without_a_request(self):
        with patch('requests.sessions.Session.request', side_effect=self._get([])):
            ok, _error = self.service.find_issues_by_marker(None, '5', 'secops-finding:1')
        self.assertEqual((ok, self.calls), (False, []))

    def test_the_adapter_maps_the_lookup_to_the_common_result(self):
        from services.issue_tracker.gitlab import GitLabTrackerService
        adapter = GitLabTrackerService.__new__(GitLabTrackerService)
        adapter._gl = self.service
        adapter._token = 'tok'
        answers = [_Answer(200, [{'id': 700, 'iid': 7, 'project_id': 5, 'web_url': 'u7',
                                  'created_at': '2026-10-01T09:40:00Z',
                                  'description': 'x <!-- secops-finding:1 -->'}])]
        with patch('requests.sessions.Session.request', side_effect=self._get(answers)):
            ok, found = adapter.find_issues_by_marker('g/p', 'secops-finding:1')
        self.assertTrue(ok)
        self.assertEqual([(i['number'], i['url'], i['issue_id'], i['project_id']) for i in found],
                         [('7', 'u7', '700', 5)])
        self.assertTrue(GitLabTrackerService.SUPPORTS_MARKER_LOOKUP)


class MarkerEmbeddingTest(unittest.TestCase):

    def test_markdown_trackers_hide_the_marker_and_jira_shows_a_line(self):
        from services.issue_tracker.base import BaseIssueTrackerService
        from services.issue_tracker.jira import JiraTrackerService
        self.assertEqual(BaseIssueTrackerService.embed_marker('body\n', 'secops-finding:3'),
                         'body\n\n<!-- secops-finding:3 -->')
        self.assertEqual(JiraTrackerService.embed_marker('body', 'secops-finding:3'), 'body\n\nsecops-finding:3')

    def test_the_marker_names_only_the_finding(self):
        from services.issue_creation_service import finding_marker
        self.assertEqual(finding_marker(41), 'secops-finding:41')
        self.assertEqual(finding_marker('41'), 'secops-finding:41')


if __name__ == '__main__':
    unittest.main()
