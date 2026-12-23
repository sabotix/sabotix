"""INTG-09 part A1: the tracker polling engine (`services/tracker_poll_service.py`).

The tracker's side of the read-back (INTG-02 part C, K8 a) moves out of the 20-minute issue sync sweep into its own
10-minute job, `tracker_poll`, which reads each connection's linked issues with the provider's batch read where there
is one (GitLab `iids[]`, GitHub's `since` listing with a cursor) and verifies a few links a poll with the single read
(the lane that notices a deleted issue). What it writes is the link's tracker state, with the provider's own detail,
timestamp and the source of the read; the finding never changes. A per-connection hourly request budget is a code
constant per provider; a 401 pauses the connection until the end of its hour window, a 429 for `Retry-After`; a
connection over budget is skipped. `issue_sync` no longer reads (the two jobs would read the same links twice).

The GitLab tests run against the HTTP-session stand-in of the INTG-02 part C tests (`tests/intg02c_support.FakeGitLab`,
which answers the `iids[]` listing from its issue store); the GitHub tests against the GitHub-shaped server on
127.0.0.1 (`tests/integrations/fake_github.py`). The `ReadBackTest` cases of `tests/test_intg_02_drift_query.py` moved
here with the code. Nothing here reaches another host.
"""
import os
import sys
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.integrations.fake_github import FakeGitHubServer  # noqa: E402
from tests.intg02c_support import GITLAB_URL, PROJECT, FakeGitLab, FakeResponse, FakeUrlopen, PartCCase  # noqa: E402

GITLAB_HOST = 'gitlab.example.com'
GITLAB_TOKEN = 'glpat-saved-conn'
PAT = 'github_pat_11INTG09AFAKE000000000_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRS'
REPO = 'octo/app'


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class _PollCase(PartCCase):
    """A migrated schema with a saved connection to a fake tracker; `poll()` runs the engine the way the job does."""

    def setUp(self):
        super().setUp()
        self.use_fake_findings_service()
        self.settings = self.app.config['SETTINGS_SERVICE']

    def save_connection(self, provider, *, host, web_url, edition='self_hosted', auth_kind='private_token',
                        secret=GITLAB_TOKEN, name=None, enabled=True, issues=True):
        from models.native import NativeIntegrationConnection
        from services.integrations.connections import secret_key_for
        row = NativeIntegrationConnection(provider=provider, edition=edition, name=name or f'{provider} {host}',
                                          web_url=web_url, host=host, auth_kind=auth_kind, enabled=enabled,
                                          issues_enabled=issues, scm_enabled=False)
        self.db.session.add(row)
        self.db.session.flush()
        row.secret_setting_key = secret_key_for(row.id)
        self.db.session.commit()
        self.settings.set(row.secret_setting_key, secret, is_secret=True)
        return row

    def poll(self, **kwargs):
        from services.job_health_service import JobOutcome
        from services.tracker_poll_service import poll_all
        outcome = JobOutcome()
        report = poll_all(self.app, outcome=outcome, **kwargs)
        return report, outcome

    def connection_row(self, connection_id):
        from models.native import NativeIntegrationConnection
        self.db.session.expire_all()
        return self.db.session.get(NativeIntegrationConnection, connection_id)

    def set_link(self, finding_id, **values):
        from models.dashboard import IssueLink
        self.db.session.execute(self.db.update(IssueLink).where(IssueLink.finding_id == finding_id).values(**values))
        self.db.session.commit()


# -- GitLab: the batch lane and the verification lane -----------------------------------------------------------------

class GitLabPollTest(_PollCase):
    """A saved GitLab connection on the legacy host (so links without a connection fall to it, as the legacy rule
    says) and the HTTP-session stand-in."""

    def setUp(self):
        super().setUp()
        self.gitlab = FakeGitLab().install(self)
        self.gitlab.projects.add(PROJECT)
        self.connection = self.save_connection('gitlab', host=GITLAB_HOST, web_url=GITLAB_URL)

    def listings(self):
        return [r for r in self.gitlab.requests if r[0] == 'GET' and r[1].endswith('/issues')]

    def single_reads(self):
        return [r for r in self.gitlab.requests if r[0] == 'GET' and '/issues/' in r[1]]

    def linked(self, title='still vulnerable', *, status='opened', state='opened', connection=True, **kwargs):
        fid = self.finding(title)
        self.link(fid, status=status, **kwargs)
        if state is not None:
            self.gitlab.issues[(PROJECT, str(fid))] = state
        if connection:
            self.set_link(fid, connection_id=self.connection.id)
        return fid

    def test_the_batch_lane_reads_every_link_in_one_request_and_the_finding_stays_open(self):
        from models.native import NativeFinding
        closed_by_hand = self.linked('closed on GitLab', state='closed')
        others = [self.linked(f'open {i}') for i in range(2)]

        report, outcome = self.poll()

        (listing,) = self.listings()
        self.assertEqual(sorted(listing[2]['iids[]']), sorted(str(fid) for fid in [closed_by_hand] + others))
        self.assertEqual((listing[2]['state'], listing[2]['per_page']), ('all', 100))
        self.assertEqual(self.single_reads(), [], 'a link the batch answered is not read again')
        self.assertEqual(self.gitlab.writes(), [])
        link = self.link_of(closed_by_hand)
        self.assertEqual((link.status, link.tracker_state, link.tracker_drift, link.tracker_state_source),
                         ('opened', 'closed', 'closed', 'poll'))
        self.assertEqual(link.tracker_state_changed_at, datetime(2026, 10, 3, 14, 12))
        self.assertIsNone(link.tracker_state_detail, 'GitLab has no reason field')
        self.assertIsNotNone(link.tracker_state_at)
        self.assertTrue(self.db.session.get(NativeFinding, closed_by_hand).active, 'K8 a: the finding never changes')
        self.assertEqual((report['connections_polled'], report['requests'], report['links_read'], report['drift']),
                         (1, 1, 3, 1))
        self.assertEqual((outcome.processed, outcome.succeeded, outcome.failed), (3, 3, 0))
        row = self.connection_row(self.connection.id)
        self.assertEqual((row.poll_last_status, row.poll_last_links, row.poll_last_requests, row.poll_hour_requests),
                         ('ok', 3, 1, 1))
        self.assertIsNotNone(row.poll_last_at)
        self.assertIsNotNone(row.poll_hour_started_at)

    def test_a_link_without_a_saved_connection_is_read_by_the_legacy_rules_connection(self):
        fid = self.linked('older issue', state='closed', connection=False)
        self.assertIsNone(self.link_of(fid).connection_id)
        report, _outcome = self.poll()
        self.assertEqual(self.link_of(fid).tracker_state, 'closed')
        self.assertEqual(report['links_read'], 1)

    def test_a_missing_iid_goes_to_the_verification_lane_and_a_deleted_issue_orphans_the_link(self):
        present = self.linked('present')
        deleted = self.linked('issue deleted', state=None)          # no such issue on GitLab, the project exists

        report, outcome = self.poll()

        self.assertEqual(len(self.listings()), 1)
        (read,) = self.single_reads()
        self.assertIn(f'/issues/{deleted}', read[1])
        link = self.link_of(deleted)
        self.assertEqual((link.link_state, link.last_error_class), ('orphaned', 'issue_missing'))
        self.assertEqual(self.link_of(present).tracker_state, 'opened')
        (entry,) = self.audits('issue_link_orphaned', deleted)
        self.assertIn(link.issue_url, entry.detail)
        self.assertEqual(self.gitlab.writes(), [])
        self.assertEqual((report['orphaned'], report['verified'], report['requests']), (1, 1, 3))
        self.assertEqual((outcome.succeeded, outcome.failed), (1, 1))
        self.assertEqual(outcome.status(False), 'partial')

    def test_a_deleted_project_orphans_its_links_as_target_missing(self):
        fid = self.finding('project deleted')
        self.link(fid, project_ref='grp/gone')
        self.set_link(fid, connection_id=self.connection.id)
        self.poll()
        link = self.link_of(fid)
        self.assertEqual((link.link_state, link.last_error_class), ('orphaned', 'target_missing'))

    def test_an_orphaned_link_whose_issue_answers_again_is_restored(self):
        fid = self.linked('back again', link_state='orphaned', last_error_class='target_missing')
        report, outcome = self.poll()
        link = self.link_of(fid)
        self.assertEqual((link.link_state, link.last_error_class, link.tracker_state), ('linked', None, 'opened'))
        self.assertEqual(len(self.audits('issue_link_restored', fid)), 1)
        self.assertEqual((report['restored'], outcome.skipped), (1, 0))

    def test_closed_links_are_polled_for_thirty_days_and_open_ones_always(self):
        from services.tracker_poll_service import CLOSED_POLL_DAYS
        self.assertEqual(CLOSED_POLL_DAYS, 30, 'K34 (a)')
        recent = self.linked('closed last week', status='closed', state='closed')
        old = self.linked('closed long ago', status='closed', state='closed')
        opened = self.linked('open')
        self.set_link(recent, closed_at=_now() - timedelta(days=5))
        self.set_link(old, closed_at=_now() - timedelta(days=CLOSED_POLL_DAYS + 10))

        report, _outcome = self.poll()

        (listing,) = self.listings()
        self.assertEqual(sorted(listing[2]['iids[]']), sorted([str(recent), str(opened)]))
        self.assertIsNone(self.link_of(old).tracker_state)
        self.assertEqual(report['links'], 2)

    def test_a_rejected_credential_pauses_the_connection_until_the_end_of_its_hour(self):
        for i in range(2):
            self.linked(f'f{i}')
        self.gitlab.answers[('GET', 'list')] = FakeResponse(401, {'message': '401 Unauthorized'})

        report, outcome = self.poll()

        self.assertEqual(len(self.listings()), 1)
        self.assertEqual(self.single_reads(), [], 'a tracker-wide failure stops the connection in this run')
        row = self.connection_row(self.connection.id)
        self.assertEqual((row.poll_last_status, row.poll_last_error_class), ('failed', 'auth'))
        self.assertIsNotNone(row.poll_paused_until)
        self.assertTrue(timedelta(minutes=55) <= row.poll_paused_until - _now() <= timedelta(minutes=61))
        self.assertEqual((report['connections_paused'], report['links_read']), (1, 0))
        self.assertEqual(outcome.status(False), 'failed')

        # The next run skips the paused connection without a request.
        before = len(self.gitlab.requests)
        report, _outcome = self.poll()
        self.assertEqual(len(self.gitlab.requests), before)
        self.assertEqual((report['connections_polled'], report['connections_skipped']), (0, 1))

    def test_a_rate_limit_pauses_the_connection_for_retry_after(self):
        self.linked('f')
        self.gitlab.answers[('GET', 'list')] = FakeResponse(429, {'message': 'Too Many Requests'},
                                                            headers={'Retry-After': '120'})
        self.poll()
        row = self.connection_row(self.connection.id)
        self.assertEqual(row.poll_last_error_class, 'rate_limited')
        self.assertTrue(timedelta(seconds=100) <= row.poll_paused_until - _now() <= timedelta(seconds=121))

    def test_an_outage_skips_this_run_without_pausing(self):
        self.linked('f')
        self.gitlab.answers[('GET', 'list')] = FakeResponse(503, {'message': 'down'})
        report, _outcome = self.poll()
        row = self.connection_row(self.connection.id)
        self.assertEqual((row.poll_last_status, row.poll_last_error_class), ('failed', 'transient'))
        self.assertIsNone(row.poll_paused_until)
        self.assertEqual(report['connections_paused'], 0)

    def test_a_connection_over_its_hourly_budget_is_skipped(self):
        from services.tracker_poll_service import POLL_REQUESTS_PER_HOUR
        self.assertEqual(POLL_REQUESTS_PER_HOUR, {'gitlab': 600, 'github': 300, 'jira': 300, 'azure_devops': 120})
        self.linked('f')
        self.set_connection(poll_hour_started_at=_now() - timedelta(minutes=20), poll_hour_requests=600)

        report, outcome = self.poll()

        self.assertEqual(self.gitlab.requests, [])
        row = self.connection_row(self.connection.id)
        self.assertEqual((row.poll_last_status, row.poll_last_error_class, row.poll_hour_requests),
                         ('skipped', 'budget', 600))
        self.assertEqual((report['connections_skipped'], outcome.skipped), (1, 1))

        # A spent window from a previous hour is over: the poll runs and the counter starts again.
        self.set_connection(poll_hour_started_at=_now() - timedelta(minutes=70), poll_hour_requests=600)
        report, _outcome = self.poll()
        row = self.connection_row(self.connection.id)
        self.assertEqual((row.poll_last_status, row.poll_hour_requests, report['links_read']), ('ok', 1, 1))
        self.assertTrue(row.poll_hour_started_at > _now() - timedelta(minutes=5))

    def test_a_budget_that_runs_out_mid_poll_leaves_the_rest_for_the_next_hour(self):
        self.linked('in the first project')
        other = self.finding('in a second project')
        self.gitlab.projects.add('grp/other')
        self.link(other, project_ref='grp/other')
        self.gitlab.issues[('grp/other', str(other))] = 'closed'
        self.set_link(other, connection_id=self.connection.id)
        with patch.dict('services.tracker_poll_service.POLL_REQUESTS_PER_HOUR', {'gitlab': 1}):
            report, outcome = self.poll()
        self.assertEqual(len(self.listings()), 1)
        row = self.connection_row(self.connection.id)
        self.assertEqual((row.poll_last_status, row.poll_last_error_class), ('partial', 'budget'))
        self.assertEqual((report['links_read'], report['not_read']), (1, 1))
        self.assertEqual(outcome.skipped, 1)

    def test_a_good_read_clears_a_read_error_but_not_an_unsupported_change(self):
        flaky = self.linked('flaky', last_error_class='transient')
        other = self.linked('cannot reopen', last_error_class='unsupported')
        self.poll()
        self.assertIsNone(self.link_of(flaky).last_error_class)
        self.assertEqual(self.link_of(other).last_error_class, 'unsupported')

    def test_polling_off_on_the_connection_reads_nothing(self):
        self.linked('f')
        self.set_connection(poll_enabled=False)
        report, _outcome = self.poll()
        self.assertEqual(self.gitlab.requests, [])
        self.assertEqual(report['connections_polled'], 0)

    def test_a_tracker_without_a_connection_is_not_read(self):
        """AIR-01: no credential, no call. The GitHub link (no GitHub connection, no GITHUB_API_TOKEN) is left; the
        GitLab one is read as usual."""
        github_calls = FakeUrlopen([]).install(self)
        on_github = self.finding('on github')
        self.link(on_github, tracker_type='github', project_ref='o/r')
        on_gitlab = self.linked('on gitlab')
        report, _outcome = self.poll()
        self.assertEqual((report['links_read'], report['connections_polled']), (1, 1))
        self.assertEqual(github_calls.requests, [])
        self.assertIsNone(self.link_of(on_github).tracker_state)
        self.assertEqual(self.link_of(on_gitlab).tracker_state, 'opened')

    def test_the_issue_sync_sweep_makes_no_tracker_request_any_more(self):
        """The two jobs would otherwise read the same links twice: `issue_sync` finds differences and queues them, the
        poll reads."""
        from services.issue_sync_service import sync_issue_status
        from services.job_health_service import JobOutcome
        fid = self.linked('fixed', state='closed')
        outcome = JobOutcome()
        walked = sync_issue_status(self.app, outcome=outcome)
        self.assertEqual(walked, 1)
        self.assertEqual(self.gitlab.requests, [], 'the sweep called the tracker')
        self.assertIsNone(self.link_of(fid).tracker_state)
        self.assertEqual((outcome.processed, outcome.succeeded, outcome.failed), (1, 1, 0))

    def set_connection(self, **values):
        from models.native import NativeIntegrationConnection
        self.db.session.execute(self.db.update(NativeIntegrationConnection)
                                .where(NativeIntegrationConnection.id == self.connection.id).values(**values))
        self.db.session.commit()


# -- GitHub: the `since` lane with its cursor ------------------------------------------------------------------------

def _quiet_proxies(test_case):
    values = {name: '' for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy',
                                    'all_proxy', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE')}
    values.update(NO_PROXY='127.0.0.1,localhost', no_proxy='127.0.0.1,localhost')
    patcher = patch.dict(os.environ, values)
    patcher.start()
    test_case.addCleanup(patcher.stop)


class GitHubPollTest(_PollCase):
    """A saved GitHub Enterprise Server connection (PAT, Issues on) to the fake server on 127.0.0.1."""

    def setUp(self):
        super().setUp()
        _quiet_proxies(self)
        self.server = FakeGitHubServer(mode='self_hosted', pats={PAT})
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.server.add_repository(REPO)
        self.connection = self.save_connection('github', host='127.0.0.1', web_url=self.server.url, auth_kind='pat',
                                               secret=PAT, name='Company GHES')

    def issue(self, repo, number, *, state='open', state_reason=None, updated_at='2026-10-04T09:00:00Z',
              pull_request=False):
        doc = {'id': 7_000_000 + number, 'number': number, 'title': f'#{number}', 'body': '', 'state': state,
               'state_reason': state_reason, 'updated_at': updated_at,
               'closed_at': '2026-10-04T08:30:00Z' if state == 'closed' else None,
               'html_url': f'{self.server.url}/{repo}/issues/{number}',
               'repository_url': f'{self.server.api_url}/repos/{repo}'}
        if pull_request:
            doc['pull_request'] = {'url': f'{self.server.api_url}/repos/{repo}/pulls/{number}'}
        self.server.issues.setdefault(repo, {})[number] = doc
        return doc

    def linked(self, number, *, repo=REPO, title=None, status='opened'):
        fid = self.finding(title or f'gh {number}')
        self.link(fid, status=status, tracker_type='github', number=str(number), project_ref=repo)
        self.set_link(fid, connection_id=self.connection.id)
        return fid

    def listings(self):
        return [seen for seen in self.server.seen if seen.method == 'GET' and seen.path.endswith('/issues')]

    def single_reads(self):
        return [seen for seen in self.server.seen if seen.method == 'GET' and '/issues/' in seen.path]

    def test_the_first_run_lists_every_issue_and_sets_the_cursor(self):
        from models.native import NativeFinding
        self.issue(REPO, 1, state='closed', state_reason='not_planned')
        self.issue(REPO, 2)
        self.issue(REPO, 3, state='closed', pull_request=True)         # a pull request in the same numbering
        closed_by_hand, opened = self.linked(1), self.linked(2)
        started = _now()

        report, outcome = self.poll()

        (listing,) = self.listings()
        self.assertEqual((listing.query['state'], listing.query['sort'], listing.query['per_page']),
                         ('all', 'updated', '100'))
        self.assertNotIn('since', listing.query, 'the first run has no cursor')
        self.assertEqual(self.single_reads(), [], 'every linked issue was in the listing')
        link = self.link_of(closed_by_hand)
        self.assertEqual((link.tracker_state, link.tracker_state_detail, link.tracker_state_source),
                         ('closed', 'not_planned', 'poll'))
        self.assertEqual(link.tracker_state_changed_at, datetime(2026, 10, 4, 8, 30))
        self.assertEqual(self.link_of(opened).tracker_state, 'opened')
        self.assertTrue(self.db.session.get(NativeFinding, closed_by_hand).active)
        row = self.connection_row(self.connection.id)
        self.assertIsNotNone(row.poll_cursor_at)
        self.assertTrue(started - timedelta(seconds=2) <= row.poll_cursor_at <= _now())
        self.assertEqual((report['requests'], report['links_read'], report['drift']), (1, 2, 1))
        self.assertEqual(outcome.status(False), 'success')

    def test_the_next_run_lists_since_the_cursor_with_an_overlap_and_verifies_the_oldest_links(self):
        from services.tracker_poll_service import GITHUB_SINCE_OVERLAP_SECONDS, VERIFY_PER_POLL
        self.assertEqual(VERIFY_PER_POLL, 5)
        for number in range(1, 9):
            self.issue(REPO, number, updated_at='2026-10-01T00:00:00Z')
            self.linked(number)
        self.set_connection(poll_cursor_at=datetime(2026, 10, 4, 12, 0))

        report, _outcome = self.poll()

        (listing,) = self.listings()
        expected = (datetime(2026, 10, 4, 12, 0) - timedelta(seconds=GITHUB_SINCE_OVERLAP_SECONDS))
        self.assertEqual(listing.query['since'], expected.strftime('%Y-%m-%dT%H:%M:%SZ'))
        # Nothing changed since the cursor, so the verification lane reads the five never-read links.
        self.assertEqual(len(self.single_reads()), VERIFY_PER_POLL)
        self.assertEqual((report['links_read'], report['verified'], report['not_read']), (5, 5, 3))
        read = sorted(int(seen.path.rsplit('/', 1)[1]) for seen in self.single_reads())
        self.assertEqual(read, [1, 2, 3, 4, 5], 'the oldest first (never read, then by id)')

        # The next run turns to the three that were not read first, then to the two read longest ago.
        self.server.seen.clear()
        self.poll()
        read = [int(seen.path.rsplit('/', 1)[1]) for seen in self.single_reads()]
        self.assertEqual(len(read), VERIFY_PER_POLL)
        self.assertEqual(set(read[:3]), {6, 7, 8})
        self.assertEqual(set(read[3:]), {1, 2})

    def test_a_deleted_issue_is_found_by_the_verification_lane(self):
        self.issue(REPO, 1)
        self.linked(1)
        gone = self.linked(9)                                            # no issue 9 on the server
        self.server.on('GET', '/api/v3/repos/octo/app/issues/9', 410, {'message': 'This issue was deleted'})

        report, _outcome = self.poll()

        link = self.link_of(gone)
        self.assertEqual((link.link_state, link.last_error_class), ('orphaned', 'issue_missing'))
        self.assertEqual(len(self.audits('issue_link_orphaned', gone)), 1)
        self.assertEqual(report['orphaned'], 1)

    def test_a_transferred_issue_moves_the_link_to_the_new_repository(self):
        self.server.add_repository('octo/moved')
        self.issue('octo/moved', 7, state='closed', state_reason='completed', updated_at='2026-10-01T00:00:00Z')
        fid = self.linked(7)
        self.server.on('GET', '/api/v3/repos/octo/app/issues/7', 301,
                       {'message': 'Moved Permanently', 'url': f'{self.server.api_url}/repos/octo/moved/issues/7'})

        self.poll()

        link = self.link_of(fid)
        self.assertEqual((link.tracker_project_ref, link.tracker_state, link.tracker_state_detail),
                         ('octo/moved', 'closed', 'completed'))

    def test_the_cursor_does_not_move_when_a_repository_could_not_be_listed(self):
        self.server.add_repository('octo/other')
        self.issue(REPO, 1)
        self.issue('octo/other', 1)
        self.linked(1)
        self.linked(1, repo='octo/other')
        self.server.on('GET', '/api/v3/repos/octo/other/issues', 503, {'message': 'down'})

        report, _outcome = self.poll()

        row = self.connection_row(self.connection.id)
        self.assertIsNone(row.poll_cursor_at, 'the window is read again next run')
        self.assertEqual((row.poll_last_status, row.poll_last_error_class), ('partial', 'transient'))
        self.assertIsNone(row.poll_paused_until)
        self.assertEqual(report['requests'], len(self.server.seen))

    def test_polling_off_reads_nothing(self):
        self.issue(REPO, 1)
        self.linked(1)
        self.set_connection(poll_enabled=False)
        report, _outcome = self.poll()
        self.assertEqual(self.server.seen, [])
        self.assertEqual(report['connections_polled'], 0)

    def set_connection(self, **values):
        from models.native import NativeIntegrationConnection
        self.db.session.execute(self.db.update(NativeIntegrationConnection)
                                .where(NativeIntegrationConnection.id == self.connection.id).values(**values))
        self.db.session.commit()


# -- the adapters' new reads --------------------------------------------------------------------------------------

class AdapterInterfaceTest(unittest.TestCase):

    def test_the_capabilities_name_the_batch_and_since_reads(self):
        from services.issue_tracker.registry import capabilities_of
        self.assertIn('batch_read', capabilities_of('gitlab'))
        self.assertIn('since_read', capabilities_of('github'))
        self.assertNotIn('batch_read', capabilities_of('github'))
        for provider in ('jira', 'azure_devops'):         # part A2
            self.assertIn('batch_read', capabilities_of(provider), provider)
            self.assertNotIn('since_read', capabilities_of(provider), provider)

    def test_the_base_adapter_loops_single_reads_and_declines_the_since_listing(self):
        from services.issue_tracker.base import BaseIssueTrackerService
        from services.issue_tracker.errors import error_class_of

        class Fake(BaseIssueTrackerService):
            def create_issue(self, *a, **k): ...
            def close_issue(self, *a, **k): ...
            def add_comment(self, *a, **k): ...
            def build_issue_url(self, *a, **k): ...

            def get_issue_state(self, project_ref, issue_number):
                return True, {'state': 'closed' if issue_number == '2' else 'opened'}

        ok, states = Fake().get_issue_states('p', ['1', '2'])
        self.assertTrue(ok)
        self.assertEqual({n: s['state'] for n, s in states.items()}, {'1': 'opened', '2': 'closed'})
        ok, failure = Fake().list_issue_states_since('p', None)
        self.assertFalse(ok)
        self.assertEqual(error_class_of(failure), 'unsupported')


# -- the scheduled job -------------------------------------------------------------------------------------------------

class ScheduledTrackerPollTest(unittest.TestCase):
    """`tracker_poll_job`: on the timetable, claimed per run, recorded by `job_run`."""

    @classmethod
    def setUpClass(cls):
        from tests import pg_support
        from tests.test_ops_02_claims import scheduler_app
        pg_support.reset_schema()
        cls.app, cls.startup = scheduler_app()

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import ScheduledJobClaim, ScheduledJobRun, db
        self.db = db
        db.session.query(ScheduledJobClaim).filter_by(job_name='tracker_poll').delete(synchronize_session=False)
        db.session.query(ScheduledJobRun).delete()
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def job(self):
        job = self.app.apscheduler.get_job('tracker_poll_job')
        self.assertIsNotNone(job, 'tracker_poll_job is registered')
        return job

    def runs(self):
        from models import ScheduledJobRun
        self.db.session.expire_all()
        return self.db.session.query(ScheduledJobRun).filter_by(job_name='tracker_poll').all()

    def test_it_is_on_the_timetable_every_ten_minutes_on_free_minutes(self):
        from services import schedule
        from services.job_health_service import JOB_EXPECTED_INTERVAL_SECONDS, JOB_MAX_RUNTIME_SECONDS, KNOWN_DAILY_JOBS
        slot = schedule.TIMETABLE['tracker_poll_job']
        self.assertEqual((slot.minute, slot.runs), ('9,19,29,39,49,59', ('tracker_poll',)))
        self.assertEqual(schedule.cadence('tracker_poll_job'), 600, 'K33 (a)')
        self.assertIn('tracker_poll', KNOWN_DAILY_JOBS)
        self.assertEqual(JOB_EXPECTED_INTERVAL_SECONDS['tracker_poll'], 600)
        self.assertEqual(JOB_MAX_RUNTIME_SECONDS['tracker_poll'], 600)
        self.job()

    def test_two_workers_in_one_window_run_the_poll_once(self):
        job = self.job()
        barrier = threading.Barrier(2, timeout=10)
        calls = []

        def fake_poll(app, outcome=None, **_kwargs):
            calls.append(threading.get_ident())
            if outcome is not None:
                outcome.report(processed=0)
            return {}

        def worker():
            barrier.wait()
            job.func()

        with patch('services.tracker_poll_service.poll_all', side_effect=fake_poll):
            threads = [threading.Thread(target=worker) for _ in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(20)
            job.func()                                  # a third run, the same window
        self.assertEqual(len(calls), 1)
        (run,) = self.runs()
        self.assertEqual(run.status, 'success')

    def test_a_poll_that_raises_is_a_failed_run(self):
        with patch('services.tracker_poll_service.poll_all', side_effect=RuntimeError('database went away')):
            self.job().func()
        (run,) = self.runs()
        self.assertEqual(run.status, 'failed')
        self.assertNotIn('database went away', run.error or '', 'SEC-10: a reference, not the text')

    def test_a_paused_connection_makes_the_run_partial(self):
        def fake_poll(app, outcome=None, **_kwargs):
            outcome.report(processed=3, succeeded=2, failed=1)
            return {}
        with patch('services.tracker_poll_service.poll_all', side_effect=fake_poll):
            self.job().func()
        (run,) = self.runs()
        self.assertEqual((run.status, run.items_processed), ('partial', 3))


if __name__ == '__main__':
    unittest.main()
