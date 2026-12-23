"""INTG-02 part C, R5 and R6: what a tracker's refusal is, what the delivery does with it, and the audit trail.

The adapters return a `TrackerFailure` (`services/issue_tracker/errors.py`): the SEC-10 sentence as before, with the
HTTP status and a class. The delivery reads the class: a 404 orphans the link and settles the work (no five
retries for an issue that is gone), a reopen the tracker cannot do is settled and recorded, a Retry-After moves the
next attempt, and a rejected credential stops the run's calls to that tracker (the rest of its work is handed back
untouched). Every unattended write that went out is audited as `issue_sync`; an orphaned link is replaced, with an
audit row, when a person creates a new issue.

The trackers are faked at the HTTP layer: `requests` for GitLab, `urlopen` for GitHub.
"""
import os
import sys
import urllib.error
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

import unittest  # noqa: E402
import unittest.mock  # noqa: E402

from tests.intg02c_support import (PROJECT, FakeGitLab, FakeResponse, FakeSettings, FakeUrlopen,  # noqa: E402
                                   NoSleepPacer, PartCCase)

SECRET_BODY = 'INTG02C-PROVIDER-SECRET-BODY'


class ClassificationTest(unittest.TestCase):

    def test_statuses(self):
        from services.issue_tracker import errors as e
        self.assertEqual([e.classify_status(s) for s in (401, 403, 404, 429, 400, 409, 422, 500, 502, 418)],
                         [e.AUTH, e.FORBIDDEN, e.NOT_FOUND, e.RATE_LIMITED, e.REJECTED, e.REJECTED, e.REJECTED,
                          e.TRANSIENT, e.TRANSIENT, e.UNKNOWN])
        self.assertIsNone(e.classify_status(None))

    def test_retry_after(self):
        from services.issue_tracker.errors import MAX_RETRY_AFTER_SECONDS, parse_retry_after
        self.assertEqual(parse_retry_after('120'), 120)
        self.assertEqual(parse_retry_after('999999'), MAX_RETRY_AFTER_SECONDS)
        self.assertIsNone(parse_retry_after('Wed, 21 Oct 2026 07:28:00 GMT'))
        self.assertIsNone(parse_retry_after(None))

    def test_a_failure_is_still_the_sentence(self):
        from services.issue_tracker.base import provider_error
        failure = provider_error('GitHub', 'T', 404, {'message': SECRET_BODY}, 'o/r')
        self.assertIsInstance(failure, str)
        self.assertNotIn(SECRET_BODY, failure)
        self.assertTrue(failure.startswith('GitHub could not find o/r (reference '))
        self.assertEqual((failure.status, failure.error_class), (404, 'not_found'))

    def test_an_exhausted_github_rate_limit_is_not_a_lost_permission(self):
        from services.issue_tracker.base import provider_error
        limited = provider_error('GitHub', 'T', 403, {}, 'o/r', headers={'X-RateLimit-Remaining': '0'})
        self.assertEqual(limited.error_class, 'rate_limited')
        denied = provider_error('GitHub', 'T', 403, {}, 'o/r', headers={'X-RateLimit-Remaining': '4999'})
        self.assertEqual(denied.error_class, 'forbidden')
        waited = provider_error('GitLab', 'T', 429, {}, 'g/p', headers={'Retry-After': '90'})
        self.assertEqual((waited.error_class, waited.retry_after), ('rate_limited', 90))

    def test_the_base_adapter_says_unsupported(self):
        # INTG-05 parts B-D: GitHub, Jira and Azure Boards reopen now. A legacy Azure DevOps link (no connection) tries
        # `New` and calls a refusal `unsupported`, as the base adapter's answer is.
        from services.issue_tracker.azure_devops import AzureDevOpsTrackerService
        from services.issue_tracker.errors import error_class_of
        FakeUrlopen([(400, {'message': 'TF401320: Rule Error for field State.'})]).install(self)
        ok, err = AzureDevOpsTrackerService(settings_service=FakeSettings({'AZURE_DEVOPS_TOKEN': 't'})).reopen_issue(
            'org/proj', '1')
        self.assertFalse(ok)
        self.assertEqual(error_class_of(err), 'unsupported')
        self.assertEqual(error_class_of('X does not support reopening issues'), 'unsupported')


class AdapterFailuresTest(PartCCase):

    def test_gitlab_close_404_is_classified_and_keeps_the_body_out(self):
        from services.issue_tracker.gitlab import GitLabTrackerService
        gitlab = FakeGitLab().install(self)
        gitlab.answers[('PUT', 'issue')] = FakeResponse(404, {'message': SECRET_BODY})
        ok, err = GitLabTrackerService().close_issue(PROJECT, '5')
        self.assertFalse(ok)
        self.assertEqual(err.error_class, 'not_found')
        self.assertNotIn(SECRET_BODY, err)

    def test_gitlab_unreachable_is_transient(self):
        from unittest.mock import patch
        from services.issue_tracker.gitlab import GitLabTrackerService
        import requests
        # INTG-03 part C2: GitLab's requests go through the connection's session (IntegrationHttp).
        with patch('requests.sessions.Session.request', side_effect=requests.ConnectionError('down')):
            ok, err = GitLabTrackerService().close_issue(PROJECT, '5')
        self.assertFalse(ok)
        self.assertEqual(err.error_class, 'transient')

    def test_github_unreachable_is_transient(self):
        from services.issue_tracker.github import GitHubTrackerService
        FakeUrlopen([urllib.error.URLError('no route')]).install(self)
        ok, err = GitHubTrackerService(settings_service=FakeSettings({'GITHUB_API_TOKEN': 't'})).close_issue('o/r', '3')
        self.assertFalse(ok)
        self.assertEqual(err.error_class, 'transient')


class DeliveryByClassTest(PartCCase):

    def setUp(self):
        super().setUp()
        self.use_fake_findings_service()
        self.gitlab = FakeGitLab().install(self)
        self.gitlab.projects.add(PROJECT)

    def deliver(self, now=None):
        from services.issue_delivery_service import deliver_issue_obligations
        return deliver_issue_obligations(self.app, owner='w1', pacer=NoSleepPacer(), now=now)

    def stage_sync(self, fid):
        from services.issue_delivery_service import stage_issue_sync
        stage_issue_sync(fid)

    def test_a_close_of_a_deleted_issue_orphans_the_link_and_is_not_retried(self):
        from services.issue_delivery_service import DESTINATION
        fid = self.finding('gone', mitigated=True)
        self.link(fid)                                      # GitLab has no such issue; the project exists
        self.stage_sync(fid)
        counts = self.deliver()
        self.assertEqual((counts['orphaned'], counts['failed']), (1, 0))
        (row,) = self.rows(destination=DESTINATION)
        self.assertEqual(row.status, 'delivered')
        link = self.link_of(fid)
        self.assertEqual((link.link_state, link.last_error_class), ('orphaned', 'issue_missing'))
        self.assertEqual(len(self.audits('issue_link_orphaned', fid)), 1)
        # Nothing more is written to it: a later trigger stages nothing.
        from utils.async_sync import trigger_finding_sync
        self.assertFalse(trigger_finding_sync(fid))

    def test_a_rejected_credential_stops_the_run_and_hands_the_rest_back(self):
        from services.issue_delivery_service import DESTINATION
        first, second = self.finding('one', mitigated=True), self.finding('two', mitigated=True)
        for fid in (first, second):
            self.link(fid)
            self.gitlab.issues[(PROJECT, str(fid))] = 'opened'
            self.stage_sync(fid)
        self.gitlab.answers[('PUT', 'issue')] = FakeResponse(401, {'message': '401 Unauthorized'})

        counts = self.deliver()

        self.assertEqual((counts['failed'], counts['held']), (1, 1))
        self.assertEqual(counts['stopped'], {'gitlab': 'auth'})
        self.assertEqual(len([r for r in self.gitlab.requests if r[0] == 'PUT']), 1)
        statuses = sorted(row.status for row in self.rows(destination=DESTINATION))
        self.assertEqual(statuses, ['failed', 'pending'])
        held = [row for row in self.rows(destination=DESTINATION) if row.status == 'pending'][0]
        self.assertEqual((held.attempts, held.claim_count), (0, 0), 'a held row is charged an attempt')
        self.assertEqual(self.link_of(first).last_error_class, 'auth')

    def test_a_retry_after_moves_the_next_attempt(self):
        from services.issue_delivery_service import DESTINATION
        fid = self.finding('limited', mitigated=True)
        self.link(fid)
        self.gitlab.issues[(PROJECT, str(fid))] = 'opened'
        self.stage_sync(fid)
        self.gitlab.answers[('PUT', 'issue')] = FakeResponse(429, {}, headers={'Retry-After': '900'})
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        self.deliver(now=now)
        (row,) = self.rows(destination=DESTINATION)
        self.assertEqual(row.status, 'failed')
        self.assertGreaterEqual(row.next_attempt_at, now + timedelta(seconds=900))
        self.assertEqual(self.link_of(fid).last_error_class, 'rate_limited')

    def test_a_reopen_the_tracker_cannot_do_is_settled_and_recorded(self):
        # INTG-05 parts B-D: a legacy Azure DevOps link (no connection) whose process refuses `New` cannot reopen.
        from services.issue_delivery_service import DESTINATION
        from services.issue_drift_service import drifted_links
        FakeUrlopen([(400, {'message': 'TF401320: Rule Error for field State.'})]).install(self)
        fid = self.finding('active again')
        self.link(fid, status='closed', tracker_type='azure_devops', project_ref='org/proj')
        self.stage_sync(fid)
        with unittest.mock.patch.dict(os.environ, {'AZURE_DEVOPS_TOKEN': 't'}):
            counts = self.deliver()
        self.assertEqual((counts['unsupported'], counts['failed']), (1, 0))
        self.assertEqual(self.rows(destination=DESTINATION)[0].status, 'delivered')
        self.assertEqual(self.link_of(fid).last_error_class, 'unsupported')
        self.assertEqual(drifted_links(self.db.session), [], 'the sweep would queue it again')

    def test_a_close_is_audited_and_clears_the_last_error(self):
        fid = self.finding('fixed', mitigated=True)
        self.link(fid, last_error_class='transient')
        self.gitlab.issues[(PROJECT, str(fid))] = 'opened'
        self.stage_sync(fid)
        self.deliver()
        self.assertEqual(self.gitlab.issues[(PROJECT, str(fid))], 'closed')
        self.assertIsNone(self.link_of(fid).last_error_class)
        (entry,) = self.audits('issue_auto_closed', fid)
        self.assertIn(f'issue #{fid} in {PROJECT}', entry.detail)
        self.assertEqual(entry.user_email, 'system@secops.local')

    def test_a_queued_comment_is_audited_and_a_404_on_it_orphans(self):
        from services.issue_delivery_service import stage_issue_comment
        posted = self.finding('commented')
        posted_link = self.link(posted)
        self.gitlab.issues[(PROJECT, str(posted))] = 'opened'
        gone = self.finding('comment on a deleted issue')
        gone_link = self.link(gone)
        for fid, link_id in ((posted, posted_link), (gone, gone_link)):
            stage_issue_comment(finding_id=fid, link_id=link_id, tracker_type='gitlab', project_ref=PROJECT,
                                issue_number=str(fid), body='Risk accepted until …', reason='risk acceptance')
        counts = self.deliver()
        self.assertEqual((counts['commented'], counts['orphaned'], counts['failed']), (1, 1, 0))
        self.assertEqual(len(self.audits('issue_comment_posted', posted)), 1)
        self.assertEqual(self.link_of(gone).link_state, 'orphaned')

    def test_a_new_issue_replaces_an_orphaned_link(self):
        from services import issue_creation_service as creation
        from services.issue_tracker.gitlab import GitLabTrackerService
        fid = self.finding('recreate me')
        self.link(fid, link_state='orphaned', last_error_class='issue_missing', number='7')
        outcome = creation.create_issue_for_finding(fid, PROJECT, 'gitlab', tracker=GitLabTrackerService())
        self.assertEqual(outcome.status, creation.CREATED)
        link = self.link_of(fid)
        self.assertEqual((link.link_state, link.issue_number), ('linked', '101'))
        (entry,) = self.audits('issue_link_replaced', fid)
        self.assertIn(f'{PROJECT}/-/issues/7', entry.detail)
