"""
services/issue_sync_service.py — reopening a previously-closed tracker issue.

Regression: sync_single_finding() only ever queried IssueLink rows with
status='opened' and only ever called tracker.close_issue() — there was no
code path that could reopen an issue, and no tracker (GitLab included) even
had a reopen_issue() method. So when a finding that had closed its issue
(risk-accepted, mitigated, false-positive) became active again — an expired
Risk Acceptance, a manual expire, an AI-review revert — the linked issue
stayed closed forever, no matter how many times trigger_finding_sync() ran.

GitLab now has real reopen support; other trackers deliberately still don't
(see services/issue_tracker/base.py's default) — sync_single_finding must
handle that gracefully, not crash or silently pretend it worked.
"""
import os
import sys
import unittest
from datetime import date, datetime, timezone
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class SyncSingleFindingTestCase(unittest.TestCase):

    def setUp(self):

        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db as _db
        self.db = _db

        self.mock_dojo = MagicMock()
        self.app.config['DOJO_SERVICE'] = self.mock_dojo
        # GITLAB_SERVICE just needs to be truthy for the initial guard check.
        self.app.config['GITLAB_SERVICE'] = MagicMock()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _ensure_finding(self, finding_id):
        """Create a real finding with this id, plus the rows it has to hang off.

        `n_risk_acceptance_finding.finding_id` is a foreign key to `n_finding`.
        SQLite never enforced it, so these tests attached acceptances to finding
        ids that did not exist and still passed; PostgreSQL rejects that
        outright. The parent chain is built once per test and reused, since
        which environment the finding belongs to is irrelevant here -- only that
        the finding is really there.
        """
        from models.native import (NativeEnvironment, NativeFinding, NativeProduct,
                                   NativeProject, NativeScanTool, NativeTest)
        existing = self.db.session.get(NativeFinding, finding_id)
        if existing is not None:
            return existing
        if getattr(self, '_parent_test', None) is None:
            portfolio = NativeProduct(name='issue-sync portfolio')
            self.db.session.add(portfolio)
            self.db.session.flush()
            project = NativeProject(name='issue-sync-project', prod_type_id=portfolio.id)
            self.db.session.add(project)
            self.db.session.flush()
            env = NativeEnvironment(product_id=project.id, name='dev',
                                    type='ci_cd', status='active')
            self.db.session.add(env)
            self.db.session.flush()
            tool = NativeScanTool(name='issue-sync tool')
            self.db.session.add(tool)
            self.db.session.flush()
            self._parent_test = NativeTest(environment_id=env.id, scan_tool_id=tool.id,
                                           scan_date=date.today())
            self.db.session.add(self._parent_test)
            self.db.session.flush()
        finding = NativeFinding(id=finding_id, test_id=self._parent_test.id,
                                title=f'finding {finding_id}', severity='High',
                                date=date.today(), active=True, verified=False)
        self.db.session.add(finding)
        self.db.session.commit()
        return finding

    def _make_ra(self, finding_id, expiration_date, status='approved'):
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding
        self._ensure_finding(finding_id)
        ra = NativeRiskAcceptance(name='test-ra', status=status, expiration_date=expiration_date)
        self.db.session.add(ra)
        self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=finding_id))
        self.db.session.commit()
        return ra

    def _mark_risk_accepted(self, finding_id):
        """What an approved acceptance does to the finding row (`active` off, `risk_accepted` on). The sync reads
        the robust-active rule (ISSUE-EVENTS-01 part B), so an acceptance row beside an active finding is not a
        close; the flags are."""
        row = self._ensure_finding(finding_id)
        row.active = False
        row.risk_accepted = True
        self.db.session.commit()

    def _make_link(self, finding_id, status, tracker_type='gitlab'):
        from models import IssueLink
        link = IssueLink(
            finding_id=finding_id, tracker_type=tracker_type,
            issue_number='42', tracker_project_ref='group/proj',
            issue_url='https://gitlab.example.com/group/proj/-/issues/42',
            status=status,
            closed_at=datetime.now(timezone.utc) if status == 'closed' else None,
        )
        self.db.session.add(link)
        self.db.session.commit()
        return link

    def test_closes_issue_when_finding_becomes_inactive(self):
        from services.issue_sync_service import sync_single_finding
        from models import IssueLink

        link = self._make_link(101, 'opened')
        self.mock_dojo.get_finding_by_id.return_value = {
            'active': False, 'mitigated_date': '2026-08-11', 'risk_accepted': False, 'false_p': False,
        }
        mock_tracker = MagicMock()
        mock_tracker.close_issue.return_value = (True, '')
        mock_tracker.add_comment.return_value = (True, '')

        with patch('services.issue_tracker.registry.get_tracker', return_value=mock_tracker):
            sync_single_finding(self.app, 101)

        mock_tracker.close_issue.assert_called_once_with('group/proj', '42')
        mock_tracker.reopen_issue.assert_not_called()
        refreshed = self.db.session.get(IssueLink, link.id)
        self.assertEqual(refreshed.status, 'closed')
        self.assertIsNotNone(refreshed.closed_at)

    def test_reopens_issue_when_finding_becomes_active_again(self):
        from services.issue_sync_service import sync_single_finding
        from models import IssueLink

        link = self._make_link(102, 'closed')
        self.mock_dojo.get_finding_by_id.return_value = {
            'active': True, 'mitigated_date': None, 'risk_accepted': False, 'false_p': False,
        }
        mock_tracker = MagicMock()
        mock_tracker.reopen_issue.return_value = (True, '')
        mock_tracker.add_comment.return_value = (True, '')

        with patch('services.issue_tracker.registry.get_tracker', return_value=mock_tracker):
            sync_single_finding(self.app, 102)

        mock_tracker.reopen_issue.assert_called_once_with('group/proj', '42')
        mock_tracker.close_issue.assert_not_called()
        refreshed = self.db.session.get(IssueLink, link.id)
        self.assertEqual(refreshed.status, 'opened')
        self.assertIsNone(refreshed.closed_at)

    def test_noop_when_states_already_match(self):
        from services.issue_sync_service import sync_single_finding

        self._make_link(103, 'opened')
        self.mock_dojo.get_finding_by_id.return_value = {
            'active': True, 'mitigated_date': None, 'risk_accepted': False, 'false_p': False,
        }
        mock_tracker = MagicMock()

        with patch('services.issue_tracker.registry.get_tracker', return_value=mock_tracker):
            sync_single_finding(self.app, 103)

        mock_tracker.close_issue.assert_not_called()
        mock_tracker.reopen_issue.assert_not_called()

    def test_risk_accepted_finding_leaves_issue_open(self):
        """A risk acceptance is a time-bound deferral, not a resolution --
        closing the issue would read as "fixed" to anyone scanning the
        tracker while the vulnerability is still present in the code. The
        comment + due-date update is handled separately by
        sync_risk_acceptance_issue_comment(), called from approve_request()."""
        from services.issue_sync_service import sync_single_finding
        from models import IssueLink

        link = self._make_link(105, 'opened')
        self.mock_dojo.get_finding_by_id.return_value = {
            'active': False, 'mitigated_date': None, 'risk_accepted': True, 'false_p': False,
        }
        mock_tracker = MagicMock()

        with patch('services.issue_tracker.registry.get_tracker', return_value=mock_tracker):
            sync_single_finding(self.app, 105)

        mock_tracker.close_issue.assert_not_called()
        refreshed = self.db.session.get(IssueLink, link.id)
        self.assertEqual(refreshed.status, 'opened')

    def test_permanently_risk_accepted_finding_closes_issue(self):
        """A Risk Acceptance with no expiration_date ("Forever") has no future
        re-review coming, so unlike a time-bound one it closes the linked
        issue like any other resolved finding."""
        from services.issue_sync_service import sync_single_finding
        from models import IssueLink

        link = self._make_link(106, 'opened')
        self._make_ra(106, expiration_date=None, status='approved')
        self._mark_risk_accepted(106)
        self.mock_dojo.get_finding_by_id.return_value = {
            'active': False, 'mitigated_date': None, 'risk_accepted': True, 'false_p': False,
        }
        mock_tracker = MagicMock()
        mock_tracker.close_issue.return_value = (True, '')
        mock_tracker.add_comment.return_value = (True, '')

        with patch('services.issue_tracker.registry.get_tracker', return_value=mock_tracker):
            sync_single_finding(self.app, 106)

        mock_tracker.close_issue.assert_called_once_with('group/proj', '42')
        comment_args = mock_tracker.add_comment.call_args[0]
        self.assertIn('Permanently Risk Accepted', comment_args[2])
        refreshed = self.db.session.get(IssueLink, link.id)
        self.assertEqual(refreshed.status, 'closed')

    def test_time_bound_risk_accepted_with_ra_row_still_leaves_issue_open(self):
        """Same as test_risk_accepted_finding_leaves_issue_open but with a
        real NativeRiskAcceptance row present (has an expiration_date) --
        confirms _is_permanently_risk_accepted() correctly distinguishes it
        from the no-expiration ("Forever") case above."""
        from services.issue_sync_service import sync_single_finding
        from models import IssueLink

        link = self._make_link(107, 'opened')
        self._make_ra(107, expiration_date=date(2027, 1, 1), status='approved')
        self._mark_risk_accepted(107)
        self.mock_dojo.get_finding_by_id.return_value = {
            'active': False, 'mitigated_date': None, 'risk_accepted': True, 'false_p': False,
        }
        mock_tracker = MagicMock()

        with patch('services.issue_tracker.registry.get_tracker', return_value=mock_tracker):
            sync_single_finding(self.app, 107)

        mock_tracker.close_issue.assert_not_called()
        refreshed = self.db.session.get(IssueLink, link.id)
        self.assertEqual(refreshed.status, 'opened')

    def test_reopen_failure_leaves_link_closed_for_retry(self):
        from services.issue_sync_service import sync_single_finding
        from models import IssueLink

        link = self._make_link(104, 'closed')
        self.mock_dojo.get_finding_by_id.return_value = {
            'active': True, 'mitigated_date': None, 'risk_accepted': False, 'false_p': False,
        }
        mock_tracker = MagicMock()
        mock_tracker.reopen_issue.return_value = (False, 'GitLab said no')
        mock_tracker.add_comment.return_value = (True, '')

        with patch('services.issue_tracker.registry.get_tracker', return_value=mock_tracker):
            sync_single_finding(self.app, 104)

        refreshed = self.db.session.get(IssueLink, link.id)
        self.assertEqual(refreshed.status, 'closed')  # unchanged, so a later run retries

    def test_non_gitlab_tracker_reopen_returns_not_supported(self):
        """The base class's default reopen_issue (for an adapter that does not
        override it; GitHub, Jira and Azure DevOps reopen since INTG-05 parts
        B-D) must fail cleanly rather than silently no-op or crash."""
        from services.issue_tracker.base import BaseIssueTrackerService

        class _NoReopen(BaseIssueTrackerService):
            def create_issue(self, *args, **kwargs):
                return False, {'error': 'no'}

            def close_issue(self, *args, **kwargs):
                return False, 'no'

            def add_comment(self, *args, **kwargs):
                return False, 'no'

            def build_issue_url(self, project_ref, issue_number):
                return ''

        tracker = _NoReopen()
        ok, err = tracker.reopen_issue('org/proj', '1')
        self.assertFalse(ok)
        self.assertIn('not support', err.lower())

    def test_gitlab_reopen_issue_sends_reopen_state_event(self):
        """services.gitlab_service.GitLabService.reopen_issue is the new
        HTTP-level primitive everything above is built on — verify it hits
        the same endpoint as close_issue with state_event=reopen."""
        from services.gitlab_service import GitLabService

        gl = GitLabService(default_url="https://gitlab.example.com")
        mock_resp = MagicMock(status_code=200)
        mock_resp.json.return_value = {'state': 'opened'}

        # INTG-03 part C2: the request goes through the connection's session (IntegrationHttp), not `requests.put`.
        with patch('requests.sessions.Session.request', return_value=mock_resp) as mock_put:
            ok, result = gl.reopen_issue('faketoken', 'group/proj', '42')

        self.assertTrue(ok)
        mock_put.assert_called_once()
        (method, url), kwargs = mock_put.call_args
        self.assertEqual(method, 'PUT')
        self.assertEqual(kwargs['params'], {'state_event': 'reopen'})
        self.assertIn('group%2Fproj/issues/42', url)

    def test_gitlab_update_issue_due_date_sends_due_date_param(self):
        from services.gitlab_service import GitLabService

        gl = GitLabService(default_url="https://gitlab.example.com")
        mock_resp = MagicMock(status_code=200)
        mock_resp.json.return_value = {'due_date': '2026-12-31'}

        with patch('requests.sessions.Session.request', return_value=mock_resp) as mock_put:
            ok, result = gl.update_issue_due_date('faketoken', 'group/proj', '42', '2026-12-31')

        self.assertTrue(ok)
        _, kwargs = mock_put.call_args
        self.assertEqual(kwargs['params'], {'due_date': '2026-12-31'})

    # -----------------------------------------------------------------------
    # _is_permanently_risk_accepted
    # -----------------------------------------------------------------------

    def test_is_permanently_risk_accepted_true_when_no_expiration(self):
        from services.issue_sync_service import _is_permanently_risk_accepted

        self._make_ra(301, expiration_date=None, status='approved')
        self.assertTrue(_is_permanently_risk_accepted(301))

    def test_is_permanently_risk_accepted_false_when_expiration_set(self):
        from services.issue_sync_service import _is_permanently_risk_accepted

        self._make_ra(302, expiration_date=date(2027, 1, 1), status='approved')
        self.assertFalse(_is_permanently_risk_accepted(302))

    def test_is_permanently_risk_accepted_false_when_no_ra_found(self):
        from services.issue_sync_service import _is_permanently_risk_accepted

        self.assertFalse(_is_permanently_risk_accepted(999))

    def test_is_permanently_risk_accepted_false_when_not_approved(self):
        """A pending or rejected RA with no expiration_date shouldn't count --
        only a currently-approved acceptance is authoritative."""
        from services.issue_sync_service import _is_permanently_risk_accepted

        self._make_ra(303, expiration_date=None, status='pending')
        self.assertFalse(_is_permanently_risk_accepted(303))

    # -----------------------------------------------------------------------
    # sync_risk_acceptance_issue_comment — Risk Acceptance -> tracker comment/due-date
    # -----------------------------------------------------------------------

    # INTG-02 part B (R3): the call stages the comment (and the due date) as obligations of the delivery queue and
    # posts nothing itself; one run of the delivery job posts them. The tracker calls are asserted after that run.

    def _deliver(self):
        from services.issue_delivery_service import Pacer, deliver_issue_obligations
        clock = [1000.0]

        def sleep(seconds):
            clock[0] += seconds
        pacer = Pacer(clock=lambda: clock[0], sleep=sleep)
        return deliver_issue_obligations(self.app, owner='reopen-test', pacer=pacer, clock=lambda: clock[0],
                                         recover=False)

    def test_ra_comment_posts_and_updates_due_date_on_open_link(self):
        from services.issue_sync_service import sync_risk_acceptance_issue_comment

        self._make_link(201, 'opened')
        mock_tracker = MagicMock()
        mock_tracker.add_comment.return_value = (True, '')
        mock_tracker.update_issue_due_date.return_value = (True, '')

        with patch('services.issue_tracker.registry.get_tracker', return_value=mock_tracker):
            staged = sync_risk_acceptance_issue_comment(201, "Risk Accepted until 2026-12-31", due_date="2026-12-31")
            mock_tracker.add_comment.assert_not_called()      # nothing is posted in the call itself
            self._deliver()

        self.assertEqual(staged, 2)
        mock_tracker.add_comment.assert_called_once_with('group/proj', '42', "Risk Accepted until 2026-12-31")
        mock_tracker.update_issue_due_date.assert_called_once_with('group/proj', '42', '2026-12-31')

    def test_ra_comment_skips_due_date_call_when_none_given(self):
        from services.issue_sync_service import sync_risk_acceptance_issue_comment

        self._make_link(202, 'opened')
        mock_tracker = MagicMock()
        mock_tracker.add_comment.return_value = (True, '')

        with patch('services.issue_tracker.registry.get_tracker', return_value=mock_tracker):
            staged = sync_risk_acceptance_issue_comment(202, "Risk Accepted indefinitely")
            self._deliver()

        self.assertEqual(staged, 1)
        mock_tracker.add_comment.assert_called_once()
        mock_tracker.update_issue_due_date.assert_not_called()

    def test_ra_comment_noops_when_no_linked_issue(self):
        from services.issue_sync_service import sync_risk_acceptance_issue_comment

        mock_tracker = MagicMock()
        with patch('services.issue_tracker.registry.get_tracker', return_value=mock_tracker):
            staged = sync_risk_acceptance_issue_comment(999, "no link for this finding")
            self._deliver()

        self.assertEqual(staged, 0)
        mock_tracker.add_comment.assert_not_called()

    def test_ra_comment_noops_when_link_already_closed(self):
        """Shouldn't happen under the new design (RA never closes the issue),
        but if a link was already closed for some other reason, don't
        resurrect it via the comment path -- that's reopen_issue's job."""
        from services.issue_sync_service import sync_risk_acceptance_issue_comment

        self._make_link(203, 'closed')
        mock_tracker = MagicMock()
        with patch('services.issue_tracker.registry.get_tracker', return_value=mock_tracker):
            staged = sync_risk_acceptance_issue_comment(203, "should not post")
            self._deliver()

        self.assertEqual(staged, 0)
        mock_tracker.add_comment.assert_not_called()


if __name__ == '__main__':
    unittest.main()
