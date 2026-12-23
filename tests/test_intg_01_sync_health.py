"""INTG-01, H12 and H7: the issue sync sweep tells Job Health what happened, and scan readiness reads the
environment's project the way the runner does.

H12: `sync_single_finding` logged its failures and returned nothing, and the sweep reported only how many links it
walked, so a sweep in which every tracker call was refused (an expired token, a deleted project) was a green run
for weeks. Each sync now returns an outcome; the sweep counts them into the job's `JobOutcome` (the OPS-02 pattern
of the weekly reports), so a sweep with failures is `partial`, and one with nothing but failures `failed`.

H7: `check_readiness` looked the project clone token up under `environment.project_id`, the legacy engagement id
(the terminology rule: the known trap), while the runner resolves the project through `environment_project_id()`.
An environment created after the merge has no `project_id`, so its project token was never seen (a false
"blocked"); an old environment's `project_id` is an engagement id, so a token keyed by that number passed (a false
"ready").
"""
import os
import sys
import threading
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support

MITIGATED = {'active': False, 'mitigated_date': '2026-09-01', 'risk_accepted': False, 'false_p': False}
ACTIVE = {'active': True, 'mitigated_date': None, 'risk_accepted': False, 'false_p': False}
RISK_ACCEPTED = {'active': False, 'mitigated_date': None, 'risk_accepted': True, 'false_p': False}


class _SyncCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db
        self.db = db
        self.states = {}
        self.app.config['DOJO_SERVICE'] = MagicMock(
            get_finding_by_id=MagicMock(side_effect=lambda fid: dict(self.states[fid]) if fid in self.states else None))
        self.app.config['GITLAB_SERVICE'] = MagicMock()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def finding(self, finding_id, state):
        """A real finding row (the risk acceptance link is a foreign key to it), with its state for the fake service."""
        from models.native import (NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeScanTool,
                                   NativeTest)
        if getattr(self, '_test_row', None) is None:
            portfolio = NativeProduct(name='intg01 portfolio')
            self.db.session.add(portfolio)
            self.db.session.flush()
            project = NativeProject(name='intg01-project', prod_type_id=portfolio.id)
            self.db.session.add(project)
            self.db.session.flush()
            env = NativeEnvironment(product_id=project.id, name='dev')
            self.db.session.add(env)
            self.db.session.flush()
            tool = NativeScanTool(name='intg01 tool')
            self.db.session.add(tool)
            self.db.session.flush()
            self._test_row = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            self.db.session.add(self._test_row)
            self.db.session.flush()
        # The row's columns match the fake service's dict: the sync judges the target state on the row, through
        # `compute_effective_finding_state` (a mitigation date, a false positive, a live risk acceptance).
        self.db.session.add(NativeFinding(
            id=finding_id, test_id=self._test_row.id, title=f'finding {finding_id}', severity='High',
            date=date.today(), active=bool(state['active']), verified=False,
            mitigated=datetime.now(timezone.utc) if state.get('mitigated_date') else None,
            false_p=bool(state.get('false_p')), risk_accepted=bool(state.get('risk_accepted'))))
        self.db.session.commit()
        self.states[finding_id] = state

    def link(self, finding_id, status):
        from models import IssueLink
        self.db.session.add(IssueLink(
            finding_id=finding_id, tracker_type='gitlab', issue_number=str(finding_id), tracker_project_ref='grp/p',
            issue_url=f'https://gitlab.example.com/grp/p/-/issues/{finding_id}', status=status,
            closed_at=datetime.now(timezone.utc) if status == 'closed' else None))
        self.db.session.commit()

    def tracker(self, close=(True, ''), reopen=(True, ''), comment=(True, '')):
        tracker = MagicMock()
        tracker.close_issue.return_value = close
        tracker.reopen_issue.return_value = reopen
        tracker.add_comment.return_value = comment
        return tracker


class SingleSyncOutcomeTest(_SyncCase):

    def _sync(self, finding_id, tracker=None):
        from services.issue_sync_service import sync_single_finding
        with patch('services.issue_tracker.registry.get_tracker', return_value=tracker or self.tracker()):
            return sync_single_finding(self.app, finding_id)

    def test_a_close_and_a_reopen_say_so(self):
        from services import issue_sync_service as s
        self.finding(101, MITIGATED)
        self.link(101, 'opened')
        self.assertEqual(self._sync(101), s.SYNC_CLOSED)
        self.finding(102, ACTIVE)
        self.link(102, 'closed')
        self.assertEqual(self._sync(102), s.SYNC_REOPENED)

    def test_a_link_in_sync_is_unchanged(self):
        from services import issue_sync_service as s
        self.finding(103, ACTIVE)
        self.link(103, 'opened')
        self.assertEqual(self._sync(103), s.SYNC_UNCHANGED)

    def test_a_refused_change_is_a_failure(self):
        from models import IssueLink
        from services import issue_sync_service as s
        self.finding(104, MITIGATED)
        self.link(104, 'opened')
        tracker = self.tracker(close=(False, 'GitLab returned HTTP 401 (reference abc).'))
        self.assertEqual(self._sync(104, tracker), s.SYNC_FAILED)
        self.assertEqual(self.db.session.query(IssueLink).filter_by(finding_id=104).one().status, 'opened')
        tracker.add_comment.assert_not_called()

    def test_a_tracker_without_reopen_is_recorded_not_silence(self):
        """INTG-02 part C: a reopen the tracker cannot do is not a failure to retry for ever; it is recorded on the
        link (the finding page says to reopen it by hand) and the work is settled."""
        from models import IssueLink
        from services import issue_sync_service as s
        from services.issue_tracker.base import BaseIssueTrackerService
        self.finding(105, ACTIVE)
        self.link(105, 'closed')
        tracker = self.tracker()
        tracker.reopen_issue.side_effect = lambda ref, num: BaseIssueTrackerService.reopen_issue(tracker, ref, num)
        self.assertEqual(self._sync(105, tracker), s.SYNC_UNSUPPORTED)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.query(IssueLink).filter_by(finding_id=105).one().last_error_class,
                         'unsupported')

    def test_nothing_to_sync_is_skipped(self):
        from services import issue_sync_service as s
        self.assertEqual(self._sync(106), s.SYNC_SKIPPED)             # no link
        self.link(107, 'opened')                                      # a link whose finding is gone
        self.assertEqual(self._sync(107), s.SYNC_SKIPPED)

    def test_a_time_bound_risk_acceptance_is_deferred_not_failed(self):
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding
        from services import issue_sync_service as s
        self.finding(108, RISK_ACCEPTED)
        self.link(108, 'opened')
        ra = NativeRiskAcceptance(name='ra', status='approved', expiration_date=date.today() + timedelta(days=30))
        self.db.session.add(ra)
        self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=108))
        self.db.session.commit()
        tracker = self.tracker()
        self.assertEqual(self._sync(108, tracker), s.SYNC_DEFERRED)
        tracker.close_issue.assert_not_called()

    def test_an_exception_is_a_failure(self):
        from services import issue_sync_service as s
        self.finding(109, MITIGATED)
        self.link(109, 'opened')
        tracker = self.tracker()
        tracker.close_issue.side_effect = ConnectionError('boom')
        self.assertEqual(self._sync(109, tracker), s.SYNC_FAILED)


class SweepOutcomeTest(_SyncCase):
    """Since INTG-02 part C the sweep writes nothing: a difference is queued for the delivery job. Since INTG-09 part
    A1 it reads nothing either: the trackers' own states are the tracker poll's (`tests/test_intg_09_polling.py`),
    which also records its failures on its own Job Health row. What the sweep counts is the links it walked: every
    linked one succeeded (in step or queued), every orphaned one skipped; a sweep that raises is a failed run."""

    def _sweep(self, tracker):
        from services.issue_sync_service import sync_issue_status
        from services.job_health_service import JobOutcome
        outcome = JobOutcome()
        with patch('services.issue_tracker.registry.get_tracker', return_value=tracker):
            processed = sync_issue_status(self.app, outcome=outcome)
        return processed, outcome

    @staticmethod
    def _refusing_tracker():
        """A tracker that refuses every read: the sweep must never ask it."""
        from services.issue_tracker.errors import TrackerFailure
        tracker = MagicMock()
        tracker.get_issue_state.return_value = (False, TrackerFailure('GitLab denied access (reference abc).',
                                                                      status=403))
        return tracker

    def _two_links(self):
        self.finding(201, MITIGATED)
        self.link(201, 'opened')
        self.finding(202, ACTIVE)
        self.link(202, 'opened')

    def test_a_clean_sweep_is_a_success_and_queues_the_difference(self):
        from models.native import NativeLifecycleOutbox
        self._two_links()
        tracker = self._refusing_tracker()
        processed, outcome = self._sweep(tracker)
        self.assertEqual(processed, 2)
        self.assertEqual((outcome.processed, outcome.succeeded, outcome.failed, outcome.skipped), (2, 2, 0, 0))
        self.assertEqual(outcome.status(False), 'success')
        tracker.close_issue.assert_not_called()
        queued = [row.aggregate_id for row in self.db.session.query(NativeLifecycleOutbox)
                  .filter_by(destination='issue_tracker', event_type='issue_sync').all()]
        self.assertEqual(queued, [201])

    def test_the_sweep_reads_no_tracker_state_that_is_the_polls_work(self):
        """INTG-09 part A1: a tracker that refuses every read does not make the sweep partial, because the sweep
        never asks; the link's tracker state stays unwritten until the poll reads it."""
        from models import IssueLink
        self._two_links()
        tracker = self._refusing_tracker()
        processed, outcome = self._sweep(tracker)
        self.assertEqual(processed, 2)
        tracker.get_issue_state.assert_not_called()
        self.assertEqual((outcome.succeeded, outcome.failed), (2, 0))
        self.assertEqual(outcome.status(False), 'success')
        self.assertEqual({link.tracker_state for link in self.db.session.query(IssueLink).all()}, {None})

    def test_an_orphaned_link_is_skipped_not_failed(self):
        from models.dashboard import LINK_ORPHANED
        self.finding(203, MITIGATED)
        self.link(203, 'opened')
        self.finding(204, ACTIVE)
        self.link(204, 'opened')
        from models import IssueLink
        self.db.session.query(IssueLink).filter_by(finding_id=204).update({'link_state': LINK_ORPHANED})
        self.db.session.commit()
        processed, outcome = self._sweep(self._refusing_tracker())
        self.assertEqual(processed, 1, 'the count is the linked ones')
        self.assertEqual((outcome.processed, outcome.succeeded, outcome.failed, outcome.skipped), (2, 1, 0, 1))
        self.assertEqual(outcome.status(False), 'success')

    def test_the_sweep_still_returns_how_many_links_it_walked(self):
        """The old contract: callers without an outcome keep getting the count."""
        from services.issue_sync_service import sync_issue_status
        self._two_links()
        with patch('services.issue_tracker.registry.get_tracker', return_value=self._refusing_tracker()):
            self.assertEqual(sync_issue_status(self.app), 2)

    def test_job_health_records_the_run_with_its_count(self):
        from models import ScheduledJobRun
        from services.issue_sync_service import sync_issue_status
        from services.job_health_service import job_run
        self._two_links()
        with patch('services.issue_tracker.registry.get_tracker', return_value=self._refusing_tracker()):
            with job_run('issue_sync') as outcome:
                sync_issue_status(self.app, outcome=outcome)
        run = self.db.session.query(ScheduledJobRun).filter_by(job_name='issue_sync').order_by(
            ScheduledJobRun.id.desc()).first()
        self.assertEqual((run.status, run.items_processed, run.error), ('success', 2, None))


def _scheduler_app():
    """`create_app()` with the scheduler lock taken and the scheduler never started, so every job is registered and
    none runs; the startup threads are recorded, not started (tests/test_ops_02_claims.py's pattern)."""
    recorded = []
    with patch.dict(os.environ, {'DISABLE_SCHEDULER': '', 'VALKEY_URL': '', 'CACHE_REDIS_URL': '', 'REDIS_URL': ''}), \
            patch('fcntl.lockf'), patch('flask_apscheduler.APScheduler.start'), \
            patch.object(threading.Thread, 'start', lambda thread: recorded.append(thread)):
        from app import create_app
        app = create_app()
    app.config['TESTING'] = True
    return app


class ScheduledIssueSyncTest(unittest.TestCase):
    """The scheduled job hands its outcome to the sweep, so the panel shows what the sweep found."""

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        cls.app = _scheduler_app()

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import ScheduledJobClaim, ScheduledJobRun, db
        self.db = db
        db.session.query(ScheduledJobClaim).filter_by(job_name='issue_sync').delete(synchronize_session=False)
        db.session.query(ScheduledJobRun).delete()
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def test_the_scheduled_sweep_counts_its_links_and_asks_no_tracker(self):
        """INTG-09 part A1: the scheduled sweep records how many links it walked; it makes no tracker call (a tracker
        that would refuse every read is never asked), so the row is a success. The reads are `tracker_poll`'s."""
        from models import IssueLink, ScheduledJobRun
        from services.issue_tracker.errors import TrackerFailure
        self.app.config['DOJO_SERVICE'] = MagicMock(get_finding_by_id=MagicMock(return_value=dict(MITIGATED)))
        self.app.config['GITLAB_SERVICE'] = MagicMock()
        self.db.session.query(IssueLink).delete()
        for n in (301, 302):
            self.db.session.add(IssueLink(finding_id=n, tracker_type='gitlab', issue_number=str(n),
                                          tracker_project_ref='grp/p', status='opened'))
        self.db.session.commit()
        tracker = MagicMock()
        tracker.get_issue_state.return_value = (False, TrackerFailure('refused (reference abc).', status=403))
        job = self.app.apscheduler.get_job('issue_sync_job')
        self.assertIsNotNone(job)
        with patch('services.issue_tracker.registry.get_tracker', return_value=tracker):
            job.func()
        tracker.get_issue_state.assert_not_called()
        self.db.session.expire_all()
        (run,) = self.db.session.query(ScheduledJobRun).filter_by(job_name='issue_sync').all()
        self.assertEqual((run.status, run.items_processed), ('success', 2))


# -- H7 ---------------------------------------------------------------------------------------------------------

from tests.manual_scan_test_utils import FakeK8sTransport, ManualScanTestBase  # noqa: E402


class ReadinessProjectTokenTest(ManualScanTestBase):

    ENGAGEMENT_ID = 777

    def setUp(self):
        super().setUp()
        from models import db
        from models.native import NativeEngagement
        # An engagement whose id can never be confused with the project's.
        engagement = NativeEngagement(id=self.ENGAGEMENT_ID, name='legacy', product_id=self.project.id)
        db.session.add(engagement)
        db.session.commit()
        self.assertNotEqual(self.project.id, self.ENGAGEMENT_ID)

    def _credential(self, **tokens):
        """The clone_credential check with only the given clone tokens configured."""
        from models import db
        from services import manual_scan_service as ms
        from services.scan_readiness_service import check_readiness
        overrides = {'MANUAL_SCAN_CLONE_TOKEN': '',
                     f'CLONE_TOKEN_PROJECT_{self.project.id}': '',
                     f'CLONE_TOKEN_PROJECT_{self.ENGAGEMENT_ID}': ''}
        overrides.update(tokens)
        self.enable_manual_scans(**overrides)
        with patch.dict(os.environ, {'GITLAB_API_TOKEN': '', 'GITHUB_API_TOKEN': '', 'AZURE_DEVOPS_TOKEN': ''}):
            result = check_readiness(db.session, environment=self.environment, settings=ms.get_settings(),
                                     client=self.k8s_client(FakeK8sTransport()))
        (row,) = [row for row in result['checks'] if row['key'] == 'clone_credential']
        return row['status']

    def test_a_post_merge_environment_sees_its_project_token(self):
        """`product_id` only, as every environment created after the merge: the project token counts."""
        self.assertIsNone(self.environment.project_id)
        self.assertEqual(self._credential(), 'blocked')
        self.assertEqual(self._credential(**{f'CLONE_TOKEN_PROJECT_{self.project.id}': 'glpat-project'}), 'ready')

    def test_a_legacy_environment_is_not_read_through_its_engagement_id(self):
        from models import db
        self.environment.project_id = self.ENGAGEMENT_ID
        db.session.commit()
        self.assertEqual(self._credential(**{f'CLONE_TOKEN_PROJECT_{self.project.id}': 'glpat-project'}), 'ready')
        # A token keyed by the engagement id is nobody's project token.
        self.assertEqual(self._credential(**{f'CLONE_TOKEN_PROJECT_{self.ENGAGEMENT_ID}': 'glpat-wrong'}), 'blocked')

    def test_readiness_and_the_runner_agree_on_the_project(self):
        from services import manual_scan_service as ms
        from services.scan_readiness_service import readiness_project_id
        self.environment.project_id = self.ENGAGEMENT_ID
        self.assertEqual(readiness_project_id(self.environment), ms.environment_project_id(self.environment))
        self.assertEqual(readiness_project_id(self.environment), self.project.id)


if __name__ == '__main__':
    unittest.main()
