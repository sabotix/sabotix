"""A finding's status change is ONE "Auto-closed" / "Auto-reopened" comment on its tracker issue, however many syncs.

Two syncs of the same finding can overlap: the scheduled sweep, the startup sweep, and the threads
`trigger_finding_sync` starts in any worker of any pod. Every one of them reads `IssueLink.status` first and writes it
last, so two that overlapped both saw the old status and both acted -- and the comment, posted before the close, went
out twice.

These tests stage that overlap on PostgreSQL. Each sync runs in its own thread and app context (its own session and its
own connection), and the tracker holds every sync at its first call -- after the read, before any write -- until all of
them have arrived. The tracker is a recording fake: no GitLab is ever called.
"""
import os
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from sqlalchemy import delete, select, text, update
from sqlalchemy.orm import Session

from tests import pg_support

FINDING = 4101
PROJECT, ISSUE = 'group/proj', '42'
CLOSED_COMMENT = f"**Auto-closed**: Finding #{FINDING} has been marked as **Mitigated**."
REOPENED_COMMENT = f"**Auto-reopened**: Finding #{FINDING} is active again."

MITIGATED = {'active': False, 'mitigated_date': '2026-09-01', 'risk_accepted': False, 'false_p': False}
ACTIVE = {'active': True, 'mitigated_date': None, 'risk_accepted': False, 'false_p': False}


class RecordingTracker:
    """Stands in for the tracker adapter: records every call, and can hold each sync at its first one.

    `hold(n)` makes the next `n` syncs wait at their first call until all `n` are there. A sync has read the link and
    the finding before it first calls the tracker and has written nothing yet, so this is exactly the moment two syncs
    overlap: both hold the same, old, status. It is the first call of the sync, whichever call that is, so the staging
    does not depend on the order in which the service talks to the tracker.
    """

    def __init__(self):
        self.calls = []
        self.results = {'close_issue': (True, ''), 'reopen_issue': (True, ''), 'add_comment': (True, '')}
        self.on_first_call = None
        self.met = 0
        self.backend_pids = []
        self._guard = threading.Lock()
        self._barrier = None
        self._seen = set()

    def hold(self, syncs):
        with self._guard:
            self._barrier = threading.Barrier(syncs, timeout=15)
            self._seen = set()
            self.met = 0
            self.backend_pids = []

    def release(self):
        """Stop holding: a later call, from any thread, goes straight through."""
        with self._guard:
            self._barrier = None

    def comments(self):
        return [call[3] for call in self.calls if call[0] == 'add_comment']

    def names(self):
        return [call[0] for call in self.calls]

    def _call(self, name, *args):
        me = threading.get_ident()
        with self._guard:
            barrier = self._barrier
            first = me not in self._seen
            self._seen.add(me)
        if first and self.on_first_call is not None:
            hook, self.on_first_call = self.on_first_call, None
            hook()
        if first and barrier is not None:
            from models import db
            # The session of the sync that is calling us: proof that the syncs really are separate connections.
            pid = db.session.execute(text('SELECT pg_backend_pid()')).scalar()
            barrier.wait()
            with self._guard:
                self.met += 1
                self.backend_pids.append(pid)
        with self._guard:
            self.calls.append((name,) + args)
        return self.results[name]

    def close_issue(self, project_ref, issue_number):
        return self._call('close_issue', project_ref, issue_number)

    def reopen_issue(self, project_ref, issue_number):
        return self._call('reopen_issue', project_ref, issue_number)

    def add_comment(self, project_ref, issue_number, body):
        return self._call('add_comment', project_ref, issue_number, body)

    def get_issue_state(self, project_ref, issue_number):
        """The sweep's read (INTG-02 part C): answered at once, never held and not a recorded write."""
        return True, {'state': 'closed'}


class IssueSyncCommentOnceTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()

        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db
        self.db = db
        self.addCleanup(db.session.remove)

        self.state = dict(MITIGATED)
        self.app.config['DOJO_SERVICE'] = MagicMock(
            get_finding_by_id=MagicMock(side_effect=lambda finding_id: dict(self.state)))
        # GITLAB_SERVICE only has to be truthy: the tracker is the recording fake.
        self.app.config['GITLAB_SERVICE'] = MagicMock()

        self.tracker = RecordingTracker()
        patcher = patch('services.issue_tracker.registry.get_tracker', return_value=self.tracker)
        patcher.start()
        self.addCleanup(patcher.stop)

    # -- helpers ---------------------------------------------------------------------------------------------

    def _link(self, status):
        from models import IssueLink
        self.db.session.add(IssueLink(
            finding_id=FINDING, tracker_type='gitlab', issue_number=ISSUE, tracker_project_ref=PROJECT,
            issue_url=f'https://gitlab.example.com/{PROJECT}/-/issues/{ISSUE}', status=status,
            closed_at=datetime.now(timezone.utc) if status == 'closed' else None))
        self.db.session.commit()

    def _row(self):
        """The link's (status, closed_at) as the database has it now, bypassing the session's identity map."""
        from models import IssueLink
        row = self.db.session.execute(
            select(IssueLink.status, IssueLink.closed_at).where(IssueLink.finding_id == FINDING)).one()
        self.db.session.rollback()
        return row

    def _sync(self):
        from services.issue_sync_service import sync_single_finding
        sync_single_finding(self.app, FINDING)

    def _sweep(self):
        from services.issue_sync_service import sync_issue_status
        return sync_issue_status(self.app)

    def _deliver(self):
        """The delivery job carrying out a queued sync of the finding (INTG-02 part B), in its own app context as
        the scheduler runs it. Since part C this is the sweep's write path: the sweep only queues."""
        from services.issue_delivery_service import deliver_issue_obligations, stage_issue_sync

        class _NoWait:
            def wait(self, tracker_type):
                return 0

        with self.app.app_context():
            stage_issue_sync(FINDING)
            deliver_issue_obligations(self.app, owner='comment-once', pacer=_NoWait(), recover=False)

    def _race(self, *syncs):
        """Run each sync in its own thread, the tracker holding all of them until every one has read the link."""
        self.tracker.hold(len(syncs))
        try:
            with ThreadPoolExecutor(max_workers=len(syncs)) as pool:
                futures = [pool.submit(sync) for sync in syncs]
                for future in futures:
                    future.result(timeout=60)
        finally:
            self.tracker.release()
        self.assertEqual(self.tracker.met, len(syncs),
                         'the syncs never met at the tracker: the overlap was not staged')
        self.assertEqual(len(set(self.tracker.backend_pids)), len(syncs),
                         'the syncs shared a database connection: this is not two sessions')

    # -- the race --------------------------------------------------------------------------------------------

    def test_two_overlapping_syncs_post_one_close_comment(self):
        self._link('opened')

        self._race(self._sync, self._sync)

        self.assertEqual(self.tracker.comments(), [CLOSED_COMMENT])
        status, closed_at = self._row()
        self.assertEqual(status, 'closed')
        self.assertIsNotNone(closed_at)

    def test_two_overlapping_syncs_post_one_reopen_comment(self):
        self._link('closed')
        self.state = dict(ACTIVE)

        self._race(self._sync, self._sync)

        self.assertEqual(self.tracker.comments(), [REOPENED_COMMENT])
        status, closed_at = self._row()
        self.assertEqual(status, 'opened')
        self.assertIsNone(closed_at)

    def test_the_delivery_job_and_a_triggered_sync_post_one_comment(self):
        """Two of the entry points that can overlap: the delivery job carrying out a queued sync (where the sweep's
        differences go since INTG-02 part C) and another sync of the same finding."""
        self._link('opened')

        self._race(self._deliver, self._sync)

        self.assertEqual(self.tracker.comments(), [CLOSED_COMMENT])

    def test_a_reopen_after_a_close_posts_both_comments_once_each(self):
        self._link('opened')

        self._race(self._sync, self._sync)            # mitigated: the issue closes
        self.assertEqual(self._row()[0], 'closed')
        self.state = dict(ACTIVE)
        self._race(self._sync, self._sync)            # active again: the issue reopens

        self.assertEqual(self.tracker.comments(), [CLOSED_COMMENT, REOPENED_COMMENT])
        status, closed_at = self._row()
        self.assertEqual(status, 'opened')
        self.assertIsNone(closed_at)

        self._sync()                                   # nothing left to change
        self.assertEqual(self.tracker.comments(), [CLOSED_COMMENT, REOPENED_COMMENT])

    def test_a_lost_race_does_not_repost_on_the_next_sweep(self):
        self._link('opened')
        self._race(self._sync, self._sync)
        self.assertEqual(self.tracker.comments(), [CLOSED_COMMENT])

        self.assertEqual(self._sweep(), 1)
        self.assertEqual(self._sweep(), 1)

        self.assertEqual(self.tracker.comments(), [CLOSED_COMMENT])
        self.assertEqual(self._row()[0], 'closed')

    def test_a_sync_that_loses_the_claim_posts_nothing_and_leaves_the_winners_row_alone(self):
        """The other sync closes the link while this one is still talking to the tracker, then this one finishes.

        Deterministic version of the race: which of two real threads wins is up to the scheduler, here the outcome of
        the loser is pinned. It must not comment, and it must not rewrite what the winner wrote.
        """
        from models import IssueLink
        self._link('opened')
        winners_moment = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=5)
        engine = self.db.engine

        def the_other_sync_claims_the_close():
            with Session(engine) as other:
                other.execute(update(IssueLink).where(IssueLink.finding_id == FINDING)
                              .values(status='closed', closed_at=winners_moment))
                other.commit()

        self.tracker.on_first_call = the_other_sync_claims_the_close
        self._sync()

        self.assertEqual(self.tracker.comments(), [])
        self.assertEqual(tuple(self._row()), ('closed', winners_moment))

        self._sync()                                   # the next sweep has nothing to do either
        self.assertEqual(self.tracker.comments(), [])

    # -- a single sync: what it did before, it still does ----------------------------------------------------

    def test_a_single_close_sends_the_same_comment_and_the_same_tracker_calls(self):
        from models import IssueLink
        cases = [
            ('Mitigated', dict(MITIGATED)),
            ('False Positive', {'active': False, 'mitigated_date': None, 'risk_accepted': False, 'false_p': True}),
            ('Inactive', {'active': False, 'mitigated_date': None, 'risk_accepted': False, 'false_p': False}),
        ]
        for reason, state in cases:
            with self.subTest(reason=reason):
                self.tracker.calls.clear()
                self.db.session.execute(delete(IssueLink))
                self.db.session.commit()
                self._link('opened')
                self.state = dict(state)

                self._sync()

                self.assertEqual(sorted(self.tracker.calls), sorted([
                    ('close_issue', PROJECT, ISSUE),
                    ('add_comment', PROJECT, ISSUE,
                     f"**Auto-closed**: Finding #{FINDING} has been marked as **{reason}**."),
                ]))
                status, closed_at = self._row()
                self.assertEqual(status, 'closed')
                self.assertIsNotNone(closed_at)

    def test_a_single_reopen_sends_the_same_comment_and_the_same_tracker_calls(self):
        self._link('closed')
        self.state = dict(ACTIVE)

        self._sync()

        self.assertEqual(sorted(self.tracker.calls), sorted([
            ('reopen_issue', PROJECT, ISSUE),
            ('add_comment', PROJECT, ISSUE, REOPENED_COMMENT),
        ]))
        status, closed_at = self._row()
        self.assertEqual(status, 'opened')
        self.assertIsNone(closed_at)

    def test_the_comment_follows_the_close_and_the_reopen(self):
        """The comment is what the claim gates, so it comes after the tracker accepted the change."""
        self._link('opened')
        self._sync()
        self.state = dict(ACTIVE)
        self._sync()

        self.assertEqual(self.tracker.names(), ['close_issue', 'add_comment', 'reopen_issue', 'add_comment'])

    # -- failures --------------------------------------------------------------------------------------------

    def test_no_comment_is_posted_when_the_tracker_refuses_the_close(self):
        """A close that did not happen is not announced -- and is retried, with one comment, once it works."""
        self._link('opened')
        self.tracker.results['close_issue'] = (False, 'Error 500: boom')

        self._sync()
        self._sync()                                   # and not announced again by the next sweep

        self.assertEqual(self.tracker.comments(), [])
        self.assertEqual(self._row()[0], 'opened')

        self.tracker.results['close_issue'] = (True, '')
        self._sync()
        self._sync()

        self.assertEqual(self.tracker.comments(), [CLOSED_COMMENT])
        self.assertEqual(self._row()[0], 'closed')

    def test_no_comment_is_posted_when_the_tracker_refuses_the_reopen(self):
        """Also every reopen on a tracker without reopen support (GitHub, Jira, Azure DevOps): it is refused by
        design, and used to be announced again at every sweep for as long as the finding stayed active."""
        self._link('closed')
        self.state = dict(ACTIVE)
        self.tracker.results['reopen_issue'] = (False, 'JiraTrackerService does not support reopening issues')

        self._sync()
        self._sync()

        self.assertEqual(self.tracker.comments(), [])
        self.assertEqual(self._row()[0], 'closed')

        self.tracker.results['reopen_issue'] = (True, '')
        self._sync()
        self._sync()

        self.assertEqual(self.tracker.comments(), [REOPENED_COMMENT])
        self.assertEqual(self._row()[0], 'opened')

    def test_a_failed_comment_does_not_undo_the_close_and_is_owed_from_the_queue(self):
        """No later sync posts the comment (the claim that keeps it single is gone), so before INTG-02 part B it was
        lost; now the winner stages it as an obligation of the delivery queue (R3), retried from there."""
        self._link('opened')
        self.tracker.results['add_comment'] = (False, 'Error 403: no')

        self._sync()
        self._sync()

        self.assertEqual(self.tracker.comments(), [CLOSED_COMMENT])   # tried once by the syncs
        self.assertEqual(self._row()[0], 'closed')
        from models.native import NativeLifecycleOutbox
        (retry,) = self.db.session.query(NativeLifecycleOutbox).filter_by(event_type='issue_comment').all()
        self.assertEqual((retry.destination, retry.status), ('issue_tracker', 'pending'))
        self.assertIn(CLOSED_COMMENT, retry.payload_json)
        self.db.session.rollback()


if __name__ == '__main__':
    unittest.main()
