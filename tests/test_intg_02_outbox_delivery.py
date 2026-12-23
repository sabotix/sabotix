"""INTG-02 part B, R2: the issue trackers' delivery queue (`services/issue_delivery_service.py`).

`trigger_finding_sync` stages an obligation in the transactional outbox instead of starting a thread, the bulk
action stages one creation per finding instead of running a daemon thread, and the minute job delivers them: the
syncs of one finding as one `sync_single_finding`, the creations through `create_issue_for_finding` (part A), with
the outbox's backoff and dead letter. The lifecycle outbox's `issue` rows (LIFECYCLE-11) are delivered by the same
job; those of findings without a linked issue are retired in one statement.

The tracker is a recording fake, and the pacer sleeps on a fake clock: nothing is called over the network and
nothing waits. The two-session race at the end runs on PostgreSQL, where a claim is a real conditional UPDATE.
"""
import os
import sys
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support

PROJECT = 'grp/p'


class FakeClock:
    """A monotonic clock that only `sleep` advances: what the pacer and the run budget read in these tests."""

    def __init__(self, start=1000.0):
        self.now = start
        self.sleeps = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(round(seconds, 6))
        self.now += seconds


class RecordingTracker:
    """A tracker adapter that records every call and answers what `results` says (per method, or per call from a
    list). `SUPPORTS_DUE_DATE` is what GitLab's adapter says; `embed_marker` and the lookup are the base class's."""

    SUPPORTS_MARKER_LOOKUP = False
    SUPPORTS_DUE_DATE = True

    def __init__(self, **results):
        self.calls = []
        self.results = {'close_issue': (True, ''), 'reopen_issue': (True, ''), 'add_comment': (True, ''),
                        'update_issue_due_date': (True, ''), 'create_issue': None}
        self.results.update(results)
        self.created = 0
        self.lock = threading.Lock()
        self.on_close = None

    def _answer(self, name):
        answer = self.results[name]
        if isinstance(answer, list):
            return answer.pop(0) if len(answer) > 1 else answer[0]
        return answer

    def _call(self, name, *args, **kwargs):
        with self.lock:
            self.calls.append((name,) + args)
        return self._answer(name)

    def names(self):
        return [call[0] for call in self.calls]

    def comments(self):
        return [call[3] for call in self.calls if call[0] == 'add_comment']

    def close_issue(self, project_ref, issue_number):
        if self.on_close is not None:
            self.on_close()
        return self._call('close_issue', project_ref, issue_number)

    def reopen_issue(self, project_ref, issue_number):
        return self._call('reopen_issue', project_ref, issue_number)

    def add_comment(self, project_ref, issue_number, body):
        return self._call('add_comment', project_ref, issue_number, body)

    def update_issue_due_date(self, project_ref, issue_number, due_date):
        return self._call('update_issue_due_date', project_ref, issue_number, due_date)

    def create_issue(self, project_ref, title, description, labels=None, assignee_email=None, start_date=None,
                     due_date=None):
        with self.lock:
            self.calls.append(('create_issue', project_ref, title, description))
        answer = self.results['create_issue']
        if answer is not None:
            return answer if not isinstance(answer, list) else (answer.pop(0) if len(answer) > 1 else answer[0])
        with self.lock:
            self.created += 1
            number = str(100 + self.created)
        return True, {'number': number, 'url': f'https://gitlab.example/{project_ref}/-/issues/{number}',
                      'issue_id': f'9{number}', 'project_id': 77}

    @staticmethod
    def embed_marker(description, marker):
        return f"{description.rstrip()}\n\n<!-- {marker} -->"

    def find_issues_by_marker(self, project_ref, marker, created_after=None):
        return False, 'not searchable'

    def build_issue_url(self, project_ref, issue_number):
        return f'https://gitlab.example/{project_ref}/-/issues/{issue_number}'


class _DeliveryCase(unittest.TestCase):
    """A migrated schema, an admin, a project with a test; findings and links on demand; the tracker patched in
    the registry; a run helper with a fake clock."""

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, SESSION_PROTECTION=None)
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db, User
        from models.native import NativeAppUser
        self.db = db
        self.admin = User(id='intg02b-admin', name='Admin', email='intg02b-admin@example.com')
        self.admin.role = 'admin'
        db.session.add(self.admin)
        db.session.add(NativeAppUser(email=self.admin.email, first_name='Admin', last_name='', username='intg02b'))
        db.session.commit()
        token_patch = patch.dict(os.environ, {'GITLAB_API_TOKEN': 'test-gitlab-token'})
        token_patch.start()
        self.addCleanup(token_patch.stop)
        # The sync and the creation read the finding through the findings service; a fake that reads the row keeps
        # the dict and the row in step (the sync judges the target state on the row).
        self.findings_service = MagicMock(get_finding_by_id=MagicMock(side_effect=self._finding_dict))
        self.app.config['DOJO_SERVICE'] = self.findings_service
        self.app.config['FINDINGS_SERVICE'] = self.findings_service
        self.app.config['GITLAB_SERVICE'] = MagicMock()
        self.tracker = RecordingTracker()
        tracker_patch = patch('services.issue_tracker.registry.get_tracker', side_effect=lambda t: self.tracker)
        tracker_patch.start()
        self.addCleanup(tracker_patch.stop)
        self.clock = FakeClock()
        from services.issue_delivery_service import Pacer
        self.pacer = Pacer(clock=self.clock, sleep=self.clock.sleep)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- fixtures --------------------------------------------------------------------------------------------------

    def _finding_dict(self, finding_id):
        from models.native import NativeFinding
        row = self.db.session.get(NativeFinding, finding_id)
        if row is None:
            return None
        return {'id': row.id, 'title': row.title, 'severity': row.severity, 'active': bool(row.active),
                'mitigated_date': row.mitigated.isoformat() if row.mitigated else None,
                'risk_accepted': bool(row.risk_accepted), 'false_p': bool(row.false_p),
                'description': 'd', 'mitigation': None, 'refs': None, 'date': row.date,
                'sla_expiration_date': None, 'component_name': 'c', 'component_version': '1'}

    def finding(self, title='SQLi in login', *, active=True, mitigated=False):
        from models.native import (NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeScanTool,
                                   NativeTest)
        db = self.db
        if getattr(self, '_test_id', None) is None:
            portfolio = NativeProduct(name='intg02b portfolio')
            db.session.add(portfolio)
            db.session.flush()
            project = NativeProject(name='intg02b-project', prod_type_id=portfolio.id)
            db.session.add(project)
            db.session.flush()
            env = NativeEnvironment(name='env', product_id=project.id)
            db.session.add(env)
            db.session.flush()
            tool = NativeScanTool(name='intg02b tool')
            db.session.add(tool)
            db.session.flush()
            test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            db.session.add(test)
            db.session.flush()
            self._test_id = test.id
            self.project_id = project.id
        finding = NativeFinding(test_id=self._test_id, title=title, severity='High', date=date.today(),
                                active=active and not mitigated, verified=False,
                                mitigated=datetime.now(timezone.utc).replace(tzinfo=None) if mitigated else None)
        db.session.add(finding)
        db.session.commit()
        return finding.id

    def mitigate(self, finding_id):
        from models.native import NativeFinding
        row = self.db.session.get(NativeFinding, finding_id)
        row.active = False
        row.mitigated = datetime.now(timezone.utc).replace(tzinfo=None)
        self.db.session.commit()

    def link(self, finding_id, status='opened', tracker_type='gitlab', number=None, project_ref=PROJECT):
        from models.dashboard import IssueLink
        link = IssueLink(finding_id=finding_id, tracker_type=tracker_type, issue_number=number or str(finding_id),
                         tracker_project_ref=project_ref, status=status,
                         issue_url=f'https://gitlab.example/{project_ref}/-/issues/{number or finding_id}',
                         closed_at=datetime.now(timezone.utc) if status == 'closed' else None)
        self.db.session.add(link)
        self.db.session.commit()
        return link.id

    def link_of(self, finding_id):
        from models.dashboard import IssueLink
        self.db.session.expire_all()
        return self.db.session.query(IssueLink).filter_by(finding_id=finding_id).first()

    def rows(self, **filters):
        from models.native import NativeLifecycleOutbox
        self.db.session.expire_all()
        return (self.db.session.query(NativeLifecycleOutbox).filter_by(**filters)
                .order_by(NativeLifecycleOutbox.id).all())

    def deliver(self, now=None, **kwargs):
        from services.issue_delivery_service import deliver_issue_obligations
        kwargs.setdefault('pacer', self.pacer)
        kwargs.setdefault('clock', self.clock)
        kwargs.setdefault('owner', 'w1')
        return deliver_issue_obligations(self.app, now=now, **kwargs)

    def client(self):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = self.admin.id
            sess['_fresh'] = True
        return client


class TriggerStagesAnObligationTest(_DeliveryCase):

    def test_a_linked_finding_gets_an_obligation_and_no_thread(self):
        from services.issue_delivery_service import DESTINATION, EVENT_SYNC
        from utils.async_sync import trigger_finding_sync
        fid = self.finding()
        self.link(fid)
        with patch('threading.Thread') as thread:
            self.assertTrue(trigger_finding_sync(fid))
        thread.assert_not_called()
        (row,) = self.rows(destination=DESTINATION)
        self.assertEqual((row.event_type, row.aggregate_type, row.aggregate_id, row.status),
                         (EVENT_SYNC, 'finding', fid, 'pending'))

    def test_no_link_no_obligation(self):
        from utils.async_sync import trigger_finding_sync
        fid = self.finding()
        self.assertFalse(trigger_finding_sync(fid))
        self.assertEqual(self.rows(), [])

    def test_a_link_still_being_created_is_not_synced(self):
        from models.dashboard import IssueLink, LINK_CREATING
        from utils.async_sync import trigger_finding_sync
        fid = self.finding()
        self.db.session.add(IssueLink(finding_id=fid, tracker_type='gitlab', tracker_project_ref=PROJECT,
                                      link_state=LINK_CREATING, status='opened'))
        self.db.session.commit()
        self.assertFalse(trigger_finding_sync(fid))
        self.assertEqual(self.rows(), [])

    def test_a_link_the_caller_has_not_committed_yet_counts(self):
        from models.dashboard import IssueLink
        from utils.async_sync import trigger_finding_sync
        fid = self.finding()
        self.db.session.add(IssueLink(finding_id=fid, tracker_type='gitlab', issue_number='8',
                                      tracker_project_ref=PROJECT))
        self.db.session.flush()
        self.assertTrue(trigger_finding_sync(fid))
        self.db.session.commit()
        self.assertEqual(len(self.rows()), 1)

    def test_the_obligation_survives_the_callers_rollback(self):
        """Every call site runs after its own commit; the obligation is committed on its own, so a session the
        caller rolls back afterwards (or never commits) does not take it along."""
        from models.native import NativeFinding
        from utils.async_sync import trigger_finding_sync
        fid = self.finding()
        self.link(fid)
        row = self.db.session.get(NativeFinding, fid)
        row.title = 'changed, then rolled back'
        self.db.session.flush()
        self.assertTrue(trigger_finding_sync(fid))
        self.db.session.rollback()
        self.assertEqual(len(self.rows()), 1)
        self.assertEqual(self.db.session.get(NativeFinding, fid).title, 'SQLi in login')

    def test_the_bulk_route_queues_its_syncs_after_the_commit(self):
        """The bulk mitigate used to trigger inside its transaction; the delivery re-reads the state, so a sync
        delivered before the commit would have seen the finding open."""
        import json
        from services.issue_delivery_service import EVENT_SYNC
        fid = self.finding()
        self.link(fid)
        response = self.client().post('/projects/bulk', data={
            'action': 'mitigated', 'finding_ids': json.dumps([fid]), 'project_id': str(self.project_id)})
        self.assertEqual(response.status_code, 302)
        (row,) = self.rows(event_type=EVENT_SYNC)
        self.assertEqual(row.aggregate_id, fid)
        from models.native import NativeFinding
        self.db.session.expire_all()
        self.assertFalse(self.db.session.get(NativeFinding, fid).active)


class SyncDeliveryTest(_DeliveryCase):

    def test_a_run_closes_the_issue_of_a_mitigated_finding(self):
        from services.job_health_service import JobOutcome
        from utils.async_sync import trigger_finding_sync
        fid = self.finding()
        self.link(fid)
        self.mitigate(fid)
        trigger_finding_sync(fid)
        outcome = JobOutcome()

        counts = self.deliver(outcome=outcome)

        self.assertEqual(self.tracker.names(), ['close_issue', 'add_comment'])
        self.assertEqual(self.tracker.comments(), [f'**Auto-closed**: Finding #{fid} has been marked as **Mitigated**.'])
        self.assertEqual(self.link_of(fid).status, 'closed')
        (row,) = self.rows()
        self.assertEqual((row.status, row.lease_owner, row.last_error), ('delivered', None, None))
        self.assertIsNotNone(row.delivered_at)
        self.assertEqual((counts['delivered'], counts['synced'], counts['failed']), (1, 1, 0))
        self.assertEqual((outcome.processed, outcome.succeeded, outcome.failed, outcome.status(False)),
                         (1, 1, 0, 'success'))

    def test_a_finding_whose_issue_is_in_the_right_state_is_a_delivery_without_a_change(self):
        from utils.async_sync import trigger_finding_sync
        fid = self.finding()
        self.link(fid)
        trigger_finding_sync(fid)
        counts = self.deliver()
        self.assertEqual(self.tracker.calls, [])
        self.assertEqual([row.status for row in self.rows()], ['delivered'])
        self.assertEqual(counts['synced'], 1)

    def test_the_obligations_of_one_finding_are_delivered_as_one_sync(self):
        from utils.async_sync import trigger_finding_sync
        fid = self.finding()
        self.link(fid)
        self.mitigate(fid)
        for _ in range(3):
            trigger_finding_sync(fid)
        self.assertEqual(len(self.rows()), 3)

        counts = self.deliver()

        self.assertEqual(self.tracker.names(), ['close_issue', 'add_comment'])
        self.assertEqual([row.status for row in self.rows()], ['delivered'] * 3)
        self.assertEqual((counts['delivered'], counts['synced']), (3, 1))

    def test_an_obligation_staged_after_the_state_was_read_is_its_own_delivery(self):
        """The reason a trigger is a row of its own rather than one pending row per link: a change committed while
        a delivery is reading the old state is not lost."""
        from utils.async_sync import trigger_finding_sync
        fid = self.finding()
        self.link(fid)
        trigger_finding_sync(fid)       # the finding is open: nothing to change
        self.deliver()
        self.assertEqual(self.tracker.calls, [])
        self.mitigate(fid)
        trigger_finding_sync(fid)       # a second row for the same finding
        self.deliver()
        self.assertEqual(self.tracker.names(), ['close_issue', 'add_comment'])
        self.assertEqual([row.status for row in self.rows()], ['delivered', 'delivered'])

    def test_a_reopened_finding_reopens_its_issue(self):
        from utils.async_sync import trigger_finding_sync
        fid = self.finding()
        self.link(fid, status='closed')
        trigger_finding_sync(fid)
        self.deliver()
        self.assertEqual(self.tracker.names(), ['reopen_issue', 'add_comment'])
        self.assertEqual(self.link_of(fid).status, 'opened')

    def test_a_refused_change_is_retried_with_backoff_and_then_a_dead_letter(self):
        from services import outbox_service
        from services.job_health_service import JobOutcome
        from utils.async_sync import trigger_finding_sync
        fid = self.finding()
        self.link(fid)
        self.mitigate(fid)
        trigger_finding_sync(fid)
        self.tracker.results['close_issue'] = (False, 'GitLab returned HTTP 502 (reference 0123456789ab).')
        now = outbox_service._now()
        outcome = JobOutcome()

        self.deliver(now=now, outcome=outcome)

        (row,) = self.rows()
        self.assertEqual((row.status, row.attempts), ('failed', 1))
        self.assertIn('close refused: GitLab returned HTTP 502', row.last_error)
        self.assertGreater(row.next_attempt_at, now)
        self.assertEqual(self.link_of(fid).status, 'opened')
        self.assertEqual(self.tracker.comments(), [])
        self.assertEqual(outcome.status(False), 'failed')

        # Not due yet: a run before the backoff leaves it alone.
        self.deliver(now=now + timedelta(seconds=5))
        self.assertEqual(self.tracker.names(), ['close_issue'])

        for attempt in range(1, outbox_service.MAX_ATTEMPTS):
            now = now + timedelta(seconds=max(outbox_service.BACKOFF_SCHEDULE) + 1)
            self.deliver(now=now)
        (row,) = self.rows()
        self.assertEqual((row.status, row.attempts), ('dead_letter', outbox_service.MAX_ATTEMPTS))
        self.assertEqual(self.tracker.names(), ['close_issue'] * outbox_service.MAX_ATTEMPTS)

        # Once the cause is fixed and the row requeued, it goes through.
        self.tracker.results['close_issue'] = (True, '')
        self.assertTrue(outbox_service.requeue(self.db.session, row.id))
        self.deliver(now=now + timedelta(days=1))
        self.assertEqual(self.rows()[0].status, 'delivered')
        self.assertEqual(self.link_of(fid).status, 'closed')

    def test_a_comment_the_sync_could_not_post_is_owed_and_posted_by_a_later_run(self):
        """R3: the claim that keeps the comment single had been won, so before this no later sync would ever post
        it: the comment was lost. It is an obligation of its own now, retried with backoff."""
        from services import outbox_service
        from services.issue_delivery_service import EVENT_COMMENT
        from utils.async_sync import trigger_finding_sync
        fid = self.finding()
        self.link(fid)
        self.mitigate(fid)
        trigger_finding_sync(fid)
        self.tracker.results['add_comment'] = (False, 'Error 429: slow down')
        now = outbox_service._now()

        self.deliver(now=now)

        self.assertEqual(self.link_of(fid).status, 'closed')
        (retry,) = self.rows(event_type=EVENT_COMMENT)
        self.assertEqual(retry.status, 'pending')
        self.assertIn(f'**Auto-closed**: Finding #{fid}', retry.payload_json)
        self.assertEqual(len(self.tracker.comments()), 1)

        self.tracker.results['add_comment'] = (True, '')
        counts = self.deliver(now=now + timedelta(seconds=1))

        self.assertEqual(self.tracker.names(), ['close_issue', 'add_comment', 'add_comment'])
        self.assertEqual({row.status for row in self.rows()}, {'delivered'})
        self.assertEqual(counts['commented'], 1)

    def test_a_deleted_link_is_a_delivery_with_nothing_to_do(self):
        from models.dashboard import IssueLink
        from utils.async_sync import trigger_finding_sync
        fid = self.finding()
        self.link(fid)
        trigger_finding_sync(fid)
        self.db.session.query(IssueLink).delete()
        self.db.session.commit()
        counts = self.deliver()
        self.assertEqual(self.tracker.calls, [])
        self.assertEqual([row.status for row in self.rows()], ['delivered'])
        self.assertEqual(counts['skipped'], 1)

    def test_a_tracker_that_cannot_be_built_fails_the_obligation_with_a_reference_not_its_text(self):
        from tests.leak_helpers import FAKE_SECRET, assert_hidden, captured_logs
        from utils.async_sync import trigger_finding_sync
        fid = self.finding()
        self.link(fid)
        self.mitigate(fid)
        trigger_finding_sync(fid)
        with captured_logs() as logs, \
                patch('services.issue_tracker.registry.get_tracker',
                      side_effect=RuntimeError(f'token https://x:{FAKE_SECRET}@gitlab.example')):
            self.deliver()
        (row,) = self.rows()
        self.assertEqual(row.status, 'failed')
        assert_hidden(self, row.last_error, logs, contains='RuntimeError')


class LifecycleIssueObligationsTest(_DeliveryCase):
    """The `issue` destination the lifecycle producers stage (LIFECYCLE-11) had no consumer."""

    def _event(self, fid, event_type='mitigated', destinations=None):
        from services.finding_state_service import record_lifecycle_event
        record_lifecycle_event(self.db.session, fid, event_type, destinations=destinations)
        self.db.session.commit()

    def test_a_linked_findings_lifecycle_obligation_is_delivered_as_a_sync(self):
        fid = self.finding()
        self.link(fid)
        self.mitigate(fid)
        self._event(fid)
        (row,) = self.rows(destination='issue')
        self.assertEqual(row.status, 'pending')

        counts = self.deliver()

        self.assertEqual(self.tracker.names(), ['close_issue', 'add_comment'])
        self.assertEqual(self.rows(destination='issue')[0].status, 'delivered')
        self.assertEqual((counts['synced'], counts['retired']), (1, 0))

    def test_the_lifecycle_and_the_triggered_obligations_of_one_finding_are_one_sync(self):
        from utils.async_sync import trigger_finding_sync
        fid = self.finding()
        self.link(fid)
        self.mitigate(fid)
        self._event(fid)
        trigger_finding_sync(fid)
        self.deliver()
        self.assertEqual(self.tracker.names(), ['close_issue', 'add_comment'])
        self.assertEqual({row.status for row in self.rows()}, {'delivered'})

    def test_obligations_of_findings_without_a_linked_issue_are_retired_without_a_tracker_call(self):
        from services.job_health_service import JobOutcome
        for _ in range(3):
            self._event(self.finding())
        self.assertEqual([row.status for row in self.rows(destination='issue')], ['pending'] * 3)
        outcome = JobOutcome()

        counts = self.deliver(outcome=outcome)

        self.assertEqual(self.tracker.calls, [])
        rows = self.rows(destination='issue')
        self.assertEqual([row.status for row in rows], ['delivered'] * 3)
        self.assertTrue(all(row.delivered_at is not None for row in rows))
        self.assertEqual((counts['retired'], counts['delivered']), (3, 0))
        self.assertEqual((outcome.processed, outcome.skipped, outcome.status(False)), (3, 3, 'success'))

    def test_other_destinations_obligations_are_left_alone(self):
        # Since ARG-2 no lifecycle event stages e-mail or chat by default; a row for another destination, staged
        # explicitly here, is still never claimed by the issue consumer.
        fid = self.finding()
        self._event(fid, 'reopened', destinations=('email', 'chat', 'issue'))
        self.deliver()
        by_destination = {row.destination: row.status for row in self.rows()}
        self.assertEqual(by_destination, {'email': 'pending', 'chat': 'pending', 'issue': 'delivered'})

    def test_the_retirement_is_bounded_per_run(self):
        from services import issue_delivery_service as delivery
        for _ in range(3):
            self._event(self.finding())
        with patch.object(delivery, 'RETIRE_BATCH', 2):
            counts = self.deliver()
        # Two retired by the statement; the third is claimed and delivered as a sync with nothing to do, still
        # without a tracker call.
        self.assertEqual((counts['retired'], counts['skipped'], counts['delivered']), (2, 1, 1))
        self.assertEqual(self.tracker.calls, [])
        self.assertEqual([row.status for row in self.rows(destination='issue')], ['delivered'] * 3)


class QueuedCreationTest(_DeliveryCase):

    def _queue(self, finding_ids, project_ref=PROJECT):
        from services.issue_delivery_service import stage_issue_creations
        from utils.audit import human_actor
        staged = stage_issue_creations(self.db.session, finding_ids, project_ref, 'gitlab', 'http://dash.local',
                                       actor=human_actor(self.admin))
        self.db.session.commit()
        return staged

    def test_the_bulk_action_queues_one_creation_per_finding_and_starts_no_thread(self):
        import json
        from models import AuditLog
        from services.issue_delivery_service import EVENT_CREATE
        first, second, linked = self.finding('a'), self.finding('b'), self.finding('c')
        self.link(linked)
        # INTG-05 part A (K16 a): the bulk action queues only for the project's own target; `grp/p` is a legacy
        # project mapping, which the bridge offers until the project has a binding.
        from models.dashboard import ProjectMapping
        self.db.session.add(ProjectMapping(product_name='intg02b-project', gitlab_path=PROJECT))
        self.db.session.commit()
        client = self.client()
        with patch('services.issue_sync_service.bulk_create_issues') as bulk, patch('threading.Thread') as thread:
            response = client.post('/projects/bulk', data={
                'action': 'create_issue', 'finding_ids': json.dumps([first, second, linked]),
                'project_path': PROJECT, 'project_id': str(self.project_id)})
        self.assertEqual(response.status_code, 302)
        bulk.assert_not_called()
        thread.assert_not_called()
        with client.session_transaction() as sess:
            flashes = [str(message) for _category, message in sess.get('_flashes', [])]
        rows = self.rows(event_type=EVENT_CREATE)
        self.assertEqual([row.aggregate_id for row in rows], [first, second])
        payload = json.loads(rows[0].payload_json)
        self.assertEqual((payload['project_ref'], payload['tracker_type'], payload['finding_id']),
                         (PROJECT, 'gitlab', first))
        self.assertEqual((payload['actor']['actor_type'], payload['actor']['user_id']), ('human', self.admin.id))
        queued = self.db.session.query(AuditLog).filter_by(action='issue_create_bulk_queued').one()
        self.assertIn('2 finding(s)', queued.detail)
        self.assertTrue(any(message.startswith('Queued issues for 2 findings') for message in flashes), flashes)
        self.assertTrue(any('already has a linked issue' in message for message in flashes), flashes)
        self.assertEqual(self.tracker.calls, [])

    def test_a_queued_creation_is_delivered_through_the_claimed_creation(self):
        from models import AuditLog
        from services.issue_creation_service import finding_marker
        fid = self.finding()
        self._queue([fid])

        counts = self.deliver()

        (call,) = self.tracker.calls
        self.assertEqual((call[0], call[1], call[2]), ('create_issue', PROJECT, 'SQLi in login'))
        self.assertIn(f'<!-- {finding_marker(fid)} -->', call[3])
        link = self.link_of(fid)
        self.assertEqual((link.link_state, link.issue_number, link.tracker_issue_id), ('linked', '101', '9101'))
        audit = self.db.session.query(AuditLog).filter_by(action='issue_create', target_id=str(fid)).one()
        self.assertEqual((audit.actor_type, audit.user_id), ('human', self.admin.id))
        # AUDIT-11: the issue's address follows the suffix (` · <url>`).
        self.assertIn('(bulk, queued)', audit.detail)
        self.assertEqual([row.status for row in self.rows()], ['delivered'])
        self.assertEqual(counts['created'], 1)

    def test_a_finding_linked_meanwhile_is_a_delivery_without_a_tracker_call(self):
        fid = self.finding()
        self._queue([fid])
        self.link(fid)
        counts = self.deliver()
        self.assertEqual(self.tracker.calls, [])
        self.assertEqual([row.status for row in self.rows()], ['delivered'])
        self.assertEqual(counts['skipped'], 1)

    def test_a_refused_creation_is_retried_and_the_claim_released(self):
        from services import outbox_service
        fid = self.finding()
        self._queue([fid])
        self.tracker.results['create_issue'] = (False, {'error': 'GitLab could not find grp/p (reference abc).'})
        now = outbox_service._now()

        self.deliver(now=now)

        (row,) = self.rows()
        self.assertEqual((row.status, row.attempts), ('failed', 1))
        self.assertIn('could not find grp/p', row.last_error)
        self.assertIsNone(self.link_of(fid), 'the claim was released: the finding is free again')

        self.tracker.results['create_issue'] = None
        self.deliver(now=now + timedelta(seconds=max(outbox_service.BACKOFF_SCHEDULE) + 1))
        self.assertEqual(self.rows()[0].status, 'delivered')
        self.assertEqual(self.link_of(fid).link_state, 'linked')

    def test_a_creation_that_meets_a_fresh_claim_waits_for_its_owner(self):
        from models.dashboard import IssueLink, LINK_CREATING
        fid = self.finding()
        self._queue([fid])
        self.db.session.add(IssueLink(finding_id=fid, tracker_type='gitlab', tracker_project_ref=PROJECT,
                                      link_state=LINK_CREATING, status='opened',
                                      created_at=datetime.now(timezone.utc).replace(tzinfo=None)))
        self.db.session.commit()
        self.deliver()
        self.assertEqual(self.tracker.calls, [])
        (row,) = self.rows()
        self.assertEqual(row.status, 'failed')
        self.assertIn('being created elsewhere (in_progress)', row.last_error)

    def test_a_closed_finding_gets_no_issue_and_the_obligation_is_done(self):
        fid = self.finding(active=False)
        self._queue([fid])
        counts = self.deliver()
        self.assertEqual(self.tracker.calls, [])
        self.assertEqual([row.status for row in self.rows()], ['delivered'])
        self.assertEqual(counts['skipped'], 1)

    def test_syncs_are_delivered_before_creations(self):
        from utils.async_sync import trigger_finding_sync
        to_create = self.finding('new')
        linked = self.finding('linked')
        self.link(linked)
        self.mitigate(linked)
        self._queue([to_create])
        trigger_finding_sync(linked)
        self.deliver()
        self.assertEqual(self.tracker.names(), ['close_issue', 'add_comment', 'create_issue'])


class RunBudgetTest(_DeliveryCase):

    def test_a_run_stops_at_its_budget_and_releases_what_it_did_not_reach(self):
        from utils.async_sync import trigger_finding_sync
        findings = [self.finding(f'f{n}') for n in range(3)]
        for fid in findings:
            self.link(fid)
            self.mitigate(fid)
            trigger_finding_sync(fid)

        # Two paced writes per finding, a second apart on the fake clock: the budget ends inside the first unit,
        # which is finished; the two units not reached are released.
        counts = self.deliver(budget_seconds=0.5)

        self.assertEqual(self.tracker.names(), ['close_issue', 'add_comment'])
        rows = self.rows()
        self.assertEqual(sorted(row.status for row in rows), ['delivered', 'pending', 'pending'])
        released = [row for row in rows if row.status == 'pending']
        self.assertTrue(all((row.lease_owner, row.claim_count, row.attempts) == (None, 0, 0) for row in released),
                        'a released row is as it was before the claim')
        self.assertEqual((counts['delivered'], counts['released']), (1, 2))

        # The next run takes the rest.
        self.deliver(budget_seconds=60)
        self.assertEqual({row.status for row in self.rows()}, {'delivered'})
        self.assertEqual(self.tracker.names().count('close_issue'), 3)

    def test_the_budget_ends_a_run_before_the_next_tick_and_within_the_lease(self):
        from services import issue_delivery_service as delivery
        from services import outbox_service, schedule
        self.assertLess(delivery.RUN_BUDGET_SECONDS, schedule.TIMETABLE['issue_delivery_job'].seconds)
        self.assertLess(delivery.RUN_BUDGET_SECONDS, outbox_service.DEFAULT_LEASE_SECONDS)


class ScheduledJobTest(unittest.TestCase):
    """The job as app.py registers it: its minute is claimed per run, and Job Health records only work."""

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from tests.test_ops_02_claims import scheduler_app
        cls.app, _startup = scheduler_app()

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import ScheduledJobClaim, ScheduledJobRun, db
        from services import job_health_service
        self.db = db
        db.session.query(ScheduledJobClaim).filter_by(job_name='issue_delivery').delete(synchronize_session=False)
        db.session.query(ScheduledJobRun).delete()
        db.session.commit()
        job_health_service._heartbeat_clock.clear()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def job(self):
        job = self.app.apscheduler.get_job('issue_delivery_job')
        self.assertIsNotNone(job, 'issue_delivery_job is registered')
        return job

    def test_the_timetable_and_job_health_list_the_job(self):
        from services import job_health_service as health, schedule
        slot = schedule.TIMETABLE['issue_delivery_job']
        self.assertIsInstance(slot, schedule.Every)
        self.assertEqual((slot.seconds, slot.runs), (60, ('issue_delivery',)))
        self.assertEqual(self.job().trigger.interval.total_seconds(), 60)
        self.assertIn('issue_delivery', health.KNOWN_DAILY_JOBS)
        self.assertEqual(health.HEARTBEAT_JOBS['issue_delivery'], 60)
        self.assertEqual(health.JOB_EXPECTED_INTERVAL_SECONDS['issue_delivery'], health.HEARTBEAT_SECONDS)
        self.assertIn('issue_delivery', health.JOB_MAX_RUNTIME_SECONDS)

    def test_one_run_per_minute_across_schedulers(self):
        with patch('services.issue_delivery_service.deliver_issue_obligations') as deliver:
            self.job().func()
            self.job().func()      # a second scheduler, the same minute
        self.assertEqual(deliver.call_count, 1)

    def test_an_idle_run_records_nothing_and_a_run_with_work_records_a_success(self):
        from models import ScheduledJobRun
        with patch('services.issue_delivery_service.deliver_issue_obligations', return_value={}) as deliver:
            self.job().func()
        deliver.assert_called_once()
        self.assertEqual(self.db.session.query(ScheduledJobRun).filter_by(job_name='issue_delivery').count(), 0)

        from models import ScheduledJobClaim
        self.db.session.query(ScheduledJobClaim).filter_by(job_name='issue_delivery').delete(
            synchronize_session=False)
        self.db.session.commit()

        def worked(app, *, outcome=None, **_kwargs):
            outcome.report(succeeded=2, processed=2)
            return {}
        with patch('services.issue_delivery_service.deliver_issue_obligations', side_effect=worked):
            self.job().func()
        (run,) = self.db.session.query(ScheduledJobRun).filter_by(job_name='issue_delivery').all()
        self.assertEqual((run.status, run.items_processed), ('success', 2))


class PostgresqlTwoWorkersTest(_DeliveryCase):
    """Two delivery runs at once (a boot race that gave two schedulers the job, two pods during a rollover): the
    outbox's claim is a conditional UPDATE, so one obligation is delivered by one of them."""

    def test_two_workers_never_deliver_one_obligation_twice(self):
        from sqlalchemy import text
        from sqlalchemy.orm import Session
        from utils.async_sync import trigger_finding_sync
        fid = self.finding()
        self.link(fid)
        self.mitigate(fid)
        trigger_finding_sync(fid)
        engine = self.db.engine
        app = self.app
        barrier = threading.Barrier(2, timeout=10)
        # The first worker holds the row in `processing` while the other looks for work.
        self.tracker.on_close = lambda: time.sleep(0.3)

        def worker(n):
            from services.issue_delivery_service import Pacer, deliver_issue_obligations
            clock = FakeClock()
            with app.app_context(), Session(engine) as session:
                session.execute(text("SET statement_timeout = '10s'"))
                session.commit()
                barrier.wait()
                return deliver_issue_obligations(app, session=session, owner=f'w{n}', clock=clock,
                                                 pacer=Pacer(clock=clock, sleep=clock.sleep), recover=False)

        with ThreadPoolExecutor(max_workers=2) as pool:
            counts = [future.result(timeout=30) for future in [pool.submit(worker, 1), pool.submit(worker, 2)]]

        self.assertEqual(self.tracker.names(), ['close_issue', 'add_comment'])
        self.assertEqual(sum(c['delivered'] for c in counts), 1)
        self.assertEqual(sum(c['failed'] for c in counts), 0)
        (row,) = self.rows()
        self.assertEqual((row.status, row.claim_count), ('delivered', 1))
        self.assertEqual(self.link_of(fid).status, 'closed')

    def test_two_claims_for_the_destination_give_the_row_to_one(self):
        from sqlalchemy import text
        from sqlalchemy.orm import Session
        from services import outbox_service
        from services.issue_delivery_service import DESTINATION
        from utils.async_sync import trigger_finding_sync
        fid = self.finding()
        self.link(fid)
        trigger_finding_sync(fid)
        engine = self.db.engine
        app = self.app
        barrier = threading.Barrier(2, timeout=10)

        def claim(n):
            with app.app_context(), Session(engine) as session:
                session.execute(text("SET statement_timeout = '10s'"))
                session.commit()
                barrier.wait()
                return len(outbox_service.claim_batch(session, destination=DESTINATION, owner=f'w{n}', limit=5))

        with ThreadPoolExecutor(max_workers=2) as pool:
            won = [future.result(timeout=20) for future in [pool.submit(claim, 1), pool.submit(claim, 2)]]
        self.assertEqual(sorted(won), [0, 1])


if __name__ == '__main__':
    unittest.main()
