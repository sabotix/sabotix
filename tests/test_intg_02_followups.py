"""INTG-02 follow-ups to part C.

1. A creation the adapter refuses under K10 because the target is a public repository is settled on its first
   attempt: a dead letter with the reason, not five retries over three hours. Only a definite answer settles: a
   visibility that could not be read (5xx, timeout, 401, 429) or a 200 that does not say stays retryable.
2. The delivered rows of the two issue destinations (`issue_tracker`, the lifecycle `issue`) are pruned by the weekly
   prune job: delivered ones past the retention only, in bounded batches.

GitHub is faked at `urlopen`, the delivery runs against a recording tracker on a fake clock: nothing leaves the
process.
"""
import os
import sys
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support  # noqa: E402
from tests.intg02c_support import FakeSettings, FakeUrlopen  # noqa: E402
from tests.test_intg_02_outbox_delivery import PROJECT, _DeliveryCase  # noqa: E402

PUBLIC = (200, {'private': False, 'visibility': 'public'})


def _naive_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class GitHubRefusalClassTest(unittest.TestCase):
    """Which of the K10 answers are definite (`target_refused`) and which keep the class of what went wrong."""

    def _create(self, script):
        from services.issue_tracker.github import GitHubTrackerService
        http = FakeUrlopen(script)
        # SEC-082b L9: the legacy GitHub tracker opens its URLs through `no_redirect.urlopen`.
        with patch('urllib.request.urlopen', http), patch('services.issue_tracker.no_redirect.urlopen', http):
            tracker = GitHubTrackerService(settings_service=FakeSettings({'GITHUB_API_TOKEN': 'ghp-test'}))
            ok, result = tracker.create_issue('o/repo', 'T', 'B')
        self.assertFalse(ok)
        self.assertEqual([r['method'] for r in http.requests], ['GET'], 'nothing is created')
        return result['error']

    def test_a_public_repository_is_a_definite_refusal(self):
        error = self._create([PUBLIC])
        self.assertEqual(error.error_class, 'target_refused')
        self.assertIn('public GitHub repository', error)

    def test_private_false_alone_is_definite(self):
        self.assertEqual(self._create([(200, {'private': False})]).error_class, 'target_refused')

    def test_a_visibility_that_is_public_is_definite_whatever_private_says(self):
        self.assertEqual(self._create([(200, {'private': True, 'visibility': 'public'})]).error_class,
                         'target_refused')

    def test_an_answer_that_does_not_say_is_not_settled(self):
        for body in ({}, {'name': 'repo'}, {'private': None}, {'private': True, 'visibility': 'weird'}, []):
            with self.subTest(body=body):
                error = self._create([(200, body)])
                self.assertEqual(error.error_class, 'rejected')
                self.assertNotIn('is a public', error, 'it does not claim what GitHub did not say')

    def test_a_visibility_that_could_not_be_read_keeps_the_class_of_the_failure(self):
        cases = [((503, {'message': 'down'}), 'transient'), ((500, {'message': 'x'}), 'transient'),
                 (urllib.error.URLError('timed out'), 'transient'), (TimeoutError('timed out'), 'transient'),
                 ((401, {'message': 'bad credentials'}), 'auth'),
                 ((429, {'message': 'slow down'}), 'rate_limited'),
                 ((403, {'message': 'limit'}, {'X-RateLimit-Remaining': '0'}), 'rate_limited'),
                 ((404, {'message': 'Not Found'}), 'not_found')]
        for answer, expected in cases:
            with self.subTest(answer=answer):
                self.assertEqual(self._create([answer]).error_class, expected)

    def test_only_target_refused_is_permanent(self):
        from services.issue_tracker import errors
        self.assertEqual(errors.PERMANENT_REFUSALS, frozenset({errors.TARGET_REFUSED}))
        self.assertFalse(errors.PERMANENT_REFUSALS & errors.TRACKER_WIDE,
                         'a public repository must not stop the other targets of the run')


class _RefusalCase(_DeliveryCase):

    def refusal(self, error_class='target_refused', message='o/p is a public GitHub repository; not opened there.'):
        from services.issue_tracker.errors import TrackerFailure
        return False, {'error': TrackerFailure(message, error_class=error_class)}

    def queue(self, finding_ids, project_ref=PROJECT):
        from services.issue_delivery_service import stage_issue_creations
        from utils.audit import human_actor
        stage_issue_creations(self.db.session, finding_ids, project_ref, 'gitlab', 'http://dash.local',
                              actor=human_actor(self.admin))
        self.db.session.commit()


class RefusalIsSettledAtOnceTest(_RefusalCase):

    def test_a_public_repository_is_a_dead_letter_on_the_first_attempt_with_the_reason(self):
        from models import AuditLog
        fid = self.finding()
        self.queue([fid])
        self.tracker.results['create_issue'] = self.refusal()

        counts = self.deliver()

        (row,) = self.rows()
        self.assertEqual((row.status, row.attempts), ('dead_letter', 1))
        self.assertIsNone(row.next_attempt_at)
        self.assertIsNone(row.lease_owner)
        self.assertTrue(row.last_error.startswith('not retried (target_refused): '), row.last_error)
        self.assertIn('public GitHub repository', row.last_error)
        self.assertEqual((counts['refused'], counts['failed'], counts['delivered']), (1, 0, 0))
        self.assertIsNone(self.link_of(fid), 'the claim was released: the finding is free, as after a single form')
        self.assertEqual(self.db.session.query(AuditLog).filter(AuditLog.action.like('issue_%'),
                                                                AuditLog.target_id == str(fid)).count(), 0,
                         'no audit row, as for a refused single-form creation')

    def test_it_is_not_called_again_however_long_it_waits(self):
        from services import outbox_service
        fid = self.finding()
        self.queue([fid])
        self.tracker.results['create_issue'] = self.refusal()
        now = outbox_service._now()
        self.deliver(now=now)
        calls = len(self.tracker.calls)
        self.deliver(now=now + timedelta(days=1))
        self.assertEqual(len(self.tracker.calls), calls)
        self.assertEqual(self.rows()[0].status, 'dead_letter')

    def test_a_person_can_requeue_it_once_the_repository_is_private(self):
        from services import outbox_service
        fid = self.finding()
        self.queue([fid])
        self.tracker.results['create_issue'] = self.refusal()
        self.deliver()
        (row,) = self.rows()
        self.assertTrue(outbox_service.requeue(self.db.session, row.id, reason='the repository is private now'))
        self.tracker.results['create_issue'] = None
        self.deliver()
        self.assertEqual(self.rows()[0].status, 'delivered')
        self.assertEqual(self.link_of(fid).link_state, 'linked')

    def test_the_other_creations_of_the_run_for_the_same_target_are_settled_without_a_call(self):
        first, second, third = self.finding('a'), self.finding('b'), self.finding('c')
        self.queue([first, second, third])
        self.tracker.results['create_issue'] = self.refusal()

        counts = self.deliver()

        self.assertEqual(self.tracker.names(), ['create_issue'], 'one answer settles the target for the run')
        self.assertEqual([row.status for row in self.rows()], ['dead_letter'] * 3)
        self.assertTrue(all(row.last_error.startswith('not retried (target_refused)') for row in self.rows()))
        self.assertEqual(counts['refused'], 3)
        self.assertEqual(self.clock.sleeps, [], 'no paced write slot was spent on a refusal that was known')

    def test_another_target_is_not_refused_by_it(self):
        refused, other = self.finding('a'), self.finding('b')
        self.queue([refused], 'o/public')
        self.queue([other], 'o/private')

        def create(project_ref, title, description, **_kwargs):
            if project_ref == 'o/public':
                return self.refusal()
            return True, {'number': '7', 'url': 'https://x/7', 'issue_id': '77'}
        self.tracker.create_issue = create

        counts = self.deliver()

        self.assertEqual(sorted(row.status for row in self.rows()), ['dead_letter', 'delivered'])
        self.assertEqual((counts['refused'], counts['created']), (1, 1))
        self.assertEqual(self.link_of(other).link_state, 'linked')

    def test_a_refusal_that_may_change_is_retried_with_the_backoff(self):
        from services import outbox_service
        for error_class in ('transient', 'rejected', 'auth', 'rate_limited', 'not_found', 'unknown'):
            with self.subTest(error_class=error_class):
                self.db.session.query(self._outbox()).delete()
                self.db.session.commit()
                fid = self.finding(error_class)
                self.queue([fid])
                self.tracker.results['create_issue'] = self.refusal(error_class, 'refused for now')
                counts = self.deliver(now=outbox_service._now())
                row = self.rows()[-1]
                self.assertEqual((row.status, row.attempts), ('failed', 1), error_class)
                self.assertIsNotNone(row.next_attempt_at)
                self.assertEqual((counts['refused'], counts['failed']), (0, 1))

    @staticmethod
    def _outbox():
        from models.native import NativeLifecycleOutbox
        return NativeLifecycleOutbox

    def test_job_health_counts_a_refusal_as_failed_work(self):
        from services.job_health_service import JobOutcome
        fid = self.finding()
        self.queue([fid])
        self.tracker.results['create_issue'] = self.refusal()
        outcome = JobOutcome()
        self.deliver(outcome=outcome)
        self.assertEqual((outcome.failed, outcome.processed), (1, 1))
        self.assertEqual(outcome.status(raised=False), 'failed')

    def test_a_stale_ack_cannot_dead_letter_a_row_another_worker_holds(self):
        from services import outbox_service
        fid = self.finding()
        self.queue([fid])
        (row,) = outbox_service.claim_batch(self.db.session, destination='issue_tracker', owner='w1')
        self.assertIsNone(outbox_service.mark_dead_letter(self.db.session, row.id, 'x', 'someone-else'))
        self.assertEqual(self.rows()[0].status, 'processing')
        with self.assertRaises(ValueError):
            outbox_service.mark_dead_letter(self.db.session, row.id, 'x', '')
        self.assertEqual(outbox_service.mark_dead_letter(self.db.session, row.id, 'x', 'w1'), 'dead_letter')


class PruneDeliveredIssueObligationsTest(_DeliveryCase):

    _sequence = 0

    def row(self, destination, status, *, age_hours=0, key=None, event_type='issue_sync'):
        from models.native import NativeLifecycleOutbox as Outbox
        type(self)._sequence += 1
        at = _naive_now() - timedelta(hours=age_hours)
        row = Outbox(event_type=event_type, event_key=key or f'{destination}:{status}:{age_hours}:{self._sequence}',
                     destination=destination, status=status, attempts=0, claim_count=0, created_at=at,
                     updated_at=at, delivered_at=at if status == 'delivered' else None,
                     lease_owner='w9' if status == 'processing' else None,
                     lease_expires_at=at + timedelta(minutes=5) if status == 'processing' else None)
        self.db.session.add(row)
        self.db.session.commit()
        return row.id

    def surviving(self):
        from models.native import NativeLifecycleOutbox as Outbox
        self.db.session.expire_all()
        return {row.id for row in self.db.session.query(Outbox).all()}

    def test_only_delivered_rows_past_the_retention_of_the_two_destinations_go(self):
        from services.issue_delivery_service import DELIVERED_RETENTION_HOURS, prune_delivered_issue_obligations
        old = DELIVERED_RETENTION_HOURS + 1
        doomed = [self.row('issue_tracker', 'delivered', age_hours=old), self.row('issue', 'delivered', age_hours=old)]
        kept = [
            self.row('issue_tracker', 'delivered', age_hours=DELIVERED_RETENTION_HOURS - 1),
            self.row('issue', 'delivered', age_hours=0),
            # never pending, failed, processing or dead-letter, however old
            *[self.row(destination, status, age_hours=old * 10)
              for destination in ('issue_tracker', 'issue')
              for status in ('pending', 'failed', 'processing', 'dead_letter')],
            # other destinations have their own rules
            self.row('siem', 'delivered', age_hours=old * 10), self.row('email', 'delivered', age_hours=old * 10),
            self.row('chat', 'delivered', age_hours=old * 10),
        ]
        deleted = prune_delivered_issue_obligations(self.db.session)
        self.assertEqual(deleted, 2)
        self.assertEqual(self.surviving(), set(kept))
        self.assertFalse(set(doomed) & self.surviving())

    def test_a_row_exactly_at_the_cutoff_goes_and_one_just_inside_stays(self):
        from services.issue_delivery_service import prune_delivered_issue_obligations
        now = _naive_now()
        from models.native import NativeLifecycleOutbox as Outbox
        edge = self.row('issue_tracker', 'delivered', age_hours=0)
        inside = self.row('issue_tracker', 'delivered', age_hours=0)
        self.db.session.query(Outbox).filter_by(id=edge).update({'delivered_at': now - timedelta(hours=10)})
        self.db.session.query(Outbox).filter_by(id=inside).update(
            {'delivered_at': now - timedelta(hours=10) + timedelta(seconds=1)})
        self.db.session.commit()
        self.assertEqual(prune_delivered_issue_obligations(self.db.session, now=now, retention_hours=10), 1)
        self.assertEqual(self.surviving(), {inside})

    def test_it_deletes_in_bounded_batches_and_the_next_pass_finishes(self):
        from services.issue_delivery_service import prune_delivered_issue_obligations
        ids = [self.row('issue_tracker', 'delivered', age_hours=500, key=f'k{i}') for i in range(7)]
        self.assertEqual(prune_delivered_issue_obligations(self.db.session, batch=2, max_batches=2), 4)
        self.assertEqual(len(self.surviving()), 3)
        self.assertEqual(self.surviving(), set(ids[4:]), 'oldest first')
        self.assertEqual(prune_delivered_issue_obligations(self.db.session, batch=2, max_batches=10), 3)
        self.assertEqual(self.surviving(), set())

    def test_an_empty_table_is_zero(self):
        from services.issue_delivery_service import prune_delivered_issue_obligations
        self.assertEqual(prune_delivered_issue_obligations(self.db.session), 0)

    def test_the_constants_are_the_documented_ones(self):
        from services import issue_delivery_service as service
        from services.siem_service import DEFAULT_OUTBOX_RETENTION_HOURS
        self.assertEqual(service.DELIVERED_RETENTION_HOURS, DEFAULT_OUTBOX_RETENTION_HOURS)
        self.assertEqual((service.PRUNE_BATCH, service.PRUNE_MAX_BATCHES), (5000, 40))


class WeeklyPruneJobTest(unittest.TestCase):
    """The prune as app.py runs it: inside the weekly job's one Job Health run, once per week."""

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from tests.test_ops_02_claims import scheduler_app
        cls.app, _startup = scheduler_app()

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import ScheduledJobClaim, ScheduledJobRun, db
        from models.native import NativeLifecycleOutbox
        self.db = db
        db.session.query(ScheduledJobClaim).filter_by(job_name='prune_job_runs').delete(synchronize_session=False)
        db.session.query(ScheduledJobRun).delete()
        db.session.query(NativeLifecycleOutbox).delete()
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def add(self, destination, status, age_hours):
        from models.native import NativeLifecycleOutbox as Outbox
        at = _naive_now() - timedelta(hours=age_hours)
        self.db.session.add(Outbox(event_type='issue_sync', event_key=f'{destination}-{status}-{age_hours}',
                                   destination=destination, status=status, attempts=0, claim_count=0,
                                   created_at=at, delivered_at=at if status == 'delivered' else None))
        self.db.session.commit()

    def run_job(self):
        job = self.app.apscheduler.get_job('prune_snapshots_job')
        self.assertIsNotNone(job)
        with patch('services.analytics.prune_old_snapshots'), \
                patch('services.job_health_service.prune_old_job_runs'), \
                patch('services.ai_budget_service.prune_expired_cache', return_value=0):
            job.func()

    def runs(self):
        from models import ScheduledJobRun
        self.db.session.expire_all()
        return self.db.session.query(ScheduledJobRun).filter_by(job_name='prune_job_runs').all()

    def remaining(self):
        from models.native import NativeLifecycleOutbox as Outbox
        self.db.session.expire_all()
        return sorted((row.destination, row.status) for row in self.db.session.query(Outbox).all())

    def test_the_weekly_job_prunes_and_records_the_rows_in_its_run(self):
        self.add('issue_tracker', 'delivered', 500)
        self.add('issue', 'delivered', 500)
        self.add('issue_tracker', 'dead_letter', 500)
        self.add('issue_tracker', 'delivered', 1)
        self.run_job()
        self.assertEqual(self.remaining(), [('issue_tracker', 'dead_letter'), ('issue_tracker', 'delivered')])
        (run,) = self.runs()
        self.assertEqual((run.status, run.items_processed), ('success', 2))

    def test_a_failing_prune_is_a_partial_run_and_does_not_stop_the_job(self):
        with patch('services.issue_delivery_service.prune_delivered_issue_obligations',
                   side_effect=RuntimeError('boom')):
            self.run_job()
        (run,) = self.runs()
        self.assertEqual(run.status, 'partial')

    def test_one_pass_a_week(self):
        self.add('issue', 'delivered', 500)
        self.run_job()
        self.add('issue', 'delivered', 500)
        self.run_job()
        self.assertEqual(len(self.runs()), 1)
        self.assertEqual(self.remaining(), [('issue', 'delivered')], 'the second call was a claimed week')


if __name__ == '__main__':
    unittest.main()
