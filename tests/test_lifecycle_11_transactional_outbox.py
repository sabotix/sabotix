"""
Lifecycle 11 — durable outbox and honest delivery states.

Three failures, one shape: the decision to notify lived outside the transaction
that made the change, and "we started sending" was recorded as "we sent".

**`sent` was set by the claim.** `_claim_pending_notification` wrote
`sent=True, sent_at=now` before anything was sent. A worker dying in between
left the row marked sent and the notification lost with no trace — and a send
that FAILED reached `if sent: pending.sent = True`, already true, so the failure
changed nothing and the row was never retried.

**Batch membership was a JSON list.** Two concurrent imports both read it, both
appended their own id and both wrote it back. Last write won; the other import
silently vanished from the notification nobody noticed was incomplete.

**Nothing tied the obligation to the transaction.** A commit followed by a
dispatch can lose everything in between.
"""
import os
import sys
import threading
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")



def _test_actor():
    """AUDIT-08: a status change always names its principal; these tests act as a job."""
    from utils.audit import system_actor
    return system_actor("test")

def _naive(dt=None):
    return (dt or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(tzinfo=None)

from tests import pg_support


class _OutboxBase(unittest.TestCase):
    """Isolated schema per test; no outbound I/O."""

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

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers -----------------------------------------------------------

    def _import_id(self, project, key):
        """A real `n_test_import` row under `project`, reused for the same key.

        `n_pending_notification_import.test_import_id` is a foreign key to
        `n_test_import`. The tests used to pass invented integers (101, 201,
        ...) straight into schedule_scan_notification; SQLite accepted them, so
        nobody noticed that on a real database the import cannot attach to the
        batch at all. Keying the cache by the original number preserves what
        the tests mean by it -- the same number twice is the same import
        arriving twice, which is exactly what the idempotency tests rely on.
        """
        from datetime import date
        from models.native import (NativeEnvironment, NativeScanTool, NativeTest,
                                   NativeTestImport)
        cache = self.__dict__.setdefault('_import_id_cache', {})
        cache_key = (project.id, key)
        if cache_key in cache:
            return cache[cache_key]
        env = (self.db.session.query(NativeEnvironment)
               .filter_by(product_id=project.id).first())
        if env is None:
            env = NativeEnvironment(name='dev', product_id=project.id,
                                    type='ci_cd', status='active')
            self.db.session.add(env)
            self.db.session.flush()
        tool = self.db.session.query(NativeScanTool).first()
        if tool is None:
            tool = NativeScanTool(name='Outbox Tool')
            self.db.session.add(tool)
            self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id,
                          scan_date=date.today())
        self.db.session.add(test)
        self.db.session.flush()
        test_import = NativeTestImport(test_id=test.id)
        self.db.session.add(test_import)
        self.db.session.commit()
        cache[cache_key] = test_import.id
        return test_import.id

    def _enqueue(self, key='finding:1:mitigated', destinations=('email',), **kw):
        from services import outbox_service
        rows = outbox_service.enqueue(
            self.db.session, event_type='finding_mitigated', event_key=key,
            destinations=destinations, payload={'finding_id': 1}, **kw)
        self.db.session.commit()
        return rows

    def _outbox(self):
        from models.native import NativeLifecycleOutbox
        return self.db.session.query(NativeLifecycleOutbox).order_by(
            NativeLifecycleOutbox.id.asc()).all()


class Lifecycle11OutboxTestCase(_OutboxBase):

    # =====================================================================
    # 1. The obligation is written with the change, or not at all
    # =====================================================================

    def test_a_rolled_back_change_leaves_no_obligation(self):
        """enqueue() stages into the caller's transaction: if the change is
        rolled back, so is the promise to tell anyone about it."""
        from services import outbox_service
        outbox_service.enqueue(self.db.session, event_type='finding_mitigated',
                               event_key='finding:9:mitigated', destinations=['email'],
                               payload={'finding_id': 9})
        self.db.session.rollback()
        self.assertEqual(self._outbox(), [])

    def test_one_row_per_destination(self):
        rows = self._enqueue(destinations=('email', 'chat', 'issue'))
        self.assertEqual(len(rows), 3)
        self.assertEqual({r.destination for r in self._outbox()}, {'email', 'chat', 'issue'})

    def test_re_enqueueing_the_same_event_does_not_duplicate(self):
        """The idempotency contract: a producer that runs twice must not
        deliver twice."""
        self._enqueue(destinations=('email',))
        again = self._enqueue(destinations=('email',))
        self.assertEqual(again, [])
        self.assertEqual(len(self._outbox()), 1)

    def test_a_new_destination_for_a_known_event_is_added(self):
        self._enqueue(destinations=('email',))
        self._enqueue(destinations=('email', 'chat'))
        self.assertEqual({r.destination for r in self._outbox()}, {'email', 'chat'})

    # =====================================================================
    # 2. Claim, deliver, fail, give up
    # =====================================================================

    def test_a_claim_is_not_a_delivery(self):
        from services import outbox_service
        from models.native import NativeLifecycleOutbox
        self._enqueue()
        claimed = outbox_service.claim_batch(self.db.session, owner='w1')
        self.assertEqual(len(claimed), 1)
        self.assertEqual(claimed[0].status, NativeLifecycleOutbox.STATUS_PROCESSING)
        self.assertIsNone(claimed[0].delivered_at)

    def test_only_one_worker_wins_a_claim(self):
        from services import outbox_service
        self._enqueue()
        first = outbox_service.claim_batch(self.db.session, owner='w1')
        second = outbox_service.claim_batch(self.db.session, owner='w2')
        self.assertEqual(len(first), 1)
        self.assertEqual(second, [], "a leased obligation is not claimable")

    def test_a_crash_after_claiming_is_recovered_when_the_lease_expires(self):
        """A worker that dies holding a claim must not strand the obligation."""
        from services import outbox_service
        self._enqueue()
        outbox_service.claim_batch(self.db.session, owner='dead-worker', lease_seconds=1)

        later = _naive() + timedelta(seconds=5)
        recovered = outbox_service.claim_batch(self.db.session, owner='w2', now=later)
        self.assertEqual(len(recovered), 1)
        self.assertEqual(recovered[0].lease_owner, 'w2')

    def test_delivery_is_recorded_only_by_the_lease_holder(self):
        from services import outbox_service
        from models.native import NativeLifecycleOutbox
        self._enqueue()
        row = outbox_service.claim_batch(self.db.session, owner='w1')[0]

        self.assertFalse(outbox_service.mark_delivered(self.db.session, row.id, owner='someone-else'))
        self.assertTrue(outbox_service.mark_delivered(self.db.session, row.id, owner='w1'))

        self.db.session.expire_all()
        row = self._outbox()[0]
        self.assertEqual(row.status, NativeLifecycleOutbox.STATUS_DELIVERED)
        self.assertIsNotNone(row.delivered_at)

    def test_a_failure_is_retried_with_bounded_backoff(self):
        from services import outbox_service
        from models.native import NativeLifecycleOutbox
        self._enqueue()
        row = outbox_service.claim_batch(self.db.session, owner='w1')[0]
        status = outbox_service.mark_failed(self.db.session, row.id, 'smtp down', owner='w1')

        self.assertEqual(status, NativeLifecycleOutbox.STATUS_FAILED)
        self.db.session.expire_all()
        row = self._outbox()[0]
        self.assertEqual(row.attempts, 1)
        self.assertIsNotNone(row.next_attempt_at)
        self.assertIn('smtp down', row.last_error)

        # Not due yet, so not claimable yet.
        self.assertEqual(outbox_service.claim_batch(self.db.session, owner='w2'), [])
        due = row.next_attempt_at + timedelta(seconds=1)
        self.assertEqual(len(outbox_service.claim_batch(self.db.session, owner='w2', now=due)), 1)

    def test_a_permanently_broken_destination_becomes_a_dead_letter(self):
        """Retrying forever turns a misconfiguration into traffic. It has to
        become visible instead."""
        from services import outbox_service
        from models.native import NativeLifecycleOutbox
        self._enqueue()
        row_id = self._outbox()[0].id

        status = None
        for attempt in range(outbox_service.MAX_ATTEMPTS):
            claimed = outbox_service.claim_batch(
                self.db.session, owner='w1',
                now=_naive() + timedelta(seconds=10 ** 4 * (attempt + 1)))
            self.assertEqual(len(claimed), 1, f"attempt {attempt} should be claimable")
            status = outbox_service.mark_failed(self.db.session, row_id, 'always fails', owner='w1')

        self.assertEqual(status, NativeLifecycleOutbox.STATUS_DEAD_LETTER)
        self.assertEqual(
            outbox_service.claim_batch(self.db.session, owner='w1',
                                       now=_naive() + timedelta(days=30)), [],
            "a dead letter is not retried on its own")

    def test_a_dead_letter_can_be_requeued_after_the_cause_is_fixed(self):
        from services import outbox_service
        from models.native import NativeLifecycleOutbox
        self._enqueue()
        row_id = self._outbox()[0].id
        for attempt in range(outbox_service.MAX_ATTEMPTS):
            outbox_service.claim_batch(self.db.session, owner='w1',
                                       now=_naive() + timedelta(seconds=10 ** 4 * (attempt + 1)))
            outbox_service.mark_failed(self.db.session, row_id, 'boom', owner='w1')

        self.assertTrue(outbox_service.requeue(self.db.session, row_id))
        self.db.session.expire_all()
        self.assertEqual(self._outbox()[0].status, NativeLifecycleOutbox.STATUS_PENDING)
        self.assertEqual(len(outbox_service.claim_batch(self.db.session, owner='w1')), 1)

    def test_a_failing_channel_does_not_resend_a_delivered_one(self):
        from services import outbox_service
        from models.native import NativeLifecycleOutbox
        self._enqueue(destinations=('email', 'chat'))
        rows = {r.destination: r.id for r in self._outbox()}
        for row in outbox_service.claim_batch(self.db.session, owner='w1'):
            if row.destination == 'email':
                outbox_service.mark_delivered(self.db.session, row.id, owner='w1')
            else:
                outbox_service.mark_failed(self.db.session, row.id, 'webhook 500', owner='w1')

        self.db.session.expire_all()
        by_dest = {r.destination: r for r in self._outbox()}
        self.assertEqual(by_dest['email'].status, NativeLifecycleOutbox.STATUS_DELIVERED)
        self.assertEqual(by_dest['chat'].status, NativeLifecycleOutbox.STATUS_FAILED)

        due = by_dest['chat'].next_attempt_at + timedelta(seconds=1)
        retry = outbox_service.claim_batch(self.db.session, owner='w2', now=due)
        self.assertEqual([r.destination for r in retry], ['chat'],
                         "the delivered email must not be sent again")

    def test_the_payload_contract_is_versioned_and_safe_to_read(self):
        from services import outbox_service
        self._enqueue()
        row = self._outbox()[0]
        view = outbox_service.payload_of(row)
        self.assertEqual(view['payload_version'], outbox_service.PAYLOAD_VERSION)
        self.assertEqual(view['payload'], {'finding_id': 1})
        self.assertEqual(view['event_key'], 'finding:1:mitigated')

        row.payload_json = 'not json{'
        self.assertEqual(outbox_service.payload_of(row)['payload'], {},
                         "a malformed payload must not take a consumer down")

    # =====================================================================
    # 3. The pending-notification job: sent means delivered
    # =====================================================================

    def _pending(self):
        from models.native import NativePendingNotification
        return self.db.session.query(NativePendingNotification).first()

    def _a_project_id(self):
        """A real `n_product` row for the pending notification to reference.

        These helpers used to default to the literal id 1, which held only
        because SQLite did not enforce the foreign key.
        """
        from models.native import NativeProject
        project = self.db.session.query(NativeProject).first()
        if project is None:
            project = NativeProject(name='Outbox Product')
            self.db.session.add(project)
            self.db.session.commit()
        return project.id

    def _make_pending(self, product_id=None):
        from models.native import NativePendingNotification
        row = NativePendingNotification(
            product_id=self._a_project_id() if product_id is None else product_id,
            first_import_at=_naive(),
            scheduled_send_at=_naive(), sent=False)
        self.db.session.add(row); self.db.session.commit()
        return row

    def test_claiming_a_notification_does_not_mark_it_sent(self):
        from services.notification_service import _claim_pending_notification
        row = self._make_pending()
        owner = _claim_pending_notification(row.id, _naive())
        self.assertTrue(owner)
        self.db.session.refresh(row)
        self.assertFalse(row.sent, "the claim used to set this, losing the notification on a crash")
        self.assertEqual(row.claim_owner, owner)

    def test_a_failed_send_is_released_for_retry(self):
        from services.notification_service import (_claim_pending_notification,
                                                   _release_pending_notification)
        row = self._make_pending()
        owner = _claim_pending_notification(row.id, _naive())
        self.assertTrue(_release_pending_notification(row.id, owner, error='smtp refused'))

        self.db.session.refresh(row)
        self.assertFalse(row.sent)
        self.assertIsNone(row.claim_owner)
        self.assertEqual(row.attempts, 1)
        self.assertIn('smtp refused', row.last_error)
        self.assertTrue(_claim_pending_notification(row.id, _naive()),
                        "released work must be claimable again")

    def test_only_a_real_delivery_marks_it_sent(self):
        from services.notification_service import (_claim_pending_notification,
                                                   _mark_notification_delivered)
        row = self._make_pending()
        owner = _claim_pending_notification(row.id, _naive())
        self.assertFalse(_mark_notification_delivered(row.id, 'not-the-owner', _naive()))
        self.assertTrue(_mark_notification_delivered(row.id, owner, _naive()))

        self.db.session.refresh(row)
        self.assertTrue(row.sent)
        self.assertIsNotNone(row.sent_at)
        self.assertIsNone(row.claim_owner)

    def test_an_expired_notification_lease_is_reclaimable(self):
        from services.notification_service import _claim_pending_notification
        row = self._make_pending()
        self.assertTrue(_claim_pending_notification(row.id, _naive(), lease_seconds=1))
        later = _naive() + timedelta(seconds=30)
        self.assertTrue(_claim_pending_notification(row.id, later),
                        "a dead worker's claim must not strand the notification")

    # =====================================================================
    # 4. Batch membership cannot lose an import
    # =====================================================================

    def test_two_imports_batched_into_one_window_both_survive(self):
        from services.notification_service import NotificationService
        from models.native import NativeProject
        product = NativeProject(name='Batch Product')
        self.db.session.add(product); self.db.session.commit()

        NotificationService.schedule_scan_notification(self.db.session, product.id, self._import_id(product, 101))
        NotificationService.schedule_scan_notification(self.db.session, product.id, self._import_id(product, 102))

        self.db.session.expire_all()
        pending = self._pending()
        self.assertEqual(sorted(pending.test_import_ids),
                         sorted([self._import_id(product, 101), self._import_id(product, 102)]))

    def test_concurrent_batching_loses_no_import(self):
        """The JSON read-modify-write race, reproduced against the relation:
        both writers see the same starting state and neither overwrites the
        other."""
        from services.notification_service import _link_import
        from models.native import NativeProject
        product = NativeProject(name='Race Product')
        self.db.session.add(product); self.db.session.commit()
        pending = self._make_pending(product_id=product.id)

        # Two writers, each holding the state the other has not committed yet.
        first, second = self._import_id(product, 201), self._import_id(product, 202)
        _link_import(self.db.session, pending.id, first)
        _link_import(self.db.session, pending.id, second)
        self.db.session.commit()

        self.db.session.expire_all()
        self.assertEqual(sorted(self._pending().test_import_ids), sorted([first, second]))

    def test_scheduling_the_same_import_twice_is_harmless(self):
        from services.notification_service import NotificationService
        from models.native import NativeProject
        product = NativeProject(name='Repeat Product')
        self.db.session.add(product); self.db.session.commit()

        NotificationService.schedule_scan_notification(self.db.session, product.id, self._import_id(product, 301))
        NotificationService.schedule_scan_notification(self.db.session, product.id, self._import_id(product, 301))

        self.db.session.expire_all()
        self.assertEqual(self._pending().test_import_ids, [self._import_id(product, 301)])

    def test_a_legacy_json_batch_is_still_readable(self):
        """Rows written before the relation existed must keep working."""
        from models.native import NativePendingNotification
        row = NativePendingNotification(
            product_id=self._a_project_id(), first_import_at=_naive(),
            scheduled_send_at=_naive(),
            sent=False, test_import_ids_json=[401, 402])
        self.db.session.add(row); self.db.session.commit()
        self.db.session.expire_all()
        self.assertEqual(sorted(row.test_import_ids), [401, 402])


class Round2OutboxTestCase(_OutboxBase):
    """Review round 1, R1–R4: an outbox nobody writes to is not an outbox."""

    def _finding(self, **kw):
        from models.native import (NativeProduct, NativeProject, NativeEnvironment,
                                   NativeScanTool, NativeTest, NativeFinding)
        from datetime import date
        pt = self.db.session.query(NativeProduct).first()
        if pt is None:
            pt = NativeProduct(name='Portfolio'); self.db.session.add(pt); self.db.session.flush()
            proj = NativeProject(name='App', prod_type_id=pt.id)
            self.db.session.add(proj); self.db.session.flush()
            env = NativeEnvironment(name='dev', product_id=proj.id)
            self.db.session.add(env); self.db.session.flush()
            tool = NativeScanTool(name='SARIF')
            self.db.session.add(tool); self.db.session.flush()
            self._test = NativeTest(environment_id=env.id, scan_tool_id=tool.id,
                                    scan_date=date.today())
            self.db.session.add(self._test); self.db.session.flush()
        f = NativeFinding(test_id=self._test.id, title=kw.get('title', 'SQLi'),
                          severity='High', active=kw.get('active', True), date=date.today())
        for key, value in kw.items():
            setattr(f, key, value)
        self.db.session.add(f)
        self.db.session.commit()
        return f

    # -- R1: the producer -------------------------------------------------

    def test_a_lifecycle_event_creates_its_delivery_obligations(self):
        """The outbox existed and nothing ever wrote to it, so "the database
        records this change" and "somebody will hear about it" were still two
        separate facts."""
        from services.finding_state_service import record_lifecycle_event
        finding = self._finding()
        event = record_lifecycle_event(self.db.session, finding.id, 'reopened',
                                       old_state='mitigated', new_state='active',
                                       reason='regression')
        self.db.session.commit()

        rows = self._outbox()
        self.assertEqual({r.destination for r in rows}, {'issue'})
        self.assertTrue(all(r.event_key == f'finding_lifecycle:{event.id}' for r in rows))
        self.assertTrue(all(r.aggregate_type == 'finding' for r in rows))
        self.assertTrue(all(r.aggregate_id == finding.id for r in rows))

    def test_every_lifecycle_event_destination_is_a_known_consumed_destination(self):
        """ARG-2 Phase 2: every destination in LIFECYCLE_EVENT_DESTINATIONS must
        have a registered consumer in KNOWN_OUTBOX_DESTINATIONS, and only 'issue'
        is staged for lifecycle events."""
        from services.finding_state_service import LIFECYCLE_EVENT_DESTINATIONS
        from services.outbox_service import KNOWN_OUTBOX_DESTINATIONS

        self.assertNotIn('risk_acceptance_expired', LIFECYCLE_EVENT_DESTINATIONS)
        self.assertNotIn('ra_expired_reopened', LIFECYCLE_EVENT_DESTINATIONS)
        for event_type, destinations in LIFECYCLE_EVENT_DESTINATIONS.items():
            self.assertEqual(tuple(destinations), ('issue',), event_type)
            for dest in destinations:
                self.assertIn(dest, KNOWN_OUTBOX_DESTINATIONS, f"{event_type} -> {dest}")

    def test_the_event_and_the_obligation_roll_back_together(self):
        from services.finding_state_service import record_lifecycle_event
        from models.native import NativeFindingLifecycleEvent
        finding = self._finding()
        record_lifecycle_event(self.db.session, finding.id, 'reopened')
        self.db.session.rollback()
        self.assertEqual(self._outbox(), [])
        self.assertEqual(self.db.session.query(NativeFindingLifecycleEvent).count(), 0)

    def test_two_events_of_the_same_type_are_two_obligations(self):
        """Keying on (finding, event_type) would collapse a second reopen into
        the first and the second would never be delivered."""
        from services.finding_state_service import record_lifecycle_event
        finding = self._finding()
        record_lifecycle_event(self.db.session, finding.id, 'reopened')
        self.db.session.commit()
        record_lifecycle_event(self.db.session, finding.id, 'reopened')
        self.db.session.commit()
        keys = {r.event_key for r in self._outbox()}
        self.assertEqual(len(keys), 2)

    def test_an_event_type_nobody_listens_for_creates_no_obligation(self):
        """Silence has to be a deliberate entry in the destination table rather
        than an accident of nobody having wired a producer."""
        from services.finding_state_service import record_lifecycle_event
        finding = self._finding()
        record_lifecycle_event(self.db.session, finding.id, 'status_verified_set')
        self.db.session.commit()
        self.assertEqual(self._outbox(), [])

    def test_a_caller_can_state_the_destinations_explicitly(self):
        from services.finding_state_service import record_lifecycle_event
        finding = self._finding()
        record_lifecycle_event(self.db.session, finding.id, 'reopened',
                               destinations=['issue'])
        self.db.session.commit()
        self.assertEqual({r.destination for r in self._outbox()}, {'issue'})

    def test_a_public_transition_carries_its_obligations(self):
        from services.finding_state_service import transition_finding_status
        finding = self._finding(active=True)
        ok, _err = transition_finding_status(self.db.session, finding.id, 'risk_accepted', True,
                                             reason='accepted for now', actor=_test_actor())
        self.assertTrue(ok)
        self.assertTrue(self._outbox(), 'a committed transition left no obligation behind')

    # -- R4: claim contract ------------------------------------------------

    def test_a_claim_cannot_skip_a_backoff_another_worker_just_earned(self):
        """The candidate query checked next_attempt_at and the UPDATE did not,
        so a row that had just failed and earned a delay was claimable again
        immediately."""
        from services import outbox_service
        from models.native import NativeLifecycleOutbox
        self._enqueue()
        now = outbox_service._now()
        row = outbox_service.claim_batch(self.db.session, owner='w1', now=now)[0]
        outbox_service.mark_failed(self.db.session, row.id, 'boom', 'w1', now=now)
        self.db.session.expire_all()
        self.assertEqual(
            self.db.session.get(NativeLifecycleOutbox, row.id).status,
            NativeLifecycleOutbox.STATUS_FAILED)
        self.assertEqual(outbox_service.claim_batch(self.db.session, owner='w2', now=now), [])

    def test_a_claim_counts_even_when_nothing_reports_a_failure(self):
        """A worker that crashes after claiming reports nothing, so `attempts`
        never moved and the row was reclaimable forever."""
        from services import outbox_service
        from models.native import NativeLifecycleOutbox
        self._enqueue()
        row_id = self._outbox()[0].id
        now = outbox_service._now()
        outbox_service.claim_batch(self.db.session, owner='w1', now=now, lease_seconds=0)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeLifecycleOutbox, row_id).claim_count, 1)

    def test_a_row_stuck_in_a_claim_crash_loop_is_dead_lettered(self):
        from services import outbox_service
        from models.native import NativeLifecycleOutbox
        self._enqueue()
        row_id = self._outbox()[0].id
        now = outbox_service._now()
        for _ in range(outbox_service.MAX_CLAIMS + 2):
            outbox_service.claim_batch(self.db.session, owner='crasher', now=now,
                                       lease_seconds=0)
        outbox_service.dead_letter_stuck_claims(self.db.session, now=now)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeLifecycleOutbox, row_id).status,
                         NativeLifecycleOutbox.STATUS_DEAD_LETTER)

    def test_finalizing_without_the_lease_owner_is_refused(self):
        """An ACK that cannot prove it still holds the lease is a stale ACK."""
        from services import outbox_service
        self._enqueue()
        row = outbox_service.claim_batch(self.db.session, owner='w1')[0]
        with self.assertRaises(ValueError):
            outbox_service.mark_delivered(self.db.session, row.id, None)
        with self.assertRaises(ValueError):
            outbox_service.mark_failed(self.db.session, row.id, 'boom', None)

    def test_the_same_destination_listed_twice_does_not_break_the_producer(self):
        """A duplicate in the caller's own list would otherwise hit the unique
        constraint and fail the one transaction the outbox must never fail."""
        from services import outbox_service
        rows = outbox_service.enqueue(
            self.db.session, event_type='e', event_key='k1',
            destinations=['email', 'email', 'chat'], payload={})
        self.db.session.commit()
        self.assertEqual(len(rows), 2)
        self.assertEqual(len(self._outbox()), 2)

    def test_a_requeue_is_audited_and_clears_the_claim_cap(self):
        from services import outbox_service
        from models.dashboard import AuditLog
        from models.native import NativeLifecycleOutbox
        self._enqueue()
        row_id = self._outbox()[0].id
        from datetime import timedelta
        now = outbox_service._now()
        owner = 'w1'
        # Each failure earns a backoff, so the next claim has to happen after
        # it — the point of the R4 fix. Walk the clock forward rather than
        # pretending the delay is not there.
        for attempt in range(outbox_service.MAX_ATTEMPTS):
            claimed = outbox_service.claim_batch(self.db.session, owner=owner, now=now)
            self.assertTrue(claimed, f'attempt {attempt} could not claim')
            outbox_service.mark_failed(self.db.session, row_id, 'down', owner, now=now)
            now = now + timedelta(seconds=max(outbox_service.BACKOFF_SCHEDULE) + 1)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeLifecycleOutbox, row_id).status,
                         NativeLifecycleOutbox.STATUS_DEAD_LETTER)

        from utils.audit import system_actor
        self.assertTrue(outbox_service.requeue(self.db.session, row_id,
                                               actor=system_actor('Outbox operator'),
                                               reason='webhook fixed'))
        self.db.session.expire_all()
        row = self.db.session.get(NativeLifecycleOutbox, row_id)
        self.assertEqual(row.status, NativeLifecycleOutbox.STATUS_PENDING)
        self.assertEqual(row.attempts, 0)
        self.assertEqual(row.claim_count, 0)
        self.assertIsNotNone(
            self.db.session.query(AuditLog).filter_by(action='outbox_requeued').first())

    def test_migration_241_deletes_unconsumed_email_and_chat_rows_and_is_idempotent(self):
        """ARG-2 Phase 2: migration 241 deletes unconsumed 'email' and 'chat'
        outbox rows, leaves consumed destinations and n_finding_lifecycle_event
        untouched, and is safe to run twice."""
        from models.native import NativeFindingLifecycleEvent, NativeLifecycleOutbox
        from services import outbox_service as ob
        from services.finding_state_service import record_lifecycle_event
        from services.migration_service import _migrate_241_lifecycle_outbox_drop_unconsumed

        finding = self._finding()
        event = record_lifecycle_event(
            self.db.session, finding.id, 'reopened',
            destinations=['email', 'chat', 'issue'],
        )
        ob.enqueue(
            self.db.session, event_type='audit', event_key='siem:1',
            destinations=['siem'], payload={'action': 'login'},
        )
        self.db.session.commit()
        self.assertEqual(
            {r.destination for r in self._outbox()},
            {'email', 'chat', 'issue', 'siem'},
        )

        _migrate_241_lifecycle_outbox_drop_unconsumed(self.app)
        _migrate_241_lifecycle_outbox_drop_unconsumed(self.app)
        self.db.session.expire_all()

        self.assertEqual(
            {r.destination for r in self._outbox()},
            {'issue', 'siem'},
        )
        self.assertIsNotNone(
            self.db.session.get(NativeFindingLifecycleEvent, event.id),
            'migration 241 must not delete the lifecycle event row',
        )


class Round2NotificationDeliveryTestCase(_OutboxBase):
    """R2/R3: batch membership and per-destination delivery."""

    def _product(self, name='review-batch'):
        from models.native import NativeProject
        project = NativeProject(name=name)
        self.db.session.add(project)
        self.db.session.commit()
        return project

    def _pending(self):
        from models.native import NativePendingNotification
        return (self.db.session.query(NativePendingNotification)
                .order_by(NativePendingNotification.id).all())

    # -- R2: membership is frozen at claim ---------------------------------

    def test_an_import_arriving_during_a_send_starts_a_new_window(self):
        """Round8 repro: the second import was attached to a batch that had
        already been snapshotted, and the first batch's delivery then marked it
        sent although it was never in anything that was sent."""
        from datetime import datetime, timezone
        from services.notification_service import (
            NotificationService, _claim_pending_notification, _mark_notification_delivered)
        project = self._product()
        NotificationService.schedule_scan_notification(self.db.session, project.id, self._import_id(project, 101))
        first = self._pending()[0]
        now = datetime.now(timezone.utc)
        owner = _claim_pending_notification(first.id, now)
        self.assertEqual(list(first.test_import_ids), [self._import_id(project, 101)])

        NotificationService.schedule_scan_notification(self.db.session, project.id, self._import_id(project, 102))
        _mark_notification_delivered(first.id, owner, now)
        self.db.session.expire_all()

        windows = self._pending()
        self.assertEqual(len(windows), 2)
        self.assertEqual(list(windows[0].test_import_ids), [self._import_id(project, 101)])
        self.assertEqual(list(windows[1].test_import_ids), [self._import_id(project, 102)])
        self.assertFalse(windows[1].sent)

    def test_an_import_arriving_before_the_claim_joins_the_same_window(self):
        from services.notification_service import NotificationService
        project = self._product()
        NotificationService.schedule_scan_notification(self.db.session, project.id, self._import_id(project, 201))
        NotificationService.schedule_scan_notification(self.db.session, project.id, self._import_id(project, 202))
        windows = self._pending()
        self.assertEqual(len(windows), 1)
        self.assertEqual(sorted(windows[0].test_import_ids), sorted([self._import_id(project, 201), self._import_id(project, 202)]))

    def test_scheduling_the_same_import_twice_leaves_one_membership(self):
        from services.notification_service import NotificationService
        project = self._product()
        NotificationService.schedule_scan_notification(self.db.session, project.id, self._import_id(project, 301))
        NotificationService.schedule_scan_notification(self.db.session, project.id, self._import_id(project, 301))
        windows = self._pending()
        self.assertEqual(len(windows), 1)
        self.assertEqual(list(windows[0].test_import_ids), [self._import_id(project, 301)])

    def test_claiming_bumps_the_batch_version(self):
        from datetime import datetime, timezone
        from services.notification_service import (NotificationService,
                                                   _claim_pending_notification)
        project = self._product()
        NotificationService.schedule_scan_notification(self.db.session, project.id, self._import_id(project, 401))
        row = self._pending()[0]
        before = row.batch_version
        _claim_pending_notification(row.id, datetime.now(timezone.utc))
        self.db.session.expire_all()
        self.assertGreater(self._pending()[0].batch_version, before)

    # -- R3: per-destination delivery --------------------------------------

    def _delivery(self, pending_id, channel):
        from models.native import NativePendingNotificationDelivery as D
        return (self.db.session.query(D)
                .filter_by(pending_notification_id=pending_id, channel=channel).first())

    def test_a_delivered_channel_is_not_resent_when_a_sibling_fails(self):
        from datetime import datetime, timezone
        from services import notification_service as ns
        from models.native import NativePendingNotificationDelivery as D
        project = self._product()
        ns.NotificationService.schedule_scan_notification(self.db.session, project.id, self._import_id(project, 501))
        pending_id = self._pending()[0].id
        now = datetime.now(timezone.utc)

        email = ns._delivery_row(self.db.session, pending_id, ns.CHANNEL_EMAIL)
        ns._settle_delivery(self.db.session, email, D.STATUS_DELIVERED, now)
        chat = ns._delivery_row(self.db.session, pending_id, ns.CHANNEL_SLACK)
        ns._fail_delivery(self.db.session, chat, now, error='webhook 500')
        self.db.session.commit()

        # The email is settled and must never be attempted again; the chat is
        # not settled and is due after its backoff.
        self.assertFalse(ns._delivery_due(self._delivery(pending_id, ns.CHANNEL_EMAIL), now))
        self.assertFalse(ns._delivery_due(self._delivery(pending_id, ns.CHANNEL_SLACK), now))
        from datetime import timedelta
        later = now + timedelta(seconds=ns.DELIVERY_BACKOFF_SECONDS[0] + 1)
        self.assertTrue(ns._delivery_due(self._delivery(pending_id, ns.CHANNEL_SLACK), later))

    def test_a_channel_that_keeps_failing_becomes_a_visible_dead_letter(self):
        from datetime import datetime, timezone
        from services import notification_service as ns
        from models.native import NativePendingNotificationDelivery as D
        project = self._product()
        ns.NotificationService.schedule_scan_notification(self.db.session, project.id, self._import_id(project, 601))
        pending_id = self._pending()[0].id
        now = datetime.now(timezone.utc)
        row = ns._delivery_row(self.db.session, pending_id, ns.CHANNEL_TEAMS)
        for _ in range(ns.DELIVERY_MAX_ATTEMPTS):
            ns._fail_delivery(self.db.session, row, now, error='webhook 500')
        self.db.session.commit()
        self.assertEqual(row.status, D.STATUS_DEAD_LETTER)
        self.assertIsNone(row.next_attempt_at)
        self.assertTrue(row.is_settled)

    def test_nothing_to_send_is_skipped_not_delivered(self):
        """"There were no recipients" and "the email went out" are different
        facts and were both recorded as delivered."""
        from datetime import datetime, timezone
        from services import notification_service as ns
        from models.native import NativePendingNotificationDelivery as D
        project = self._product()
        ns.NotificationService.schedule_scan_notification(self.db.session, project.id, self._import_id(project, 701))
        pending_id = self._pending()[0].id
        ns._settle_every_channel(self.db.session, pending_id,
                                 datetime.now(timezone.utc), 'no recipients resolved')
        row = self._delivery(pending_id, ns.CHANNEL_EMAIL)
        self.assertEqual(row.status, D.STATUS_SKIPPED)
        self.assertIsNone(row.delivered_at)

    def test_a_batch_is_settled_only_when_every_destination_is(self):
        from datetime import datetime, timezone
        from services import notification_service as ns
        from models.native import NativePendingNotificationDelivery as D
        project = self._product()
        ns.NotificationService.schedule_scan_notification(self.db.session, project.id, self._import_id(project, 801))
        pending_id = self._pending()[0].id
        now = datetime.now(timezone.utc)
        email = ns._delivery_row(self.db.session, pending_id, ns.CHANNEL_EMAIL)
        chat = ns._delivery_row(self.db.session, pending_id, ns.CHANNEL_SLACK)
        ns._settle_delivery(self.db.session, email, D.STATUS_DELIVERED, now)
        self.db.session.commit()
        self.assertFalse(ns._all_deliveries_settled(self.db.session, pending_id))
        ns._settle_delivery(self.db.session, chat, D.STATUS_DELIVERED, now)
        self.db.session.commit()
        self.assertTrue(ns._all_deliveries_settled(self.db.session, pending_id))

    def test_a_delivery_row_is_created_once_per_channel(self):
        from services import notification_service as ns
        project = self._product()
        ns.NotificationService.schedule_scan_notification(self.db.session, project.id, self._import_id(project, 901))
        pending_id = self._pending()[0].id
        a = ns._delivery_row(self.db.session, pending_id, ns.CHANNEL_EMAIL)
        b = ns._delivery_row(self.db.session, pending_id, ns.CHANNEL_EMAIL)
        self.db.session.commit()
        self.assertEqual(a.id, b.id)

    def test_outbox_delivery_queue_health_attention_rules(self):
        """ARG-2 Phase 2: outbox_delivery_queue_health groups open counts and
        oldest pending age per destination and flags attention when an unknown
        destination has open rows, oldest pending > 15m, or failed/dead_letter > 0."""
        from datetime import datetime, timedelta
        from models.native import NativeLifecycleOutbox
        from services.outbox_service import outbox_delivery_queue_health

        now = datetime(2026, 10, 18, 12, 0, 0)
        self.db.session.add_all([
            NativeLifecycleOutbox(
                event_type='reopened', event_key='k-fresh', destination='issue',
                payload_json='{}', status=NativeLifecycleOutbox.STATUS_PENDING,
                created_at=now - timedelta(minutes=5),
            ),
            NativeLifecycleOutbox(
                event_type='reopened', event_key='k-stale', destination='webhook',
                payload_json='{}', status=NativeLifecycleOutbox.STATUS_PENDING,
                created_at=now - timedelta(minutes=20),
            ),
            NativeLifecycleOutbox(
                event_type='audit', event_key='k-failed', destination='siem',
                payload_json='{}', status=NativeLifecycleOutbox.STATUS_FAILED,
                created_at=now - timedelta(minutes=2),
            ),
            NativeLifecycleOutbox(
                event_type='reopened', event_key='k-unconsumed', destination='email',
                payload_json='{}', status=NativeLifecycleOutbox.STATUS_PENDING,
                created_at=now - timedelta(minutes=1),
            ),
        ])
        self.db.session.commit()

        rows = {
            r['destination']: r
            for r in outbox_delivery_queue_health(self.db.session, now=now)
        }
        self.assertFalse(rows['issue_tracker']['needs_attention'])
        self.assertFalse(rows['issue']['needs_attention'])
        self.assertEqual(rows['issue']['pending'], 1)
        self.assertEqual(rows['issue']['oldest_pending_minutes'], 5)

        self.assertTrue(rows['webhook']['needs_attention'])
        self.assertTrue(rows['webhook']['pending_stale'])
        self.assertEqual(rows['webhook']['oldest_pending_minutes'], 20)

        self.assertTrue(rows['siem']['needs_attention'])
        self.assertEqual(rows['siem']['failed'], 1)

        self.assertIn('email', rows)
        self.assertFalse(rows['email']['is_known'])
        self.assertTrue(rows['email']['unconsumed_open'])
        self.assertTrue(rows['email']['needs_attention'])


class Round3OutboxTestCase(_OutboxBase):
    """Review round 2, R2/R3/R4: frozen membership, fencing, live leases."""

    def _product(self, name='round3'):
        from models.native import NativeProject
        project = NativeProject(name=name)
        self.db.session.add(project)
        self.db.session.commit()
        return project

    def _windows(self):
        from models.native import NativePendingNotification
        return (self.db.session.query(NativePendingNotification)
                .order_by(NativePendingNotification.id).all())

    # -- R2: membership freezes at the FIRST claim and stays frozen ---------

    def test_a_released_partial_batch_does_not_take_new_members(self):
        """Round11 repro. Releasing the lease so an outstanding CHANNEL can be
        retried used to reopen the batch: a later import joined a batch whose
        email had already gone out, so the email would never mention it while
        the chat retry sent a larger snapshot than the email did."""
        from datetime import datetime, timezone
        from services import notification_service as ns
        from models.native import NativePendingNotificationDelivery as D

        project = self._product('partial')
        ns.NotificationService.schedule_scan_notification(self.db.session, project.id, self._import_id(project, 101))
        batch = self._windows()[0]
        now = datetime.now(timezone.utc)
        owner = ns._claim_pending_notification(batch.id, now)

        email = ns._delivery_row(self.db.session, batch.id, ns.CHANNEL_EMAIL)
        ns._settle_delivery(self.db.session, email, D.STATUS_DELIVERED, now, owner=owner)
        chat = ns._delivery_row(self.db.session, batch.id, ns.CHANNEL_SLACK)
        ns._fail_delivery(self.db.session, chat, now, error='retry chat', owner=owner)
        self.db.session.commit()
        ns._release_pending_notification(batch.id, owner, 'chat outstanding')

        ns.NotificationService.schedule_scan_notification(self.db.session, project.id, self._import_id(project, 102))
        self.db.session.expire_all()

        windows = self._windows()
        self.assertEqual(len(windows), 2)
        self.assertEqual(list(windows[0].test_import_ids), [self._import_id(project, 101)])
        self.assertEqual(list(windows[1].test_import_ids), [self._import_id(project, 102)])

    def test_the_first_claim_stamps_the_freeze_and_later_claims_do_not_move_it(self):
        from datetime import datetime, timedelta, timezone
        from services import notification_service as ns
        project = self._product('freeze')
        ns.NotificationService.schedule_scan_notification(self.db.session, project.id, self._import_id(project, 201))
        batch = self._windows()[0]
        now = datetime.now(timezone.utc)
        owner = ns._claim_pending_notification(batch.id, now)
        self.db.session.expire_all()
        first_stamp = self._windows()[0].first_claimed_at
        self.assertIsNotNone(first_stamp)

        ns._release_pending_notification(batch.id, owner, 'retry')
        later = now + timedelta(seconds=ns.NOTIFICATION_LEASE_SECONDS + 60)
        ns._claim_pending_notification(batch.id, later)
        self.db.session.expire_all()
        self.assertEqual(self._windows()[0].first_claimed_at, first_stamp)

    def test_every_channel_sees_the_same_frozen_membership(self):
        from datetime import datetime, timezone
        from services import notification_service as ns
        project = self._product('same-snapshot')
        ns.NotificationService.schedule_scan_notification(self.db.session, project.id, self._import_id(project, 301))
        batch = self._windows()[0]
        ns._claim_pending_notification(batch.id, datetime.now(timezone.utc))
        ns.NotificationService.schedule_scan_notification(self.db.session, project.id, self._import_id(project, 302))
        self.db.session.expire_all()
        # Whatever the email said, the chat retry says the same, because the
        # batch's members cannot change after the first claim.
        self.assertEqual(list(self._windows()[0].test_import_ids), [self._import_id(project, 301)])

    # -- R3: a stale worker cannot write a channel result -------------------

    def test_a_worker_that_lost_the_lease_cannot_settle_a_channel(self):
        """A late success from a superseded worker used to overwrite the new
        worker's channel row; refusing its parent ACK afterwards does not undo a
        channel state that is already committed."""
        from datetime import datetime, timedelta, timezone
        from services import notification_service as ns
        from models.native import NativePendingNotificationDelivery as D

        project = self._product('fenced')
        ns.NotificationService.schedule_scan_notification(self.db.session, project.id, self._import_id(project, 401))
        batch = self._windows()[0]
        now = datetime.now(timezone.utc)
        owner_a = ns._claim_pending_notification(batch.id, now)

        later = now + timedelta(seconds=ns.NOTIFICATION_LEASE_SECONDS + 60)
        owner_b = ns._claim_pending_notification(batch.id, later)
        self.assertIsNotNone(owner_b)
        self.assertNotEqual(owner_a, owner_b)

        row = ns._delivery_row(self.db.session, batch.id, ns.CHANNEL_EMAIL)
        self.assertIsNone(
            ns._settle_delivery(self.db.session, row, D.STATUS_DELIVERED, later, owner=owner_a),
            'a superseded worker settled a channel')
        self.assertIsNone(
            ns._fail_delivery(self.db.session, row, later, error='late', owner=owner_a))
        self.db.session.commit()
        self.assertEqual(row.status, D.STATUS_PENDING)

        self.assertIsNotNone(
            ns._settle_delivery(self.db.session, row, D.STATUS_DELIVERED, later, owner=owner_b))

    def test_an_administrative_write_with_no_lease_is_still_allowed(self):
        from datetime import datetime, timezone
        from services import notification_service as ns
        from models.native import NativePendingNotificationDelivery as D
        project = self._product('admin')
        ns.NotificationService.schedule_scan_notification(self.db.session, project.id, self._import_id(project, 501))
        batch = self._windows()[0]
        row = ns._delivery_row(self.db.session, batch.id, ns.CHANNEL_EMAIL)
        self.assertIsNotNone(ns._settle_delivery(self.db.session, row, D.STATUS_SKIPPED,
                                                 datetime.now(timezone.utc)))

    # -- R4: a live lease is work, not a crash loop -------------------------

    def test_a_live_final_claim_is_not_dead_lettered(self):
        """Round11 repro: the last permitted attempt was retired while it was
        still running, cancelling a delivery that was on its way."""
        from services import outbox_service
        from models.native import NativeLifecycleOutbox
        self._enqueue()
        row = self._outbox()[0]
        row.claim_count = outbox_service.MAX_CLAIMS - 1
        self.db.session.commit()

        now = outbox_service._now()
        self.assertTrue(outbox_service.claim_batch(self.db.session, owner='live', now=now))
        outbox_service.dead_letter_stuck_claims(self.db.session, now=now)
        self.db.session.expire_all()
        fresh = self.db.session.get(NativeLifecycleOutbox, row.id)
        self.assertEqual(fresh.status, NativeLifecycleOutbox.STATUS_PROCESSING)
        self.assertEqual(fresh.lease_owner, 'live')

    def test_the_same_claim_is_retired_once_its_lease_expires(self):
        from datetime import timedelta
        from services import outbox_service
        from models.native import NativeLifecycleOutbox
        self._enqueue()
        row = self._outbox()[0]
        row.claim_count = outbox_service.MAX_CLAIMS - 1
        self.db.session.commit()
        now = outbox_service._now()
        outbox_service.claim_batch(self.db.session, owner='dead', now=now, lease_seconds=1)
        later = now + timedelta(seconds=60)
        outbox_service.dead_letter_stuck_claims(self.db.session, now=later)
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeLifecycleOutbox, row.id).status,
                         NativeLifecycleOutbox.STATUS_DEAD_LETTER)

    # -- R4: the insert path under the real session -------------------------

    def test_a_concurrent_duplicate_does_not_break_the_producers_transaction(self):
        """Uses the application's own scoped session, which does not expose
        `in_transaction()` — probing the proxy for it silently answered "no
        transaction" every time, so the protection never ran in the application
        at all. The insert is now an upsert and needs no such probe."""
        from services import outbox_service
        from models.native import NativeLifecycleOutbox

        # Somebody else already recorded one of the two destinations.
        outbox_service.enqueue(self.db.session, event_type='e', event_key='dupe',
                               destinations=['email'], payload={'a': 1})
        self.db.session.commit()

        # A producer mid-transaction now stages both. The known one is absorbed.
        marker = NativeLifecycleOutbox(event_type='marker', event_key='marker',
                                       destination='email', payload_json='{}',
                                       payload_version=1, status='pending')
        self.db.session.add(marker)
        self.db.session.flush()
        outbox_service.enqueue(self.db.session, event_type='e', event_key='dupe',
                               destinations=['email', 'chat'], payload={'a': 1})
        self.db.session.commit()

        rows = [r for r in self._outbox() if r.event_key == 'dupe']
        self.assertEqual(sorted(r.destination for r in rows), ['chat', 'email'])
        # The caller's own unrelated work survived.
        self.assertIsNotNone(
            self.db.session.query(NativeLifecycleOutbox)
            .filter_by(event_key='marker').first())

    def test_a_staged_obligation_still_disappears_with_a_rollback(self):
        """The upsert has to stay INSIDE the caller's transaction. A savepoint
        released on a merely-autobegun session commits the row, which would
        break this module's central promise."""
        from services import outbox_service
        outbox_service.enqueue(self.db.session, event_type='e', event_key='rolled',
                               destinations=['email'], payload={})
        self.db.session.rollback()
        self.assertEqual(self._outbox(), [])


class Round4DeliveryFencingTestCase(_OutboxBase):
    """Review round 3, R3/R4: the ownership check has to be the write itself."""

    def _product(self, name='round4'):
        from models.native import NativeProject
        project = NativeProject(name=name)
        self.db.session.add(project)
        self.db.session.commit()
        return project

    def _batch(self, name, import_id):
        from services import notification_service as ns
        from models.native import NativePendingNotification
        project = self._product(name)
        ns.NotificationService.schedule_scan_notification(self.db.session, project.id, self._import_id(project, import_id))
        return (self.db.session.query(NativePendingNotification)
                .order_by(NativePendingNotification.id.desc()).first())

    # -- R3: check-then-write is not fencing --------------------------------

    def test_a_reclaim_between_the_check_and_the_write_loses_the_write(self):
        """Round12 repro. The pre-check passed, the batch was reclaimed, and the
        old worker's UPDATE still landed on the new owner's row."""
        from datetime import datetime, timezone
        from unittest.mock import patch
        from services import notification_service as ns
        from models.native import NativePendingNotification, NativePendingNotificationDelivery as D

        batch = self._batch('reclaim-race', 601)
        now = datetime.now(timezone.utc)
        owner = ns._claim_pending_notification(batch.id, now)
        row = ns._delivery_row(self.db.session, batch.id, ns.CHANNEL_EMAIL)
        self.db.session.commit()

        original = ns._holds_lease

        def reclaim_after_check(session, pending_id, checked_owner):
            passed = original(session, pending_id, checked_owner)
            session.execute(self.db.update(NativePendingNotification)
                            .where(NativePendingNotification.id == pending_id)
                            .values(claim_owner='someone-else'))
            session.commit()
            return passed

        with patch.object(ns, '_holds_lease', side_effect=reclaim_after_check):
            self.assertIsNone(
                ns._settle_delivery(self.db.session, row, D.STATUS_DELIVERED, now, owner=owner))
        self.db.session.commit()
        self.db.session.refresh(row)
        self.assertEqual(row.status, D.STATUS_PENDING)

    def test_a_reclaim_between_the_check_and_a_failure_write_loses_it_too(self):
        from datetime import datetime, timezone
        from unittest.mock import patch
        from services import notification_service as ns
        from models.native import NativePendingNotification, NativePendingNotificationDelivery as D

        batch = self._batch('reclaim-race-fail', 602)
        now = datetime.now(timezone.utc)
        owner = ns._claim_pending_notification(batch.id, now)
        row = ns._delivery_row(self.db.session, batch.id, ns.CHANNEL_EMAIL)
        self.db.session.commit()

        original = ns._holds_lease

        def reclaim_after_check(session, pending_id, checked_owner):
            passed = original(session, pending_id, checked_owner)
            session.execute(self.db.update(NativePendingNotification)
                            .where(NativePendingNotification.id == pending_id)
                            .values(claim_owner='someone-else'))
            session.commit()
            return passed

        with patch.object(ns, '_holds_lease', side_effect=reclaim_after_check):
            self.assertIsNone(
                ns._fail_delivery(self.db.session, row, now, error='late', owner=owner))
        self.db.session.commit()
        self.db.session.refresh(row)
        self.assertEqual(row.status, D.STATUS_PENDING)
        self.assertEqual(row.attempts or 0, 0, 'a fenced-out failure still burned an attempt')

    def test_an_expired_lease_is_not_authority_even_with_nobody_else_holding_it(self):
        """Nobody reclaimed the batch, so the owner string still matches. That
        is not the same as still holding it: the lease ran out, the recovery
        path may already be treating this batch as abandoned."""
        from datetime import datetime, timedelta, timezone
        from unittest.mock import patch
        from services import notification_service as ns
        from models.native import NativePendingNotificationDelivery as D

        batch = self._batch('expired-lease', 603)
        now = datetime.now(timezone.utc)
        owner = ns._claim_pending_notification(batch.id, now)
        row = ns._delivery_row(self.db.session, batch.id, ns.CHANNEL_EMAIL)
        self.db.session.commit()

        too_late = now + timedelta(seconds=ns.NOTIFICATION_LEASE_SECONDS + 5)
        with patch.object(ns, '_authorization_now',
                          return_value=too_late.replace(tzinfo=None)):
            self.assertIsNone(
                ns._settle_delivery(self.db.session, row, D.STATUS_DELIVERED, too_late,
                                    owner=owner))
        self.db.session.commit()
        self.db.session.refresh(row)
        self.assertEqual(row.status, D.STATUS_PENDING)

    def test_a_long_send_cannot_settle_on_the_time_the_batch_started(self):
        """Round13 repro. `process_pending_notifications` takes one timestamp at
        the top and carries it through the claim, the outbound sends and every
        delivery write — so a lease that had genuinely run out during a slow send
        still looked valid when measured against the moment the batch began."""
        from datetime import datetime, timedelta, timezone
        from services import notification_service as ns
        from models.native import NativePendingNotificationDelivery as D

        batch = self._batch('slow-send', 607)
        started = datetime.now(timezone.utc) - timedelta(hours=1)
        owner = ns._claim_pending_notification(batch.id, started, lease_seconds=60)
        self.assertIsNotNone(owner)
        row = ns._delivery_row(self.db.session, batch.id, ns.CHANNEL_EMAIL)
        self.db.session.commit()

        # The caller still passes the batch-start time, as the processor does.
        self.assertIsNone(
            ns._settle_delivery(self.db.session, row, D.STATUS_DELIVERED, started,
                                owner=owner))
        self.db.session.commit()
        self.db.session.refresh(row)
        self.assertEqual(row.status, D.STATUS_PENDING)

    def test_a_long_send_cannot_record_a_failure_on_the_start_time_either(self):
        from datetime import datetime, timedelta, timezone
        from services import notification_service as ns
        from models.native import NativePendingNotificationDelivery as D

        batch = self._batch('slow-send-fail', 608)
        started = datetime.now(timezone.utc) - timedelta(hours=1)
        owner = ns._claim_pending_notification(batch.id, started, lease_seconds=60)
        row = ns._delivery_row(self.db.session, batch.id, ns.CHANNEL_EMAIL)
        self.db.session.commit()

        self.assertIsNone(
            ns._fail_delivery(self.db.session, row, started, error='slow', owner=owner))
        self.db.session.commit()
        self.db.session.refresh(row)
        self.assertEqual(row.status, D.STATUS_PENDING)
        self.assertEqual(row.attempts or 0, 0)

    def test_the_parent_row_is_taken_as_a_write_not_read_through_a_subquery(self):
        """An EXISTS subquery reads the batch row; it does not lock it. The hold
        is an UPDATE of the same row a competing claim has to take."""
        from datetime import datetime, timezone
        from services import notification_service as ns
        from models.native import NativePendingNotification

        batch = self._batch('parent-lock', 609)
        now = datetime.now(timezone.utc)
        owner = ns._claim_pending_notification(batch.id, now)
        self.db.session.commit()

        before = self.db.session.get(NativePendingNotification, batch.id).claim_expires_at
        self.assertTrue(ns._hold_parent_claim(self.db.session, batch.id, owner))
        self.db.session.commit()
        after = self.db.session.get(NativePendingNotification, batch.id).claim_expires_at
        self.assertGreaterEqual(after, before, 'the hold did not re-stamp the lease')

        self.assertFalse(ns._hold_parent_claim(self.db.session, batch.id, 'somebody-else'))

    def test_the_parent_hold_refuses_an_expired_lease(self):
        from datetime import datetime, timedelta, timezone
        from unittest.mock import patch
        from services import notification_service as ns

        batch = self._batch('parent-lock-expired', 610)
        now = datetime.now(timezone.utc)
        owner = ns._claim_pending_notification(batch.id, now)
        self.db.session.commit()

        too_late = (now + timedelta(seconds=ns.NOTIFICATION_LEASE_SECONDS + 5)
                    ).replace(tzinfo=None)
        with patch.object(ns, '_authorization_now', return_value=too_late):
            self.assertFalse(ns._hold_parent_claim(self.db.session, batch.id, owner))

    def test_a_skipped_result_is_fenced_like_every_other_result(self):
        """`_settle_every_channel` is the real worker's no-product / no-detail /
        no-destination path. It wrote terminal state with no lease at all."""
        from datetime import datetime, timedelta, timezone
        from services import notification_service as ns
        from models.native import NativePendingNotificationDelivery as D

        batch = self._batch('skip-fencing', 604)
        now = datetime.now(timezone.utc)
        owner_a = ns._claim_pending_notification(batch.id, now)
        later = now + timedelta(seconds=ns.NOTIFICATION_LEASE_SECONDS + 60)
        ns._claim_pending_notification(batch.id, later)

        ns._settle_every_channel(self.db.session, batch.id, later,
                                 'no destination is configured', owner=owner_a)
        row = ns._delivery_row(self.db.session, batch.id, ns.CHANNEL_EMAIL)
        self.db.session.refresh(row)
        self.assertEqual(row.status, D.STATUS_PENDING,
                         'a superseded worker skipped the new owner\'s channel')

    def test_skipping_settles_every_channel_that_exists_not_only_email(self):
        from datetime import datetime, timezone
        from services import notification_service as ns
        from models.native import NativePendingNotificationDelivery as D

        batch = self._batch('skip-all', 605)
        now = datetime.now(timezone.utc)
        owner = ns._claim_pending_notification(batch.id, now)
        ns._delivery_row(self.db.session, batch.id, ns.CHANNEL_SLACK)
        self.db.session.commit()

        ns._settle_every_channel(self.db.session, batch.id, now, 'nowhere to send', owner=owner)
        rows = {r.channel: r.status for r in
                self.db.session.query(D).filter_by(pending_notification_id=batch.id).all()}
        self.assertEqual(rows.get(ns.CHANNEL_EMAIL), D.STATUS_SKIPPED)
        self.assertEqual(rows.get(ns.CHANNEL_SLACK), D.STATUS_SKIPPED,
                         'a chat row was left pending forever')

    def test_creating_a_delivery_row_does_not_escape_the_callers_transaction(self):
        """It used to be a savepoint, which on a merely-autobegun session
        commits the insert."""
        from services import notification_service as ns
        from models.native import NativePendingNotificationDelivery as D

        batch = self._batch('row-tx', 606)
        ns._delivery_row(self.db.session, batch.id, ns.CHANNEL_EMAIL)
        self.db.session.rollback()
        self.assertEqual(
            self.db.session.query(D).filter_by(pending_notification_id=batch.id).count(), 0)


class Round4LegacyBatchMigrationTestCase(_OutboxBase):
    """Review round 3, R4: NULL is not proof that no claim ever happened."""

    def _apply_083(self):
        from services.migration_service import _migrate_083_freeze_legacy_partial_batches
        _migrate_083_freeze_legacy_partial_batches(self.app)

    def _legacy_row(self, product_id, **columns):
        """A row as the pre-082 schema left it: first_claimed_at NULL."""
        from datetime import datetime, timezone
        from models.native import NativePendingNotification
        row = NativePendingNotification(
            product_id=product_id,
            first_import_at=datetime.now(timezone.utc).replace(tzinfo=None),
            scheduled_send_at=datetime.now(timezone.utc).replace(tzinfo=None),
            sent=False, first_claimed_at=None, **columns)
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def _product(self, name):
        from models.native import NativeProject
        project = NativeProject(name=name)
        self.db.session.add(project)
        self.db.session.commit()
        return project

    def test_a_legacy_claimed_batch_is_frozen_by_the_migration(self):
        project = self._product('legacy-claimed')
        row = self._legacy_row(project.id, claim_owner='worker-from-before')
        self._apply_083()
        self.db.session.expire_all()
        self.db.session.refresh(row)
        self.assertIsNotNone(row.first_claimed_at,
                             'a batch a worker already held stayed open to new imports')

    def test_a_legacy_partly_delivered_batch_is_frozen_by_the_migration(self):
        """The worker released the lease so the chat channel could retry, so
        there is no owner any more — but the email has already gone out."""
        from models.native import NativePendingNotificationDelivery as D
        project = self._product('legacy-partial')
        row = self._legacy_row(project.id)
        self.db.session.add(D(pending_notification_id=row.id, channel='email',
                              status=D.STATUS_DELIVERED))
        self.db.session.commit()
        self._apply_083()
        self.db.session.expire_all()
        self.db.session.refresh(row)
        self.assertIsNotNone(row.first_claimed_at)

    def test_a_legacy_partial_batch_takes_no_new_import_after_the_migration(self):
        from models.native import NativePendingNotificationDelivery as D
        from services import notification_service as ns
        from models.native import NativePendingNotification
        project = self._product('legacy-no-join')
        row = self._legacy_row(project.id)
        self.db.session.add(D(pending_notification_id=row.id, channel='email',
                              status=D.STATUS_DELIVERED))
        self.db.session.commit()
        self._apply_083()
        self.db.session.expire_all()

        ns.NotificationService.schedule_scan_notification(self.db.session, project.id, self._import_id(project, 901))
        windows = (self.db.session.query(NativePendingNotification)
                   .filter_by(product_id=project.id).all())
        self.assertEqual(len(windows), 2,
                         'the new import joined a batch whose email had already been sent')

    def test_an_untouched_legacy_window_stays_open(self):
        project = self._product('legacy-open')
        row = self._legacy_row(project.id)
        self._apply_083()
        self.db.session.expire_all()
        self.db.session.refresh(row)
        self.assertIsNone(row.first_claimed_at,
                          'a window that is still collecting was closed for no reason')

    def test_the_migration_is_idempotent(self):
        project = self._product('legacy-twice')
        row = self._legacy_row(project.id, claim_owner='worker')
        self._apply_083()
        self.db.session.expire_all()
        self.db.session.refresh(row)
        stamped = row.first_claimed_at
        self._apply_083()
        self.db.session.expire_all()
        self.db.session.refresh(row)
        self.assertEqual(row.first_claimed_at, stamped)



if __name__ == '__main__':
    unittest.main()
