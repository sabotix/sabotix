"""OPS-02 R6: a scan notification batch waiting out a delivery backoff is left alone until its retry is due, and every
step of the backoff is used.

The candidate query ignored `next_attempt_at`, so a batch whose email (or chat) delivery was in backoff was claimed,
its scan details gathered and its linked issues re-synced, then released again on every 5-second tick: about 72
empty rounds per failing batch. And the retry limit was the number of waits, so the third failure dead-lettered and
the 1800-second wait never happened. Plan: internal plan OPS-02, section 2.4.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class Clock(datetime):
    """`datetime` for services.notification_service, with a `now` the test moves."""
    current = None

    @classmethod
    def now(cls, tz=None):
        return cls.current if tz is not None else cls.current.replace(tzinfo=None)


class NotificationBackoffTest(unittest.TestCase):

    def setUp(self):
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        from models.native import (NativePendingNotification, NativePendingNotificationDelivery,
                                   NativePendingNotificationImport, NativeProject)
        self.db = db
        db.create_all()
        # An earlier test's batch in backoff would come due in the middle of this one.
        for model in (NativePendingNotificationDelivery, NativePendingNotificationImport, NativePendingNotification):
            db.session.query(model).delete()
        db.session.commit()
        self.t0 = datetime.now(timezone.utc).replace(microsecond=0)
        project = NativeProject(name=f'ops02-backoff-{self.id()[-12:]}')
        db.session.add(project)
        db.session.flush()
        pending = NativePendingNotification(product_id=project.id, first_import_at=self.t0 - timedelta(seconds=20),
                                            scheduled_send_at=self.t0 - timedelta(seconds=1), sent=False)
        db.session.add(pending)
        db.session.commit()
        self.pending_id = pending.id

        from services.notification_service import NotificationService
        self.patches = [
            patch('services.notification_service.datetime', Clock),
            patch.object(NotificationService, '_gather_scan_details', return_value=[{'test_import_id': 1}]),
            patch.object(NotificationService, '_resolve_recipients',
                         return_value=[{'email': 'dev@example.com', 'name': 'Dev', 'role': 'Developer'}]),
            patch.object(NotificationService, '_gather_no_fix_accepted', return_value=[]),
            patch('services.notification_service.send_scan_notification', return_value=False),
        ]
        mocks = [p.start() for p in self.patches]
        self.gather, self.send = mocks[1], mocks[4]

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self.db.session.remove()
        self.ctx.pop()

    def tick(self, seconds):
        from services.notification_service import NotificationService
        Clock.current = self.t0 + timedelta(seconds=seconds)
        return NotificationService.process_pending_notifications(self.app)

    def email(self):
        from models.native import NativePendingNotificationDelivery as D
        self.db.session.expire_all()
        return (self.db.session.query(D)
                .filter_by(pending_notification_id=self.pending_id, channel='email').one())

    def batch(self):
        from models.native import NativePendingNotification
        self.db.session.expire_all()
        return self.db.session.get(NativePendingNotification, self.pending_id)

    def naive(self, seconds):
        return (self.t0 + timedelta(seconds=seconds)).replace(tzinfo=None)

    def test_a_batch_in_backoff_is_not_taken_again_until_its_retry_is_due(self):
        self.assertEqual(self.tick(0), 1)
        self.assertEqual((self.email().attempts, self.email().next_attempt_at), (1, self.naive(60)))
        version = self.batch().batch_version

        for seconds in (5, 10, 30, 55):
            with self.subTest(seconds=seconds):
                self.assertEqual(self.tick(seconds), 0)
        self.assertEqual(self.gather.call_count, 1, 'the scan details and the issue sync were redone every tick')
        self.assertEqual(self.batch().batch_version, version, 'the batch was claimed again during its backoff')
        self.assertEqual(self.send.call_count, 1)

        self.assertEqual(self.tick(61), 1)          # the retry is due
        self.assertEqual(self.email().attempts, 2)

    def test_every_wait_is_used_before_the_dead_letter(self):
        from models.native import NativePendingNotificationDelivery as D
        from services.notification_service import DELIVERY_BACKOFF_SECONDS
        self.assertEqual(DELIVERY_BACKOFF_SECONDS, (60, 300, 1800))

        at = 0
        for attempt, wait in enumerate(DELIVERY_BACKOFF_SECONDS, start=1):
            self.tick(at)
            row = self.email()
            with self.subTest(attempt=attempt):
                self.assertEqual((row.attempts, row.status), (attempt, D.STATUS_FAILED))
                self.assertEqual(row.next_attempt_at, self.naive(at + wait))
                self.assertFalse(self.batch().sent)
            at += wait + 1

        self.tick(at)                                # the retry after the 1800-second wait
        row = self.email()
        self.assertEqual((row.attempts, row.status), (4, D.STATUS_DEAD_LETTER))
        self.assertIsNone(row.next_attempt_at)
        self.assertTrue(self.batch().sent, 'a batch whose every destination is settled is done')
        self.assertEqual(self.send.call_count, 4)

    def test_a_settled_batch_not_yet_marked_sent_is_still_taken(self):
        """A batch whose destinations are all settled but whose `sent` was not written (the lease moved on first)
        must still be picked up, or it stays unsent forever."""
        from services import notification_service as ns
        from models.native import NativePendingNotificationDelivery as D
        Clock.current = self.t0
        row = ns._delivery_row(self.db.session, self.pending_id, ns.CHANNEL_EMAIL)
        ns._settle_delivery(self.db.session, row, D.STATUS_DELIVERED, self.t0)
        self.db.session.commit()
        self.assertEqual(self.tick(5), 1)
        self.assertTrue(self.batch().sent)
        self.send.assert_not_called()


if __name__ == '__main__':
    unittest.main()
