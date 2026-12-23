"""
services/analytics.py — stale-scan notification logic.

Uses a real temp-file SQLite-backed app (not deep @patch('services.analytics.db')
mocking) because the behavior under test — _claim_stale_notification_slot's
atomic UPDATE...WHERE / INSERT-and-catch dedup — depends on real database
semantics (row locking / unique constraints) that a mocked db.session can't
exercise meaningfully. dojo_service stays a MagicMock since it's an external
service boundary, not part of what this file is testing.

Regression coverage: check_stale_scans used to read a StaleNotification row,
decide whether to send, and only write the row back AFTER sending — two
scheduler instances running concurrently (e.g. two pods briefly overlapping
during a rollover) could both read "not recently warned" and both send.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class TestStaleLogic(unittest.TestCase):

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
        self.now = datetime.now(timezone.utc)

        self.fresh_product = {
            'info': {
                'id': 1, 'name': 'Fresh Product', 'type': 'Standard',
                'last_scan': self.now.strftime('%d %b %y'),
                'last_scan_date': self.now,
            }
        }
        self.stale_product = {
            'info': {
                'id': 2, 'name': 'Stale Product', 'type': 'Standard',
                'last_scan': (self.now - timedelta(days=20)).strftime('%d %b %y'),
                'last_scan_date': self.now - timedelta(days=20),
            }
        }
        self.excluded_product = {
            'info': {
                'id': 3, 'name': 'Excluded Product', 'type': 'Research',
                'last_scan': (self.now - timedelta(days=20)).strftime('%d %b %y'),
                'last_scan_date': self.now - timedelta(days=20),
            }
        }
        self.never_scanned_product = {
            'info': {
                'id': 4, 'name': 'Never Scanned', 'type': 'Standard',
                'last_scan': 'Never', 'last_scan_date': None,
            }
        }

        self.mock_dojo.get_all_products.return_value = [
            self.fresh_product, self.stale_product, self.excluded_product, self.never_scanned_product
        ]
        self.mock_dojo.get_product_by_id.return_value = MagicMock(
            product_manager=MagicMock(first_name='M', last_name='Gr', email='m@test.com'),
            technical_contact=MagicMock(first_name='T', last_name='C', email='t@test.com'),
        )

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -----------------------------------------------------------------------
    # check_stale_scans — end to end
    # -----------------------------------------------------------------------

    @patch('services.analytics.send_stale_notification')
    def test_stale_product_triggers_notification(self, mock_send_email):
        """Only stale, non-excluded, previously-scanned products notify."""
        from services.analytics import check_stale_scans
        mock_send_email.return_value = True

        check_stale_scans(self.mock_dojo, ['Research'])

        self.assertEqual(mock_send_email.call_count, 1)
        args, _ = mock_send_email.call_args
        self.assertEqual(args[1], 2)
        self.assertEqual(args[2], 'Stale Product')

    @patch('services.analytics.send_stale_notification')
    def test_recent_notification_skips_resend(self, mock_send_email):
        from services.analytics import check_stale_scans
        from models import StaleNotification
        self.db.session.add(StaleNotification(
            product_id=2, last_warned_at=self.now - timedelta(hours=10)
        ))
        self.db.session.commit()
        self.mock_dojo.get_all_products.return_value = [self.stale_product]

        check_stale_scans(self.mock_dojo, [])

        mock_send_email.assert_not_called()

    @patch('services.analytics.send_stale_notification')
    def test_old_notification_resends(self, mock_send_email):
        from services.analytics import check_stale_scans
        from models import StaleNotification
        self.db.session.add(StaleNotification(
            product_id=2, last_warned_at=self.now - timedelta(hours=25)
        ))
        self.db.session.commit()
        mock_send_email.return_value = True
        self.mock_dojo.get_all_products.return_value = [self.stale_product]

        check_stale_scans(self.mock_dojo, [])

        self.assertEqual(mock_send_email.call_count, 1)
        record = StaleNotification.query.filter_by(product_id=2).first()
        self.assertGreater(record.last_warned_at.replace(tzinfo=timezone.utc), self.now - timedelta(minutes=1))

    def test_never_scanned_product_skipped(self):
        from services.analytics import check_stale_scans
        with patch('services.analytics.send_stale_notification') as mock_send_email:
            self.mock_dojo.get_all_products.return_value = [self.never_scanned_product]
            check_stale_scans(self.mock_dojo, [])
            mock_send_email.assert_not_called()

    @patch('services.analytics.send_stale_notification')
    def test_failed_send_releases_claim_for_retry(self, mock_send_email):
        """Regression safety: claiming the slot atomically (to close the
        duplicate-send race) must not permanently block a retry after a
        transient send failure — the claim is released so the next hourly
        run tries again, same as before this dedup existed."""
        from services.analytics import check_stale_scans
        from models import StaleNotification
        mock_send_email.return_value = False
        self.mock_dojo.get_all_products.return_value = [self.stale_product]

        check_stale_scans(self.mock_dojo, [])

        record = StaleNotification.query.filter_by(product_id=2).first()
        self.assertIsNotNone(record)
        self.assertIsNone(record.last_warned_at)

        # Next run should attempt to send again, not skip.
        mock_send_email.return_value = True
        check_stale_scans(self.mock_dojo, [])
        self.assertEqual(mock_send_email.call_count, 2)

    # -----------------------------------------------------------------------
    # Delivery policy: any delivered channel satisfies the claim (STALE-CHAT-REPEAT)
    # -----------------------------------------------------------------------

    def _chat_config(self, slack=True, teams=False):
        from models import NativeNotificationConfig, NativeProject
        self.db.session.add(NativeProject(id=2, name='Stale Product'))
        self.db.session.flush()
        self.db.session.add(NativeNotificationConfig(
            product_id=2, channels_enabled=True,
            slack_webhook_url='https://hooks.example.test/slack' if slack else None,
            teams_webhook_url='https://hooks.example.test/teams' if teams else None))
        self.db.session.commit()
        self.mock_dojo.get_all_products.return_value = [self.stale_product]

    @patch('services.chat_notification_service.send_slack_notification')
    @patch('services.analytics.send_stale_notification')
    def test_email_failed_chat_delivered_posts_chat_only_once(self, mock_email, mock_slack):
        """E-mail False + Slack True: two hourly runs give exactly one Slack post (the claim stands)."""
        from services.analytics import check_stale_scans
        from models import StaleNotification
        self._chat_config()
        mock_email.return_value = False
        mock_slack.return_value = True

        check_stale_scans(self.mock_dojo, [])
        check_stale_scans(self.mock_dojo, [])

        self.assertEqual(mock_slack.call_count, 1)
        self.assertEqual(mock_email.call_count, 1)
        self.assertIsNotNone(StaleNotification.query.filter_by(product_id=2).first().last_warned_at)

    @patch('services.chat_notification_service.send_slack_notification')
    @patch('services.analytics.send_stale_notification')
    def test_nothing_delivered_retries_next_hour(self, mock_email, mock_slack):
        """E-mail False + Slack False: the claim is released, the next run tries both channels again."""
        from services.analytics import check_stale_scans
        from models import StaleNotification
        self._chat_config()
        mock_email.return_value = False
        mock_slack.return_value = False

        check_stale_scans(self.mock_dojo, [])
        self.assertIsNone(StaleNotification.query.filter_by(product_id=2).first().last_warned_at)
        check_stale_scans(self.mock_dojo, [])

        self.assertEqual(mock_email.call_count, 2)
        self.assertEqual(mock_slack.call_count, 2)

    @patch('services.chat_notification_service.send_slack_notification')
    @patch('services.analytics.send_stale_notification')
    def test_email_delivered_gives_one_email_and_one_post(self, mock_email, mock_slack):
        from services.analytics import check_stale_scans
        self._chat_config()
        mock_email.return_value = True
        mock_slack.return_value = True

        check_stale_scans(self.mock_dojo, [])
        check_stale_scans(self.mock_dojo, [])

        self.assertEqual(mock_email.call_count, 1)
        self.assertEqual(mock_slack.call_count, 1)

    @patch('services.chat_notification_service.send_teams_notification')
    @patch('services.chat_notification_service.send_slack_notification')
    @patch('services.analytics.send_stale_notification')
    def test_one_chat_delivered_keeps_claim_when_the_other_fails(self, mock_email, mock_slack, mock_teams):
        from services.analytics import check_stale_scans
        self._chat_config(slack=True, teams=True)
        mock_email.return_value = False
        mock_slack.return_value = False
        mock_teams.return_value = True

        check_stale_scans(self.mock_dojo, [])
        check_stale_scans(self.mock_dojo, [])

        self.assertEqual(mock_slack.call_count, 1)
        self.assertEqual(mock_teams.call_count, 1)

    def test_stale_notification_has_full_responsibility_info(self):
        """send_stale_notification receives full user objects (name/email/role)."""
        from services.analytics import check_stale_scans
        with patch('services.analytics.send_stale_notification') as mock_send_email:
            mock_send_email.return_value = True
            self.mock_dojo.get_all_products.return_value = [self.stale_product]

            check_stale_scans(self.mock_dojo, [])

            args, _ = mock_send_email.call_args
            users = args[0]
            self.assertEqual(len(users), 2)
            manager = next(u for u in users if u['email'] == 'm@test.com')
            self.assertEqual(manager['role'], 'Product Manager')
            tech = next(u for u in users if u['email'] == 't@test.com')
            self.assertEqual(tech['role'], 'Technical Contact')

    # -----------------------------------------------------------------------
    # _claim_stale_notification_slot — direct unit coverage of the atomic claim
    # -----------------------------------------------------------------------

    def test_claim_succeeds_with_no_prior_record(self):
        from services.analytics import _claim_stale_notification_slot
        self.assertTrue(_claim_stale_notification_slot(42, self.now))
        from models import StaleNotification
        self.assertIsNotNone(StaleNotification.query.filter_by(product_id=42).first())

    def test_second_claim_for_same_product_loses_the_race(self):
        """Simulates the concurrent-scheduler race directly: once a row
        exists for this product (claimed a moment ago), a second claim
        attempt within the window must lose, whether or not it's literally
        concurrent — this is the property that actually prevents the
        duplicate send."""
        from services.analytics import _claim_stale_notification_slot
        self.assertTrue(_claim_stale_notification_slot(42, self.now))
        self.assertFalse(_claim_stale_notification_slot(42, self.now))


if __name__ == '__main__':
    unittest.main()
