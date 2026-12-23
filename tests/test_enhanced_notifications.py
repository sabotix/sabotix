"""
services/analytics.py — stale notification recipient info.

See tests/test_stale_logic.py for the fuller check_stale_scans /
_claim_stale_notification_slot coverage (including the atomic-claim dedup
this file's fixture also needs, now that check_stale_scans goes through a
real StaleNotification row instead of a fully-mocked db.session).
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class TestEnhancedNotifications(unittest.TestCase):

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
        self.product_id = 999
        self.product_name = "Enhanced Product"
        self.product_data = {
            'info': {
                'id': self.product_id,
                'name': self.product_name,
                'type': 'Standard',
                'last_scan_iso': (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat(),
                'last_scan_date': datetime.now(timezone.utc) - timedelta(days=20),
            },
            'stats': {'total': 10, 'active': 5, 'mitigated': 5, 'critical': 1, 'high': 1, 'breaches': 0, 'score': 10},
        }
        self.mock_dojo.get_all_products.return_value = [self.product_data]

        self.mock_manager = MagicMock(first_name="Alice", last_name="Manager", email="alice@example.com")
        self.mock_tech = MagicMock(first_name="Bob", last_name="Tech", email="bob@example.com")
        self.mock_dojo.get_product_by_id.return_value = MagicMock(
            product_manager=self.mock_manager, technical_contact=self.mock_tech
        )

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    @patch('services.analytics.send_stale_notification')
    def test_stale_notification_has_full_responsibility_info(self, mock_send_email):
        """Verify that send_stale_notification receives full user objects."""
        from services.analytics import check_stale_scans
        mock_send_email.return_value = True

        check_stale_scans(self.mock_dojo, [])

        self.assertTrue(mock_send_email.called)
        args, _ = mock_send_email.call_args
        users = args[0]

        self.assertEqual(len(users), 2)
        manager = next(u for u in users if u['email'] == 'alice@example.com')
        self.assertEqual(manager['name'], 'Alice Manager')
        self.assertEqual(manager['role'], 'Product Manager')

        tech = next(u for u in users if u['email'] == 'bob@example.com')
        self.assertEqual(tech['name'], 'Bob Tech')
        self.assertEqual(tech['role'], 'Technical Contact')


if __name__ == '__main__':
    unittest.main()
