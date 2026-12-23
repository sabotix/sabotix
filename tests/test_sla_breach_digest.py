"""
services/analytics.py::check_sla_breaches — daily digest dedup.

Regression coverage: check_sla_breaches had no dedup guard of any kind — a
cron job double-fire (e.g. two pods briefly overlapping during a rollover)
sent a duplicate digest every time, unlike check_stale_scans which at least
had a (racy) StaleNotification window check. _claim_sla_digest_slot closes
this with the same atomic UPDATE...WHERE / INSERT-and-catch pattern used for
stale-scan notifications, keyed by calendar day instead of a rolling window.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class TestSlaBreachDigest(unittest.TestCase):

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

        from models import SLAInstanceConfig
        policy = self.db.session.query(SLAInstanceConfig).filter_by(severity='High').first()
        if policy is None:
            policy = SLAInstanceConfig(severity='High', days=14, enabled=True)
            self.db.session.add(policy)
        policy.enabled = True
        self.db.session.commit()

        self.mock_dojo = MagicMock()
        self.mock_dojo.get_all_findings.return_value = [
            {'id': 1, 'product_id': 10, 'product_name': 'Prod A', 'sla_expiration_date': datetime.now(timezone.utc).date() - timedelta(days=3)},
            {'id': 2, 'product_id': 10, 'product_name': 'Prod A', 'sla_expiration_date': datetime.now(timezone.utc).date() - timedelta(days=1)},
            {'id': 3, 'product_id': 20, 'product_name': 'Prod B', 'sla_expiration_date': datetime.now(timezone.utc).date() + timedelta(days=5)},  # not breached
        ]
        self.mock_dojo.get_product_by_id.return_value = MagicMock(
            product_manager=MagicMock(first_name='M', last_name='Gr', email='m@test.com'),
            technical_contact=MagicMock(first_name='T', last_name='C', email='t@test.com'),
        )
        for finding in self.mock_dojo.get_all_findings.return_value:
            finding['severity'] = 'High'

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    @patch('services.email_service.send_sla_breach_digest')
    def test_breach_triggers_digest_for_affected_product_only(self, mock_send):
        from services.analytics import check_sla_breaches
        mock_send.return_value = True

        check_sla_breaches(self.mock_dojo)

        mock_send.assert_called_once()
        args, _ = mock_send.call_args
        self.assertEqual(args[2], 10)
        self.assertEqual(len(args[3]), 2)  # both breaches for Prod A

    @patch('services.email_service.send_sla_breach_digest')
    def test_second_run_same_day_does_not_resend(self, mock_send):
        from services.analytics import check_sla_breaches
        mock_send.return_value = True

        check_sla_breaches(self.mock_dojo)
        check_sla_breaches(self.mock_dojo)

        mock_send.assert_called_once()

    @patch('services.email_service.send_sla_breach_digest')
    def test_failed_send_releases_claim_for_retry(self, mock_send):
        from services.analytics import check_sla_breaches
        mock_send.return_value = False

        check_sla_breaches(self.mock_dojo)
        mock_send.return_value = True
        check_sla_breaches(self.mock_dojo)

        self.assertEqual(mock_send.call_count, 2)

    # -----------------------------------------------------------------------
    # _claim_sla_digest_slot — direct unit coverage of the atomic claim
    # -----------------------------------------------------------------------

    def test_claim_succeeds_with_no_prior_record(self):
        from services.analytics import _claim_sla_digest_slot
        self.assertTrue(_claim_sla_digest_slot(77, datetime.now(timezone.utc).date()))
        from models import SlaDigestNotification
        self.assertIsNotNone(SlaDigestNotification.query.filter_by(product_id=77).first())

    def test_second_claim_same_day_loses_the_race(self):
        from services.analytics import _claim_sla_digest_slot
        self.assertTrue(_claim_sla_digest_slot(77, datetime.now(timezone.utc).date()))
        self.assertFalse(_claim_sla_digest_slot(77, datetime.now(timezone.utc).date()))

    def test_claim_succeeds_again_the_next_day(self):
        from services.analytics import _claim_sla_digest_slot
        yesterday = datetime.now(timezone.utc).date() - timedelta(days=1)
        self.assertTrue(_claim_sla_digest_slot(77, yesterday))
        self.assertTrue(_claim_sla_digest_slot(77, datetime.now(timezone.utc).date()))

    # -----------------------------------------------------------------------
    # OPS-02: the digest reads the breached findings, not the top of all active ones
    # -----------------------------------------------------------------------

    @patch('services.email_service.send_sla_breach_digest', return_value=True)
    def test_the_digest_asks_for_breached_findings(self, mock_send):
        """It read the 5,000 active findings with the highest priority and kept the breached ones, so a breach
        below that line never reached any digest."""
        from services.analytics import check_sla_breaches
        check_sla_breaches(self.mock_dojo)
        kwargs = self.mock_dojo.get_all_findings.call_args.kwargs
        self.assertEqual((kwargs.get('active_only'), kwargs.get('breached_only')), (True, True))
        self.assertEqual(kwargs.get('limit'), 5000)

    @patch('services.email_service.send_sla_breach_digest', return_value=True)
    def test_a_low_priority_breach_behind_the_line_reaches_the_digest(self, mock_send):
        from models.native import NativeEnvironment, NativeFinding, NativeProject, NativeTest
        today = datetime.now(timezone.utc).date()
        project = NativeProject(name='ops02-sla-digest')
        self.db.session.add(project)
        self.db.session.flush()
        environment = NativeEnvironment(product_id=project.id, name='main')
        self.db.session.add(environment)
        self.db.session.flush()
        test = NativeTest(environment_id=environment.id)
        self.db.session.add(test)
        self.db.session.flush()
        for n in range(2):     # the line: higher priority, not breached
            self.db.session.add(NativeFinding(test_id=test.id, title=f'fresh {n}', severity='High', active=True,
                                              priority=900, date=today, sla_expiration_date=today + timedelta(days=9)))
        self.db.session.add(NativeFinding(test_id=test.id, title='overdue', severity='High', active=True,
                                          priority=10, date=today - timedelta(days=30),
                                          sla_expiration_date=today - timedelta(days=3)))
        self.db.session.commit()

        from services.analytics import check_sla_breaches
        with patch('services.analytics.SLA_DIGEST_MAX_FINDINGS', 2, create=True), \
                patch('services.analytics._get_product_contacts',
                      return_value=[{'email': 'owner@example.com', 'name': 'Owner'}]):
            check_sla_breaches(self.app.config['DOJO_SERVICE'])

        mock_send.assert_called_once()
        args, _ = mock_send.call_args
        self.assertEqual(args[2], project.id)
        self.assertEqual([f['title'] for f in args[3]], ['overdue'])


if __name__ == '__main__':
    unittest.main()
