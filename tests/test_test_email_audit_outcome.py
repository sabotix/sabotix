"""The project test email's audit row is written after the outcome and says what happened (review round 5).

`POST /config/products/test-email` used to audit "Sent test notification email" before it looked for recipients, so a
mail nobody could receive, a failed send and an exception all left a row claiming it was sent.
"""
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support
from tests.leak_helpers import FAKE_SECRET, assert_hidden, captured_logs

PROJECT_ID = 9701
URL = '/config/products/test-email'
ACTIONS = ('test_email', 'test_email_not_sent', 'test_email_failed')


class TestEmailAuditOutcome(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.app.config["CACHE"] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import User, db
        db.create_all()
        self.db = db
        self.admin = User(id='tea-admin', name='Tea Admin', email='tea-admin@example.test')
        self.admin.role = 'admin'
        self.dev = User(id='tea-dev', name='Tea Dev', email='tea-dev@example.test')
        self.dev.role = 'user'
        db.session.add_all([self.admin, self.dev])
        db.session.commit()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.admin.id
            sess['_fresh'] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def post(self, grantees, *, send=True, send_side_effect=None):
        product = SimpleNamespace(id=PROJECT_ID, name='tea-project', product_manager=None, technical_contact=None)
        findings = MagicMock()
        findings.get_product_by_id.return_value = product
        findings.get_latest_scan_details.return_value = None
        self.app.config['FINDINGS_SERVICE'] = findings
        with patch('services.access_service.get_all_grantees_for_product', return_value=grantees), \
                patch('services.email_service.send_scan_notification', return_value=send,
                      side_effect=send_side_effect) as sender:
            res = self.client.post(URL, data={'product_id': str(PROJECT_ID)})
        self.assertEqual(res.status_code, 302)
        return sender

    def flashes(self):
        with self.client.session_transaction() as sess:
            return [message for _, message in sess.pop('_flashes', [])]

    def rows(self):
        from models.dashboard import AuditLog
        self.db.session.rollback()
        self.db.session.expire_all()
        return (self.db.session.query(AuditLog).filter(AuditLog.action.in_(ACTIONS))
                .order_by(AuditLog.id).all())

    def only_row(self):
        rows = self.rows()
        self.assertEqual(len(rows), 1, [r.action for r in rows])
        return rows[0]

    def test_a_sent_mail_audits_sent_with_a_count_and_no_address(self):
        sender = self.post([(self.dev.id, 'developer')])
        sender.assert_called_once()
        row = self.only_row()
        self.assertEqual(row.action, 'test_email')
        self.assertEqual(row.target_id, str(PROJECT_ID))
        self.assertIn('Sent test notification email', row.detail)
        self.assertIn('1 recipient(s)', row.detail)
        self.assertNotIn('@', row.detail)
        self.assertEqual(row.user_email, self.admin.email)

    def test_nobody_who_can_receive_it_audits_not_sent(self):
        # A read-only (manager) grantee is listed but the sender never mails it.
        self.dev.role = 'manager'
        self.db.session.commit()
        self.post([(self.dev.id, 'developer')])
        self.assertEqual(self.flashes(), ['No test email was sent: none of the recipients can receive it.'])
        row = self.only_row()
        self.assertEqual(row.action, 'test_email_not_sent')
        self.assertNotIn('Sent test', row.detail)

    def test_the_sender_returning_false_audits_failed_not_sent(self):
        self.post([(self.dev.id, 'developer')], send=False)
        self.assertEqual(self.flashes(), ['Failed to send email. Check logs.'])
        row = self.only_row()
        self.assertEqual(row.action, 'test_email_failed')
        self.assertNotIn('Sent test', row.detail)

    def test_no_owners_audits_not_sent(self):
        sender = self.post([])
        sender.assert_not_called()
        row = self.only_row()
        self.assertEqual(row.action, 'test_email_not_sent')
        self.assertIn('no owners', row.detail)

    def test_an_exception_audits_failed_with_a_reference_and_no_text(self):
        with captured_logs() as logs:
            self.post([(self.dev.id, 'developer')],
                      send_side_effect=RuntimeError(f'smtp login failed with {FAKE_SECRET}'))
        flashed = ' '.join(self.flashes())
        row = self.only_row()
        self.assertEqual(row.action, 'test_email_failed')
        self.assertNotIn('Sent test', row.detail)
        reference = assert_hidden(self, row.detail, logs)
        self.assertNotIn(FAKE_SECRET, flashed)
        self.assertIn(reference, flashed)

    def test_a_request_without_a_project_audits_nothing(self):
        res = self.client.post(URL, data={})
        self.assertEqual(res.status_code, 302)
        self.assertEqual(self.rows(), [])


if __name__ == '__main__':
    unittest.main()
