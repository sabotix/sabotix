import unittest
from unittest.mock import patch, MagicMock


def _fake_pdf():
    """The report's numbers and its PDF, stubbed. `send_weekly_report` gathers the numbers once and renders a PDF per
    recipient language (I18N-07); these tests are about the send, not the report."""
    from contextlib import ExitStack
    from services.report_service import ReportService
    stack = ExitStack()
    stack.enter_context(patch.object(ReportService, 'manager_report_context', return_value={}))
    stack.enter_context(patch.object(ReportService, 'render_manager_pdf', return_value=b"%PDF-fake"))
    return stack
from app import create_app
from models import db, User
from services.report_service import ReportService
from services.settings_service import SettingsService


class TestSendManagerReportNow(unittest.TestCase):

    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['CACHE'] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.client = self.app.test_client()

        db.create_all()

        self.admin = User(id="admin-test", name="Admin User", email="admin@example.com")
        self.admin.role = "admin"

        self.user = User(id="plain-user", name="Plain User", email="user@example.com")
        self.user.role = "user"

        db.session.add_all([self.admin, self.user])
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def login(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id)
            sess['_fresh'] = True

    def test_non_admin_cannot_send_manager_report_now(self):
        """Plain user is rejected by admin_required decorator."""
        self.login(self.user)
        res = self.client.post('/config/mail/send-manager-report-now', follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"You do not have permission", res.data)

    def test_send_manager_report_now_empty_recipients_flashes_error(self):
        """When MANAGER_REPORT_RECIPIENTS is empty, user gets an informative error flash."""
        self.login(self.admin)
        settings = SettingsService(self.app)
        settings.set('MANAGER_REPORT_RECIPIENTS', '')

        res = self.client.post('/config/mail/send-manager-report-now', follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"No manager report recipients configured", res.data)

    def test_send_manager_report_now_success(self):
        """Admin triggering send_manager_report_now with valid config succeeds."""
        self.login(self.admin)
        settings = SettingsService(self.app)
        settings.set('MANAGER_REPORT_RECIPIENTS', 'manager1@example.com, manager2@example.com')
        settings.set('MAIL_SERVER', 'smtp.example.com')
        settings.set('MAIL_USERNAME', 'secops@example.com')
        settings.set('MAIL_PASSWORD', 'secret')
        settings.set('APP_MODE', 'development')

        with _fake_pdf():
            res = self.client.post('/config/mail/send-manager-report-now', follow_redirects=True)
            self.assertEqual(res.status_code, 200)
            self.assertIn(b"Weekly report", res.data)

    def _failing_send_settings(self):
        settings = SettingsService(self.app)
        settings.set('MANAGER_REPORT_RECIPIENTS', 'manager1@example.com')
        settings.set('MAIL_SERVER', 'smtp.example.com')
        settings.set('MAIL_USERNAME', 'secops@example.com')
        settings.set('APP_MODE', 'development')

    def test_a_failed_manual_send_shows_a_reference_not_the_exception(self):
        """SEC-10 (9): the flash, the audit detail and the Mail page's "Last delivery" all used to carry the text."""
        from models.dashboard import AuditLog
        from tests.leak_helpers import FAKE_SECRET, assert_hidden, captured_logs
        self.login(self.admin)
        self._failing_send_settings()
        with _fake_pdf(), \
             patch('services.report_service.render_template',
                   side_effect=RuntimeError(f"535 auth failed for secops@example.com:{FAKE_SECRET}")), \
             captured_logs() as logs:
            res = self.client.post('/config/mail/send-manager-report-now', follow_redirects=True)
        page = res.get_data(as_text=True)
        self.assertNotIn(FAKE_SECRET, page)
        start = page.find('Failed to send weekly manager report')
        self.assertGreater(start, -1, 'the failure is not shown at all')
        reference = assert_hidden(self, page[start:start + 200], logs)
        row = AuditLog.query.filter_by(action='weekly_report_failed').one()
        self.assertNotIn(FAKE_SECRET, row.detail)
        self.assertIn(reference, row.detail)

    def test_a_failed_scheduled_send_audits_a_reference_not_the_exception(self):
        from models.dashboard import AuditLog
        from tests.leak_helpers import FAKE_SECRET, assert_hidden, captured_logs
        self._failing_send_settings()
        svc = ReportService(app=self.app)
        with _fake_pdf(), \
             patch('services.report_service.render_template',
                   side_effect=RuntimeError(f"535 auth failed for secops@example.com:{FAKE_SECRET}")), \
             captured_logs() as logs:
            self.assertFalse(svc.send_weekly_report(is_scheduled=True))
        row = AuditLog.query.filter_by(action='weekly_report_failed').one()
        assert_hidden(self, row.detail, logs, contains='Failed to send weekly manager report')

    def test_send_weekly_report_return_details_contract(self):
        """Verify return_details returns (bool, str, int) and default returns bool."""
        settings = SettingsService(self.app)
        settings.set('MANAGER_REPORT_RECIPIENTS', 'lead@example.com')
        settings.set('MAIL_SERVER', 'smtp.example.com')
        settings.set('MAIL_USERNAME', 'secops@example.com')
        settings.set('APP_MODE', 'development')

        svc = ReportService(app=self.app)
        with _fake_pdf():
            # Default call (backwards-compatible for scheduled job)
            success_bool = svc.send_weekly_report()
            self.assertIsInstance(success_bool, bool)
            self.assertTrue(success_bool)

            # return_details=True call
            success, msg, count = svc.send_weekly_report(return_details=True)
            self.assertTrue(success)
            self.assertEqual(count, 1)
            self.assertIn("Weekly report", msg)

    def test_update_settings_validates_and_filters_manager_report_recipients(self):
        """Invalid email addresses in MANAGER_REPORT_RECIPIENTS are filtered out with a warning flash."""
        self.login(self.admin)
        res = self.client.post('/config/settings/update', data={
            'MANAGER_REPORT_RECIPIENTS': 'valid.manager@company.com, not-an-email, another.valid@test.org',
            'active_category': 'mail'
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Ignored invalid email", res.data)

        settings = SettingsService(self.app)
        saved = settings.get('MANAGER_REPORT_RECIPIENTS')
        self.assertIn('valid.manager@company.com', saved)
        self.assertIn('another.valid@test.org', saved)
        self.assertNotIn('not-an-email', saved)

    def test_update_settings_valid_manager_report_recipients(self):
        """All valid email addresses are saved successfully."""
        self.login(self.admin)
        res = self.client.post('/config/settings/update', data={
            'MANAGER_REPORT_RECIPIENTS': 'alice@domain.com, bob@domain.com',
            'active_category': 'mail'
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)

        settings = SettingsService(self.app)
        self.assertEqual(settings.get('MANAGER_REPORT_RECIPIENTS'), 'alice@domain.com, bob@domain.com')

    def test_scheduled_weekly_report_audit_log_without_request_context(self):
        """Scheduled execution creates AuditLog entry with system sentinel without requiring request context."""
        from models.dashboard import AuditLog
        settings = SettingsService(self.app)
        settings.set('MANAGER_REPORT_RECIPIENTS', 'exec@company.com')
        settings.set('MAIL_SERVER', 'smtp.example.com')
        settings.set('MAIL_USERNAME', 'secops@example.com')
        settings.set('APP_MODE', 'development')

        svc = ReportService(app=self.app)
        with _fake_pdf():
            success = svc.send_weekly_report(is_scheduled=True)
            self.assertTrue(success)

        log = AuditLog.query.filter_by(action='weekly_report_sent').first()
        self.assertIsNotNone(log)
        self.assertEqual(log.user_name, 'Weekly report')
        self.assertEqual(log.user_role, 'system')
        self.assertIn('1 recipient', log.detail)

    def test_scheduled_weekly_report_failure_audit_log_without_request_context(self):
        """Scheduled failure creates weekly_report_failed AuditLog entry without request context."""
        from models.dashboard import AuditLog
        settings = SettingsService(self.app)
        settings.set('MANAGER_REPORT_RECIPIENTS', '')

        svc = ReportService(app=self.app)
        success = svc.send_weekly_report(is_scheduled=True)
        self.assertFalse(success)

        log = AuditLog.query.filter_by(action='weekly_report_failed').first()
        self.assertIsNotNone(log)
        self.assertEqual(log.user_name, 'Weekly report')
        self.assertIn('No manager report recipients', log.detail)

    def test_settings_page_displays_last_report_log(self):
        """Settings Mail page renders last delivery status from AuditLog."""
        from models.dashboard import AuditLog
        log_entry = AuditLog(
            user_id=None,
            user_name='Weekly report',
            user_email='system@scheduler',
            user_role='system',
            action='weekly_report_sent',
            detail='Sent to 2 recipient(s)'
        )
        db.session.add(log_entry)
        db.session.commit()

        self.login(self.admin)
        res = self.client.get('/config/settings/mail')
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Last delivery:", res.data)
        self.assertIn(b"Sent to 2 recipient(s)", res.data)

    def test_settings_page_contains_loading_state_and_modal_hooks(self):
        """Settings page renders preview/send button IDs and confirm modal hooks for non-blocking UI."""
        self.login(self.admin)
        res = self.client.get('/config/settings/mail')
        self.assertEqual(res.status_code, 200)
        self.assertIn(b'id="previewManagerReportBtn"', res.data)
        self.assertIn(b'id="openSendManagerReportModalBtn"', res.data)
        self.assertIn(b'id="sendManagerReportModal"', res.data)
        self.assertIn(b'id="sendManagerReportForm"', res.data)



