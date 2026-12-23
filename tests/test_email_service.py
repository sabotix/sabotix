
import unittest
from unittest.mock import MagicMock, patch
from flask import Flask
from flask_mail import Mail
import sys
import os

# Add project root to sys.path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services.email_service import send_scan_notification, send_stale_notification

class TestEmailService(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__, template_folder='../templates')
        self.app.config['DASHBOARD_URL'] = 'https://dashboard.example.com'
        self.app.config['MAIL_DEFAULT_SENDER'] = 'test@example.com'
        self.app.config['MAIL_SUPPRESS_SEND'] = True
        self.app.config['APP_MODE'] = 'production'  # Default to production for send tests
        
        self.mail = Mail(self.app)
        self.app.config['MAIL'] = self.mail
        
        self.app_context = self.app.app_context()
        self.app_context.push()

        # Register the SAME strftime/utc_to_ist filters app.py registers (not a
        # lenient hasattr-guarded stand-in) — a mismatched mock here is exactly
        # how the 'str' object has no attribute 'strftime' production bug (a
        # stringified scan_info['date'] hitting the real, unguarded filter)
        # went undetected by this file's tests.
        def utc_to_ist(dt):
            if not dt:
                return dt
            import pytz
            if not hasattr(dt, 'tzinfo'):
                return dt
            if dt.tzinfo is None:
                dt = pytz.utc.localize(dt)
            return dt.astimezone(pytz.timezone('Europe/Istanbul'))

        self.app.jinja_env.filters['utc_to_ist'] = utc_to_ist

        def _jinja2_filter_datetime(date, fmt=None):
            if not date:
                return ''
            return date.strftime(fmt)

        self.app.jinja_env.filters['strftime'] = _jinja2_filter_datetime

        # I18N-07: the templates are marked for translation and format dates by locale, as the real app does.
        from flask_babel import Babel
        from services.locale_service import enum_label, format_ldate, upper_locale
        Babel(self.app)
        self.app.jinja_env.filters['ldate'] = format_ldate
        self.app.jinja_env.filters['enum_label'] = enum_label
        self.app.jinja_env.filters['upper_locale'] = upper_locale

        # KC-03: the send funnel drops read-only-role addresses with one SELECT. This app has no database, and the
        # lookup is covered in tests/test_kc_03_manager_mail.py, so here it passes the list through.
        # ACCESS-R2: the same lookup covers deactivated accounts (tests/test_access_s1_s3.py covers it).
        patcher = patch('services.user_identity.drop_unmailable_role_emails',
                        side_effect=lambda emails: list(emails or []))
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        self.app_context.pop()

    # ── APP_MODE Suppression Tests ──

    def test_scan_notification_suppressed_in_development(self):
        """In development mode, scan emails should be suppressed (return True without sending)."""
        self.app.config['APP_MODE'] = 'development'
        
        users = [{'email': 'user@example.com', 'name': 'Test', 'role': 'Manager'}]
        scan_list = [{'scan_info': {'tool': 'Trivy'}, 'stats': {'new': 1}, 'findings': []}]
        
        result = send_scan_notification(users, 1, 'Product', scan_list)
        
        # Should return True (suppressed) without actually sending
        self.assertTrue(result)

    def test_stale_notification_suppressed_in_development(self):
        """In development mode, stale emails should be suppressed."""
        self.app.config['APP_MODE'] = 'development'
        
        from datetime import datetime
        users = [{'email': 'user@example.com'}]
        
        result = send_stale_notification(users, 1, 'Product', datetime.now())
        
        self.assertTrue(result)

    def test_scan_notification_sends_in_production(self):
        """In production mode, scan emails should actually be sent."""
        self.app.config['APP_MODE'] = 'production'

        from datetime import date
        users = [{'email': 'user@example.com', 'name': 'Test', 'role': 'Manager'}]
        scan_list = [{'scan_info': {'tool': 'Trivy', 'date': date(2026, 1, 1)}, 'stats': {'new': 1, 'active': 3, 'critical': 0, 'high': 1, 'closed': 0}, 'findings': [], 'closed_findings': []}]

        with patch('services.email_service.send_with_timeout') as mock_send:
            result = send_scan_notification(users, 1, 'Product', scan_list)

            self.assertTrue(result)
            self.assertEqual(mock_send.call_count, 1)

    def test_scan_notification_regression_string_date_renders_as_given(self):
        """A stringified scan_info['date'] (what NotificationService._gather_scan_details
        used to produce) crashed the old strftime filter, so the notification was
        lost. Since I18N-07 the template formats dates with `ldate`, which shows a
        string as it is: the notification goes out with the date as given."""
        self.app.config['APP_MODE'] = 'production'

        users = [{'email': 'user@example.com', 'name': 'Test', 'role': 'Manager'}]
        scan_list = [{'scan_info': {'tool': 'Trivy', 'date': '2026-01-01'}, 'stats': {'new': 1, 'active': 3, 'critical': 0, 'high': 1, 'closed': 0}, 'findings': [], 'closed_findings': []}]

        with patch('services.email_service.send_with_timeout') as mock_send:
            result = send_scan_notification(users, 1, 'Product', scan_list)

            self.assertTrue(result)
            self.assertIn('2026-01-01', mock_send.call_args.args[1].html)

    # ── No Recipients Tests ──

    def test_no_email_with_empty_users(self):
        """Should return False and not send if user list is empty.""" 
        result = send_scan_notification([], 1, 'Product', [{'scan_info': {'tool': 'X'}, 'stats': {'new': 0}, 'findings': []}])
        self.assertFalse(result)

    def test_no_email_with_missing_email_field(self):
        """Should return False if users have no email keys."""
        users = [{'name': 'NoEmail User'}]
        result = send_scan_notification(users, 1, 'Product', [{'scan_info': {'tool': 'X'}, 'stats': {'new': 0}, 'findings': []}])
        self.assertFalse(result)

    # ── No Mail Configured ──

    def test_no_mail_returns_false(self):
        """Should return False when MAIL is not configured."""
        self.app.config['MAIL'] = None
        
        users = [{'email': 'user@example.com'}]
        result = send_scan_notification(users, 1, 'Product', [])
        self.assertFalse(result)

    # ── Dashboard URL ──

    @patch('services.email_service.render_template')
    def test_dashboard_url_passed_to_template(self, mock_render):
        """DASHBOARD_URL should be passed to the email template."""
        mock_render.return_value = '<html></html>'
        
        users = [{'email': 'user@example.com'}]
        scan_list = [{'scan_info': {'tool': 'Test'}, 'stats': {'new': 0}, 'findings': []}]
        
        with patch('services.email_service.send_with_timeout'):
            send_scan_notification(users, 1, 'Product', scan_list)
        
        args, kwargs = mock_render.call_args
        self.assertEqual(kwargs.get('dashboard_url'), 'https://dashboard.example.com')

    @patch('services.email_service.render_template')
    def test_dashboard_url_fallback(self, mock_render):
        """Falls back to localhost if DASHBOARD_URL is not set."""
        self.app.config['DASHBOARD_URL'] = None
        mock_render.return_value = '<html></html>'
        
        users = [{'email': 'user@example.com'}]
        scan_list = [{'scan_info': {'tool': 'Test'}, 'stats': {'new': 0}, 'findings': []}]
        
        with patch('services.email_service.send_with_timeout'):
            send_scan_notification(users, 1, 'Product', scan_list)
        
        args, kwargs = mock_render.call_args
        self.assertEqual(kwargs.get('dashboard_url'), 'http://localhost:5001')

    # ── Active/Critical/High cards render as this scan's own tool's numbers ──

    def test_stats_active_critical_high_render_as_provided(self):
        """The 'active'/'critical'/'high' stat cards just render whatever
        NotificationService._gather_scan_details put in scan['stats'] — this
        scan's own tool's numbers (see _tool_severity_stats), not a
        product-wide total repeated under every tool's block. This confirms
        the template renders them correctly with plain (non-"(Product)") labels."""
        self.app.config['APP_MODE'] = 'production'
        users = [{'email': 'user@example.com', 'name': 'Test', 'role': 'Manager'}]
        scan_list = [{'scan_info': {'tool': 'Trivy', 'date': None}, 'stats': {'new': 1, 'active': 199, 'critical': 2, 'high': 5, 'closed': 0}, 'findings': [], 'closed_findings': []}]

        captured = {}
        def _capture_send(mail, msg, timeout=None):   # every send goes through send_with_timeout (BUG-08)
            captured['html'] = msg.html
        with patch('services.email_service.send_with_timeout', side_effect=_capture_send):
            send_scan_notification(users, 1, 'Product', scan_list)

        self.assertIn('199', captured['html'])
        # The labels are uppercased in the text (|upper_locale), not only by CSS a mail client may ignore (I18N-07).
        self.assertIn('TOTAL ACTIVE', captured['html'])
        self.assertIn('CRITICAL', captured['html'])
        self.assertIn('HIGH', captured['html'])
        self.assertNotIn('TOTAL ACTIVE (PRODUCT)', captured['html'].upper())
        self.assertNotIn('Critical (Product)', captured['html'])
        self.assertNotIn('High (Product)', captured['html'])

if __name__ == '__main__':
    unittest.main()
