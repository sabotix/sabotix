"""BUG-08: every SMTP connection this app opens has a timeout.

Flask-Mail 0.10 calls `smtplib.SMTP(server, port)` without a timeout and never reads MAIL_TIMEOUT, so a mail server
that accepts the connection and then stops answering held the sending thread for as long as the operating system
allowed. `services.email_service.send_with_timeout` passes one. A fake `smtplib.SMTP` records what each send path
gave it: the application's client (from the boot environment or from the settings), both weekly report sends, and
the settings page's connection test.
"""
import os
import sys
import unittest
from datetime import date
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support

NOT_GIVEN = 'not given'


class FakeSMTP:
    """Stands in for smtplib.SMTP / SMTP_SSL: records the host, port and timeout of each connection."""
    opened = []

    def __init__(self, host='', port=0, local_hostname=None, timeout=NOT_GIVEN, **_kw):
        self.host, self.port, self.timeout = host, port, timeout
        self.sent = []
        FakeSMTP.opened.append(self)

    def set_debuglevel(self, level):
        pass

    def starttls(self, *args, **kwargs):
        pass

    def login(self, user, password):
        pass

    def sendmail(self, sender, recipients, body, *args):
        self.sent.append((sender, list(recipients)))

    def quit(self):
        pass


class _Settings:
    def __init__(self, values):
        self.values = values

    def get(self, key, default=None):
        return self.values.get(key, default)


class _FakeSMTPMixin:

    def setUp(self):
        FakeSMTP.opened = []
        for name in ('SMTP', 'SMTP_SSL'):
            patcher = patch(f'smtplib.{name}', FakeSMTP)
            patcher.start()
            self.addCleanup(patcher.stop)
        super().setUp()

    def timeouts(self):
        return [(c.host, c.timeout) for c in FakeSMTP.opened]


class ApplicationClientTest(_FakeSMTPMixin, unittest.TestCase):
    """`get_mail_client()`, which every notification, digest and AI review mail goes through."""

    def setUp(self):
        super().setUp()
        from flask import Flask
        from flask_mail import Mail
        self.app = Flask(__name__)
        self.app.config.update(MAIL_SERVER='boot.example.com', MAIL_PORT=25, MAIL_DEFAULT_SENDER='boot@example.com',
                               MAIL_SUPPRESS_SEND=False)
        self.app.config['MAIL'] = Mail(self.app)
        ctx = self.app.app_context()
        ctx.push()
        self.addCleanup(ctx.pop)

    def _send(self):
        from flask_mail import Message
        from services.email_service import get_mail_client
        get_mail_client().send(Message(subject='s', recipients=['to@example.com'], body='b'))

    def test_the_boot_client_has_the_timeout(self):
        self._send()
        self.assertEqual(self.timeouts(), [('boot.example.com', 30)])
        self.assertEqual(FakeSMTP.opened[0].sent, [('boot@example.com', ['to@example.com'])])

    def test_the_settings_client_has_the_timeout(self):
        self.app.config['SETTINGS_SERVICE'] = _Settings({
            'MAIL_SERVER': 'smtp.example.com', 'MAIL_PORT': '587', 'MAIL_USE_TLS': 'true',
            'MAIL_USERNAME': 'secops@example.com', 'MAIL_PASSWORD': 'p'})
        self._send()
        self.assertEqual(self.timeouts(), [('smtp.example.com', 30)])

    def test_missing_credentials_fall_back_to_the_boot_client_with_the_timeout(self):
        self.app.config['SETTINGS_SERVICE'] = _Settings({'MAIL_SERVER': 'smtp.example.com'})
        self._send()
        self.assertEqual(self.timeouts(), [('boot.example.com', 30)])

    def test_send_with_timeout_takes_the_clients_own_settings_and_ssl(self):
        from flask import Flask
        from flask_mail import Mail, Message
        from services.email_service import send_with_timeout
        other = Flask('other')
        other.config.update(MAIL_SERVER='ssl.example.com', MAIL_PORT=465, MAIL_USE_SSL=True)
        send_with_timeout(Mail(other), Message(subject='s', sender='a@example.com', recipients=['b@example.com']),
                          timeout=5)
        self.assertEqual(self.timeouts(), [('ssl.example.com', 5)])

    def test_suppressed_sends_open_no_connection(self):
        self.app.config['MAIL_SUPPRESS_SEND'] = True
        from flask_mail import Mail
        self.app.config['MAIL'] = Mail(self.app)
        self._send()
        self.assertEqual(self.timeouts(), [])


class ReportAndSmtpTestRouteTest(_FakeSMTPMixin, unittest.TestCase):
    """The weekly reports and /config/test/smtp build their own Flask-Mail client from the settings."""

    def setUp(self):
        super().setUp()
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, CACHE=None)
        self.client = self.app.test_client()
        from models import db
        from models.dashboard import User
        with self.app.app_context():
            admin = User(id='bug08-admin', name='Admin', email='bug08-admin@example.com')
            admin.role = 'admin'
            db.session.add(admin)
            db.session.commit()
            db.session.remove()

    def _settings(self, **extra):
        from services.settings_service import SettingsService
        values = {'MAIL_SERVER': 'smtp.example.com', 'MAIL_PORT': '587', 'MAIL_USE_TLS': 'true',
                  'MAIL_USERNAME': 'secops@example.com', 'MAIL_PASSWORD': 'p', 'APP_MODE': 'production', **extra}
        settings = SettingsService()
        for key, value in values.items():
            settings.set(key, value)
        self.app.config['SETTINGS_SERVICE'] = settings

    def test_the_weekly_manager_report(self):
        from services.report_service import ReportService
        with self.app.app_context():
            self._settings(MANAGER_REPORT_RECIPIENTS='manager@example.com')
            service = ReportService()
            with patch.object(service, 'generate_pdf_report', return_value=b'%PDF-fake'):
                self.assertTrue(service.send_weekly_report())
        self.assertEqual(self.timeouts(), [('smtp.example.com', 30)])
        self.assertEqual(FakeSMTP.opened[0].sent, [('secops@example.com', ['manager@example.com'])])

    def test_the_weekly_developer_report(self):
        from models import db
        from models.dashboard import User
        from models.native import NativeProduct, NativeProject, NativeProjectMember
        from services.report_service import ReportService
        with self.app.app_context():
            self._settings(ENABLE_DEV_REPORTS='true')
            portfolio = NativeProduct(name='bug08-portfolio')
            db.session.add(portfolio)
            db.session.flush()
            project = NativeProject(name='bug08-project', prod_type_id=portfolio.id)
            dev = User(id='bug08-dev', name='Dev', email='bug08-dev@example.com')
            dev.role = 'user'
            db.session.add_all([project, dev])
            db.session.flush()
            db.session.add(NativeProjectMember(product_id=project.id, user_id=dev.id, access_level='developer'))
            db.session.commit()
            findings = MagicMock()
            findings.get_findings_for_product.return_value = [
                {'severity': 'High', 'date': date.today(), 'sla_expiration_date': None}]
            self.app.config['DOJO_SERVICE'] = findings
            service = ReportService()
            with patch.object(service, 'generate_developer_report', return_value=b'%PDF-fake'):
                service.send_all_developer_reports()
            db.session.remove()
        self.assertEqual(self.timeouts(), [('smtp.example.com', 30)])
        self.assertEqual(FakeSMTP.opened[0].sent, [('secops@example.com', ['bug08-dev@example.com'])])

    def test_the_smtp_connection_test(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'bug08-admin'
            sess['_fresh'] = True
        response = self.client.post('/config/test/smtp', json={
            'MAIL_SERVER': 'smtp.test.example.com', 'MAIL_PORT': '587', 'MAIL_USERNAME': 'u@example.com',
            'MAIL_PASSWORD': 'p'})
        self.assertTrue(response.get_json()['success'], response.get_json())
        self.assertEqual(self.timeouts(), [('smtp.test.example.com', 10)])


if __name__ == '__main__':
    unittest.main()
