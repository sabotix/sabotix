"""AIR-01 part 5: an empty MAIL_SERVER means mail is not configured, not "use smtp.gmail.com".

Before this, an installation that never set a mail server sent its mail to smtp.gmail.com:587 (the code's fallback,
twice: the boot client in app.py and get_mail_client). Now:
- the senders send nothing and return False (email service rule: True/False, never None), and no SMTP connection is
  opened;
- the boot-time client does not default to a public host either;
- migration 175 keeps mail working for an installation that really used the fallback (no server, but a username):
  it writes MAIL_SERVER=smtp.gmail.com (and MAIL_PORT=587 when that is empty too) explicitly, and says how many rows
  it wrote; an installation without a username gets nothing;
- Connected features shows the mail server as not configured.
"""
import logging
import os
import unittest
from unittest.mock import patch

from sqlalchemy import text

from tests import pg_support

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')


class MailNotConfiguredTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.settings = self.app.config['SETTINGS_SERVICE']

    def tearDown(self):
        from models import db
        db.session.remove()
        self.ctx.pop()

    def _unconfigured_but_with_a_login(self):
        self.settings.set('MAIL_SERVER', '')
        self.settings.set('MAIL_USERNAME', 'secops@example.com')
        self.settings.set('MAIL_PASSWORD', 'app-password', is_secret=True)
        self.settings.set('APP_MODE', 'production')

    def test_no_server_means_no_client_and_no_connection(self):
        from services import email_service
        self._unconfigured_but_with_a_login()
        with patch('smtplib.SMTP', side_effect=AssertionError('an SMTP connection was opened')), \
             patch('smtplib.SMTP_SSL', side_effect=AssertionError('an SMTP connection was opened')):
            self.assertIsNone(email_service.get_mail_client())
            sent = email_service.send_scan_notification(
                [{'email': 'dev@example.com', 'name': 'Dev'}], 1, 'demo',
                [{'scan_info': {'tool': 'Trivy'}, 'new_findings': [], 'closed_findings': []}])
        self.assertIs(sent, False)

    def test_the_boot_client_has_no_public_default(self):
        from app import create_app
        from services import email_service
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop('MAIL_SERVER', None)
            app = create_app()
        self.assertEqual(app.config['MAIL_SERVER'], '')
        with app.app_context():
            app.config['SETTINGS_SERVICE'] = None
            app.config['APP_MODE'] = 'production'
            self.assertIsNone(email_service.get_mail_client())
            app.config['APP_MODE'] = 'development'
            client = email_service.get_mail_client()
            self.assertIsInstance(client, email_service._UnconfiguredMail)
            with self.assertRaises(RuntimeError):
                client.send(object())

    def test_development_mode_stays_suppressed_and_connects_nowhere(self):
        """Organizer decision: the mode check comes first, as before -- a local installation without a mail server
        reports its notifications as suppressed (True), not failed."""
        from services import email_service
        self._unconfigured_but_with_a_login()
        self.settings.set('APP_MODE', 'development')
        with patch('smtplib.SMTP', side_effect=AssertionError('an SMTP connection was opened')), \
             patch('smtplib.SMTP_SSL', side_effect=AssertionError('an SMTP connection was opened')):
            sent = email_service.send_scan_notification(
                [{'email': 'dev@example.com', 'name': 'Dev'}], 1, 'demo',
                [{'scan_info': {'tool': 'Trivy'}, 'new_findings': [], 'closed_findings': []}])
        self.assertIs(sent, True)

    def test_a_configured_server_still_gets_a_client(self):
        from services import email_service
        self._unconfigured_but_with_a_login()
        self.settings.set('MAIL_SERVER', 'mail.internal.example')
        self.assertIsNotNone(email_service.get_mail_client())
        self.assertEqual(self.app.config['MAIL_SERVER'], 'mail.internal.example')

    def test_connected_features_shows_it_not_configured(self):
        from services.outbound_registry import evaluate
        self.settings.set('MAIL_SERVER', '')
        row = next(r for r in evaluate(self.settings) if r['key'] == 'smtp')
        self.assertEqual(row['state'], 'not_configured')
        self.assertNotIn('gmail', row['destination'])
        self.settings.set('MAIL_SERVER', 'mail.internal.example')
        self.settings.set('APP_MODE', 'production')
        row = next(r for r in evaluate(self.settings) if r['key'] == 'smtp')
        self.assertEqual((row['state'], row['destination']), ('on', 'mail.internal.example:587'))

    # -- migration 175 ------------------------------------------------------------------------------------------------

    def _rows(self):
        from models import db
        with db.engine.connect() as conn:
            return dict(conn.execute(text(
                "SELECT key, value FROM system_setting WHERE key IN ('MAIL_SERVER', 'MAIL_PORT')")).all())

    def _clear(self):
        from models import db
        with db.engine.begin() as conn:
            conn.execute(text("DELETE FROM system_setting WHERE key IN ('MAIL_SERVER', 'MAIL_PORT', 'MAIL_USERNAME')"))

    def _migrate(self):
        from services import migration_service
        with patch.dict(os.environ, {}, clear=False), \
             self.assertLogs(migration_service.logger, logging.INFO) as logs:
            for key in ('MAIL_SERVER', 'MAIL_PORT', 'MAIL_USERNAME'):
                os.environ.pop(key, None)
            migration_service._migrate_175_mail_server_explicit(self.app)
        return ' '.join(logs.output)

    def test_migration_175_writes_the_fallback_where_it_was_used(self):
        self._clear()
        self.settings.set('MAIL_USERNAME', 'secops@example.com')
        log = self._migrate()
        self.assertEqual(self._rows(), {'MAIL_SERVER': 'smtp.gmail.com', 'MAIL_PORT': '587'})
        self.assertIn('2 setting row(s)', log)

    def test_migration_175_keeps_a_port_that_was_set(self):
        self._clear()
        self.settings.set('MAIL_USERNAME', 'secops@example.com')
        self.settings.set('MAIL_PORT', '465')
        log = self._migrate()
        self.assertEqual(self._rows(), {'MAIL_SERVER': 'smtp.gmail.com', 'MAIL_PORT': '465'})
        self.assertIn('1 setting row(s)', log)

    def test_migration_175_leaves_installations_without_a_username_alone(self):
        self._clear()
        log = self._migrate()
        self.assertEqual(self._rows(), {})
        self.assertIn('0 setting row(s)', log)

    def test_migration_175_leaves_a_configured_server_alone(self):
        self._clear()
        self.settings.set('MAIL_USERNAME', 'secops@example.com')
        self.settings.set('MAIL_SERVER', 'mail.internal.example')
        self._migrate()
        self.assertEqual(self._rows(), {'MAIL_SERVER': 'mail.internal.example'})
