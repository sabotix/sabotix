"""I18N-07, third part: chat notifications and the AI review e-mail.

Slack and Teams messages go to a channel, not a person: they are written in the admin's default language, whatever
language the request or job that sends them is in. The AI review result e-mail is built in a background job, so it
goes through the same per-recipient-language send as the other notification e-mails.

The Turkish text comes from a test catalog compiled at run time (tests/test_i18n_notifications.py).
"""
import os
import socket
import sys
import unittest
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import test_i18n_notifications as notifications


@pytest.fixture(autouse=True)
def public_dns(monkeypatch):
    """The chat post checks the webhook's host first (CHAT-WEBHOOK-SSRF); answer it without asking real DNS."""
    from services.integrations import netcheck

    def resolve(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', ('52.0.0.10', port))]
    monkeypatch.setattr(netcheck.socket, 'getaddrinfo', resolve)

CHAT_TR = {
    'Stale Scan Alert: %(name)s': 'Eski tarama uyarısı: %(name)s',
    "Project '%(name)s' has not received scan updates since %(date)s.":
        "'%(name)s' projesine %(date)s tarihinden beri tarama gelmedi.",
    'View Details': 'Ayrıntıları gör',
    'Scan Alert: %(name)s': 'Tarama uyarısı: %(name)s',
    'Awaiting-fix acceptance ended: a fix is published': 'Düzeltme bekleyen kabul sona erdi (test)',
    'AI Review: %(action)s %(status)s — %(title)s': 'AI inceleme: %(action)s %(status)s — %(title)s',
    'False Positive': 'Yanlış pozitif',
    'Decision Verified': 'Karar doğrulandı',
    'AI Review Confirmation': 'AI inceleme onayı',
}


class _ChatCase(notifications._AppCase):

    def setUp(self):
        with patch.dict(notifications.TEST_TR, CHAT_TR):
            super().setUp()

    def _default(self, locale):
        from services.branding_service import BrandingService
        self.settings.set('DEFAULT_LOCALE', locale)
        BrandingService.invalidate_cache()


class ChatTest(_ChatCase):

    def test_chat_text_is_in_the_default_language_not_the_senders(self):
        from flask_babel import force_locale
        from services.chat_notification_service import scan_import_message, stale_scan_message
        self._default('tr')
        with force_locale('en'):   # an English user's request, or a job, is sending
            title, message = stale_scan_message('contoso', datetime(2026, 9, 1))
            scan_title, _scan = scan_import_message('contoso', 2)
        self.assertEqual(title, 'Eski tarama uyarısı: contoso')
        self.assertEqual(message, "'contoso' projesine 1 Eyl 2026 tarihinden beri tarama gelmedi.")
        self.assertEqual(scan_title, 'Tarama uyarısı: contoso')
        self._default('en')
        with force_locale('tr'):
            title, message = stale_scan_message('contoso', datetime(2026, 9, 1))
        self.assertEqual((title, message),
                         ('Stale Scan Alert: contoso',
                          "Project 'contoso' has not received scan updates since Sep 1, 2026."))

    def test_the_link_label_of_slack_and_teams_follows_the_default_language(self):
        from flask_babel import force_locale
        from services.chat_notification_service import send_slack_notification, send_teams_notification
        self._default('tr')
        response = MagicMock(status_code=200)
        with patch('services.chat_notification_service.is_production_mode', return_value=True), \
                patch('services.chat_notification_service.requests.post', return_value=response) as post, \
                force_locale('en'):
            self.assertTrue(send_slack_notification('https://hooks.example/s', 't', 'm', link='https://x/1'))
            self.assertTrue(send_teams_notification('https://hooks.example/t', 't', 'm', link='https://x/1'))
        slack, teams = (c.kwargs['json'] for c in post.call_args_list)
        self.assertIn('<https://x/1|Ayrıntıları gör>', slack['text'])
        self.assertEqual(teams['potentialAction'][0]['name'], 'Ayrıntıları gör')

    def test_no_fix_message_keeps_its_markdown_and_names(self):
        from services.chat_notification_service import no_fix_reopened_message
        self._default('tr')
        title, message = no_fix_reopened_message('lodash', 'npm', '4.17.21', '4.17.20', 'Prototype pollution', 'High')
        self.assertEqual(title, 'Düzeltme bekleyen kabul sona erdi: lodash')   # not in the test catalog: the real one
        lines = message.split('\n')
        self.assertEqual(lines[0], '🔓 *Düzeltme bekleyen kabul sona erdi (test)*')
        self.assertIn('`lodash` (npm)', lines[1])
        self.assertIn('`4.17.21`', lines[2])
        self.assertIn('Prototype pollution', lines[3])


class AIReviewEmailTest(_ChatCase):

    def test_each_recipient_reads_the_ai_review_in_their_language(self):
        from services.ai_review_service import _send_result_email
        finding = SimpleNamespace(id=42, title='SQL injection in login', severity='High', file_path='app.py',
                                  test=None)
        self.assertTrue(_send_result_email(self.app, finding, 'false_p', 'confirmed', 'Looks right.',
                                           'Ayse@Example.com', 'Ayse', 'contoso', False))
        (msg,) = self.sent
        self.assertEqual(msg.recipients, ['Ayse@Example.com'])
        self.assertEqual(msg.subject, f'[{self._site()}] AI inceleme: Yanlış pozitif Karar doğrulandı — '
                                      f'SQL injection in login')
        self.assertIn('AI inceleme onayı', msg.html)
        self.assertIn(self._site(), msg.html, 'the instance name, not a fixed product name')
        self.assertNotIn('SecOps AI Review system', msg.html)

    def test_an_english_recipient_gets_english(self):
        from services.ai_review_service import _send_result_email
        finding = SimpleNamespace(id=43, title='XSS', severity='Medium', file_path=None, test=None)
        self.assertTrue(_send_result_email(self.app, finding, 'risk_accepted', 'flagged', 'No.',
                                           'bob@example.com', 'Bob', 'contoso', False))
        (msg,) = self.sent
        self.assertEqual(msg.subject, f'[{self._site()}] AI Review: Risk Accepted Decision Overturned — XSS')


if __name__ == '__main__':
    unittest.main()
