"""CHAT-WEBHOOK-SSRF: a project maintainer's Slack/Teams webhook address is a server-side request.

Before: the save checked only `_is_safe_url` (literal `127.0.0.1`, `localhost`, dotted RFC 1918 prefixes), and the post
followed redirects and logged the answer's body. Now the save also runs the host check (`netcheck.check_host`, any IP
form, what a name resolves to), and the post checks the address again, follows no redirect and logs only a status code.
No test here reaches DNS: `getaddrinfo` is a stub that answers for the names below and fails for every other one.
"""
import logging
import os
import socket
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support

SECRET_PATH = 'T000/B000/s3cr3tPathToken'
SLACK_URL = f'https://hooks.slack.com/services/{SECRET_PATH}'
TEAMS_URL = ('https://prod-00.westeurope.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke'
             '?api-version=2016-06-01&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig=s3cr3tQuerySig')
REMOTE_BODY = 'remote-body-text-that-must-not-be-logged'

#: name -> addresses the stub resolver answers with.
DNS = {
    'hooks.slack.com': ['52.0.0.10'],
    'prod-00.westeurope.logic.azure.com': ['20.0.0.20'],
    'loopback.example.com': ['127.0.0.1'],
    'metadata.example.com': ['169.254.169.254'],
    'mixed.example.com': ['52.0.0.11', '127.0.0.1'],
    'aws6.example.com': ['fd00:ec2::254'],
    'private.example.com': ['10.1.2.3'],
}


def stub_getaddrinfo(table):
    def resolve(host, port, *args, **kwargs):
        if host not in table:
            raise socket.gaierror(socket.EAI_NONAME, 'not in the stub')
        return [(socket.AF_INET6 if ':' in ip else socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '',
                 (ip, port)) for ip in table[host]]
    return resolve


def dns(table=None):
    from services.integrations import netcheck
    return patch.object(netcheck.socket, 'getaddrinfo', side_effect=stub_getaddrinfo(table or DNS))


#: Each refused at save and at send. (url, why)
REFUSED_LITERALS = [
    ('https://127.0.0.2/x', 'loopback other than 127.0.0.1'),
    ('https://127.1/x', 'short IPv4 form'),
    ('https://2130706433/x', 'decimal IPv4 form'),
    ('https://0x7f.0.0.1/x', 'hex IPv4 form'),
    ('https://[fd00::1]/x', 'IPv6 unique-local literal'),
    ('https://[::ffff:7f00:1]/x', 'IPv4-mapped loopback'),
    ('https://[::ffff:a00:1]/x', 'IPv4-mapped RFC 1918'),
    ('https://[::1]/x', 'IPv6 loopback'),
    ('https://169.254.169.254/latest/meta-data/', 'metadata address'),
    ('https://[fe80::1]/x', 'IPv6 link-local'),
    ('https://0.0.0.0/x', 'unspecified'),
    ('https://10.0.0.1/x', 'RFC 1918 literal'),
    ('https://localhost/x', 'localhost'),
    ('https://foo.localhost/x', '*.localhost'),
    ('https://metadata.google.internal/x', 'metadata name'),
    ('https://hooks.slack.com@127.0.0.1/x', 'credential part hiding the host'),
]
REFUSED_BY_RESOLUTION = [
    ('https://loopback.example.com/x', 'name resolving to 127.0.0.1'),
    ('https://metadata.example.com/x', 'name resolving to 169.254.169.254'),
    ('https://mixed.example.com/x', 'one of the answers is loopback'),
    ('https://aws6.example.com/x', 'name resolving to the AWS IPv6 metadata address'),
]


class WebhookAddressRefusalTest(unittest.TestCase):

    def test_every_listed_form_is_refused(self):
        from services.chat_notification_service import webhook_address_refusal
        with dns():
            for url, why in REFUSED_LITERALS + REFUSED_BY_RESOLUTION:
                with self.subTest(why=why):
                    self.assertTrue(webhook_address_refusal(url), url)

    def test_slack_and_teams_addresses_pass(self):
        from services.chat_notification_service import webhook_address_refusal
        with dns():
            self.assertEqual(webhook_address_refusal(SLACK_URL), '')
            self.assertEqual(webhook_address_refusal(TEAMS_URL), '')

    def test_a_name_resolving_to_a_private_address_still_passes(self):
        """The policy for private host names is unchanged (an owner decision); only literals are refused."""
        from services.chat_notification_service import webhook_address_refusal
        with dns():
            self.assertEqual(webhook_address_refusal('https://private.example.com/x'), '')


class SendTest(unittest.TestCase):

    def _send(self, fn, url, status=200, post_side_effect=None, table=None):
        response = MagicMock(status_code=status, text=REMOTE_BODY)
        with patch('services.chat_notification_service.is_production_mode', return_value=True), \
                patch('services.chat_notification_service.requests.post', return_value=response,
                      side_effect=post_side_effect) as post, \
                dns(table), \
                self.assertLogs('services.chat_notification_service', level='DEBUG') as logs:
            result = fn(url, 'Title', 'Message')
        text = '\n'.join(logs.output)
        for secret in (SECRET_PATH, 's3cr3tQuerySig', '/workflows/abc', REMOTE_BODY):
            self.assertNotIn(secret, text)
        return result, post, text

    def _senders(self):
        from services.chat_notification_service import send_slack_notification, send_teams_notification
        return (('slack', send_slack_notification, SLACK_URL), ('teams', send_teams_notification, TEAMS_URL))

    def test_a_valid_address_is_posted_without_following_redirects(self):
        for name, fn, url in self._senders():
            with self.subTest(channel=name):
                result, post, _ = self._send(fn, url)
                self.assertTrue(result)
                post.assert_called_once()
                self.assertEqual(post.call_args.args[0], url)
                self.assertIs(post.call_args.kwargs['allow_redirects'], False)

    def test_a_redirect_is_a_failed_delivery_and_is_not_followed(self):
        for name, fn, url in self._senders():
            for status in (301, 302, 307, 308):
                with self.subTest(channel=name, status=status):
                    result, post, text = self._send(fn, url, status=status)
                    self.assertFalse(result)
                    post.assert_called_once()
                    self.assertIn(f'HTTP {status}', text)

    def test_a_failed_answer_logs_the_status_code_only(self):
        for name, fn, url in self._senders():
            with self.subTest(channel=name):
                result, _, text = self._send(fn, url, status=500)
                self.assertFalse(result)
                self.assertIn('HTTP 500', text)

    def test_an_exception_logs_its_class_not_its_text(self):
        import requests
        for name, fn, url in self._senders():
            with self.subTest(channel=name):
                error = requests.exceptions.ConnectionError(f'HTTPSConnectionPool: {url} {REMOTE_BODY}')
                result, _, text = self._send(fn, url, post_side_effect=error)
                self.assertFalse(result)
                self.assertIn('ConnectionError', text)

    def test_a_name_that_now_resolves_inside_is_refused_before_the_post(self):
        """DNS can change after the save: the post checks the stored address again."""
        rebound = dict(DNS, **{'hooks.slack.com': ['127.0.0.1'],
                               'prod-00.westeurope.logic.azure.com': ['169.254.169.254']})
        for name, fn, url in self._senders():
            with self.subTest(channel=name):
                result, post, _ = self._send(fn, url, table=rebound)
                self.assertFalse(result)
                post.assert_not_called()

    def test_a_stored_literal_address_is_refused_before_the_post(self):
        from services.chat_notification_service import send_slack_notification
        for url, why in REFUSED_LITERALS:
            with self.subTest(why=why):
                result, post, _ = self._send(send_slack_notification, url)
                self.assertFalse(result)
                post.assert_not_called()


class SaveTest(unittest.TestCase):
    """The maintainer-writable route refuses each form and keeps the stored address."""

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(cls.app)
        from models import db
        from models.dashboard import User
        from models.native import NativeProduct, NativeProject, NativeProjectMember
        cls.db = db
        user = User(id='chat-ssrf-maint', name='Maintainer', email='maint@example.com')
        user.role = 'user'
        db.session.add(user)
        product_type = NativeProduct(name='ChatSsrfType')
        db.session.add(product_type)
        db.session.flush()
        project = NativeProject(name='chat-ssrf-project', prod_type_id=product_type.id)
        db.session.add(project)
        db.session.flush()
        db.session.add(NativeProjectMember(product_id=project.id, user_id=user.id, access_level='maintainer'))
        db.session.commit()
        cls.project_id = project.id
        cls.user_id = user.id

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    def setUp(self):
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.user_id
            sess['_fresh'] = True

    def _post(self, slack='', teams=''):
        with dns():
            return self.client.post(f'/config/products/{self.project_id}/notifications',
                                    data={'threshold_severity': 'info', 'slack_webhook_url': slack,
                                          'teams_webhook_url': teams})

    def _stored(self):
        from models.native import NativeNotificationConfig
        self.db.session.expire_all()
        config = self.db.session.query(NativeNotificationConfig).filter_by(product_id=self.project_id).first()
        return (config.slack_webhook_url, config.teams_webhook_url) if config else (None, None)

    def test_slack_and_teams_addresses_save(self):
        response = self._post(slack=SLACK_URL, teams=TEAMS_URL)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self._stored(), (SLACK_URL, TEAMS_URL))

    def test_every_listed_form_is_refused(self):
        self._post(slack=SLACK_URL, teams=TEAMS_URL)
        for url, why in REFUSED_LITERALS + REFUSED_BY_RESOLUTION:
            for field in ('slack', 'teams'):
                with self.subTest(why=why, field=field):
                    response = self._post(**{field: url})
                    self.assertEqual(response.status_code, 302)
                    self.assertEqual(self._stored(), (SLACK_URL, TEAMS_URL), url)
                    with self.client.session_transaction() as sess:
                        flashes = sess.pop('_flashes', [])
                    self.assertTrue(any(category == 'danger' for category, _ in flashes), flashes)


if __name__ == '__main__':
    unittest.main()
