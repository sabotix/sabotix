"""SEC-11: the CWE-201 instances Fortify still reported after 0.7.7, fixed the SEC-10 way.

- Manual scans: the "could not start" and "queued" flashes carried `job.error` / the dispatcher's reason, which can
  come from an exception (routes/manual_scans.py run_scan_submit, retry_job). The flash is now fixed text; the reason
  goes to the log, and why a scan failed stays on its own page.
- Connection tests (SMTP, Keycloak, Google AI Studio, custom endpoint, OpenRouter) answered with `str(e)`. They now
  name the kind of problem and a reference (`utils.errors.describe_connection_failure`). Google's URL used to carry
  the API key in its query string, so its `requests` error text could hand the key back. GOOGLE-KEY-LOG moved the key
  into the `x-goog-api-key` header, and the Google and custom-endpoint tests log the exception's class only.
Each case raises an exception carrying a fake secret and checks it reaches the log, never the person.
"""
import logging
import os
import smtplib
import socket
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import requests

from models import db
from tests.leak_helpers import FAKE_SECRET, REFERENCE, assert_hidden, captured_logs
from tests.manual_scan_test_utils import ManualScanTestBase


def _flashes(client):
    with client.session_transaction() as sess:
        return [message for _category, message in sess.get('_flashes', [])]


class ManualScanFlashTest(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        # Another test may leave the root logger at WARNING; the INFO line these tests look for must still be
        # captured (captured_logs lowers the root level for its own duration).
        root = logging.getLogger()
        self.addCleanup(root.setLevel, root.level)
        root.setLevel(logging.WARNING)
        self.enable_manual_scans()
        self.job = self.enqueue(scanners=['Trivy'])
        db.session.commit()

    def _submit(self, dispatch):
        self.login(self.maintainer.id)
        with patch('routes.manual_scans.scm.prepare_and_enqueue', return_value=self.job), \
                patch('routes.manual_scans.runner.dispatch_job', side_effect=dispatch), \
                captured_logs(level=10) as logs:
            response = self.client.post('/scans/run', data={
                'environment_id': str(self.environment.id), 'ref': 'main', 'scanner': 'Trivy'})
        self.assertEqual(response.status_code, 302)
        return ' '.join(_flashes(self.client)), logs

    def test_a_failed_start_does_not_flash_the_error(self):
        from services import manual_scan_service as ms

        def dispatch(session, job, settings=None):
            job.status = ms.FAILED
            job.error = f'callback URL https://ci:{FAKE_SECRET}@internal is unreachable'
            return {'job_id': job.id, 'dispatched': False, 'reason': job.error}
        shown, _logs = self._submit(dispatch)
        self.assertNotIn(FAKE_SECRET, shown)
        self.assertIn(f'Scan #{self.job.id} could not start; the scan page shows why.', shown)

    def test_a_queued_scan_does_not_flash_the_reason_and_the_log_keeps_it(self):
        def dispatch(session, job, settings=None):
            return {'job_id': job.id, 'dispatched': False, 'reason': f'dispatch error: {FAKE_SECRET}'}
        shown, logs = self._submit(dispatch)
        self.assertNotIn(FAKE_SECRET, shown)
        self.assertIn('It is queued and will be dispatched by the next reconcile pass.', shown)
        self.assertTrue(any(FAKE_SECRET in line for line in logs))

    def test_a_retry_that_is_queued_does_not_flash_the_reason(self):
        self.login(self.maintainer.id)
        with patch('routes.manual_scans.ms.reset_for_manual_retry', return_value=True), \
                patch('routes.manual_scans.runner.dispatch_job',
                      return_value={'dispatched': False, 'reason': f'kube said {FAKE_SECRET}'}), \
                captured_logs(level=10) as logs:
            response = self.client.post(f'/scans/{self.job.id}/retry')
        self.assertEqual(response.status_code, 302)
        shown = ' '.join(_flashes(self.client))
        self.assertNotIn(FAKE_SECRET, shown)
        self.assertIn('is queued for retry; the next reconcile pass dispatches it.', shown)
        self.assertTrue(any(FAKE_SECRET in line for line in logs))


class ConnectionTestAnswersTest(unittest.TestCase):

    def setUp(self):
        from tests import pg_support
        pg_support.reset_schema()
        from app import create_app
        from models import User
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        admin = User(id='sec11-admin', name='Admin', email='admin@sec11.test'); admin.role = 'admin'
        db.session.add(admin); db.session.commit()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = admin.id; sess['_fresh'] = True

    def tearDown(self):
        db.session.remove()
        self.ctx.pop()

    def _post(self, path, payload, **patches):
        with captured_logs() as logs:
            with patch.multiple('requests', **patches) if patches else _nothing():
                response = self.client.post(path, json=payload)
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertFalse(body['success'])
        return body['message'], logs

    def test_smtp(self):
        with patch('services.email_service.send_with_timeout', side_effect=smtplib.SMTPAuthenticationError(535, FAKE_SECRET.encode())), \
                captured_logs() as logs:
            body = self.client.post('/config/test/smtp', json={'MAIL_SERVER': 'smtp.example.com',
                                                               'MAIL_USERNAME': 'u', 'MAIL_PASSWORD': 'p'}).get_json()
        assert_hidden(self, body['message'], logs, contains='The SMTP server rejected the user name or password.')

    def test_keycloak(self):
        with patch('routes.config._is_safe_url', return_value=True):
            message, logs = self._post('/config/test/keycloak',
                                       {'KEYCLOAK_URL': 'https://kc.example.com', 'KEYCLOAK_REALM': 'r'},
                                       get=_raises(requests.exceptions.ConnectTimeout(f'https://kc/{FAKE_SECRET}')))
        assert_hidden(self, message, logs, contains='Keycloak did not answer in time (timeout).')

    def _assert_class_only(self, message, logs, *, contains, exc_class):
        """GOOGLE-KEY-LOG: the secret reaches neither the person nor the log (text or traceback); the log keeps the
        exception's class under the reference that was shown."""
        self.assertNotIn(FAKE_SECRET, message)
        self.assertIn(contains, message)
        reference = REFERENCE.search(message)
        self.assertIsNotNone(reference, message)
        self.assertFalse([line for line in logs if FAKE_SECRET in line])
        self.assertTrue(any(reference.group(1) in line and exc_class in line for line in logs), logs)

    def test_google_ai_studio_never_returns_or_logs_its_key(self):
        sent = {}

        def post(url, **kwargs):
            sent['url'], sent['headers'] = url, kwargs.get('headers') or {}
            raise requests.exceptions.ConnectionError(
                f'HTTPSConnectionPool: Max retries exceeded with url: /v1beta/models/m:generateContent?key={FAKE_SECRET}')

        message, logs = self._post('/config/test/ai-review',
                                   {'provider': 'google', 'GOOGLE_AI_STUDIO_API_KEY': FAKE_SECRET}, post=post)
        self._assert_class_only(message, logs, contains='Google AI Studio: connection refused or host unreachable.',
                                exc_class='ConnectionError')
        self.assertNotIn(FAKE_SECRET, sent['url'])
        self.assertEqual(sent['headers'].get('x-goog-api-key'), FAKE_SECRET)

    def test_custom_endpoint(self):
        message, logs = self._post('/config/test/ai-review',
                                   {'provider': 'custom', 'CUSTOM_OPENAI_ENDPOINT': 'https://llm.example.com/v1',
                                    'CUSTOM_OPENAI_API_KEY': 'k', 'CUSTOM_OPENAI_MODEL': 'm'},
                                   post=_raises(requests.exceptions.SSLError(FAKE_SECRET)))
        self._assert_class_only(message, logs, contains='The custom endpoint: TLS failed (certificate or protocol).',
                                exc_class='SSLError')

    def test_openrouter(self):
        message, logs = self._post('/config/test/ai-review', {'OPENAI_API_KEY': 'k'},
                                   post=_raises(ValueError(FAKE_SECRET)))
        assert_hidden(self, message, logs, contains='OpenRouter returned an answer that could not be read.')


class DescribeConnectionFailureTest(unittest.TestCase):

    def _describe(self, exc):
        from utils.errors import describe_connection_failure
        with captured_logs():
            return describe_connection_failure('T', exc, 'X')

    def test_kinds(self):
        cases = (
            (smtplib.SMTPRecipientsRefused({'a@b': (550, b'no')}), 'X refused the sender or recipient address.'),
            (smtplib.SMTPServerDisconnected('gone'), 'X answered with an SMTP error.'),
            (socket.timeout('t'), 'X did not answer in time (timeout).'),
            (socket.gaierror(-2, 'Name or service not known'), 'X: the host name could not be resolved (DNS).'),
            (requests.exceptions.ConnectionError(socket.gaierror(-2, 'nope')),
             'X: the host name could not be resolved (DNS).'),
            (ConnectionRefusedError(111, 'refused'), 'X: connection refused or host unreachable.'),
            (requests.exceptions.InvalidURL('bad'), 'X: the request failed.'),
            (RuntimeError('?'), 'X: unexpected error during the test.'),
        )
        for exc, expected in cases:
            with self.subTest(type(exc).__name__):
                text = self._describe(exc)
                self.assertTrue(text.startswith(expected), text)
                self.assertRegex(text, r'\(reference [0-9a-f]{12}\)$')


def _raises(exc):
    def call(*_args, **_kwargs):
        raise exc
    return call


class _nothing:
    def __enter__(self):
        return None

    def __exit__(self, *exc):
        return False


if __name__ == '__main__':
    unittest.main()
