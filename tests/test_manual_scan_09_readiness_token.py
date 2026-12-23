"""MANUAL-SCAN-09: an unusable Kubernetes credential is a blocked readiness check, not a 500.

With MANUAL_SCAN_K8S_API_URL set, `k8s_scan_job_service.default_client()` refuses a token file it cannot read, an
empty one, a missing CA file, or no token file at all (`ManualScanConflict`). `check_readiness` did not catch it, so
/scans/readiness.json and the run form answered Flask's generic 500. The file path and the OSError text stay in the
log (SEC-10); the page and the JSON say what is wrong in words of their own.
"""
import json
import os
import tempfile

from services import manual_scan_service as ms
from services.scan_readiness_service import check_readiness
from tests.manual_scan_test_utils import ManualScanTestBase

API_URL = 'https://127.0.0.1:32771'
#: Distinctive, so a leak of the path into a response is unmistakable.
MISSING_TOKEN = '/nonexistent/ms09-secret-dir/token'
MISSING_CA = '/nonexistent/ms09-secret-dir/ca.crt'
LEAKS = ('ms09-secret-dir', 'Errno', 'No such file', 'MANUAL_SCAN_K8S_TOKEN_FILE (', 'MANUAL_SCAN_K8S_CA_CERT_FILE (')


class ReadinessTokenFileTestCase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.admin = self.make_user('ms09-admin', role='admin', email='ms09@example.com')

    def _file(self, contents):
        handle = tempfile.NamedTemporaryFile('w', suffix='.token', delete=False)
        handle.write(contents)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def _cases(self):
        """(name, settings) for each way the credential is unusable."""
        return (
            ('unreadable', {'MANUAL_SCAN_K8S_API_URL': API_URL, 'MANUAL_SCAN_K8S_TOKEN_FILE': MISSING_TOKEN}),
            ('empty', {'MANUAL_SCAN_K8S_API_URL': API_URL, 'MANUAL_SCAN_K8S_TOKEN_FILE': self._file('   ')}),
            ('no CA file', {'MANUAL_SCAN_K8S_API_URL': API_URL, 'MANUAL_SCAN_K8S_TOKEN_FILE': self._file('sa-token'),
                            'MANUAL_SCAN_K8S_CA_CERT_FILE': MISSING_CA}),
            ('no token file', {'MANUAL_SCAN_K8S_API_URL': API_URL, 'MANUAL_SCAN_K8S_TOKEN_FILE': ''}),
        )

    def _kubernetes(self, result):
        rows = [row for row in result['checks'] if row['key'] == 'kubernetes']
        self.assertEqual(len(rows), 1)
        return rows[0]

    def test_readiness_reports_a_blocked_check(self):
        for name, overrides in self._cases():
            with self.subTest(name):
                self.enable_manual_scans(**overrides)
                with self.assertLogs('services.scan_readiness_service', level='WARNING') as logs:
                    result = check_readiness(None, settings=ms.get_settings())
                row = self._kubernetes(result)
                self.assertEqual(row['status'], 'blocked')
                self.assertEqual(result['status'], 'blocked')
                self.assertFalse(result['ready'])
                self.assertTrue(row.get('remediation'))
                text = json.dumps(result)
                for leak in LEAKS:
                    self.assertNotIn(leak, text)
                # The exception's own text is kept for the operator, in the log.
                self.assertIn('ManualScanConflict', '\n'.join(logs.output))

    def test_readiness_json_answers_200(self):
        self.login(self.admin.id)
        for name, overrides in self._cases():
            with self.subTest(name):
                self.enable_manual_scans(**overrides)
                resp = self.client.get('/scans/readiness.json')
                self.assertEqual(resp.status_code, 200)
                body = resp.get_data(as_text=True)
                for leak in LEAKS:
                    self.assertNotIn(leak, body)
                self.assertEqual(self._kubernetes(resp.get_json())['status'], 'blocked')

    def test_the_run_form_opens(self):
        self.login(self.admin.id)
        for name, overrides in self._cases():
            with self.subTest(name):
                self.enable_manual_scans(**overrides)
                resp = self.client.get('/scans/run')
                self.assertEqual(resp.status_code, 200)
                body = resp.get_data(as_text=True)
                self.assertIn('Kubernetes API', body)
                for leak in LEAKS:
                    self.assertNotIn(leak, body)

    def test_other_errors_are_not_swallowed(self):
        from unittest.mock import patch
        with patch('services.k8s_scan_job_service.default_client', side_effect=RuntimeError('boom')):
            with self.assertRaises(RuntimeError):
                check_readiness(None, settings=ms.get_settings())

    def test_a_usable_credential_is_unchanged(self):
        from tests.manual_scan_test_utils import FakeK8sTransport
        result = check_readiness(None, settings=ms.get_settings(), client=self.k8s_client(FakeK8sTransport()))
        self.assertEqual(self._kubernetes(result)['status'], 'ready')
