"""MANUAL-SCAN-09 follow-up: cancel and the runner log view with an unusable Kubernetes credential.

- Log view (`/scans/<id>/logs.json`, `.txt`, and the API's): `get_job_logs` let `default_client()`'s
  `ManualScanConflict` through; the routes answered 409 with its text, which names the token file and the OS error.
  Now the view answers like any other "no Kubernetes access": archived output if there is some, else a message.
- Cancel: `cancel_manual_scan` already catches a failing stop callback; the request is recorded, the slot is kept
  and reconcile stops the runner later. Locked here so it stays that way.

The path and the OS error stay in the log only (SEC-10).
"""
from datetime import datetime, timezone

from models import db
from services import manual_scan_service as ms
from tests.manual_scan_test_utils import ManualScanTestBase

MISSING_TOKEN = '/nonexistent/ms09-secret-dir/token'
LEAKS = ('ms09-secret-dir', 'Errno', 'No such file', 'MANUAL_SCAN_K8S_TOKEN_FILE (')


class UserPathsTestCase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.job = self.enqueue()
        self.job.status = ms.RUNNING
        self.job.k8s_job_name = f'secops-scan-{self.job.id}-{self.job.attempt}'
        self.job.k8s_namespace = 'example-dev'
        self.job.k8s_submitted_at = datetime.now(timezone.utc).replace(tzinfo=None)
        db.session.commit()
        self.enable_manual_scans(MANUAL_SCAN_K8S_API_URL='https://127.0.0.1:32771',
                                 MANUAL_SCAN_K8S_TOKEN_FILE=MISSING_TOKEN)
        self.login(self.maintainer.id)

    def _no_leak(self, text):
        for leak in LEAKS:
            self.assertNotIn(leak, text)

    def test_the_log_json_answers_200_with_a_message(self):
        with self.assertLogs('services.scan_log_service', level='WARNING') as logs:
            resp = self.client.get(f'/scans/{self.job.id}/logs.json')
        self.assertEqual(resp.status_code, 200)
        self._no_leak(resp.get_data(as_text=True))
        self.assertIn('credential', resp.get_json()['message'])
        self.assertFalse(resp.get_json()['archived'])
        self.assertIn('ManualScanConflict', '\n'.join(logs.output))

    def test_the_log_text_answers_200(self):
        resp = self.client.get(f'/scans/{self.job.id}/logs.txt')
        self.assertEqual(resp.status_code, 200)
        self._no_leak(resp.get_data(as_text=True))

    def test_cancel_is_recorded_and_the_runner_left_to_reconcile(self):
        resp = self.client.post(f'/scans/{self.job.id}/cancel', data={'reason': 'wrong ref'})
        self.assertEqual(resp.status_code, 302)
        db.session.expire_all()
        job = db.session.get(type(self.job), self.job.id)
        self.assertIsNotNone(job.cancel_requested_at)
        self.assertEqual(job.status, ms.RUNNING)            # not confirmed stopped: the slot stays taken
        with self.client.session_transaction() as sess:
            flashes = ' '.join(message for _, message in sess.get('_flashes', []))
        self.assertIn('cancellation requested', flashes)
        self._no_leak(flashes)
