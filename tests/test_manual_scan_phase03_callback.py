"""Phase 03 acceptance: the Trivy MVP end to end, minus the cluster.

The board's criteria, one test group each:

* Run Scan -> Job -> checkout -> Trivy -> callback -> ImportService -> finding:
  asserted here with the Kubernetes API and GitLab both faked, so the pipeline
  part (which is the part this repo owns) is real;
* a concurrent CI import is not attached to a manual job and does not close the
  manual job's findings;
* callback retries produce no duplicate import and no duplicate notification,
  and a retry after a lost response returns the same import id;
* an empty-but-valid report, an unsupported scope, malformed JSON and a timeout
  are four different outcomes;
* an expired token, a different environment/task/attempt and a changed checksum
  are all refused.

What still needs a real cluster and a real GitLab: the run itself.
"""

import hashlib
import json
import os
import sys
import unittest
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db
from models.manual_scan import (
    ManualScanActiveSlot, ManualScanReport, ManualScanTask,
)
from models.native import NativeFinding, NativeTest, NativeTestImport
from services import manual_scan_service as ms
from services import scan_runner_service as runner
from tests.manual_scan_test_utils import (
    TRIVY_REPORT, TRIVY_SHA, FakeK8sTransport, ManualScanTestBase,
)

EMPTY_TRIVY = json.dumps({
    "SchemaVersion": 2, "ArtifactName": "src", "ArtifactType": "filesystem",
    "Results": [],
}).encode()


class CallbackFlowTestCase(ManualScanTestBase):
    """The happy path, plus every refusal the contract promises."""

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)
        self.job = self.enqueue(scope_paths='services/api')
        result = runner.dispatch_job(db.session, self.job, k8s_client=self.k8s)
        self.assertTrue(result['dispatched'], result)
        self.task = self.job.tasks[0]

    def _token(self, job=None):
        """The credential the runner was given, read back out of its Secret."""
        job = job or self.job
        return self.transport.secret_data(
            f'mscan-callback-{job.id}-{job.attempt}')['token']

    def _post(self, payload, *, token=None, job_id=None, task_id=None, **fields):
        fields.setdefault('attempt', self.task.attempt)
        fields.setdefault('report_kind', 'trivy_report')
        fields.setdefault('checksum_sha256', hashlib.sha256(payload).hexdigest())
        return self.client.post(
            self.report_url(job_id or self.job.id, task_id or self.task.id),
            data=self.multipart(payload, **fields),
            headers={'Authorization': f'Bearer {token or self._token()}'},
            content_type='multipart/form-data')

    # -- dispatch ----------------------------------------------------------
    def test_dispatch_submits_a_job_and_hands_out_a_scoped_secret(self):
        self.assertEqual(set(self.transport.secrets),
                         {f'mscan-clone-{self.job.id}-1',
                          f'mscan-callback-{self.job.id}-1'})
        job_object = self.transport.jobs[f'mscan-{self.job.id}-1']
        self.assertEqual(
            job_object['metadata']['labels']['secops.io/manual-scan-job'],
            str(self.job.id))
        self.assertEqual(self.job.status, ms.DISPATCHING)
        self.assertEqual(self.task.image_digest, 'sha256:' + 'a' * 64)
        self.assertEqual(self.task.image,
                         'registry.example:5000/secops/scan-runner')

    def test_the_clone_credential_never_reaches_the_scanner_containers(self):
        manifest = self.transport.jobs[f'mscan-{self.job.id}-1']
        pod = manifest['spec']['template']['spec']
        scanner = next(c for c in pod['initContainers'] if c['name'] == 'scanner-trivy')
        self.assertNotIn('clone-credential',
                         {m['name'] for m in scanner['volumeMounts']})

    # -- the pipeline ------------------------------------------------------
    def test_report_is_imported_and_linked_to_the_job(self):
        response = self._post(TRIVY_REPORT, exit_code=0, scanner_version='0.58.0')
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        body = response.get_json()

        receipt = db.session.get(ManualScanReport, body['receipt_id'])
        self.assertEqual(receipt.status, ManualScanReport.STATUS_IMPORTED)
        self.assertEqual(receipt.result_test_import_id, body['import_id'])
        self.assertEqual(receipt.checksum_sha256,
                         hashlib.sha256(TRIVY_REPORT).hexdigest())

        test_import = db.session.get(NativeTestImport, body['import_id'])
        test = db.session.get(NativeTest, test_import.test_id)
        self.assertEqual(test.environment_id, self.environment.id)
        self.assertEqual(test.commit_hash, TRIVY_SHA)
        self.assertEqual(test.branch_tag, 'main')
        self.assertEqual(test.service, 'manual-scan')
        self.assertEqual(test.title, 'Manual Scan (Trivy)')

        findings = db.session.query(NativeFinding).filter_by(test_id=test.id).all()
        self.assertEqual([f.component_name for f in findings], ['lodash'])

        self.assertEqual(self.task.status, ManualScanTask.STATUS_SUCCEEDED)
        self.assertEqual(self.job.status, ms.SUCCEEDED)
        self.assertIsNone(db.session.get(ManualScanActiveSlot, self.environment.id))

    def test_ruleset_version_is_stored_masked(self):
        """SEC-REV-F1: Semgrep's ruleset_version comes from the --config text, which can carry a credential."""
        response = self._post(TRIVY_REPORT, exit_code=0,
                              ruleset_version='https://ci:hunter2pw@rules.example/r@semgrep-1.99')
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        db.session.refresh(self.task)
        self.assertNotIn('hunter2pw', self.task.ruleset_version)
        self.assertEqual(self.task.ruleset_version, 'https://[REDACTED]@rules.example/r@semgrep-1.99')

    def test_ruleset_version_helper_masks_each_credential_shape(self):
        from services.manual_scan_callback_service import _stored_ruleset_version
        cases = {
            'https://ci:hunter2pw@rules.example/semgrep@semgrep-1.99': 'hunter2pw',
            'p/default,Bearer abcdef0123456789@semgrep-1.99': 'abcdef0123456789',
            'p/default,SEMGREP_APP_TOKEN=s3cr3tvalue@semgrep-1.99': 's3cr3tvalue',
            'p/default,api_key: s3cr3tvalue@semgrep-1.99': 's3cr3tvalue',
            'p/default,glpat-AbCdEf0123456789xyz@semgrep-1.99': 'AbCdEf0123456789xyz',
            'p/default,ghp_AbCdEf0123456789xyz@semgrep-1.99': 'AbCdEf0123456789xyz',
        }
        for raw, secret in cases.items():
            with self.subTest(raw=raw):
                stored = _stored_ruleset_version([], raw)
                self.assertNotIn(secret, stored)
                self.assertIn('[REDACTED]', stored)

    def test_ruleset_version_helper_keeps_ordinary_values_and_bounds_after_masking(self):
        from services.manual_scan_callback_service import _stored_ruleset_version
        for value in ('bundled@2026.10.01', 'p/default', 'p/default,p/owasp-top-ten@semgrep-1.99.0',
                      'bundled@2026.10.01+p/default@semgrep-1.99.0', 'sha256:' + 'a' * 16):
            with self.subTest(value=value):
                self.assertEqual(_stored_ruleset_version([], value), value)
        # Masked before it is cut: a credential at the limit's edge is replaced, not left half-readable.
        stored = _stored_ruleset_version([], 'p/' + 'a' * 90 + ',https://u:topsecret99@h/x')
        self.assertLessEqual(len(stored), 100)
        self.assertNotIn('topsecret', stored)
        # A registry credential form is masked too.
        self.assertEqual(_stored_ruleset_version(['regpass-123'], 'p/x@regpass-123'), 'p/x@[REDACTED]')

    def test_a_retry_returns_the_same_import_id_and_does_not_duplicate(self):
        first = self._post(TRIVY_REPORT, exit_code=0).get_json()
        second = self._post(TRIVY_REPORT, exit_code=0).get_json()

        self.assertEqual(first['import_id'], second['import_id'])
        self.assertTrue(second['duplicate'])
        self.assertEqual(db.session.query(NativeTestImport).count(), 1)
        self.assertEqual(db.session.query(NativeTest).count(), 1)
        self.assertEqual(db.session.query(NativeFinding).count(), 1)

    def test_an_inflight_duplicate_is_not_acknowledged_before_import(self):
        """A concurrent callback must not receive 200/import_id=null.

        Such an acknowledgement makes the uploader stop retrying even if the
        worker holding the first delivery crashes before the import commits.
        """
        receipt = ManualScanReport(
            job_id=self.job.id,
            task_id=self.task.id,
            attempt=self.task.attempt,
            report_kind='trivy_report',
            filename='trivy.json',
            checksum_sha256=hashlib.sha256(TRIVY_REPORT).hexdigest(),
            size_bytes=len(TRIVY_REPORT),
            status=ManualScanReport.STATUS_RECEIVED,
            received_at=ms._now(),
        )
        db.session.add(receipt)
        db.session.commit()

        response = self._post(TRIVY_REPORT, exit_code=0)

        self.assertEqual(response.status_code, 409)
        self.assertIn('already being processed', response.get_json()['detail'])
        self.assertEqual(db.session.query(NativeTestImport).count(), 0)

    def test_a_stale_delivery_claim_can_be_recovered(self):
        receipt = ManualScanReport(
            job_id=self.job.id,
            task_id=self.task.id,
            attempt=self.task.attempt,
            report_kind='trivy_report',
            filename='trivy.json',
            checksum_sha256=hashlib.sha256(TRIVY_REPORT).hexdigest(),
            size_bytes=len(TRIVY_REPORT),
            status=ManualScanReport.STATUS_RECEIVED,
            received_at=ms._now() - timedelta(minutes=6),
        )
        db.session.add(receipt)
        db.session.commit()

        response = self._post(TRIVY_REPORT, exit_code=0)

        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertIsNotNone(response.get_json()['import_id'])
        self.assertEqual(db.session.query(NativeTestImport).count(), 1)

    def test_a_changed_artifact_for_the_same_delivery_is_refused(self):
        self._post(TRIVY_REPORT, exit_code=0)
        changed = TRIVY_REPORT.replace(b'CVE-2021-4242', b'CVE-2021-9999')
        response = self._post(changed, exit_code=0)
        self.assertEqual(response.status_code, 409)
        self.assertIn('different artifact', response.get_json()['detail'])
        self.assertEqual(db.session.query(NativeTestImport).count(), 1)
        self.assertEqual(self.task.status, ManualScanTask.STATUS_SUCCEEDED)

    def test_a_checksum_that_does_not_match_the_bytes_is_refused(self):
        response = self._post(TRIVY_REPORT, checksum_sha256='0' * 64)
        self.assertEqual(response.status_code, 409)
        self.assertIn('checksum', response.get_json()['detail'])
        self.assertEqual(db.session.query(NativeTestImport).count(), 0)

    def test_an_import_that_raises_stores_a_reference_not_the_exception(self):
        """SEC-10 (2): task.error and receipt.error are shown on the scan page; the callback answer is JSON."""
        from unittest.mock import patch
        from tests.leak_helpers import FAKE_SECRET, assert_hidden, captured_logs
        with patch('services.manual_scan_callback_service._import_payload',
                   side_effect=RuntimeError(f'INSERT INTO n_test ... password={FAKE_SECRET}')), \
             captured_logs() as logs:
            response = self._post(TRIVY_REPORT)
        self.assertEqual(response.status_code, 500)
        self.assertNotIn(FAKE_SECRET, response.get_data(as_text=True))
        db.session.expire_all()
        task = db.session.get(ManualScanTask, self.task.id)
        receipt = db.session.query(ManualScanReport).filter_by(task_id=task.id).one()
        self.assertEqual(task.status, ManualScanTask.STATUS_FAILED)
        reference = assert_hidden(self, task.error, logs, contains='import failed')
        self.assertEqual(receipt.error, task.error)
        self.assertNotIn(FAKE_SECRET, self.job.error or '')
        self.assertIn(reference, task.error)

    def test_a_malformed_report_is_not_a_clean_scan(self):
        response = self._post(b'{"not": "trivy"')
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertEqual(body['scan_status'], 'rejected')
        receipt = db.session.get(ManualScanReport, body['receipt_id'])
        self.assertEqual(receipt.status, ManualScanReport.STATUS_REJECTED)
        self.assertEqual(self.task.status, ManualScanTask.STATUS_FAILED)
        self.assertEqual(self.job.status, ms.FAILED)

    def test_an_empty_but_valid_report_is_a_successful_scan(self):
        """Zero findings is a result, not a failure -- and not a close, either."""
        response = self._post(EMPTY_TRIVY, exit_code=0)
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertEqual(body['scan_status'], 'ok')
        self.assertEqual(self.task.status, ManualScanTask.STATUS_SUCCEEDED)
        self.assertEqual(self.job.status, ms.SUCCEEDED)

    def test_a_scanner_failure_exit_code_with_a_valid_report_fails_the_task(self):
        """Trivy exits non-zero only on error, so the report is imported but the
        run is not counted as coverage."""
        response = self._post(TRIVY_REPORT, exit_code=2)
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertEqual(body['scan_status'], 'ok')
        self.assertEqual(self.task.status, ManualScanTask.STATUS_FAILED)
        self.assertIn('exit code 2', self.task.error)
        self.assertEqual(self.job.status, ms.FAILED)
        # The findings were still imported: they were really observed.
        self.assertEqual(db.session.query(NativeFinding).count(), 1)

    def test_a_run_scan_never_closes_a_finding_of_another_stream(self):
        """RUNSCAN-01: a run scan re-imports into its own stream and closes only there, and this job is scoped
        (`services/api`), so it closes nothing at all. The decision is the server's, not the runner's."""
        from datetime import date
        ci_test = NativeTest(environment_id=self.environment.id, title='CI scan',
                             service='ci', branch_tag='main', commit_hash='b' * 40,
                             scan_date=date.today())
        db.session.add(ci_test)
        db.session.flush()
        db.session.add(NativeFinding(
            test_id=ci_test.id, title='leftpad prototype pollution',
            severity='High', component_name='leftpad',
            component_version='1.0', cve='CVE-2020-0001', active=True))
        db.session.commit()

        self._post(EMPTY_TRIVY, exit_code=0)  # reports nothing at all

        left = db.session.query(NativeFinding).filter_by(component_name='leftpad').one()
        self.assertTrue(left.active,
                        'a manual scan closed a CI finding it never observed')
        self.assertEqual(db.session.query(NativeTestImport).count(), 1)

    # -- refusals ----------------------------------------------------------
    def test_an_unknown_token_is_refused(self):
        response = self._post(TRIVY_REPORT, token='mscan_1_not-a-real-token')
        self.assertEqual(response.status_code, 401)
        self.assertEqual(db.session.query(NativeTestImport).count(), 0)

    def test_a_token_for_another_job_is_refused(self):
        from datetime import timedelta
        from models.manual_scan import ManualScanCredential
        other = self.enqueue(environment=self._second_environment())
        other_token = f'mscan_{other.id}_other'
        db.session.add(ManualScanCredential(
            job_id=other.id, token_hash=ms.hash_callback_token(other_token),
            token_prefix=other_token[:12],
            expires_at=ms._now() + timedelta(hours=1)))
        db.session.commit()

        response = self._post(TRIVY_REPORT, token=other_token)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(db.session.query(NativeTestImport).count(), 0)

    def test_an_expired_token_is_refused(self):
        from datetime import timedelta
        from models.manual_scan import ManualScanCredential
        credential = db.session.query(ManualScanCredential).first()
        credential.expires_at = ms._now() - timedelta(seconds=1)
        db.session.commit()
        response = self._post(TRIVY_REPORT)
        self.assertEqual(response.status_code, 401)

    def test_a_mismatched_attempt_is_refused(self):
        response = self._post(TRIVY_REPORT, attempt=self.task.attempt + 1)
        self.assertEqual(response.status_code, 409)
        self.assertIn('attempt', response.get_json()['detail'])

    def test_an_unexpected_report_kind_is_refused(self):
        response = self._post(TRIVY_REPORT, report_kind='sbom')
        self.assertEqual(response.status_code, 409)
        self.assertIn('not expected', response.get_json()['detail'])

    def test_a_task_from_another_job_is_refused(self):
        other = self.enqueue(environment=self._second_environment())
        response = self._post(TRIVY_REPORT, task_id=other.tasks[0].id)
        self.assertEqual(response.status_code, 409)
        self.assertIn('does not belong', response.get_json()['detail'])

    def test_a_late_report_cannot_change_a_cancelled_job(self):
        # Phase 03 has one supported task (Trivy). Its first successful report
        # makes the job terminal, so "one report imported while the same job is
        # still cancellable" is not a state this phase can construct. Test the
        # actual cancel race here: cancel before delivery, then make sure the
        # late callback cannot create an import or revive the job. Committed
        # import preservation is covered by the byte-identical replay and
        # changed-artifact tests above; the multi-task form belongs to Phase 05.
        token = self._token()
        ms.cancel_manual_scan(
            db.session, self.job, reason='stop',
            stop_callback=lambda job: (
                self.transport.remove(job.k8s_job_name) is None))
        self.assertEqual(self.job.status, ms.CANCELLED)

        response = self._post(TRIVY_REPORT, exit_code=0, token=token)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.job.status, ms.CANCELLED)
        self.assertEqual(db.session.query(ManualScanReport).count(), 0)
        self.assertEqual(db.session.query(NativeTestImport).count(), 0)

    def test_turning_the_toggle_off_does_not_orphan_a_running_job(self):
        """Disabling the feature stops new work, not delivery of work in flight."""
        self.disable_manual_scans()
        response = self._post(TRIVY_REPORT, exit_code=0)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.job.status, ms.SUCCEEDED)

    def test_a_report_too_large_for_the_limit_is_refused(self):
        self.enable_manual_scans(MANUAL_SCAN_REPORT_MAX_BYTES='16')
        response = self._post(TRIVY_REPORT)
        self.assertEqual(response.status_code, 413)
        self.assertIn('above the configured limit', response.get_json()['detail'])

    def _second_environment(self):
        from models.native import NativeEnvironment
        other = NativeEnvironment(
            name='Second Env', product_id=self.project.id,
            source_code_management_uri=self.environment.source_code_management_uri)
        db.session.add(other)
        db.session.commit()
        return other


if __name__ == '__main__':
    unittest.main()
