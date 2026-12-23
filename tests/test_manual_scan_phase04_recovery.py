"""Phase 04 acceptance: recovery, cancellation, partial success, operations.

The board's criteria, each with the test that stands in for it:

* crash after submit, crash after import, two reconcile pods racing, and a
  callback/cancel race;
* slot and credential cleanup after cancel, deadline or crash, without losing a
  valid older import;
* a missing callback and a Job deleted by its TTL ending correctly, with no
  unbounded retry;
* the sweep's atomic claim, and a `job_run` context that actually covers the
  sweep's body.

The tests drive the same code the scheduler calls (`run_reconcile_sweep`), with
the Kubernetes API and the clock as the only things replaced.
"""

import os
import sys
import unittest
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db
from models.dashboard import ScheduledJobClaim, ScheduledJobRun
from models.manual_scan import (
    ManualScanActiveSlot, ManualScanCredential, ManualScanJob, ManualScanReport,
    ManualScanTask,
)
from models.native import NativeTest, NativeTestImport
from services import manual_scan_service as ms
from services import scan_runner_service as runner
from tests.manual_scan_test_utils import (
    TRIVY_REPORT, FakeK8sTransport, ManualScanTestBase,
)


class DispatchFencingTestCase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)

    def test_only_one_worker_can_hold_the_dispatch_lease(self):
        job = self.enqueue()
        self.assertTrue(runner.claim_job_for_dispatch(db.session, job, owner='w1'))
        self.assertFalse(runner.claim_job_for_dispatch(db.session, job, owner='w2'))
        self.assertEqual(job.lease_owner, 'w1')

    def test_an_expired_lease_can_be_taken_over(self):
        """A worker that dies holding the lease must not wedge the job."""
        job = self.enqueue()
        self.assertTrue(runner.claim_job_for_dispatch(db.session, job, owner='w1'))
        job.lease_expires_at = ms._now() - timedelta(seconds=1)
        db.session.commit()
        self.assertTrue(runner.claim_job_for_dispatch(db.session, job, owner='w2'))
        self.assertEqual(job.lease_owner, 'w2')

    def test_a_cancelled_job_is_not_dispatched(self):
        job = self.enqueue()
        ms.cancel_manual_scan(db.session, job)
        result = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        self.assertFalse(result['dispatched'])
        self.assertIn('cancelled', result['reason'])
        self.assertEqual(self.transport.jobs, {})
        self.assertIsNone(db.session.get(ManualScanActiveSlot, self.environment.id))

    def test_the_toggle_is_checked_at_dispatch_too(self):
        job = self.enqueue()
        self.disable_manual_scans()
        result = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        self.assertFalse(result['dispatched'])
        self.assertIn('disabled', result['reason'])
        self.assertEqual(self.transport.jobs, {})

    def test_a_missing_clone_credential_fails_the_job_before_submitting(self):
        job = self.enqueue()
        self.enable_manual_scans(MANUAL_SCAN_CLONE_TOKEN='',
                                 GITLAB_API_TOKEN='',
                                 GITLAB_URL='')
        result = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        self.assertFalse(result['dispatched'])
        self.assertEqual(job.status, ms.FAILED)
        self.assertIn('clone credential', job.error.lower())
        self.assertEqual(self.transport.jobs, {})

    def test_a_submit_failure_fails_the_job_and_frees_the_slot(self):
        job = self.enqueue()
        self.transport.fail_job_create = True
        result = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        self.assertFalse(result['dispatched'])
        self.assertEqual(job.status, ms.FAILED)
        self.assertIn('submit failed', job.error)
        self.assertIsNone(db.session.get(ManualScanActiveSlot, self.environment.id))

    def test_a_refused_submit_stores_the_status_and_a_reference_not_the_api_text(self):
        """SEC-10 (3): job.error is on the scan list and page, and the run/retry flashes repeat the reason."""
        from unittest.mock import patch
        from services.k8s_scan_job_service import K8sError
        from tests.leak_helpers import FAKE_SECRET, assert_hidden, captured_logs
        job = self.enqueue()
        refused = K8sError(f'Kubernetes API POST /apis/batch/v1/namespaces/example-dev/jobs failed (403): '
                           f'jobs.batch is forbidden: User "system:serviceaccount:{FAKE_SECRET}"', status=403)
        with patch.object(self.k8s, 'create_job', side_effect=refused), captured_logs() as logs:
            result = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        self.assertFalse(result['dispatched'])
        db.session.expire_all()
        job = db.session.get(ManualScanJob, job.id)
        reference = assert_hidden(self, job.error, logs, contains='Kubernetes submit failed (HTTP 403)')
        self.assertNotIn(FAKE_SECRET, result['reason'])
        self.assertIn(reference, result['reason'])

    def test_a_crash_before_the_submit_leaves_a_dispatchable_job(self):
        """The intent is persisted before the submit, so reconcile can adopt."""
        job = self.enqueue()
        self.transport.fail_job_create = True
        runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        self.assertEqual(job.attempt, 1)
        self.assertEqual(job.k8s_job_name, f'mscan-{job.id}-1')

        # Next pass: the cluster is healthy again and the same deterministic
        # name is adopted instead of a second Job being created.
        self.transport.fail_job_create = False
        self.transport.jobs[job.k8s_job_name] = {
            'metadata': {'name': job.k8s_job_name}, 'status': {'active': 1}}
        result = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        self.assertTrue(result['dispatched'])
        self.assertTrue(result['adopted'])
        self.assertEqual(len(self.transport.jobs), 1)

    def test_concurrency_limit_keeps_the_job_queued_not_failed(self):
        self.enable_manual_scans(MANUAL_SCAN_MAX_CONCURRENT_JOBS='1')
        first = self.enqueue()
        self.assertTrue(runner.dispatch_pending_jobs(
            db.session, k8s_client=self.k8s)[0]['dispatched'])

        from models.native import NativeEnvironment
        other_env = NativeEnvironment(
            name='Second Env', product_id=self.project.id,
            source_code_management_uri=self.environment.source_code_management_uri)
        db.session.add(other_env)
        db.session.commit()
        from services import manual_scan_scm_service as scm
        second = scm.prepare_and_enqueue(db.session, other_env, ref='main',
                                         gitlab_service=self.gitlab)
        results = runner.dispatch_pending_jobs(db.session, k8s_client=self.k8s)
        self.assertEqual(results, [])  # the limit is already reached
        self.assertEqual(second.status, ms.QUEUED)
        self.assertEqual(first.status, ms.DISPATCHING)


class ReconcileTestCase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)
        self.job = self.enqueue()
        runner.dispatch_job(db.session, self.job, k8s_client=self.k8s)
        self.task = self.job.tasks[0]
        self.name = self.job.k8s_job_name

    def _deliver(self, payload=TRIVY_REPORT, **fields):
        import hashlib
        fields.setdefault('attempt', self.task.attempt)
        fields.setdefault('report_kind', 'trivy_report')
        fields.setdefault('checksum_sha256', hashlib.sha256(payload).hexdigest())
        token = self.transport.secret_data(
            f'mscan-callback-{self.job.id}-{self.job.attempt}')['token']
        return self.client.post(
            self.report_url(self.job.id, self.task.id),
            data=self.multipart(payload, **fields),
            headers={'Authorization': f'Bearer {token}'},
            content_type='multipart/form-data')

    def test_a_running_pod_moves_the_job_to_running(self):
        self.transport.jobs[self.name]['status'] = {'active': 1}
        self.assertEqual(runner.reconcile_job(db.session, self.job, client=self.k8s),
                         'running')
        self.assertEqual(self.job.status, ms.RUNNING)
        self.assertEqual(self.task.status, ManualScanTask.STATUS_RUNNING)

    def test_a_completed_pod_without_a_report_waits_then_fails_the_task(self):
        """The grace window is what stops a lost response from reading as a
        failure while the report is still in flight."""
        self.transport.complete(self.name)
        self.assertEqual(runner.reconcile_job(db.session, self.job, client=self.k8s),
                         'complete')
        # The pod is done, so the scanner is no longer running: the job is
        # waiting for delivery, not for work.
        self.assertEqual(self.task.status, ManualScanTask.STATUS_IMPORTING)
        self.assertFalse(self.job.is_terminal)

        self.job.deadline_at = ms._now() - timedelta(minutes=30)
        db.session.commit()
        runner.reconcile_job(db.session, self.job, client=self.k8s)
        self.assertEqual(self.task.status, ManualScanTask.STATUS_TIMED_OUT)
        self.assertEqual(self.job.status, ms.FAILED)
        self.assertIsNone(db.session.get(ManualScanActiveSlot, self.environment.id))

    def test_a_failed_pod_fails_the_unfinished_tasks(self):
        self.transport.fail(self.name, 'OOMKilled')
        runner.reconcile_job(db.session, self.job, client=self.k8s)
        self.assertEqual(self.task.status, ManualScanTask.STATUS_FAILED)
        self.assertIn('OOMKilled', self.task.error)
        self.assertEqual(self.job.status, ms.FAILED)

    def test_a_job_reaped_by_its_ttl_is_timed_out_after_the_grace_window(self):
        self.transport.remove(self.name)
        # Inside the grace window: wait.
        self.assertEqual(runner.reconcile_job(db.session, self.job, client=self.k8s),
                         'gone-awaiting-grace')
        self.assertFalse(self.job.is_terminal)

        self.job.deadline_at = ms._now() - timedelta(minutes=30)
        db.session.commit()
        self.assertEqual(runner.reconcile_job(db.session, self.job, client=self.k8s),
                         'gone-timed-out')
        self.assertEqual(self.job.status, ms.TIMED_OUT)
        self.assertEqual(self.task.status, ManualScanTask.STATUS_TIMED_OUT)

    def test_a_delivered_report_beats_the_timeout_grace(self):
        """The report arrived in time; the sweep must not overwrite the import."""
        self._deliver()
        self.assertEqual(self.job.status, ms.SUCCEEDED)
        self.transport.complete(self.name)
        self.assertEqual(runner.reconcile_job(db.session, self.job, client=self.k8s),
                         'terminal')
        self.assertEqual(self.job.status, ms.SUCCEEDED)
        self.assertEqual(db.session.query(NativeTestImport).count(), 1)

    def test_a_missing_receipt_is_recovered_from_the_import(self):
        """The import commits before the receipt is written; a crash in between
        must not turn a delivered scan into a missing report."""
        self._deliver()
        receipt = db.session.query(ManualScanReport).one()
        import_id = receipt.result_test_import_id
        db.session.delete(receipt)
        self.task.status = ManualScanTask.STATUS_RUNNING
        self.task.finished_at = None
        self.job.status = ms.RUNNING
        self.job.finished_at = None
        db.session.commit()

        self.transport.complete(self.name)
        runner.reconcile_job(db.session, self.job, client=self.k8s)

        recovered = db.session.query(ManualScanReport).one()
        self.assertEqual(recovered.result_test_import_id, import_id)
        self.assertEqual(self.task.status, ManualScanTask.STATUS_SUCCEEDED)
        self.assertEqual(self.job.status, ms.SUCCEEDED)

    def test_partial_success_when_one_scanner_never_delivers(self):
        db.session.add(ManualScanTask(job_id=self.job.id, scanner='Trivy-Second',
                                      expected_report_kinds=['trivy_report'],
                                      attempt=self.task.attempt))
        db.session.commit()
        other = db.session.query(ManualScanTask).filter_by(
            scanner='Trivy-Second').one()
        self._deliver()  # only the first task delivers
        self.assertEqual(self.task.status, ManualScanTask.STATUS_SUCCEEDED)

        self.transport.complete(self.name)
        self.job.deadline_at = ms._now() - timedelta(minutes=30)
        db.session.commit()
        runner.reconcile_job(db.session, self.job, client=self.k8s)

        self.assertEqual(other.status, ManualScanTask.STATUS_TIMED_OUT)
        self.assertEqual(self.job.status, ms.PARTIAL_SUCCESS)
        summary = ms.job_summary(self.job)
        self.assertEqual(summary['missing_scanners'], ['Trivy-Second'])
        self.assertEqual(summary['delivered'], ['Trivy'])

    def test_a_terminal_job_is_left_alone_by_reconcile(self):
        ms.cancel_manual_scan(
            db.session, self.job,
            stop_callback=lambda job: (
                self.transport.remove(job.k8s_job_name) is None))
        self.assertEqual(self.job.status, ms.CANCELLED)
        self.assertEqual(runner.reconcile_job(db.session, self.job, client=self.k8s),
                         'terminal')
        self.assertEqual(self.job.status, ms.CANCELLED)

    def test_a_cancel_that_was_recorded_but_not_applied_is_completed(self):
        self.job.cancel_requested_at = ms._now()
        db.session.commit()
        runner.reconcile_job(db.session, self.job, client=self.k8s)
        self.assertEqual(self.job.status, ms.CANCELLED)
        self.assertEqual(self.task.status, ManualScanTask.STATUS_CANCELLED)

    def test_failed_cancel_keeps_the_environment_slot_until_runner_is_gone(self):
        credential = db.session.query(ManualScanCredential).first()
        accepted = ms.cancel_manual_scan(
            db.session, self.job, reason='stop', stop_callback=lambda _job: False)

        self.assertTrue(accepted)
        self.assertNotEqual(self.job.status, ms.CANCELLED)
        self.assertIsNotNone(
            db.session.get(ManualScanActiveSlot, self.environment.id))
        self.assertIsNotNone(credential.revoked_at)

        # Reconcile retries deletion. The fake removes immediately, so this
        # pass can prove the pod is gone and only then release the slot.
        outcome = runner.reconcile_job(db.session, self.job, client=self.k8s)
        self.assertEqual(outcome, 'cancelled')
        self.assertEqual(self.job.status, ms.CANCELLED)
        self.assertIsNone(
            db.session.get(ManualScanActiveSlot, self.environment.id))

    def test_a_deadline_that_passes_while_running_times_the_job_out(self):
        self.transport.jobs[self.name]['status'] = {'active': 1}
        self.job.deadline_at = ms._now() - timedelta(minutes=30)
        db.session.commit()
        runner.reconcile_job(db.session, self.job, client=self.k8s)
        self.assertEqual(self.job.status, ms.TIMED_OUT)
        self.assertIsNone(db.session.get(ManualScanActiveSlot, self.environment.id))

    def test_an_unsubmitted_job_is_not_read_as_a_success(self):
        job = self.job
        job.status = ms.DISPATCHING
        job.k8s_submitted_at = None
        db.session.commit()
        self.transport.remove(self.name)
        self.assertEqual(runner.reconcile_job(db.session, job, client=self.k8s),
                         'not-submitted')
        self.assertEqual(job.status, ms.FAILED)


class SweepTestCase(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)

    def test_only_one_sweep_claims_a_window(self):
        now = ms._now()
        self.assertTrue(runner._claim_reconcile_slot(db.session, now, 120))
        self.assertFalse(runner._claim_reconcile_slot(db.session, now, 120))
        # After the interval has passed the slot is claimable again.
        self.assertTrue(runner._claim_reconcile_slot(
            db.session, now + timedelta(seconds=121), 120))

    def test_the_sweep_dispatches_queued_jobs_and_records_its_run(self):
        job = self.enqueue()
        summary = runner.run_reconcile_sweep(
            self.app, k8s_client=self.k8s, now=ms._now(), force=True)
        self.assertTrue(summary['claimed'])
        self.assertEqual(summary['dispatched'], 1)
        # The same sweep then reconciles, so the job is already past queued --
        # `dispatching` or `running` is the correct outcome here, and asserting
        # only `dispatching` would be asserting that reconcile did not run.
        self.assertIn(job.status, (ms.DISPATCHING, ms.RUNNING))

        run = db.session.query(ScheduledJobRun).filter_by(
            job_name=runner.RECONCILE_JOB_NAME).one()
        self.assertEqual(run.status, 'success')
        self.assertIsNotNone(run.finished_at)

    def test_a_second_sweep_in_the_same_window_does_nothing(self):
        self.enqueue()
        runner.run_reconcile_sweep(self.app, k8s_client=self.k8s, now=ms._now())
        second = runner.run_reconcile_sweep(self.app, k8s_client=self.k8s,
                                           now=ms._now())
        self.assertFalse(second['claimed'])
        self.assertEqual(second['dispatched'], 0)
        self.assertEqual(db.session.query(ScheduledJobRun).count(), 1)

    def test_the_sweep_releases_slots_whose_job_is_gone(self):
        db.session.add(ManualScanActiveSlot(environment_id=self.environment.id,
                                            job_id=None, generation=0))
        db.session.commit()
        summary = runner.run_reconcile_sweep(self.app, k8s_client=self.k8s,
                                             now=ms._now(), force=True)
        self.assertEqual(summary['slots_released'], 1)
        self.assertIsNone(db.session.get(ManualScanActiveSlot, self.environment.id))

    def test_cancelling_a_job_removes_its_secrets(self):
        job = self.enqueue()
        runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        self.assertTrue(self.transport.secrets)
        def stop_and_clean(j):
            self.transport.remove(j.k8s_job_name)
            runner.cleanup_job_resources(db.session, j, client=self.k8s)
            return True

        ms.cancel_manual_scan(db.session, job, stop_callback=stop_and_clean)
        self.assertEqual(self.transport.secrets, {})
        self.assertEqual(self.job_status(job), ms.CANCELLED)

    def test_terminal_secrets_are_swept_after_the_credential_expires(self):
        """Cleanup is durable and is not tied to a narrow retention window."""
        job = self.enqueue()
        runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        job.status = ms.CANCELLED
        job.finished_at = ms._now()
        for credential in job.credentials:
            credential.expires_at = ms._now() - timedelta(seconds=1)
        db.session.commit()
        self.assertIsNone(job.resources_cleaned_at)

        cleaned = runner.cleanup_expired_terminal_secrets(
            db.session, client=self.k8s, now=ms._now())

        self.assertEqual(cleaned, 2)
        self.assertEqual(self.transport.secrets, {})
        self.assertIsNotNone(job.resources_cleaned_at)
        self.assertEqual(runner.cleanup_expired_terminal_secrets(
            db.session, client=self.k8s, now=ms._now()), 0)

    def _retried_job(self):
        """A job whose first attempt failed after submit and whose budgeted retry was dispatched as attempt 2."""
        job = self.enqueue()
        runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        job.status = ms.FAILED
        job.k8s_submitted_at = ms._now()
        job.lease_owner = None
        job.lease_expires_at = None
        db.session.commit()
        second = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        self.assertTrue(second['dispatched'], second)
        self.assertEqual(job.attempt, 2)
        return job

    def _own_secrets(self, job):
        return sorted(name for name in self.transport.secrets
                      if name.endswith(f'-{job.id}-1') or name.endswith(f'-{job.id}-2'))

    def test_every_attempts_clone_and_callback_secrets_are_deleted_with_the_job(self):
        """MS07-F2: a retried job wrote `mscan-clone-<job>-1` and `-2` and the callback pair; only the last attempt's
        two were deleted, so attempt 1's clone credential stayed in the runner namespace."""
        job = self._retried_job()
        # Another job's Secrets (and an unrelated one) sit in the same namespace and must survive.
        other = job.id + 1000
        bystanders = {f'mscan-clone-{other}-1': {}, f'mscan-callback-{other}-1': {}, 'unrelated-secret': {}}
        self.transport.secrets.update(bystanders)
        self.assertEqual(
            self._own_secrets(job),
            sorted([f'mscan-callback-{job.id}-1', f'mscan-callback-{job.id}-2',
                    f'mscan-clone-{job.id}-1', f'mscan-clone-{job.id}-2']))

        job.status = ms.DEAD_LETTER
        db.session.commit()
        cleaned = runner.cleanup_job_resources(db.session, job, client=self.k8s)

        self.assertEqual(sorted(cleaned),
                         sorted([f'mscan-callback-{job.id}-1', f'mscan-callback-{job.id}-2',
                                 f'mscan-clone-{job.id}-1', f'mscan-clone-{job.id}-2']))
        self.assertEqual(self._own_secrets(job), [])
        self.assertTrue(set(bystanders) <= set(self.transport.secrets),
                        'cleanup deleted a Secret that does not belong to the job')
        self.assertIsNotNone(job.resources_cleaned_at)

    def test_the_earlier_attempts_secrets_wait_for_the_credential_like_the_last_ones(self):
        job = self._retried_job()
        job.status = ms.SUCCEEDED
        job.finished_at = ms._now()
        db.session.commit()
        self.assertTrue(any(c.revoked_at is None and ms.as_utc(c.expires_at) > ms._now() for c in job.credentials))

        self.assertEqual(runner.cleanup_expired_terminal_secrets(db.session, client=self.k8s, now=ms._now()), 0)
        self.assertEqual(len(self._own_secrets(job)), 4, 'Secrets were removed while the credential was still live')

        for credential in job.credentials:
            credential.expires_at = ms._now() - timedelta(seconds=1)
        db.session.commit()
        cleaned = runner.cleanup_expired_terminal_secrets(db.session, client=self.k8s, now=ms._now())
        self.assertEqual(cleaned, 4)
        self.assertEqual(self._own_secrets(job), [])

    def test_a_secret_that_is_already_gone_does_not_block_the_cleanup(self):
        job = self._retried_job()
        self.transport.secrets.pop(f'mscan-clone-{job.id}-1')
        job.status = ms.CANCELLED
        db.session.commit()
        runner.cleanup_job_resources(db.session, job, client=self.k8s)
        self.assertEqual(self._own_secrets(job), [])
        self.assertIsNotNone(job.resources_cleaned_at)

    def test_report_receipts_are_pruned_after_retention_but_not_the_import(self):
        import hashlib
        job = self.enqueue()
        runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        token = self.transport.secret_data(
            f'mscan-callback-{job.id}-{job.attempt}')['token']
        payload = TRIVY_REPORT
        self.client.post(
            self.report_url(job.id, job.tasks[0].id),
            data=self.multipart(payload, attempt=job.tasks[0].attempt,
                                report_kind='trivy_report',
                                checksum_sha256=hashlib.sha256(payload).hexdigest()),
            headers={'Authorization': f'Bearer {token}'},
            content_type='multipart/form-data')

        job.finished_at = ms._now() - timedelta(days=400)
        db.session.commit()
        pruned = runner.prune_report_receipts(db.session, now=ms._now())
        self.assertEqual(pruned, 1)
        self.assertEqual(db.session.query(ManualScanReport).count(), 0)
        # The import and its findings are the record; not ours to delete.
        self.assertEqual(db.session.query(NativeTestImport).count(), 1)

    def job_status(self, job):
        db.session.refresh(job)
        return job.status


class CloneCredentialResolutionTestCase(ManualScanTestBase):
    """Hierarchical, SCM-agnostic clone credential resolution.

    Resolution chain: Project → Product → Host-based global → deprecated
    MANUAL_SCAN_CLONE_TOKEN → Anonymous → Refuse.
    """

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(MANUAL_SCAN_CLONE_TOKEN='',
                                 GITLAB_API_TOKEN='')
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)

    def _set(self, key, value, is_secret=False):
        from models import SystemSetting
        setting = db.session.get(SystemSetting, key)
        if setting is None:
            db.session.add(SystemSetting(key=key, value=value, is_secret=is_secret))
        else:
            setting.value = value
        db.session.commit()

    def _delete(self, key):
        from models import SystemSetting
        setting = db.session.get(SystemSetting, key)
        if setting:
            db.session.delete(setting)
            db.session.commit()

    def test_project_scoped_token_is_used_first(self):
        """A per-project token wins even when a global token exists."""
        self._set(f'CLONE_TOKEN_PROJECT_{self.project.id}', 'proj-token-123', is_secret=True)
        self._set('GITLAB_API_TOKEN', 'global-gitlab-token')
        self._set('GITLAB_URL', 'https://gitlab.example.com')
        job = self.enqueue()
        token = runner.clone_credential(db.session, job)
        self.assertEqual(token, 'proj-token-123')

    def test_product_scoped_token_when_no_project_token(self):
        """Falls back to the product portfolio token when no project token."""
        self._set(f'CLONE_TOKEN_PRODUCT_{self.portfolio.id}', 'product-token-456', is_secret=True)
        self._set('GITLAB_API_TOKEN', 'global-gitlab-token')
        self._set('GITLAB_URL', 'https://gitlab.example.com')
        job = self.enqueue()
        token = runner.clone_credential(db.session, job)
        self.assertEqual(token, 'product-token-456')

    def test_project_token_overrides_product_token(self):
        """Project token is preferred over the product-level one."""
        self._set(f'CLONE_TOKEN_PROJECT_{self.project.id}', 'proj-specific')
        self._set(f'CLONE_TOKEN_PRODUCT_{self.portfolio.id}', 'product-wide')
        job = self.enqueue()
        token = runner.clone_credential(db.session, job)
        self.assertEqual(token, 'proj-specific')

    def test_gitlab_host_matching_uses_global_gitlab_token(self):
        """A job whose scm_host matches GITLAB_URL gets GITLAB_API_TOKEN."""
        self._set('GITLAB_URL', 'https://gitlab.example.com')
        self._set('GITLAB_API_TOKEN', 'glpat-global-token')
        job = self.enqueue()
        token = runner.clone_credential(db.session, job)
        self.assertEqual(token, 'glpat-global-token')

    def test_github_host_uses_github_token(self):
        """A job targeting github.com gets GITHUB_API_TOKEN."""
        self._set('GITHUB_API_TOKEN', 'ghp_test_github_token')
        job = self._make_job_with_host('github.com')
        token = runner.clone_credential(db.session, job)
        self.assertEqual(token, 'ghp_test_github_token')

    def test_azure_devops_host_uses_azure_token(self):
        """A job targeting dev.azure.com gets AZURE_DEVOPS_TOKEN."""
        self._set('AZURE_DEVOPS_TOKEN', 'azure-pat-test')
        job = self._make_job_with_host('dev.azure.com')
        token = runner.clone_credential(db.session, job)
        self.assertEqual(token, 'azure-pat-test')

    def test_deprecated_manual_scan_clone_token_still_works(self):
        """Backward compat: MANUAL_SCAN_CLONE_TOKEN is used as last resort."""
        self._set('MANUAL_SCAN_CLONE_TOKEN', 'legacy-token-789')
        job = self.enqueue()
        # INTG-03 D: enqueue needs the host's connection; the GitLab token's host is unset after it.
        self._set('GITLAB_URL', '')
        with self.assertLogs('services.scan_runner_service', level='WARNING') as cm:
            token = runner.clone_credential(db.session, job)
        self.assertEqual(token, 'legacy-token-789')
        self.assertTrue(any('deprecated' in msg for msg in cm.output))

    def test_no_token_anywhere_returns_none(self):
        """All sources exhausted → None → dispatch refuses."""
        job = self.enqueue()
        self._set('GITLAB_URL', '')     # INTG-03 D: after enqueue, which needs the host's connection
        token = runner.clone_credential(db.session, job)
        self.assertIsNone(token)
        result = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        self.assertFalse(result['dispatched'])
        self.assertEqual(job.status, ms.FAILED)
        self.assertIn('no clone credential', job.error.lower())
        self.assertEqual(self.transport.jobs, {})

    def test_dispatch_with_project_override_succeeds(self):
        """End-to-end: a project token override reaches the K8s secret."""
        self._set(f'CLONE_TOKEN_PROJECT_{self.project.id}', 'proj-k8s-token')
        self._set('GITLAB_URL', 'https://gitlab.example.com')
        job = self.enqueue()
        result = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        self.assertTrue(result['dispatched'])
        # The clone secret must contain the project override, not the global token
        from services.k8s_scan_job_service import clone_secret_name
        clone_secret = self.transport.secret_data(
            clone_secret_name(job.id, job.attempt))
        self.assertEqual(clone_secret.get('token'), 'proj-k8s-token')

    # -- helpers -----------------------------------------------------------

    def _make_job_with_host(self, scm_host):
        """Create a ManualScanJob directly with a specific scm_host.

        Bypasses enqueue's SCM host validation (which only accepts the
        configured GITLAB_URL host) so we can test clone_credential's
        host-based token matching for non-GitLab providers.
        """
        from tests.manual_scan_test_utils import TRIVY_SHA
        job = ManualScanJob(
            environment_id=self.environment.id,
            project_id=self.project.id,
            status=ManualScanJob.STATUS_QUEUED,
            ref='main',
            commit_sha=TRIVY_SHA,
            scm_host=scm_host,
            scm_project_path='org/repo',
        )
        db.session.add(job)
        db.session.commit()
        return job


if __name__ == '__main__':
    unittest.main()
