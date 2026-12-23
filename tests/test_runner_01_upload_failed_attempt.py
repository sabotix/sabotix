"""RUNNER-01 part 4.4a, finding F7: an attempt whose own report upload failed its job still sends its trace and its
final state, until the attempt's lease runs out (`runner_lease_service._ended_by_own_upload`).

The real sequence the finding was about: the scanner fails within seconds, the uploader sends its empty report with the
exit code, the callback fails the task and `ms.refresh_job_status` parks the job `failed` (or a refused login, a refused
API document or a project exclusion dead-letters it and revokes the job token). The runner's next trace or state call
was answered 403 because a parked or ended job is no longer "held" (`ms.runner_holds`), and the Kubernetes runner then
deleted the Job at once: no log anywhere.

What this file pins:

* acceptance: after the upload parked the job, the trace (202, stored and masked as always) and the state reports (200)
  of the same attempt are taken; after a dead letter from the upload too, its revocation notwithstanding;
* nothing changes the job: its status, error, attempt, tasks, Environment slot and imports stay as the upload left
  them, whatever state the runner reports; the calls do not move the lease (the window cannot be stretched), and the
  report upload in the window does not either;
* refusals (403): after the lease ran out, after the runner's final state (the same final state again is 200), the old
  token once a new attempt was leased, a cancel, an end other than the upload's (timed out), a credential revoked
  before the dead letter; the trace's request limit still holds (413).
"""
import hashlib
import os
import sys
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db
from models.manual_scan import ManualScanActiveSlot, ManualScanJob, ManualScanLogArchive
from models.native import NativeTestImport
from services import manual_scan_service as ms
from services import runner_protocol as protocol
from services import scan_runner_registry as registry
from services import scan_runner_service as runner_service
from tests.manual_scan_test_utils import ManualScanTestBase
from utils.audit import system_actor

URL = protocol.API_PREFIX
RUNNER_MODE = {'MANUAL_SCAN_DISPATCH_MODE': 'runner', 'MANUAL_SCAN_NAMESPACE': '',
               'MANUAL_SCAN_CALLBACK_BASE_URL': ''}
CLONE_SECRET = 'plain-clone-value-0123456789'


def info():
    return {'name': 'test-runner', 'version': '0.1.0', 'executor': 'in-process', 'contract': 2,
            'features': {'scanners': {'Trivy': '1.0'}, 'scanner_data': 'none'}}


def line(text, second=0):
    return f'2026-12-20T10:00:{second:02d}.000000Z {text}\n'


def naive_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class _Base(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.runner_row, self.runner_token = registry.create_runner(name='runner-a', actor=system_actor('test'))
        # The restart grace (plan 4.6) is not what these tests are about, and the window must not lean on it.
        patcher = patch.object(runner_service, 'PROCESS_STARTED_AT', datetime(2000, 1, 1, tzinfo=timezone.utc))
        patcher.start()
        self.addCleanup(patcher.stop)
        job = self.enqueue()
        job.max_attempts = 3
        db.session.commit()
        self.enable_manual_scans(**dict(RUNNER_MODE, **{f'CLONE_TOKEN_PROJECT_{self.project.id}': CLONE_SECRET}))
        self.job_id, self.token = self.lease()
        self.assertEqual(job.id, self.job_id)
        self.assertEqual(self.put(protocol.STATE_RUNNING).status_code, 200)

    # -- calls ----------------------------------------------------------------------------------------------------------

    def lease(self):
        response = self.client.post(f'{URL}{protocol.PATH_REQUEST_JOB}',
                                    json={'token': self.runner_token, 'system_id': 'host-1', 'info': info()})
        self.assertEqual(response.status_code, 201, response.get_data(as_text=True))
        body = response.get_json()
        return body['id'], body['token']

    def put(self, state, token=None, **fields):
        body = {protocol.FIELD_TOKEN: self.token if token is None else token, protocol.FIELD_STATE: state}
        body.update(fields)
        return self.client.put(f'{URL}/jobs/{self.job_id}', json=body)

    def send(self, data, first, stage='checkout', token=None):
        if isinstance(data, str):
            data = data.encode('utf-8')
        headers = {protocol.HEADER_JOB_TOKEN: self.token if token is None else token,
                   protocol.HEADER_CONTENT_RANGE: protocol.content_range_value(first, first + len(data) - 1)}
        return self.client.patch(f'{URL}/jobs/{self.job_id}/trace?{protocol.TRACE_STAGE_PARAM}={stage}',
                                 data=data, headers=headers, content_type='text/plain; charset=utf-8')

    def upload_failure(self, exit_code=1):
        """The uploader's empty report with Trivy's failure exit code: the task fails, the job is parked."""
        task = self.job().tasks[0]
        payload = b''
        return self.client.post(self.report_url(self.job_id, task.id),
                                data=self.multipart(payload, attempt=task.attempt,
                                                    report_kind=task.expected_report_kinds[0], exit_code=exit_code,
                                                    checksum_sha256=hashlib.sha256(payload).hexdigest()),
                                headers={'Authorization': f'Bearer {self.token}'},
                                content_type='multipart/form-data')

    # -- reads ----------------------------------------------------------------------------------------------------------

    def job(self):
        db.session.expire_all()
        return db.session.get(ManualScanJob, self.job_id)

    def row(self, stage='checkout'):
        db.session.expire_all()
        return (db.session.query(ManualScanLogArchive)
                .filter_by(job_id=self.job_id, container_name=stage).one_or_none())

    def picture(self):
        """What the job calls in the window may not change."""
        job = self.job()
        return {'status': job.status, 'error': job.error, 'attempt': job.attempt, 'max_attempts': job.max_attempts,
                'finished_at': job.finished_at, 'lease_expires_at': job.lease_expires_at,
                'tasks': [(task.id, task.status, task.error, task.exit_code, task.attempt) for task in job.tasks],
                'slot': db.session.get(ManualScanActiveSlot, job.environment_id) is not None,
                'imports': db.session.query(NativeTestImport).count()}

    def parked_by_its_upload(self):
        response = self.upload_failure()
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        job = self.job()
        self.assertEqual(job.status, ms.FAILED)
        self.assertEqual(job.runner_state, protocol.STATE_RUNNING)
        self.assertGreater(job.lease_expires_at, naive_now())          # the upload renewed it last
        self.assertIsNone(db.session.get(ManualScanActiveSlot, job.environment_id))
        return job


class AcceptedTestCase(_Base):

    def test_the_trace_and_the_final_state_of_a_parked_attempt_are_taken_and_change_nothing(self):
        self.parked_by_its_upload()
        before = self.picture()

        first = self.send(line(f'cloning with {CLONE_SECRET}') + line('trivy: fatal error', 1), 0)
        self.assertEqual(first.status_code, 202, first.get_data(as_text=True))
        self.assertEqual(first.headers[protocol.HEADER_JOB_STATUS], protocol.JOB_STATUS_RUNNING)
        stored = self.row().text
        self.assertIn('trivy: fatal error', stored)
        self.assertNotIn(CLONE_SECRET, stored)                          # masked as always

        stages = {'checkout': {'started_at': '2026-12-20T10:00:00Z', 'finished_at': '2026-12-20T10:00:01Z',
                               'exit_code': 0},
                  'scanner-trivy': {'started_at': '2026-12-20T10:00:01Z', 'finished_at': '2026-12-20T10:00:03Z',
                                    'exit_code': 0, 'reason': 'Completed'}}
        self.assertEqual(self.put(protocol.STATE_RUNNING, stages=stages).status_code, 200)
        final = self.put(protocol.STATE_FAILED, failure_reason=protocol.REASON_STEP_FAILED)
        self.assertEqual(final.status_code, 200, final.get_data(as_text=True))

        job = self.job()
        self.assertEqual((job.runner_state, job.runner_failure_reason),
                         (protocol.STATE_FAILED, protocol.REASON_STEP_FAILED))
        self.assertEqual(job.stage_timeline['scanner-trivy']['finished_at'], '2026-12-20T10:00:03Z')
        self.assertEqual(self.picture(), before)                        # status, tasks, slot, lease: as the upload left

    def test_a_success_report_does_not_turn_a_failed_job_around(self):
        self.parked_by_its_upload()
        before = self.picture()
        self.assertEqual(self.put(protocol.STATE_SUCCESS).status_code, 200)
        self.assertEqual(self.job().runner_state, protocol.STATE_SUCCESS)
        self.assertEqual(self.picture(), before)

    def test_the_upload_in_the_window_does_not_move_the_lease_either(self):
        self.parked_by_its_upload()
        before = self.picture()
        self.upload_failure()                                           # the same empty delivery again
        self.assertEqual(self.picture(), before)

    def test_a_dead_letter_from_the_upload_still_takes_the_trace_and_the_final_state(self):
        job = self.parked_by_its_upload()
        # What `ms.dead_letter_refused_login` does in the upload's request (a refused login, a refused API document):
        # the job ends at once and its credential is revoked with it; the lease stays as the upload renewed it.
        self.assertTrue(ms.apply_transition(db.session, job, ms.DEAD_LETTER, now=datetime.now(timezone.utc)))
        db.session.commit()
        job = self.job()
        self.assertEqual(job.status, ms.DEAD_LETTER)
        self.assertTrue(all(credential.revoked_at is not None for credential in job.credentials))
        before = self.picture()

        self.assertEqual(self.send(line('login refused'), 0, stage='checkout').status_code, 202)
        self.assertEqual(self.put(protocol.STATE_FAILED, failure_reason=protocol.REASON_STEP_FAILED).status_code, 200)
        self.assertEqual(self.job().runner_state, protocol.STATE_FAILED)
        self.assertEqual(self.picture(), before)


class RefusedTestCase(_Base):

    def assert_refused(self, token=None):
        trace = self.send(line('late'), 0, token=token)
        self.assertEqual(trace.status_code, 403, trace.get_data(as_text=True))
        self.assertEqual(trace.get_json(), {'error': protocol.ERROR_FORBIDDEN})
        self.assertEqual(self.put(protocol.STATE_RUNNING, token=token).status_code, 403)
        self.assertEqual(self.put(protocol.STATE_FAILED, token=token,
                                  failure_reason=protocol.REASON_STEP_FAILED).status_code, 403)

    def test_the_window_ends_with_the_attempts_lease(self):
        job = self.parked_by_its_upload()
        job.lease_expires_at = naive_now() - timedelta(seconds=1)
        db.session.commit()
        self.assert_refused()
        self.assertIsNone(self.row())

    def test_after_the_final_state_only_the_same_final_state_is_answered(self):
        self.parked_by_its_upload()
        self.assertEqual(self.put(protocol.STATE_FAILED, failure_reason=protocol.REASON_STEP_FAILED).status_code, 200)
        self.assertEqual(self.send(line('after the end'), 0).status_code, 403)
        self.assertEqual(self.put(protocol.STATE_RUNNING).status_code, 403)
        self.assertEqual(self.put(protocol.STATE_SUCCESS).status_code, 403)
        again = self.put(protocol.STATE_FAILED, failure_reason=protocol.REASON_STEP_FAILED)
        self.assertEqual(again.status_code, 200)
        self.assertIsNone(self.row())

    def test_a_new_attempt_closes_the_window_of_the_old_one(self):
        job = self.parked_by_its_upload()
        old_token, old_attempt = self.token, job.attempt
        job.lease_expires_at = naive_now() - timedelta(seconds=1)       # the job may be leased again from now on
        db.session.commit()
        new_id, new_token = self.lease()
        self.assertEqual(new_id, self.job_id)
        self.assertNotEqual(new_token, old_token)
        self.assertEqual(self.job().attempt, old_attempt + 1)
        self.assert_refused(token=old_token)
        self.assertEqual(self.put(protocol.STATE_RUNNING, token=new_token).status_code, 200)

    def test_a_cancel_closes_the_window(self):
        job = self.parked_by_its_upload()
        self.assertTrue(ms.cancel_manual_scan(db.session, job))
        self.assertEqual(self.job().status, ms.CANCELLED)
        self.assert_refused()

    def test_an_end_that_is_not_the_uploads_is_refused_even_with_the_lease_left_set(self):
        # A timeout clears the lease in every path today; even if a later path forgot to, the window is the upload's.
        job = self.job()
        self.assertTrue(ms.apply_transition(db.session, job, ms.TIMED_OUT, now=datetime.now(timezone.utc)))
        db.session.commit()
        self.assertGreater(self.job().lease_expires_at, naive_now())
        self.assert_refused()

    def test_a_credential_revoked_before_the_dead_letter_is_refused(self):
        job = self.parked_by_its_upload()
        now = datetime.now(timezone.utc)
        ms.revoke_credentials(db.session, job, now=now - timedelta(seconds=10))
        self.assertTrue(ms.apply_transition(db.session, job, ms.DEAD_LETTER, now=now))
        db.session.commit()
        self.assert_refused()

    def test_the_trace_keeps_its_request_limit_in_the_window(self):
        self.parked_by_its_upload()
        response = self.send('x' * (protocol.TRACE_PATCH_MAX_BYTES + 1), 0)
        self.assertEqual(response.status_code, 413)
        self.assertEqual(response.get_json(), {'error': protocol.ERROR_TOO_LARGE})
        self.assertIsNone(self.row())

    def test_a_direct_path_job_is_untouched(self):
        # Production's path: a job no runner was given never reaches the window, whatever its status.
        self.enable_manual_scans()
        other = self.enqueue(environment=self._other_environment())
        credential, raw = ms.issue_callback_credential(db.session, other)
        other.attempt = credential.attempt = 1
        other.status = ms.FAILED
        other.lease_expires_at = naive_now() + timedelta(seconds=60)
        db.session.commit()
        response = self.client.put(f'{URL}/jobs/{other.id}', json={'token': raw, 'state': protocol.STATE_RUNNING})
        self.assertEqual(response.status_code, 403)

    def _other_environment(self):
        from models.native import NativeEnvironment
        env = NativeEnvironment(name='Upload failed other', product_id=self.project.id,
                                source_code_management_uri=self.environment.source_code_management_uri)
        db.session.add(env)
        db.session.commit()
        return env
