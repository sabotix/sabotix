"""RUNNER-01 part 1.4: the state report `PUT /api/runner/v1/jobs/<id>` (plan 4.4, 4.8, 4.9).

What this file pins (plan section 10, part 1.4, acceptance):

* the first `PUT running` acknowledges the lease, moves it `RUNNER_LEASE_SECONDS` ahead and the job runs at once
  (the state report calls `reconcile_job` for the job: no second decision path);
* the answer headers on every answer (`Job-Status`, the trace interval, `no-store`);
* stage records into `stage_timeline` (times as RFC 3339, the reason masked and cut), images into the task;
* a token of another job, an unknown token, a refused body, an unknown stage name;
* a repeated final report is 200 without effect, another state after it 403 (plan 4.9);
* the fixed failure words: each has a sentence, and the job's and task's errors are the sentence, never runner text;
* cancel (plan 4.8): `Job-Status: canceling`, the slot kept until the runner confirms `cancelled`.
"""
import os
import sys
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db
from models.manual_scan import ManualScanActiveSlot, ManualScanJob, ManualScanTask
from models.native import NativeEnvironment
from services import manual_scan_service as ms
from services import runner_lease_service as lease
from services import runner_protocol as protocol
from services import scan_diagnostics_service as diagnostics
from services import scan_runner_registry as registry
from services import scan_runner_service as runner_service
from services import scan_runner_view_service as runner_view
from tests.manual_scan_test_utils import ManualScanTestBase
from utils.audit import system_actor

URL = protocol.API_PREFIX
RUNNER_MODE = {'MANUAL_SCAN_DISPATCH_MODE': 'runner', 'MANUAL_SCAN_NAMESPACE': '',
               'MANUAL_SCAN_CALLBACK_BASE_URL': ''}
DIGEST = 'sha256:' + 'b' * 64


def info(scanners=('Trivy',)):
    return {'name': 'test-runner', 'version': '0.1.0', 'executor': 'in-process', 'contract': 2,
            'features': {'scanners': {name: '1.0' for name in scanners}, 'scanner_data': 'none'}}


class _Base(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.runner_row, self.runner_token = registry.create_runner(name='runner-a', actor=system_actor('test'))
        # The restart grace (plan 4.6) is not what these tests are about.
        patcher = patch.object(runner_service, 'PROCESS_STARTED_AT', datetime(2000, 1, 1, tzinfo=timezone.utc))
        patcher.start()
        self.addCleanup(patcher.stop)
        self._environments = 0

    def new_environment(self):
        self._environments += 1
        env = NativeEnvironment(name=f'Updates {self._environments}', product_id=self.project.id,
                                source_code_management_uri=self.environment.source_code_management_uri)
        db.session.add(env)
        db.session.commit()
        return env

    def leased(self, environment=None):
        """A job leased to the runner: `(job id, job token)`."""
        self.enable_manual_scans()
        job = self.enqueue(environment=environment)
        self.enable_manual_scans(**RUNNER_MODE)
        response = self.client.post(f'{URL}{protocol.PATH_REQUEST_JOB}',
                                    json={'token': self.runner_token, 'system_id': 'host-1', 'info': info()})
        self.assertEqual(response.status_code, 201, response.get_data(as_text=True))
        body = response.get_json()
        self.assertEqual(body['id'], job.id)
        return body['id'], body['token']

    def put(self, job_id, token, state=protocol.STATE_RUNNING, **fields):
        body = {protocol.FIELD_TOKEN: token, protocol.FIELD_STATE: state}
        body.update(fields)
        return self.client.put(f'{URL}/jobs/{job_id}', json=body)

    def fresh(self, job_id):
        db.session.expire_all()
        return db.session.get(ManualScanJob, job_id)

    def assert_job_headers(self, response, status=protocol.JOB_STATUS_RUNNING):
        self.assertEqual(response.headers[protocol.HEADER_JOB_STATUS], status)
        self.assertEqual(response.headers[protocol.HEADER_TRACE_INTERVAL], '3')
        self.assertEqual(response.headers['Cache-Control'], 'no-store')


class AcknowledgeTestCase(_Base):

    def test_the_first_running_report_acknowledges_the_lease_and_the_job_runs(self):
        job_id, token = self.leased()
        job = self.fresh(job_id)
        self.assertEqual((job.runner_state, job.status), (protocol.STATE_LEASED, ms.DISPATCHING))
        before = datetime.now(timezone.utc).replace(tzinfo=None)

        response = self.put(job_id, token)

        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assert_job_headers(response)
        job = self.fresh(job_id)
        self.assertEqual(job.runner_state, protocol.STATE_RUNNING)
        self.assertEqual(job.status, ms.RUNNING)
        self.assertGreaterEqual(job.lease_expires_at, before + timedelta(seconds=lease.RUNNER_LEASE_SECONDS - 5))
        self.assertEqual({task.status for task in job.tasks}, {ManualScanTask.STATUS_RUNNING})

    def test_a_keepalive_moves_the_lease_again(self):
        job_id, token = self.leased()
        self.put(job_id, token)
        job = self.fresh(job_id)
        job.lease_expires_at = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(seconds=5)
        db.session.commit()
        self.assertEqual(self.put(job_id, token).status_code, 200)
        self.assertGreater(self.fresh(job_id).lease_expires_at,
                           datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(seconds=60))

    def test_a_lease_that_ran_out_but_was_not_collected_is_renewed_by_a_valid_call(self):
        job_id, token = self.leased()
        job = self.fresh(job_id)
        job.lease_expires_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(seconds=30)
        db.session.commit()
        self.assertEqual(self.put(job_id, token).status_code, 200)
        job = self.fresh(job_id)
        self.assertEqual((job.status, job.runner_state), (ms.RUNNING, protocol.STATE_RUNNING))


class StageRecordTestCase(_Base):

    def test_stage_records_and_images_are_stored_masked_and_cut(self):
        job_id, token = self.leased()
        secret_reason = 'password=hunter2-secret ' + 'x' * 400
        response = self.put(job_id, token, stages={
            'checkout': {'started_at': '2026-12-20T10:00:00.123456Z', 'finished_at': '2026-12-20T10:00:05Z',
                         'exit_code': 0, 'reason': None},
            'scanner-trivy': {'started_at': '2026-12-20T10:00:06Z', 'finished_at': None, 'exit_code': None,
                              'reason': secret_reason},
        }, images={'scanner-trivy': f'registry.example/runner@{DIGEST}', 'checkout': 'not-a-pinned-image'})
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))

        job = self.fresh(job_id)
        timeline = job.stage_timeline
        self.assertEqual(timeline['checkout'], {'started_at': '2026-12-20T10:00:00Z',
                                                'finished_at': '2026-12-20T10:00:05Z', 'exit_code': 0,
                                                'reason': None})
        reason = timeline['scanner-trivy']['reason']
        self.assertNotIn('hunter2', reason)
        self.assertIn('[REDACTED]', reason)
        self.assertLessEqual(len(reason), protocol.STAGE_REASON_MAX_CHARS)
        task = job.tasks[0]
        self.assertEqual((task.image, task.image_digest), ('registry.example/runner', DIGEST))
        self.assertEqual(job.config_snapshot['images']['Trivy']['container'], 'scanner-trivy')

    def test_a_later_report_merges_into_the_stored_records(self):
        job_id, token = self.leased()
        self.put(job_id, token, stages={'checkout': {'started_at': '2026-12-20T10:00:00Z'}})
        self.put(job_id, token, stages={'checkout': {'finished_at': '2026-12-20T10:00:05Z', 'exit_code': 0}})
        entry = self.fresh(job_id).stage_timeline['checkout']
        self.assertEqual((entry['started_at'], entry['finished_at'], entry['exit_code']),
                         ('2026-12-20T10:00:00Z', '2026-12-20T10:00:05Z', 0))

    def test_a_stage_name_the_job_does_not_have_is_refused(self):
        job_id, token = self.leased()
        response = self.put(job_id, token, stages={'scanner-elsewhere': {'exit_code': 0}})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json(), {'error': protocol.ERROR_INVALID_STAGE})
        self.assert_job_headers(response)
        self.assertIsNone(self.fresh(job_id).stage_timeline)
        self.assertEqual(self.put(job_id, token, images={'other': f'x@{DIGEST}'}).status_code, 400)

    def test_the_lease_records_the_steps_of_the_answer(self):
        job_id, _token = self.leased()
        self.assertEqual(self.fresh(job_id).config_snapshot[lease.RUNNER_STEPS_KEY],
                         ['checkout', 'scanner-trivy', 'uploader'])


class RefusalTestCase(_Base):

    def test_tokens_that_do_not_hold_the_job_get_the_same_403(self):
        job_id, token = self.leased()
        other_id, other_token = self.leased(environment=self.new_environment())
        answers = [self.put(job_id, other_token), self.put(job_id, 'mscan_0_unknown'), self.put(job_id, None),
                   self.put(987654, token)]
        for response in answers:
            self.assertEqual(response.status_code, 403)
            self.assertEqual(response.get_json(), {'error': protocol.ERROR_FORBIDDEN})
            self.assertEqual(response.headers['Cache-Control'], 'no-store')
            self.assertNotIn(protocol.HEADER_JOB_STATUS, response.headers)
        self.assertEqual(self.fresh(job_id).runner_state, protocol.STATE_LEASED)
        self.assertEqual(self.fresh(other_id).runner_state, protocol.STATE_LEASED)

    def test_a_refused_body_is_400(self):
        job_id, token = self.leased()
        self.assertEqual(self.put(job_id, token, state='exploded').status_code, 400)
        self.assertEqual(self.put(job_id, token, state=protocol.STATE_FAILED,
                                  failure_reason='my own words').status_code, 400)
        self.assertEqual(self.put(job_id, token, stages=['checkout']).status_code, 400)
        response = self.client.put(f'{URL}/jobs/{job_id}', data='not json', content_type='application/json')
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.fresh(job_id).runner_state, protocol.STATE_LEASED)

    def test_a_body_over_the_limit_is_413(self):
        job_id, token = self.leased()
        response = self.put(job_id, token, padding='x' * protocol.UPDATE_BODY_MAX_BYTES)
        self.assertEqual(response.status_code, 413)
        self.assertEqual(response.get_json(), {'error': protocol.ERROR_TOO_LARGE})

    def test_a_job_on_the_direct_path_is_not_reachable_with_its_credential(self):
        self.enable_manual_scans()
        job = self.enqueue()
        _credential, raw = ms.issue_callback_credential(db.session, job)
        job.attempt = 1
        _credential.attempt = 1
        db.session.commit()
        self.assertEqual(self.put(job.id, raw).status_code, 403)


class FinalStateTestCase(_Base):

    def test_a_repeated_final_report_is_200_without_effect_and_another_state_is_403(self):
        job_id, token = self.leased()
        self.put(job_id, token)
        first = self.put(job_id, token, state=protocol.STATE_SUCCESS)
        self.assertEqual(first.status_code, 200, first.get_data(as_text=True))
        job = self.fresh(job_id)
        self.assertEqual(job.runner_state, protocol.STATE_SUCCESS)
        status, updated = job.status, job.updated_at

        again = self.put(job_id, token, state=protocol.STATE_SUCCESS)
        self.assertEqual(again.status_code, 200)
        self.assert_job_headers(again)
        job = self.fresh(job_id)
        self.assertEqual((job.status, job.updated_at), (status, updated))

        for state in (protocol.STATE_FAILED, protocol.STATE_RUNNING, protocol.STATE_CANCELLED):
            self.assertEqual(self.put(job_id, token, state=state).status_code, 403, state)
        self.assertEqual(self.fresh(job_id).runner_state, protocol.STATE_SUCCESS)

    def test_success_without_a_report_leaves_the_tasks_importing_until_the_grace_ends(self):
        job_id, token = self.leased()
        self.put(job_id, token)
        self.put(job_id, token, state=protocol.STATE_SUCCESS)
        job = self.fresh(job_id)
        self.assertEqual(job.status, ms.IMPORTING)
        self.assertEqual({task.status for task in job.tasks}, {ManualScanTask.STATUS_IMPORTING})

    def test_every_failure_word_has_a_sentence(self):
        self.assertEqual(set(lease.RUNNER_FAILURE_SENTENCES), set(protocol.FAILURE_REASONS))
        self.assertTrue(all(isinstance(text, str) and text.endswith('.')
                            for text in lease.RUNNER_FAILURE_SENTENCES.values()))

    def test_a_failure_word_becomes_its_sentence_and_the_job_is_parked_for_a_retry(self):
        job_id, token = self.leased()
        self.put(job_id, token)
        response = self.put(job_id, token, state=protocol.STATE_FAILED,
                            failure_reason=protocol.REASON_RUNNER_SHUTDOWN)
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        job = self.fresh(job_id)
        sentence = lease.RUNNER_FAILURE_SENTENCES[protocol.REASON_RUNNER_SHUTDOWN]
        self.assertEqual(job.status, ms.FAILED)
        self.assertEqual(job.runner_failure_reason, protocol.REASON_RUNNER_SHUTDOWN)
        self.assertIn(sentence, job.error)
        self.assertEqual(job.tasks[0].status, ManualScanTask.STATUS_FAILED)
        self.assertEqual(job.tasks[0].error_i18n[0]['msgid'], sentence)
        self.assertIsNone(ms.active_slot_for(db.session, job.environment_id))
        # Repeated: the same 200, nothing changes (plan 4.9).
        self.assertEqual(self.put(job_id, token, state=protocol.STATE_FAILED,
                                  failure_reason=protocol.REASON_RUNNER_SHUTDOWN).status_code, 200)
        self.assertEqual(self.fresh(job_id).status, ms.FAILED)

    def test_a_failed_step_is_diagnosed_from_the_stage_records(self):
        job_id, token = self.leased()
        self.put(job_id, token)
        response = self.put(job_id, token, state=protocol.STATE_FAILED, failure_reason=protocol.REASON_STEP_FAILED,
                            stages={'checkout': {'exit_code': 0, 'finished_at': '2026-12-20T10:00:05Z'},
                                    'scanner-trivy': {'started_at': '2026-12-20T10:00:06Z',
                                                      'finished_at': '2026-12-20T10:00:09Z', 'exit_code': 2,
                                                      'reason': 'Error'}})
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        task = self.fresh(job_id).tasks[0]
        self.assertEqual(task.status, ManualScanTask.STATUS_FAILED)
        self.assertEqual(task.exit_code, 2)
        self.assertNotIn(lease.RUNNER_FAILURE_SENTENCES[protocol.REASON_STEP_FAILED],
                         [item['msgid'] for item in task.error_i18n])

    def test_the_runner_text_never_reaches_the_job_error(self):
        job_id, token = self.leased()
        self.put(job_id, token)
        self.put(job_id, token, state=protocol.STATE_FAILED, failure_reason=protocol.REASON_EXECUTOR_ERROR,
                 stages={'checkout': {'reason': 'token=supersecretvalue happened'}})
        job = self.fresh(job_id)
        self.assertNotIn('supersecretvalue', job.error or '')
        self.assertNotIn('supersecretvalue', str(job.stage_timeline))


class StuckPodSentenceTestCase(_Base):
    """F9 follow-up: a Kubernetes runner that gave up on a pod that cannot start reports `executor_error` and the waiting
    reason in the step's stage record; the person reads the direct path's fixed sentence for that reason."""

    GENERIC = lease.RUNNER_FAILURE_SENTENCES[protocol.REASON_EXECUTOR_ERROR]
    PULL = 'Container %(container)s could not start: its image could not be pulled'
    MISSING = 'Container %(container)s could not start (%(reason)s): a Secret, a volume or the image the pod needs'

    def failed(self, stages, word=protocol.REASON_EXECUTOR_ERROR):
        # Not named `fail`: unittest calls `self.failed(message)` from every failing assertion, and a helper of that
        # name turns an assertion failure into a state report with the message as its stage records.
        # A job a first attempt parked for a retry would be handed out again before the new one (oldest first).
        for parked in db.session.query(ManualScanJob).filter(ManualScanJob.status == ms.FAILED).all():
            parked.status = ms.DEAD_LETTER
        db.session.commit()
        job_id, token = self.leased(self.new_environment())
        self.put(job_id, token)
        response = self.put(job_id, token, state=protocol.STATE_FAILED, failure_reason=word, stages=stages)
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        return self.fresh(job_id)

    def shown(self, job):
        """Every text a person can read for the job: its error, its task's errors and the scan page's runner row."""
        with self.app.test_request_context('/'):
            row = runner_view._failure_sentence(job)
        return job.error or '', [item['msgid'] for item in job.tasks[0].error_i18n or []], row

    def test_each_known_reason_gives_the_direct_paths_sentence(self):
        expected = {'ImagePullBackOff': self.PULL, 'ErrImagePull': self.PULL, 'InvalidImageName': self.PULL,
                    'CreateContainerConfigError': self.MISSING, 'ErrImageNeverPull': self.MISSING}
        # `Unschedulable` is the pod's, not a container's: its own sentence, in the next test.
        self.assertEqual(set(expected) | {'Unschedulable'}, set(diagnostics.RUNNER_STUCK_REASONS))
        for reason, msgid in expected.items():
            with self.subTest(reason=reason):
                job = self.failed({'scanner-trivy': {'reason': reason}})
                error, msgids, row = self.shown(job)
                self.assertEqual(len(msgids), 1)
                self.assertTrue(msgids[0].startswith(msgid), msgids)
                self.assertIn('Container scanner-trivy could not start', error)
                self.assertIn(reason, error)
                self.assertNotIn(self.GENERIC, error)
                self.assertIn('Container scanner-trivy could not start', row)
                self.assertNotEqual(row, self.GENERIC)
                self.assertEqual(job.runner_failure_reason, protocol.REASON_EXECUTOR_ERROR)

    UNSCHEDULABLE = ("No node could take the scan's pod, so it did not start. Check the resource requests of the scan "
                     "and the volumes it names.")

    def test_an_unschedulable_pod_gives_its_own_sentence_that_names_no_container(self):
        # The runner writes the word into the record of the attempt's first step (no times, no exit code).
        for step in ('checkout', 'scanner-trivy'):
            with self.subTest(step=step):
                job = self.failed({step: {'reason': 'Unschedulable'}})
                error, msgids, row = self.shown(job)
                self.assertEqual(msgids, [self.UNSCHEDULABLE])
                self.assertIn(self.UNSCHEDULABLE, error)
                self.assertEqual(row, self.UNSCHEDULABLE)
                for text in (error, row):
                    self.assertNotIn('Container', text)
                    self.assertNotIn(step, text)
                    self.assertNotIn(self.GENERIC, text)
                self.assertEqual(job.runner_failure_reason, protocol.REASON_EXECUTOR_ERROR)
                self.assertEqual(diagnostics.runner_start_failure(job).sentences(job)[0].msgid, self.UNSCHEDULABLE)

    def test_an_unschedulable_word_is_read_only_from_a_record_without_times_after_an_executor_error(self):
        cases = {
            'a record that ended': {'scanner-trivy': {'finished_at': '2026-12-20T10:00:09Z', 'exit_code': 1,
                                                      'reason': 'Unschedulable'}},
            # (A record with an exit code and no times is refused by the state report itself: 400 `invalid_state`.)
        }
        for label, stages in cases.items():
            with self.subTest(label):
                error, msgids, row = self.shown(self.failed(stages))
                # A step that ended with an exit code adds that step's own sentence after the generic one.
                self.assertEqual((msgids[0], row), (self.GENERIC, self.GENERIC))
                self.assertNotIn(self.UNSCHEDULABLE, error + row)
        job = self.failed({'checkout': {'reason': 'Unschedulable'}}, word=protocol.REASON_RUNNER_SHUTDOWN)
        error, msgids, row = self.shown(job)
        self.assertNotIn(self.UNSCHEDULABLE, error + row)

    def test_an_unknown_reason_or_a_hostile_string_gives_the_generic_sentence_and_is_not_rendered(self):
        for reason in ('CrashLoopBackOff', 'imagepullbackoff', '<script>alert(7)</script>',
                       'ImagePullBackOff <b>x</b>', 'unschedulable', 'Unschedulable <b>x</b>', 'Unschedulable: no room'):
            with self.subTest(reason=reason):
                job = self.failed({'checkout': {'reason': reason}})
                error, msgids, row = self.shown(job)
                self.assertEqual(msgids, [self.GENERIC])
                self.assertIn(self.GENERIC, error)
                self.assertEqual(row, self.GENERIC)
                self.assertNotIn('alert(7)', error + str(msgids) + row)

    def test_a_missing_or_unusable_record_gives_the_generic_sentence(self):
        cases = {
            'no records': {},
            'a step that ran': {'scanner-trivy': {'started_at': '2026-12-20T10:00:06Z', 'reason': None}},
            'a step that ended': {'scanner-trivy': {'finished_at': '2026-12-20T10:00:09Z', 'exit_code': 1,
                                                    'reason': 'ImagePullBackOff'}},
        }
        for label, stages in cases.items():
            with self.subTest(label):
                error, msgids, row = self.shown(self.failed(stages))
                self.assertIn(self.GENERIC, error)
                self.assertEqual(msgids[0], self.GENERIC)
                self.assertEqual(row, self.GENERIC)
                self.assertNotIn('could not start:', error)

    def test_only_an_executor_error_reads_the_record(self):
        job = self.failed({'scanner-trivy': {'reason': 'ImagePullBackOff'}}, word=protocol.REASON_RUNNER_SHUTDOWN)
        error, msgids, row = self.shown(job)
        sentence = lease.RUNNER_FAILURE_SENTENCES[protocol.REASON_RUNNER_SHUTDOWN]
        self.assertIn(sentence, error)
        self.assertEqual((msgids, row), ([sentence], sentence))
        self.assertNotIn('could not start', error)

    def test_the_first_step_by_name_wins_and_a_step_name_comes_from_the_job_answer(self):
        job = self.failed({'uploader': {'reason': 'ErrImagePull'}, 'checkout': {'reason': 'CreateContainerConfigError'}})
        self.assertEqual(diagnostics.runner_start_failure(job).container, 'checkout')
        # A name the job answer does not list is never taken, whatever is stored (a stored timeline is not trusted).
        job.stage_timeline = {'scanner-elsewhere': {'reason': 'ImagePullBackOff'}}
        self.assertIsNone(diagnostics.runner_start_failure(job))

    def test_a_job_the_direct_path_ran_is_untouched(self):
        job = self.enqueue()
        job.runner_state = protocol.STATE_FAILED
        job.runner_failure_reason = protocol.REASON_EXECUTOR_ERROR
        job.stage_timeline = {'scanner-trivy': {'reason': 'ImagePullBackOff'}}
        db.session.commit()
        self.assertFalse(ms.runner_attempt(job))
        self.assertIsNone(diagnostics.runner_start_failure(job))
        with self.app.test_request_context('/'):
            self.assertIsNone(runner_view._failure_sentence(job))


class CancelTestCase(_Base):

    def test_cancel_is_announced_and_the_slot_is_kept_until_the_runner_confirms(self):
        job_id, token = self.leased()
        self.put(job_id, token)
        self.login(self.maintainer.id)
        with patch.object(runner_service.k8s, 'default_client', side_effect=AssertionError('no cluster')):
            response = self.client.post(f'/scans/{job_id}/cancel', data={'reason': 'not needed'})
        self.assertEqual(response.status_code, 302)
        job = self.fresh(job_id)
        self.assertIsNotNone(job.cancel_requested_at)
        self.assertEqual(job.status, ms.RUNNING)
        self.assertIsNotNone(db.session.get(ManualScanActiveSlot, job.environment_id))

        keepalive = self.put(job_id, token)
        self.assertEqual(keepalive.status_code, 200, keepalive.get_data(as_text=True))
        self.assert_job_headers(keepalive, protocol.JOB_STATUS_CANCELING)
        self.assertEqual(self.fresh(job_id).status, ms.RUNNING)
        self.assertIsNotNone(db.session.get(ManualScanActiveSlot, job.environment_id))

        confirmed = self.put(job_id, token, state=protocol.STATE_CANCELLED)
        self.assertEqual(confirmed.status_code, 200, confirmed.get_data(as_text=True))
        self.assert_job_headers(confirmed, protocol.JOB_STATUS_CANCELING)
        job = self.fresh(job_id)
        self.assertEqual(job.status, ms.CANCELLED)
        self.assertIsNone(db.session.get(ManualScanActiveSlot, job.environment_id))
        self.assertEqual({task.status for task in job.tasks}, {ManualScanTask.STATUS_CANCELLED})
        # The confirmation repeated after a lost answer: the same 200.
        self.assertEqual(self.put(job_id, token, state=protocol.STATE_CANCELLED).status_code, 200)

    def test_a_queued_job_is_still_cancelled_at_once(self):
        job = self.enqueue()
        self.enable_manual_scans(**RUNNER_MODE)
        self.assertTrue(ms.cancel_manual_scan(db.session, job))
        self.assertEqual(self.fresh(job.id).status, ms.CANCELLED)

    def test_a_cancelled_job_without_a_request_is_a_failure_with_a_fixed_sentence(self):
        job_id, token = self.leased()
        self.put(job_id, token)
        self.put(job_id, token, state=protocol.STATE_CANCELLED)
        job = self.fresh(job_id)
        self.assertEqual(job.status, ms.FAILED)
        self.assertIn(lease.RUNNER_CANCELLED_UNASKED, job.error)
