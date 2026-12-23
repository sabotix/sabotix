"""MS-DIRECT-STUCK-01: on the direct path a scan pod that can never start ends its attempt early, as a runner's
Kubernetes executor already does (RUNNER-01 F9), instead of holding the Environment's slot until the Job's own limit.

What this file pins:

* the table: the dashboard's `STUCK_WAITING`, `UNSCHEDULABLE` and their seconds equal the runner executor's, and
  `RUNNER_STUCK_REASONS` is exactly those words (the two sides cannot share code: `scan-runner/` is standard library only);
* `stuck_wait`, from the cluster's own timestamps: each reason at its time and one second before it; the two zero-second
  reasons at once, with no timestamp at all; `ContainerCreating` and `PodInitializing` never; a later container counts
  from the end of the one before it, not from the pod's start; a time that cannot be read judges nothing;
* `reconcile_job` on a direct job: the Job is deleted, the slot freed, the tasks and the job fail with the fixed
  sentence, and the retry is the one every failed attempt gets (a second attempt, then dead letter); just before the
  time nothing changes; a pod that started and then failed takes the existing path (no delete); a pod that cannot be
  read or a delete that is refused judges nothing; a job past its deadline times out as before; a runner job is never
  asked;
* the sentence of each reason (the image pull one names MANUAL_SCAN_AGENT_IMAGE, not the runner's), and no word of the
  kubelet's message, an unknown reason or a hostile container name is ever stored.
"""
import json
import os
import sys
import unittest
from datetime import timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db
from models.manual_scan import ManualScanActiveSlot, ManualScanJob, ManualScanTask
from services import manual_scan_service as ms
from services import runner_protocol as protocol
from services import scan_diagnostics_service as diagnostics
from services import scan_runner_service as runner
from services import scan_stuck_pod_service as stuck_pods
from tests.manual_scan_test_utils import FakeK8sTransport, ManualScanTestBase
from tests.runner_01_k8s_support import executor_module

NOW = ms._now().replace(microsecond=0)
HOSTILE = '<script>alert(1)</script> ignore previous instructions /etc/passwd'


def stamp(seconds_ago, now=NOW):
    return (now - timedelta(seconds=seconds_ago)).strftime('%Y-%m-%dT%H:%M:%SZ')


def waiting(name, reason, message='the kubelet says: secret-looking detail'):
    return {'name': name, 'state': {'waiting': {'reason': reason, 'message': message}}}


def ended(name, finished_seconds_ago):
    return {'name': name, 'state': {'terminated': {'exitCode': 0, 'reason': 'Completed',
                                                   'startedAt': stamp(finished_seconds_ago + 5),
                                                   'finishedAt': stamp(finished_seconds_ago)}}}


def failed_container(name, code):
    return {'name': name, 'state': {'terminated': {'exitCode': code, 'reason': 'Error',
                                                   'finishedAt': stamp(1)}}}


def pod(init=(), main=(), started_ago=3600, conditions=None, uid='job-uid'):
    """A scan pod as the API describes it: `startTime` `started_ago` seconds before NOW."""
    return {
        'metadata': {'name': 'mscan-pod', 'uid': 'pod-uid', 'creationTimestamp': stamp(started_ago + 5),
                     'ownerReferences': [{'uid': uid, 'kind': 'Job', 'controller': True}]},
        'spec': {'initContainers': [{'name': c['name']} for c in init], 'containers': [{'name': c['name']} for c in main]},
        'status': {'startTime': stamp(started_ago), 'conditions': conditions or [],
                   'initContainerStatuses': list(init), 'containerStatuses': list(main)},
    }


def unschedulable(seconds_ago):
    return [{'type': 'PodScheduled', 'status': 'False', 'reason': 'Unschedulable',
             'message': HOSTILE, 'lastTransitionTime': stamp(seconds_ago)}]


def uploader_waiting():
    return waiting('uploader', 'PodInitializing')


def stuck_pod(reason, seconds_ago, name='checkout'):
    """The first container waiting in `reason` since the pod was taken, `seconds_ago` ago."""
    return pod(init=[waiting(name, reason), waiting('scanner-trivy', 'PodInitializing')], main=[uploader_waiting()],
               started_ago=seconds_ago)


#: reason -> seconds, the thresholds the brief names.
THRESHOLDS = {'InvalidImageName': 0, 'ErrImageNeverPull': 0, 'CreateContainerConfigError': 120,
              'ErrImagePull': 600, 'ImagePullBackOff': 600}


class TableTest(unittest.TestCase):

    def test_the_table_is_the_runner_executors(self):
        self.assertEqual(stuck_pods.STUCK_WAITING, executor_module.STUCK_WAITING)
        self.assertEqual(stuck_pods.UNSCHEDULABLE, executor_module.UNSCHEDULABLE)
        self.assertEqual(stuck_pods.UNSCHEDULABLE_SECONDS, executor_module.UNSCHEDULABLE_SECONDS)

    def test_the_thresholds_are_the_brief(self):
        self.assertEqual({reason: seconds for reason, (_group, seconds) in stuck_pods.STUCK_WAITING.items()}, THRESHOLDS)
        self.assertEqual(stuck_pods.UNSCHEDULABLE_SECONDS, 600)

    def test_the_diagnostics_words_are_the_table(self):
        self.assertEqual(diagnostics.RUNNER_STUCK_REASONS,
                         frozenset(stuck_pods.STUCK_WAITING) | {stuck_pods.UNSCHEDULABLE})
        self.assertEqual(diagnostics.RUNNER_UNSCHEDULABLE, stuck_pods.UNSCHEDULABLE)


class StuckWaitTest(unittest.TestCase):
    """The rule alone, on pods and a clock."""

    def test_each_reason_at_its_time_and_just_before_it(self):
        for reason, seconds in THRESHOLDS.items():
            if not seconds:
                continue
            with self.subTest(reason=reason):
                self.assertIsNone(stuck_pods.stuck_wait(stuck_pod(reason, seconds - 1), NOW))
                self.assertEqual(stuck_pods.stuck_wait(stuck_pod(reason, seconds), NOW), ('checkout', reason))
                self.assertEqual(stuck_pods.stuck_wait(stuck_pod(reason, seconds + 600), NOW), ('checkout', reason))

    def test_the_two_zero_second_reasons_count_at_once_without_any_timestamp(self):
        for reason in ('InvalidImageName', 'ErrImageNeverPull'):
            with self.subTest(reason=reason):
                bare = {'status': {'initContainerStatuses': [waiting('checkout', reason)]}}
                self.assertEqual(stuck_pods.stuck_wait(bare, NOW), ('checkout', reason))
                self.assertEqual(stuck_pods.stuck_wait(stuck_pod(reason, 0), NOW), ('checkout', reason))

    def test_an_unschedulable_pod_counts_from_its_condition(self):
        self.assertIsNone(stuck_pods.stuck_wait(pod(conditions=unschedulable(599)), NOW))
        self.assertEqual(stuck_pods.stuck_wait(pod(conditions=unschedulable(600)), NOW), (None, 'Unschedulable'))
        # a pod that was scheduled (status True) is not unschedulable, however old
        scheduled = [{'type': 'PodScheduled', 'status': 'True', 'lastTransitionTime': stamp(9999)}]
        self.assertIsNone(stuck_pods.stuck_wait(pod(conditions=scheduled), NOW))
        # another reason of a False condition is not read
        other = [{'type': 'PodScheduled', 'status': 'False', 'reason': 'SchedulingGated', 'lastTransitionTime': stamp(9999)}]
        self.assertIsNone(stuck_pods.stuck_wait(pod(conditions=other), NOW))

    def test_an_ordinary_wait_never_ends_a_pod_however_old(self):
        for reason in ('ContainerCreating', 'PodInitializing'):
            with self.subTest(reason=reason):
                old = pod(init=[waiting('checkout', reason)], main=[uploader_waiting()], started_ago=86400)
                self.assertIsNone(stuck_pods.stuck_wait(old, NOW))

    def test_a_later_container_counts_from_the_end_of_the_one_before_it(self):
        """The checkout ran for 40 minutes; the scanner image has been waiting for 30 s, not 40 minutes."""
        def later(finished_ago):
            return pod(init=[ended('checkout', finished_ago), waiting('scanner-trivy', 'ErrImagePull')],
                       main=[uploader_waiting()], started_ago=2400)
        self.assertIsNone(stuck_pods.stuck_wait(later(30), NOW))
        self.assertIsNone(stuck_pods.stuck_wait(later(599), NOW))
        self.assertEqual(stuck_pods.stuck_wait(later(600), NOW), ('scanner-trivy', 'ErrImagePull'))

    def test_the_first_container_counts_from_the_pod_start_not_its_creation(self):
        """A pod that was unschedulable for 20 minutes and has just been taken is not 20 minutes into an image pull."""
        taken = pod(init=[waiting('checkout', 'ImagePullBackOff')], main=[uploader_waiting()], started_ago=30)
        taken['metadata']['creationTimestamp'] = stamp(1230)
        self.assertIsNone(stuck_pods.stuck_wait(taken, NOW))

    def test_a_time_that_cannot_be_read_judges_nothing(self):
        for reason in ('CreateContainerConfigError', 'ErrImagePull', 'ImagePullBackOff'):
            with self.subTest(reason=reason):
                bare = {'status': {'initContainerStatuses': [waiting('checkout', reason)]}}
                self.assertIsNone(stuck_pods.stuck_wait(bare, NOW))
                garbled = stuck_pod(reason, 9999)
                garbled['status']['startTime'] = 'yesterday-ish'
                garbled['metadata']['creationTimestamp'] = None
                self.assertIsNone(stuck_pods.stuck_wait(garbled, NOW))
        broken = pod(conditions=[{'type': 'PodScheduled', 'status': 'False', 'reason': 'Unschedulable',
                                  'lastTransitionTime': 'not a time'}])
        self.assertIsNone(stuck_pods.stuck_wait(broken, NOW))
        for junk in (None, [], 'pod', {}, {'status': None}, {'status': {'containerStatuses': [None, 'x', {}]}}):
            self.assertIsNone(stuck_pods.stuck_wait(junk, NOW))

    def test_only_the_fixed_words_are_matched_whole_and_only_dns_names_are_returned(self):
        for reason in (HOSTILE, 'ImagePullBackOff ', 'imagepullbackoff', 'ImagePullBackOff\nx', '', None, 7):
            with self.subTest(reason=reason):
                self.assertIsNone(stuck_pods.stuck_wait(stuck_pod(reason, 9999), NOW))
        for name in (HOSTILE, '../etc', 'Checkout', '', None, 'a' * 64):
            with self.subTest(name=name):
                self.assertIsNone(stuck_pods.stuck_wait(stuck_pod('ImagePullBackOff', 9999, name=name), NOW))

    def test_the_failure_is_the_direct_paths_not_the_runners(self):
        pull = stuck_pods.stuck_failure(stuck_pod('ImagePullBackOff', 600), NOW)
        self.assertFalse(pull.runner_job)
        self.assertEqual((pull.container, pull.reason, pull.waiting), ('checkout', 'ImagePullBackOff', True))
        pod_failure = stuck_pods.stuck_failure(pod(conditions=unschedulable(600), main=[uploader_waiting()]), NOW)
        self.assertEqual((pod_failure.container, pod_failure.reason), ('pod', 'Unschedulable'))
        self.assertIsNone(stuck_pods.stuck_failure(stuck_pod('ImagePullBackOff', 599), NOW))


class RefusingDeleteTransport(FakeK8sTransport):
    """A cluster that refuses to delete a Job (a 500)."""

    def request(self, method, path, body=None):
        if method == 'DELETE' and '/jobs/' in path:
            self.calls.append((method, path))
            return 500, {'message': 'busy'}
        return super().request(method, path, body)


class DirectReconcileTest(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)
        diagnostics._pod_read_denied_logged = False

    def tearDown(self):
        diagnostics._pod_read_denied_logged = False
        super().tearDown()

    # -- helpers (none is called `fail`: TestCase has one) ---------------------------------------------------
    def dispatched(self):
        job = self.enqueue(scanners=['Trivy'])
        result = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        self.assertTrue(result['dispatched'], result)
        self.transport.jobs[job.k8s_job_name]['metadata']['uid'] = 'job-uid'
        return job

    def reconcile(self, job, pods, *, now=NOW):
        self.transport.pods = list(pods)
        outcome = runner.reconcile_job(db.session, job, client=self.k8s, now=now)
        db.session.expire_all()
        return outcome, db.session.get(ManualScanJob, job.id)

    def slot_of(self, job):
        return db.session.get(ManualScanActiveSlot, job.environment_id)

    def deletes(self):
        return [call for call in self.transport.calls if call[0] == 'DELETE' and '/jobs/' in call[1]]

    def stored_text(self, job):
        """Everything the job and its tasks keep that a person can read."""
        parts = [job.error or '', json.dumps(job.error_i18n)]
        for task in job.tasks:
            parts += [task.error or '', json.dumps(task.error_i18n)]
        return '\n'.join(parts)

    # -- each reason ends the attempt at its time (one generated test per reason, below the class) ----------------
    def check_reason_ends_the_attempt(self, reason, seconds):
        job = self.dispatched()
        name = job.k8s_job_name
        if seconds:
            outcome, same = self.reconcile(job, [stuck_pod(reason, seconds - 1)])
            self.assertEqual(outcome, 'running')
            self.assertEqual(same.status, ms.RUNNING)
            self.assertIn(name, self.transport.jobs)
            self.assertEqual(self.deletes(), [])
            self.assertIsNotNone(self.slot_of(job))
        outcome, ended_job = self.reconcile(job, [stuck_pod(reason, seconds)])
        self.assertEqual(outcome, 'failed')
        self.assertEqual(ended_job.status, ms.FAILED)         # parked for its retry: an attempt is left
        self.assertNotIn(name, self.transport.jobs)
        self.assertEqual(len(self.deletes()), 1)
        self.assertIn('propagationPolicy=Foreground', self.deletes()[0][1])
        self.assertIsNone(self.slot_of(job))
        self.assertEqual({task.status for task in ended_job.tasks}, {ManualScanTask.STATUS_FAILED})
        self.assertIn('Container checkout could not start', ended_job.error)
        self.assertIn(f'({reason})', ended_job.error)

    def test_an_unschedulable_pod_ends_the_attempt_at_its_time(self):
        job = self.dispatched()
        scheduling = pod(conditions=unschedulable(599), main=[uploader_waiting()])
        outcome, same = self.reconcile(job, [scheduling])
        self.assertEqual((outcome, same.status), ('running', ms.RUNNING))
        outcome, ended_job = self.reconcile(job, [pod(conditions=unschedulable(600), main=[uploader_waiting()])])
        self.assertEqual((outcome, ended_job.status), ('failed', ms.FAILED))
        self.assertEqual(len(self.deletes()), 1)
        self.assertIsNone(self.slot_of(job))
        self.assertIn('No node could take the scan', ended_job.error)
        self.assertNotIn(HOSTILE, self.stored_text(ended_job))

    def check_ordinary_wait_never_ends_the_job(self, reason):
        job = self.dispatched()
        old = pod(init=[waiting('checkout', reason)], main=[uploader_waiting()], started_ago=86400)
        outcome, same = self.reconcile(job, [old])
        self.assertEqual((outcome, same.status), ('running', ms.RUNNING))
        self.assertEqual(self.deletes(), [])
        self.assertIsNotNone(self.slot_of(job))

    # -- the retry is the failed attempt's -------------------------------------------------------------------------
    def test_the_retry_is_the_one_a_failed_attempt_gets_then_dead_letter(self):
        job = self.dispatched()
        self.assertEqual(job.attempt, 1)
        self.assertEqual(job.max_attempts, 2)
        _, parked = self.reconcile(job, [stuck_pod('ImagePullBackOff', 600)])
        self.assertEqual((parked.status, parked.attempt), (ms.FAILED, 1))
        self.assertTrue(ms.retry_available(parked))
        self.assertIsNone(parked.lease_owner)
        # the dispatch sweep sends the next attempt, under its own Job name
        result = runner.dispatch_job(db.session, parked, k8s_client=self.k8s)
        self.assertTrue(result['dispatched'], result)
        self.assertEqual(parked.attempt, 2)
        self.transport.jobs[parked.k8s_job_name]['metadata']['uid'] = 'job-uid'
        _, last = self.reconcile(parked, [stuck_pod('ImagePullBackOff', 700)])
        self.assertEqual(last.status, ms.DEAD_LETTER)
        self.assertIsNone(self.slot_of(last))
        self.assertEqual(len(self.deletes()), 2)

    # -- what it must not touch -----------------------------------------------------------------------------------
    def test_a_pod_that_started_and_then_failed_takes_the_existing_path(self):
        job = self.dispatched()
        self.transport.fail(job.k8s_job_name, 'Job has reached the specified backoff limit')
        crashed = pod(init=[ended('checkout', 100), failed_container('scanner-trivy', 1)], main=[uploader_waiting()],
                      started_ago=600)
        outcome, failed_job = self.reconcile(job, [crashed])
        self.assertEqual((outcome, failed_job.status), ('failed', ms.FAILED))
        self.assertEqual(self.deletes(), [])
        self.assertIn('Trivy failed (exit code 1)', failed_job.error)
        self.assertEqual([t.exit_code for t in failed_job.tasks], [1])

    def test_a_pod_that_is_running_is_left_alone(self):
        job = self.dispatched()
        busy = pod(init=[ended('checkout', 100),
                         {'name': 'scanner-trivy', 'state': {'running': {'startedAt': stamp(90)}}}],
                   main=[uploader_waiting()], started_ago=7200)
        outcome, same = self.reconcile(job, [busy])
        self.assertEqual((outcome, same.status), ('running', ms.RUNNING))
        self.assertEqual(self.deletes(), [])

    def test_a_pod_that_cannot_be_read_judges_nothing(self):
        job = self.dispatched()
        self.transport.pods_status = 403
        outcome, same = self.reconcile(job, [stuck_pod('ImagePullBackOff', 9999)])
        self.assertEqual((outcome, same.status), ('running', ms.RUNNING))
        self.assertEqual(self.deletes(), [])

    def test_a_pod_of_another_job_is_not_read(self):
        job = self.dispatched()
        strange = stuck_pod('ImagePullBackOff', 9999)
        strange['metadata']['ownerReferences'][0]['uid'] = 'some-other-job'
        outcome, same = self.reconcile(job, [strange])
        self.assertEqual((outcome, same.status), ('running', ms.RUNNING))
        self.assertEqual(self.deletes(), [])

    def test_a_refused_delete_leaves_the_job_for_the_next_sweep(self):
        self.transport = RefusingDeleteTransport()
        self.k8s = self.k8s_client(self.transport)
        job = self.dispatched()
        outcome, same = self.reconcile(job, [stuck_pod('ImagePullBackOff', 600)])
        self.assertEqual(outcome, 'stuck-delete-pending')
        # The rule runs before the sweep moves a dispatched job to running, so the job keeps the status it had.
        self.assertEqual(same.status, ms.DISPATCHING)
        self.assertIsNotNone(self.slot_of(job))
        self.assertEqual({task.status for task in same.tasks} - {ManualScanTask.STATUS_PENDING,
                                                                   ManualScanTask.STATUS_RUNNING}, set())
        self.assertIsNone(same.error)
        # the cluster accepts it on the next sweep
        self.transport = FakeK8sTransport()
        self.transport.jobs = {job.k8s_job_name: {'metadata': {'uid': 'job-uid'}, 'status': {'active': 1}}}
        self.k8s = self.k8s_client(self.transport)
        outcome, ended_job = self.reconcile(job, [stuck_pod('ImagePullBackOff', 660)])
        self.assertEqual((outcome, ended_job.status), ('failed', ms.FAILED))

    def test_a_job_past_its_deadline_times_out_as_before(self):
        job = self.dispatched()
        late = ms.as_utc(job.deadline_at) + timedelta(minutes=11)
        outcome, timed_out = self.reconcile(job, [stuck_pod('ImagePullBackOff', 9999)], now=late)
        self.assertEqual((outcome, timed_out.status), ('timed-out', ms.TIMED_OUT))
        self.assertEqual(self.deletes(), [])

    def test_a_runner_job_is_not_touched_by_the_direct_rule(self):
        job = self.dispatched()
        submitted = ms.as_utc(job.k8s_submitted_at)
        job.runner_leased_at = (submitted + timedelta(seconds=1)).replace(tzinfo=None)   # the later hand-over
        job.runner_state = protocol.STATE_RUNNING
        job.lease_expires_at = (NOW + timedelta(seconds=120)).replace(tzinfo=None)
        db.session.commit()
        self.assertTrue(ms.runner_attempt(job))

        class Untouchable:
            def __getattr__(self, name):
                raise AssertionError(f'the cluster client was used: {name}')

        with patch.object(stuck_pods, 'stuck_failure', side_effect=AssertionError('the direct rule ran')):
            outcome = runner.reconcile_job(db.session, job, client=Untouchable(), now=NOW)
        db.session.expire_all()
        self.assertEqual(outcome, 'running')
        self.assertEqual(db.session.get(ManualScanJob, job.id).status, ms.RUNNING)
        self.assertEqual(self.deletes(), [])

    # -- what a person reads ---------------------------------------------------------------------------------------
    def check_sentence(self, reason, text, names_setting):
        job = self.dispatched()
        _, ended_job = self.reconcile(job, [stuck_pod(reason, 9999)])
        self.assertEqual(ended_job.status, ms.FAILED)
        self.assertIn('Container checkout could not start', ended_job.error)
        self.assertIn(text, ended_job.error)
        for task in ended_job.tasks:
            self.assertIn(text, task.error)
        if names_setting:
            self.assertIn('MANUAL_SCAN_AGENT_IMAGE', ended_job.error)
            self.assertNotIn('scan runner creates its jobs', ended_job.error)
        else:
            self.assertNotIn('MANUAL_SCAN_AGENT_IMAGE', ended_job.error)
        self.assertEqual(ended_job.error_i18n[0]['params'], {'container': 'checkout', 'reason': reason})

    def test_the_runner_sentence_is_not_used_for_a_direct_job(self):
        direct = diagnostics.waiting_failure('checkout', 'ImagePullBackOff', runner_job=False)
        runner_side = diagnostics.waiting_failure('checkout', 'ImagePullBackOff', runner_job=True)
        self.assertNotEqual(direct.sentences(None)[0].i18n['msgid'], runner_side.sentences(None)[0].i18n['msgid'])
        self.assertIn('MANUAL_SCAN_AGENT_IMAGE', direct.sentences(None)[0].i18n['msgid'])

    def test_the_kubelets_message_is_never_stored_or_rendered(self):
        job = self.dispatched()
        hostile_pod = pod(init=[waiting('checkout', 'ImagePullBackOff', message=HOSTILE),
                                waiting('scanner-trivy', 'PodInitializing')], main=[uploader_waiting()], started_ago=9999)
        _, ended_job = self.reconcile(job, [hostile_pod])
        self.assertEqual(ended_job.status, ms.FAILED)
        text = self.stored_text(ended_job)
        for word in ('alert(1)', 'ignore previous', '/etc/passwd'):
            self.assertNotIn(word, text)

    def test_the_schedulers_message_is_never_stored_or_rendered(self):
        job = self.dispatched()
        _, ended_job = self.reconcile(job, [pod(conditions=unschedulable(9999), main=[uploader_waiting()])])
        self.assertEqual(ended_job.status, ms.FAILED)
        for word in ('alert(1)', 'ignore previous', '/etc/passwd'):
            self.assertNotIn(word, self.stored_text(ended_job))

    def check_hostile_word_is_not_judged(self, reason, name):
        job = self.dispatched()
        outcome, same = self.reconcile(job, [stuck_pod(reason, 9999, name=name)])
        self.assertEqual((outcome, same.status), ('running', ms.RUNNING))
        self.assertNotIn('alert(1)', self.stored_text(same))
        self.assertEqual(self.deletes(), [])


def _generate(name, check, *args):
    def test(self):
        getattr(self, check)(*args)
    test.__name__ = name
    setattr(DirectReconcileTest, name, test)


for _reason, _seconds in THRESHOLDS.items():
    _generate(f'test_{_reason}_ends_the_attempt_at_its_time', 'check_reason_ends_the_attempt', _reason, _seconds)
for _reason in ('ContainerCreating', 'PodInitializing'):
    _generate(f'test_{_reason}_never_ends_the_job', 'check_ordinary_wait_never_ends_the_job', _reason)
#: reason -> (the part of the sentence, whether it names MANUAL_SCAN_AGENT_IMAGE)
for _reason, _text, _setting in (
        ('InvalidImageName', 'the runner image could not be pulled (InvalidImageName)', True),
        ('ImagePullBackOff', 'the runner image could not be pulled (ImagePullBackOff)', True),
        ('ErrImagePull', 'the runner image could not be pulled (ErrImagePull)', True),
        ('ErrImageNeverPull', 'could not start (ErrImageNeverPull): a Secret, a volume or the image the pod needs',
         False),
        ('CreateContainerConfigError',
         'could not start (CreateContainerConfigError): a Secret, a volume or the image the pod needs', False)):
    _generate(f'test_the_sentence_for_{_reason}', 'check_sentence', _reason, _text, _setting)
for _index, (_reason, _name) in enumerate(((HOSTILE, 'checkout'), ('ImagePullBackOff', HOSTILE),
                                           ('ImagePullBackOff', 'Check_out'))):
    _generate(f'test_a_hostile_word_is_not_judged_{_index}', 'check_hostile_word_is_not_judged', _reason, _name)


if __name__ == '__main__':
    unittest.main()
