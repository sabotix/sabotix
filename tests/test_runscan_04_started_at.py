"""RUNSCAN-04: a manual scan's job and task start times come from the pod's container timeline."""
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

from models import db
from services import k8s_scan_job_service as k8s
from services import scan_log_service as logs
from tests.manual_scan_test_utils import ManualScanTestBase

CALLBACK = datetime(2026, 12, 10, 9, 26, 22, 857373)
UPLOADER_DONE = {'terminated': {'startedAt': '2026-12-10T09:26:22Z', 'finishedAt': '2026-12-10T09:26:23Z',
                                'exitCode': 0, 'reason': 'Completed'}}


class RunscanStartedAtTest(ManualScanTestBase):
    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.job = self.enqueue()
        self.job.k8s_job_name = 'mscan-1-1'
        self.job.attempt = 1
        self.job.k8s_submitted_at = logs.ms._now().replace(tzinfo=None)
        db.session.commit()
        self.task = self.job.tasks[0]
        self.container = k8s.SCANNER_CONTAINER_NAMES.get(self.task.scanner, f'scanner-{k8s._slug(self.task.scanner)}')

    def pod_timeline(self, **overrides):
        data = {'checkout': '2026-12-10T09:26:03Z', self.container: '2026-12-10T09:26:09Z',
                'uploader': '2026-12-10T09:26:22Z'}
        data.update(overrides)
        return {name: {'started_at': value, 'finished_at': None, 'exit_code': None, 'reason': None}
                for name, value in data.items()}

    # -- the rule ------------------------------------------------------------------------------------------------------
    def test_a_job_that_started_at_the_callback_takes_the_earliest_container_start(self):
        """Jobs 31 and 32: started_at was the callback instant and the task's was NULL."""
        self.job.started_at = CALLBACK
        self.task.started_at = None
        self.assertTrue(logs.apply_timeline_start_times(self.job, self.pod_timeline()))
        self.assertEqual(self.job.started_at, datetime(2026, 12, 10, 9, 26, 3))
        self.assertEqual(self.task.started_at, datetime(2026, 12, 10, 9, 26, 9))

    def test_a_null_job_start_is_filled(self):
        self.job.started_at = None
        logs.apply_timeline_start_times(self.job, self.pod_timeline())
        self.assertEqual(self.job.started_at, datetime(2026, 12, 10, 9, 26, 3))

    def test_a_start_is_never_moved_later(self):
        early = datetime(2026, 12, 10, 9, 0, 0)
        self.job.started_at = early
        self.task.started_at = early
        self.assertFalse(logs.apply_timeline_start_times(self.job, self.pod_timeline()))
        self.assertEqual(self.job.started_at, early)
        self.assertEqual(self.task.started_at, early)

    def test_a_task_start_later_than_its_container_moves_earlier(self):
        self.task.started_at = datetime(2026, 12, 10, 9, 26, 15)
        logs.apply_timeline_start_times(self.job, self.pod_timeline())
        self.assertEqual(self.task.started_at, datetime(2026, 12, 10, 9, 26, 9))

    def test_a_timezone_aware_start_just_assigned_by_the_sweep_is_compared_and_moved_earlier(self):
        """The sweep sets `task.started_at = now` with an aware `now` before it reads the pod, and the attribute is not
        reloaded from the database in between: comparing it with the pod's naive time used to raise, which the
        best-effort observation swallowed, so neither the task start nor the stage timeline was stored."""
        aware = datetime(2026, 12, 10, 14, 9, 6, tzinfo=timezone.utc)
        self.task.started_at = aware
        self.job.started_at = aware
        self.assertTrue(logs.apply_timeline_start_times(self.job, self.pod_timeline()))
        self.assertEqual(self.task.started_at, datetime(2026, 12, 10, 9, 26, 9))
        self.assertEqual(self.job.started_at, datetime(2026, 12, 10, 9, 26, 3))
        later = datetime(2026, 12, 10, 8, 0, 0, tzinfo=timezone(timedelta(hours=3)))   # 05:00 UTC, before the pod
        self.task.started_at = later
        logs.apply_timeline_start_times(self.job, self.pod_timeline())
        self.assertEqual(self.task.started_at, datetime(2026, 12, 10, 5, 0, 0))

    def test_the_task_uses_its_own_container_not_the_earliest(self):
        logs.apply_timeline_start_times(self.job, self.pod_timeline())
        self.assertNotEqual(self.task.started_at, self.job.started_at)

    def test_the_snapshot_container_name_wins_over_the_scanner_default(self):
        self.job.config_snapshot = {'images': {self.task.scanner: {'container': 'scanner-custom'}}}
        self.task.started_at = None
        logs.apply_timeline_start_times(
            self.job, self.pod_timeline(**{'scanner-custom': '2026-12-10T09:26:11Z'}))
        self.assertEqual(self.task.started_at, datetime(2026, 12, 10, 9, 26, 11))

    def test_a_scanner_container_that_has_not_started_leaves_the_task_alone(self):
        timeline = self.pod_timeline()
        del timeline[self.container]
        self.task.started_at = None
        logs.apply_timeline_start_times(self.job, timeline)
        self.assertIsNone(self.task.started_at)

    def test_no_timeline_or_no_usable_times_changes_nothing(self):
        self.job.started_at = CALLBACK
        for empty in (None, {}, {'checkout': None}, {'checkout': {'started_at': None}},
                      {'checkout': {'started_at': 'not a time'}}):
            self.assertFalse(logs.apply_timeline_start_times(self.job, empty))
        self.assertEqual(self.job.started_at, CALLBACK)
        self.assertIsNone(self.task.started_at)

    def test_an_offset_time_is_converted_to_naive_utc(self):
        self.job.started_at = None
        logs.apply_timeline_start_times(self.job, {'checkout': {'started_at': '2026-12-10T12:26:03+03:00'}})
        self.assertEqual(self.job.started_at, datetime(2026, 12, 10, 9, 26, 3))
        self.assertIsNone(self.job.started_at.tzinfo)

    # -- where the timeline is written -----------------------------------------------------------------------------------
    def pod(self, uploader_state):
        return {'metadata': {'name': 'runner-pod', 'uid': 'pod-uid',
                             'ownerReferences': [{'uid': 'job-uid', 'kind': 'Job', 'controller': True}]},
                'spec': {'initContainers': [{'name': 'checkout'}, {'name': self.container}],
                         'containers': [{'name': 'uploader'}]},
                'status': {'initContainerStatuses': [
                    {'name': 'checkout', 'state': {'terminated': {
                        'startedAt': '2026-12-10T09:26:03Z', 'finishedAt': '2026-12-10T09:26:08Z', 'exitCode': 0,
                        'reason': 'Completed'}}},
                    {'name': self.container, 'state': {'terminated': {
                        'startedAt': '2026-12-10T09:26:09Z', 'finishedAt': '2026-12-10T09:26:21Z', 'exitCode': 0,
                        'reason': 'Completed'}}}],
                    'containerStatuses': [{'name': 'uploader', 'state': uploader_state}]}}

    def cluster_with(self, pod):
        cluster = Mock()
        cluster.available.return_value = True
        cluster.get_job.return_value = {'metadata': {'uid': 'job-uid'}}
        cluster.list_job_pods.return_value = [pod]
        cluster.pod_logs.return_value = 'ok\n'
        return cluster

    def test_the_terminal_capture_after_the_callback_corrects_a_finished_job(self):
        """Job 31 finished inside one reconcile window: the callback made it terminal with started_at = the callback
        instant. The capture that runs at cleanup reads the pod and sets the start times."""
        self.job.status = 'succeeded'
        self.job.started_at = CALLBACK
        self.job.finished_at = CALLBACK
        self.task.started_at = None
        db.session.commit()
        logs.capture_job_logs(db.session, self.job, client=self.cluster_with(self.pod(UPLOADER_DONE)))
        db.session.refresh(self.job)
        self.assertEqual(self.job.started_at, datetime(2026, 12, 10, 9, 26, 3))
        self.assertEqual(self.job.finished_at, CALLBACK)
        self.assertEqual(self.job.tasks[0].started_at, datetime(2026, 12, 10, 9, 26, 9))
        self.assertEqual(self.job.stage_timeline['uploader']['finished_at'], '2026-12-10T09:26:23Z')

    def test_an_unchanged_timeline_still_corrects_a_job_recorded_before_the_fix(self):
        pod = self.pod(UPLOADER_DONE)
        self.job.stage_timeline = logs.stage_timeline_from_pod(pod)
        self.job.started_at = CALLBACK
        self.assertTrue(logs.record_stage_timeline(self.job, pod, attempt=1))
        self.assertEqual(self.job.started_at, datetime(2026, 12, 10, 9, 26, 3))

    def test_the_reconcile_sweep_moves_the_start_earlier(self):
        from services import scan_runner_service as runner
        self.job.status = 'running'
        self.job.deadline_at = logs.ms._now().replace(tzinfo=None) + logs.timedelta(hours=1)
        self.job.started_at = datetime(2026, 12, 10, 9, 26, 30)
        db.session.commit()
        cluster = self.cluster_with(self.pod({'running': {'startedAt': '2026-12-10T09:26:22Z'}}))
        cluster.get_job.return_value = {'metadata': {'uid': 'job-uid'}, 'status': {'active': 1}}
        self.assertEqual(runner.reconcile_job(db.session, self.job, client=cluster), 'running')
        db.session.refresh(self.job)
        self.assertEqual(self.job.started_at, datetime(2026, 12, 10, 9, 26, 3))
        self.assertEqual(self.job.tasks[0].started_at, datetime(2026, 12, 10, 9, 26, 9))

    def test_another_attempts_pod_does_not_touch_the_start_times(self):
        self.job.attempt = 2
        self.job.started_at = CALLBACK
        pod = self.pod({'running': {'startedAt': '2026-12-10T09:26:22Z'}})
        self.assertFalse(logs.record_stage_timeline(self.job, pod, attempt=1))
        self.assertEqual(self.job.started_at, CALLBACK)
