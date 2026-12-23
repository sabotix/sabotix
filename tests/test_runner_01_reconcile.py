"""RUNNER-01 part 1.4: reconciliation of jobs a runner holds (plan 4.6, 4.7, 4.8) and the scan page's live answer.

What this file pins (plan section 10, part 1.4, acceptance):

* an unacknowledged lease spends no attempt (`max_attempts` + 1, at most `UNACKED_LEASE_REFUNDS` times);
* an acknowledged lease that runs out reopens the job within its budget, the old attempt's token gets 403 and the next
  runner gets the next attempt; past the budget the job is dead-lettered;
* the grace after a dashboard restart; a queued job no runner takes until its deadline (`runner` mode only);
* cancel: the slot is kept until the runner confirms `cancelled` or its lease runs out;
* no Kubernetes client is built or asked for a runner job (reconcile, the sweep, `live.json`);
* `live.json` for a runner job gives its stages (from `stage_timeline`) and its log (from the archive);
* a direct job reconciles as before.
"""
import os
import sys
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db
from models.manual_scan import ManualScanActiveSlot, ManualScanCredential, ManualScanJob, ManualScanTask
from services import manual_scan_service as ms
from services import runner_lease_service as lease
from services import runner_protocol as protocol
from services import scan_runner_registry as registry
from services import scan_runner_service as runner_service
from tests.manual_scan_test_utils import FakeK8sTransport, ManualScanTestBase
from utils.audit import system_actor

URL = protocol.API_PREFIX
RUNNER_MODE = {'MANUAL_SCAN_DISPATCH_MODE': 'runner', 'MANUAL_SCAN_NAMESPACE': '',
               'MANUAL_SCAN_CALLBACK_BASE_URL': ''}
LONG_AGO = datetime(2000, 1, 1, tzinfo=timezone.utc)


def info():
    return {'name': 'test-runner', 'version': '0.1.0', 'executor': 'in-process', 'contract': 2,
            'features': {'scanners': {'Trivy': '1.0'}, 'scanner_data': 'none'}}


class _FailingClient:
    """A Kubernetes client that fails the test when anything is asked of it."""

    def __getattr__(self, name):
        raise AssertionError(f'the cluster client was used: {name}')


def later(seconds):
    return ms._now() + timedelta(seconds=seconds)


class _Base(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.runner_row, self.runner_token = registry.create_runner(name='runner-a', actor=system_actor('test'))
        self.started = patch.object(runner_service, 'PROCESS_STARTED_AT', LONG_AGO)
        self.started.start()
        self.addCleanup(self.started.stop)
        no_client = patch.object(runner_service.k8s, 'default_client',
                                 side_effect=AssertionError('no cluster client for a runner job'))
        no_client.start()
        self.addCleanup(no_client.stop)

    def queued(self):
        job = self.enqueue()
        self.enable_manual_scans(**RUNNER_MODE)
        return job.id

    def ask(self):
        response = self.client.post(f'{URL}{protocol.PATH_REQUEST_JOB}',
                                    json={'token': self.runner_token, 'system_id': 'host-1', 'info': info()})
        self.assertEqual(response.status_code, 201, response.get_data(as_text=True))
        body = response.get_json()
        return body['attempt'], body['token']

    def put(self, job_id, token, state=protocol.STATE_RUNNING, **fields):
        return self.client.put(f'{URL}/jobs/{job_id}', json=dict({'token': token, 'state': state}, **fields))

    def trace(self, job_id, token, data, stage='checkout', first=0):
        data = data.encode()
        return self.client.patch(f'{URL}/jobs/{job_id}/trace?stage={stage}', data=data,
                                 headers={protocol.HEADER_JOB_TOKEN: token,
                                          protocol.HEADER_CONTENT_RANGE: f'{first}-{first + len(data) - 1}'},
                                 content_type='text/plain')

    def fresh(self, job_id):
        db.session.expire_all()
        return db.session.get(ManualScanJob, job_id)

    def reconcile(self, job_id, now):
        return runner_service.reconcile_job(db.session, self.fresh(job_id), client=_FailingClient(), now=now)

    def slot(self, job_id):
        db.session.expire_all()
        return db.session.get(ManualScanActiveSlot, self.fresh(job_id).environment_id)


class UnacknowledgedLeaseTestCase(_Base):

    def test_an_unacknowledged_lease_spends_no_attempt_and_its_token_stops(self):
        job_id = self.queued()
        attempt, token = self.ask()
        self.assertEqual(attempt, 1)
        self.assertEqual(self.reconcile(job_id, later(30)), 'pending')
        self.assertEqual(self.fresh(job_id).status, ms.DISPATCHING)

        self.assertEqual(self.reconcile(job_id, later(lease.RUNNER_ACK_SECONDS + 5)), 'unacknowledged')
        job = self.fresh(job_id)
        self.assertEqual((job.status, job.attempt, job.max_attempts), (ms.FAILED, 1, 3))
        self.assertEqual(job.config_snapshot[lease.UNACKED_REFUNDS_KEY], 1)
        self.assertEqual(job.error_i18n['msgid'], lease.RUNNER_NOT_ACKNOWLEDGED)
        self.assertEqual({task.status for task in job.tasks}, {ManualScanTask.STATUS_PENDING})
        self.assertIsNone(self.slot(job_id))
        self.assertTrue(all(c.revoked_at is not None for c in
                            db.session.query(ManualScanCredential).filter_by(job_id=job_id)))
        self.assertEqual(self.put(job_id, token).status_code, 403)

        attempt, fresh_token = self.ask()
        self.assertEqual(attempt, 2)
        self.assertEqual(self.put(job_id, fresh_token).status_code, 200)
        self.assertEqual(self.put(job_id, token).status_code, 403)
        self.assertEqual(self.fresh(job_id).status, ms.RUNNING)

    def test_the_refund_has_a_limit(self):
        job_id = self.queued()
        for expected_max in (3, 4, 4):
            self.ask()
            self.assertEqual(self.reconcile(job_id, later(lease.RUNNER_ACK_SECONDS + 5)), 'unacknowledged')
            self.assertEqual(self.fresh(job_id).max_attempts, expected_max)
        self.assertEqual(self.fresh(job_id).config_snapshot[lease.UNACKED_REFUNDS_KEY], lease.UNACKED_LEASE_REFUNDS)
        self.assertEqual(self.fresh(job_id).status, ms.FAILED)
        self.ask()
        self.reconcile(job_id, later(lease.RUNNER_ACK_SECONDS + 5))
        self.assertEqual(self.fresh(job_id).status, ms.DEAD_LETTER)

    def test_no_lease_runs_out_right_after_the_dashboard_started(self):
        job_id = self.queued()
        self.ask()
        now = later(lease.RUNNER_ACK_SECONDS + 30)
        with patch.object(runner_service, 'PROCESS_STARTED_AT', ms._now()):
            self.assertEqual(self.reconcile(job_id, now), 'pending')
            self.assertEqual(self.fresh(job_id).status, ms.DISPATCHING)
            self.assertEqual(self.reconcile(job_id, later(lease.RUNNER_LEASE_SECONDS + 5)), 'unacknowledged')


class LostRunnerTestCase(_Base):

    def test_an_expired_lease_reopens_the_job_within_budget_and_the_old_token_gets_403(self):
        job_id = self.queued()
        _attempt, token = self.ask()
        self.assertEqual(self.put(job_id, token).status_code, 200)
        self.assertEqual(self.reconcile(job_id, later(60)), 'running')

        self.assertEqual(self.reconcile(job_id, later(lease.RUNNER_LEASE_SECONDS + 5)), 'failed')
        job = self.fresh(job_id)
        self.assertEqual((job.status, job.attempt, job.max_attempts), (ms.FAILED, 1, 2))
        task = job.tasks[0]
        self.assertEqual(task.status, ManualScanTask.STATUS_FAILED)
        self.assertEqual(task.error_i18n[0]['msgid'], lease.RUNNER_LOST)
        self.assertIsNone(self.slot(job_id))
        self.assertEqual(self.put(job_id, token).status_code, 403)
        self.assertEqual(self.trace(job_id, token, 'late line\n').status_code, 403)

        attempt, fresh_token = self.ask()
        self.assertEqual(attempt, 2)
        self.assertEqual(self.put(job_id, fresh_token).status_code, 200)
        self.assertEqual(self.put(job_id, token).status_code, 403)
        self.assertEqual(self.fresh(job_id).status, ms.RUNNING)

    def test_past_the_budget_the_job_is_dead_lettered(self):
        job_id = self.queued()
        for _ in range(2):
            _attempt, token = self.ask()
            self.put(job_id, token)
            self.reconcile(job_id, later(lease.RUNNER_LEASE_SECONDS + 5))
        job = self.fresh(job_id)
        self.assertEqual((job.status, job.attempt), (ms.DEAD_LETTER, 2))
        self.assertIn(lease.RUNNER_LOST, job.error)

    def test_a_running_report_keeps_the_job_alive(self):
        job_id = self.queued()
        _attempt, token = self.ask()
        self.put(job_id, token)
        with patch.object(ms, '_now', return_value=later(100)):
            self.assertEqual(self.put(job_id, token).status_code, 200)
        self.assertEqual(self.reconcile(job_id, later(100 + lease.RUNNER_LEASE_SECONDS - 10)), 'running')


class QueueDeadlineTestCase(_Base):

    def test_a_job_no_runner_takes_ends_at_its_deadline_in_runner_mode(self):
        job_id = self.queued()
        deadline = ms.as_utc(self.fresh(job_id).deadline_at)
        self.assertEqual(self.reconcile(job_id, deadline - timedelta(seconds=5)), 'awaiting-dispatch')
        self.assertEqual(self.reconcile(job_id, deadline + timedelta(seconds=5)), 'queue-timed-out')
        job = self.fresh(job_id)
        self.assertEqual(job.status, ms.TIMED_OUT)
        self.assertEqual(job.error_i18n['msgid'], lease.RUNNER_QUEUE_EXPIRED)
        self.assertEqual({task.status for task in job.tasks}, {ManualScanTask.STATUS_TIMED_OUT})

    def test_the_direct_mode_keeps_its_queue_as_it_was(self):
        job = self.enqueue()
        deadline = ms.as_utc(job.deadline_at)
        outcome = runner_service.reconcile_job(db.session, self.fresh(job.id), client=_FailingClient(),
                                               now=deadline + timedelta(minutes=30))
        self.assertEqual(outcome, 'awaiting-dispatch')
        self.assertEqual(self.fresh(job.id).status, ms.QUEUED)


class CancelTestCase(_Base):

    def test_the_slot_is_kept_until_the_lease_runs_out_when_the_runner_never_confirms(self):
        job_id = self.queued()
        _attempt, token = self.ask()
        self.put(job_id, token)
        self.assertTrue(ms.cancel_manual_scan(db.session, self.fresh(job_id), reason='stop'))
        self.assertEqual(self.fresh(job_id).status, ms.RUNNING)
        self.assertIsNotNone(self.slot(job_id))

        self.assertEqual(self.reconcile(job_id, later(30)), 'cancel-pending')
        self.assertIsNotNone(self.slot(job_id))
        response = self.put(job_id, token)
        self.assertEqual(response.headers[protocol.HEADER_JOB_STATUS], protocol.JOB_STATUS_CANCELING)

        self.assertEqual(self.reconcile(job_id, later(lease.RUNNER_LEASE_SECONDS + 5)), 'cancelled')
        self.assertEqual(self.fresh(job_id).status, ms.CANCELLED)
        self.assertIsNone(self.slot(job_id))


class NoClusterTestCase(_Base):

    def test_the_sweep_asks_the_cluster_nothing_for_runner_jobs(self):
        job_id = self.queued()
        _attempt, token = self.ask()
        self.put(job_id, token)
        transport = FakeK8sTransport()
        client = self.k8s_client(transport)
        summary = runner_service.run_reconcile_sweep(k8s_client=client, force=True,
                                                     now=later(lease.RUNNER_LEASE_SECONDS + 5))
        self.assertEqual(summary['errors'], 0)
        self.assertEqual(self.fresh(job_id).status, ms.FAILED)

        job = self.fresh(job_id)
        job.max_attempts = 1
        db.session.commit()
        runner_service.run_reconcile_sweep(k8s_client=client, force=True, now=later(lease.RUNNER_LEASE_SECONDS + 10))
        job = self.fresh(job_id)
        self.assertEqual(job.status, ms.DEAD_LETTER)
        self.assertIsNotNone(job.resources_cleaned_at)
        self.assertEqual(transport.calls, [])

    def test_live_json_gives_stages_and_log_without_a_cluster_call(self):
        job_id = self.queued()
        _attempt, token = self.ask()
        self.put(job_id, token, stages={
            'checkout': {'started_at': '2026-12-20T10:00:00Z', 'finished_at': '2026-12-20T10:00:04Z',
                         'exit_code': 0},
            'scanner-trivy': {'started_at': '2026-12-20T10:00:05Z'}})
        text = '2026-12-20T10:00:01.000000Z cloning\n'
        self.assertEqual(self.trace(job_id, token, text).status_code, 202)
        self.login(self.maintainer.id)

        response = self.client.get(f'/scans/{job_id}/live.json')

        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        answer = response.get_json()
        stages = {stage['container']: stage for stage in answer['stages']}
        self.assertEqual(stages['checkout']['state'], 'succeeded')
        self.assertEqual(stages['checkout']['exit_code'], 0)
        self.assertEqual(stages['scanner-trivy']['state'], 'running')
        self.assertEqual(answer['log']['entries'], [{'stage': 'checkout', 'text': text}])
        self.assertTrue(answer['log']['available'])


class DirectJobTestCase(_Base):

    def test_a_direct_job_still_reads_its_kubernetes_job(self):
        transport = FakeK8sTransport()
        client = self.k8s_client(transport)
        job = self.enqueue()
        results = runner_service.dispatch_pending_jobs(db.session, k8s_client=client)
        self.assertEqual([r['dispatched'] for r in results], [True])
        job = self.fresh(job.id)
        self.assertFalse(ms.runner_attempt(job))
        self.assertEqual(ms.handed_over_at(job), job.k8s_submitted_at)
        self.assertEqual(runner_service.reconcile_job(db.session, job, client=client), 'running')
        self.assertTrue(any(method == 'GET' and path.endswith(f'/jobs/{job.k8s_job_name}')
                            for method, path in transport.calls))
