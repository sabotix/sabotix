"""RUNNER-01 part 1.3a: `dispatch_job` split into `prepare_dispatch` and the submission, with no change in behaviour.

What this file pins:

* every refusal `prepare_dispatch` can give is the result dict, side effects and commits `dispatch_job` gives for the
  same fixture, and neither asks Kubernetes anything (the fake transport sees no request);
* the runner namespace gate is the direct path's: `dispatch_job` still refuses an unset namespace at its old place
  (after the enabled switch, before every job gate), while `prepare_dispatch` does not look at it;
* a prepared job has its attempt incremented once, its lease, the `dispatching` state, the Environment's slot and its
  tasks reset, and no callback credential yet; `_submit` then dispatches it without spending another attempt;
* `dispatch_job` and `prepare_dispatch` followed by `_submit` send Kubernetes the same requests and the same manifest.

The behaviour itself is pinned against the code before the split by the existing dispatch tests (manual scan phase
suites, DAST 20-B/D/E, the golden manifests), which this change leaves untouched.
"""

import json
import os
import sys
import unittest
from contextlib import ExitStack
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db
from models.manual_scan import ManualScanActiveSlot, ManualScanCredential, ManualScanJob, ManualScanTask
from models.native import NativeEnvironment
from services import manual_scan_service as ms
from services import scan_runner_service as runner
from tests.manual_scan_test_utils import ENABLED_SETTINGS, FakeK8sTransport, ManualScanTestBase
from utils.errors import LocalizedError


class _Base(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)
        self._extra_environments = 0

    def extra_environment(self):
        self._extra_environments += 1
        env = NativeEnvironment(name=f'Extra {self._extra_environments}', product_id=self.project.id,
                                source_code_management_uri=self.environment.source_code_management_uri)
        db.session.add(env)
        db.session.commit()
        return env

    def state(self, job_id):
        """What a dispatch leaves behind on the job, its tasks and its Environment's slot."""
        db.session.expire_all()
        job = db.session.get(ManualScanJob, job_id)
        slot = db.session.get(ManualScanActiveSlot, job.environment_id)
        holder = None if slot is None else ('self' if slot.job_id == job.id else 'other')
        tasks = [(t.status, t.attempt, t.error) for t in sorted(job.tasks, key=lambda t: t.scanner)]
        return {'status': job.status, 'attempt': job.attempt, 'error': job.error,
                'lease_owner': job.lease_owner, 'leased': job.lease_expires_at is not None,
                'submitted': job.k8s_submitted_at is not None, 'k8s_job_name': job.k8s_job_name,
                'tasks': tasks, 'slot': holder,
                'credentials': db.session.query(ManualScanCredential).filter_by(job_id=job.id).count()}


class RefusalParityTestCase(_Base):
    """Each refusal, once through `prepare_dispatch` and once through `dispatch_job`, on twin fixtures."""

    def both(self, *, settings=None, per_job=None, patches=(), before=None):
        job_a = self.enqueue()
        job_b = self.enqueue(environment=self.extra_environment())
        if before is not None:
            before()
        if settings:
            self.enable_manual_scans(**settings)
        for job in (job_a, job_b):
            if per_job is not None:
                per_job(job)
        ids = (job_a.id, job_b.id)
        with ExitStack() as stack:
            for item in patches:
                stack.enter_context(item)
            prepared = runner.prepare_dispatch(db.session, job_a, k8s_client=self.k8s)
            dispatched = runner.dispatch_job(db.session, job_b, k8s_client=self.k8s)
        self.assertIsInstance(prepared, dict)
        self.assertEqual(self.transport.calls, [])           # no Kubernetes request on either path
        self.assertEqual(self.transport.secrets, {})
        self.assertEqual(self.transport.jobs, {})
        self.assertEqual(prepared['job_id'], ids[0])
        self.assertEqual(dispatched['job_id'], ids[1])
        self.assertEqual(dict(prepared, job_id=None), dict(dispatched, job_id=None))
        self.assertEqual(self.state(ids[0]), self.state(ids[1]))
        return prepared, self.state(ids[0])

    def test_scanning_switched_off(self):
        result, state = self.both(settings={'MANUAL_SCAN_ENABLED': 'false'})
        self.assertEqual(result['reason'], 'manual scanning is disabled')
        self.assertEqual(state['status'], ms.QUEUED)

    def test_scanning_switched_off_wins_over_an_unset_namespace_as_before(self):
        result, _ = self.both(settings={'MANUAL_SCAN_ENABLED': 'false', 'MANUAL_SCAN_NAMESPACE': ''})
        self.assertEqual(result['reason'], 'manual scanning is disabled')

    def test_a_job_that_is_not_queued_or_failed(self):
        def running(job):
            job.status = ms.RUNNING
            db.session.commit()
        result, state = self.both(per_job=running)
        self.assertEqual(result['reason'], 'job is running')
        self.assertEqual(state['attempt'], 0)

    def test_a_cancel_request(self):
        def cancel_requested(job):
            job.cancel_requested_at = ms._now()
            db.session.commit()
        result, state = self.both(per_job=cancel_requested)
        self.assertEqual(result['reason'], 'cancel requested')
        self.assertEqual(state['status'], ms.QUEUED)

    def test_a_refused_scan_login(self):
        def parked(job):
            job.status = ms.FAILED
            job.kind = ms.JOB_KIND_DAST                # the reason sentence follows the job's kind (MS-IMAGE-NOT-FOUND)
            db.session.commit()
        result, state = self.both(per_job=parked,
                                  patches=[patch.object(ms, 'dead_letter_refused_login', return_value=True)])
        self.assertEqual(result['reason'], 'the scan login was refused; not retried')
        self.assertFalse(state['leased'])

    def test_a_project_excluded_by_policy(self):
        verdict = SimpleNamespace(is_excluded=True, project_name='demo-service', reason_code='portfolio_excluded')
        result, state = self.both(patches=[patch(
            'services.project_policy_service.ProjectPolicyService.evaluate_project_id', return_value=verdict)])
        self.assertEqual(result['reason'],
                         "Dispatch rejected: project 'demo-service' is excluded by policy (portfolio_excluded).")
        self.assertEqual((state['status'], state['slot']), (ms.DEAD_LETTER, None))

    def test_the_concurrency_limit(self):
        def a_running_job():
            other = self.enqueue(environment=self.extra_environment())
            other.status = ms.RUNNING
            db.session.commit()
        result, state = self.both(settings={'MANUAL_SCAN_MAX_CONCURRENT_JOBS': '1'}, before=a_running_job)
        self.assertEqual(result['reason'], 'concurrency limit reached')
        self.assertEqual(state['status'], ms.QUEUED)

    def test_no_kubernetes_access_on_the_direct_path(self):
        result, state = self.both(patches=[patch.object(self.k8s, 'available', return_value=False)])
        self.assertEqual(result['reason'], 'no Kubernetes API access from this process')
        self.assertEqual(state['status'], ms.QUEUED)

    def test_a_dast_target_the_host_list_no_longer_allows(self):
        from services import dast_scan_service
        refusal = LocalizedError(dast_scan_service.DAST_TARGET_NOT_ALLOWED, host='shop.example')

        def dast(job):
            job.kind = 'dast'
            db.session.commit()
        result, state = self.both(per_job=dast, patches=[
            patch.object(dast_scan_service, 'recheck_at_dispatch', return_value=refusal)])
        self.assertEqual(result['reason'], str(refusal))
        self.assertEqual((state['status'], state['slot']), (ms.DEAD_LETTER, None))
        self.assertTrue(all(task[0] == ManualScanTask.STATUS_FAILED for task in state['tasks']))

    def test_no_clone_credential(self):
        result, state = self.both(settings={'MANUAL_SCAN_CLONE_TOKEN': '', 'GITLAB_API_TOKEN': '', 'GITLAB_URL': ''})
        self.assertTrue(result['reason'])
        self.assertEqual(state['status'], ms.FAILED)
        self.assertIn('clone credential', state['error'].lower())

    def test_no_callback_address(self):
        result, state = self.both(settings={'MANUAL_SCAN_CALLBACK_BASE_URL': ''})
        self.assertIn('MANUAL_SCAN_CALLBACK_BASE_URL', result['reason'])
        self.assertEqual(state['status'], ms.FAILED)

    def test_a_lease_another_worker_holds(self):
        def leased(job):
            self.assertTrue(runner.claim_job_for_dispatch(db.session, job, owner='another-worker'))
        result, state = self.both(per_job=leased)
        self.assertEqual(result['reason'], 'lease held by another worker')
        self.assertEqual((state['lease_owner'], state['attempt']), ('another-worker', 0))

    def test_an_environment_slot_another_job_holds(self):
        thief_env = self.extra_environment()
        thief = ManualScanJob(environment_id=thief_env.id, project_id=self.project.id,
                              status=ManualScanJob.STATUS_QUEUED, requested_by_id=self.maintainer.id,
                              ref='main', commit_sha='b' * 40)
        db.session.add(thief)
        db.session.commit()

        def stolen(job):
            db.session.get(ManualScanActiveSlot, job.environment_id).job_id = thief.id
            db.session.commit()
        result, state = self.both(per_job=stolen)
        self.assertEqual(result['reason'], 'active slot unavailable')
        self.assertEqual((state['status'], state['attempt'], state['slot']), (ms.DEAD_LETTER, 1, 'other'))


class NamespaceGateTestCase(_Base):
    """The namespace is a Kubernetes setting: `dispatch_job` refuses without it, `prepare_dispatch` does not ask."""

    def test_the_direct_path_refuses_before_any_job_gate(self):
        job = self.enqueue()
        job.status = ms.RUNNING                   # a job gate that comes later: the namespace still wins, as before
        db.session.commit()
        self.enable_manual_scans(MANUAL_SCAN_NAMESPACE='')
        result = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        self.assertEqual(result, {'job_id': job.id, 'dispatched': False,
                                  'reason': 'the runner namespace is not configured'})
        self.assertEqual(self.transport.calls, [])

    def test_the_direct_path_leaves_the_job_queued(self):
        job = self.enqueue()
        self.enable_manual_scans(MANUAL_SCAN_NAMESPACE='')
        before = self.state(job.id)
        result = runner.dispatch_job(db.session, db.session.get(ManualScanJob, job.id), k8s_client=self.k8s)
        self.assertEqual(result['reason'], 'the runner namespace is not configured')
        self.assertEqual(self.state(job.id), before)
        self.assertEqual(self.transport.calls, [])

    def test_prepare_dispatch_is_not_refused_for_an_unset_namespace(self):
        job = self.enqueue()
        self.enable_manual_scans(MANUAL_SCAN_NAMESPACE='')
        prepared = runner.prepare_dispatch(db.session, job)
        self.assertIsInstance(prepared, runner.PreparedDispatch)
        self.assertEqual(job.status, ms.DISPATCHING)
        self.assertEqual(self.transport.calls, [])



class PreparedJobTestCase(_Base):

    def test_a_prepared_job_is_claimed_counted_slotted_and_reset_with_no_kubernetes_call(self):
        job = self.enqueue()
        task_ids = sorted(task.id for task in job.tasks)
        prepared = runner.prepare_dispatch(db.session, job)

        self.assertIsInstance(prepared, runner.PreparedDispatch)
        self.assertEqual(self.transport.calls, [])
        self.assertIs(prepared.job, job)
        self.assertEqual((job.attempt, prepared.attempt), (1, 1))
        self.assertEqual(job.status, ms.DISPATCHING)
        self.assertEqual(job.lease_owner, runner.lease_owner_id())
        self.assertIsNotNone(job.lease_expires_at)
        self.assertEqual(db.session.get(ManualScanActiveSlot, job.environment_id).job_id, job.id)
        self.assertEqual(sorted(task.id for task in prepared.tasks), task_ids)
        for task in prepared.tasks:
            self.assertEqual((task.status, task.attempt, task.error, task.finished_at),
                             (ManualScanTask.STATUS_PENDING, 1, None, None))
        self.assertEqual(prepared.callback_base_url, ENABLED_SETTINGS['MANUAL_SCAN_CALLBACK_BASE_URL'])
        self.assertIsNotNone(prepared.clone_token)
        self.assertNotIn(str(prepared.clone_token), repr(prepared))      # a secret never reaches a log line
        self.assertEqual(prepared.result, {'job_id': job.id, 'dispatched': False, 'reason': None})
        # No callback credential yet: the caller that runs the job issues it with its own commit.
        self.assertEqual(db.session.query(ManualScanCredential).filter_by(job_id=job.id).count(), 0)
        self.assertIsNone(job.k8s_job_name)

    def test_a_retried_job_has_its_failed_tasks_reset(self):
        job = self.enqueue()
        job.status = ms.FAILED
        job.attempt = 1
        for task in job.tasks:
            task.status = ManualScanTask.STATUS_FAILED
            task.error = 'scanner failed'
            task.dast_auth = 'grant_failed'
            task.finished_at = ms._now()
        db.session.commit()
        prepared = runner.prepare_dispatch(db.session, job)
        self.assertEqual(prepared.attempt, 2)
        for task in prepared.tasks:
            self.assertEqual((task.status, task.attempt, task.error, task.dast_auth, task.finished_at),
                             (ManualScanTask.STATUS_PENDING, 2, None, None, None))

    def test_the_submission_of_a_prepared_job_spends_no_second_attempt(self):
        job = self.enqueue()
        now = ms._now()
        prepared = runner.prepare_dispatch(db.session, job, now=now)
        result = runner._submit(db.session, prepared.job, settings=ms.get_settings(), client=self.k8s,
                                url=prepared.callback_base_url, now=now, result=prepared.result,
                                clone_token=prepared.clone_token, clone_auth_scheme=prepared.clone_auth_scheme)
        self.assertIs(result, prepared.result)
        self.assertTrue(result['dispatched'])
        self.assertEqual(result['k8s_job_name'], f'mscan-{job.id}-1')
        state = self.state(job.id)
        self.assertEqual((state['attempt'], state['credentials'], state['submitted']), (1, 1, True))
        credential = db.session.query(ManualScanCredential).filter_by(job_id=job.id).one()
        self.assertEqual(credential.attempt, 1)

    def an_unacknowledged_attempt(self):
        """A job whose first attempt's Job exists in the cluster although its create answered with an error."""
        job = self.enqueue()
        self.transport.fail_job_create = True
        runner.dispatch_job(db.session, job, k8s_client=self.k8s)      # intent committed, the create failed
        self.transport.fail_job_create = False
        self.transport.jobs[job.k8s_job_name] = {'metadata': {'name': job.k8s_job_name}, 'status': {'active': 1}}
        return job

    def test_with_the_direct_paths_client_an_earlier_attempts_job_is_adopted(self):
        job = self.an_unacknowledged_attempt()
        calls = len(self.transport.calls)
        adopted = runner.prepare_dispatch(db.session, job, k8s_client=self.k8s)
        self.assertIsInstance(adopted, dict)
        self.assertEqual((adopted['dispatched'], adopted['adopted']), (True, True))
        self.assertEqual(job.attempt, 1)
        self.assertGreater(len(self.transport.calls), calls)

    def test_without_a_client_nothing_is_adopted_and_kubernetes_is_not_asked(self):
        job = self.an_unacknowledged_attempt()
        calls = list(self.transport.calls)
        prepared = runner.prepare_dispatch(db.session, job)
        self.assertIsInstance(prepared, runner.PreparedDispatch)
        self.assertEqual(prepared.attempt, 2)
        self.assertEqual(self.transport.calls, calls)


class DirectPathParityTestCase(_Base):
    """`dispatch_job` and `prepare_dispatch` + `_submit` send the same requests and the same manifest.

    The ids are part of every name and label, so the two runs happen on the same fixture in two fresh schemas: the
    sequences restart and both runs see the same job, task and Environment ids. The clock is fixed for both.
    """

    NOW = datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc)

    def run_once(self, split):
        with patch.object(ms, '_now', return_value=self.NOW):
            job = self.enqueue()
            if split:
                prepared = runner.prepare_dispatch(db.session, job, now=self.NOW)
                result = runner._submit(db.session, prepared.job, settings=ms.get_settings(), client=self.k8s,
                                        url=prepared.callback_base_url, now=self.NOW, result=prepared.result,
                                        clone_token=prepared.clone_token,
                                        clone_auth_scheme=prepared.clone_auth_scheme)
            else:
                result = runner.dispatch_job(db.session, job, k8s_client=self.k8s, now=self.NOW)
        self.assertTrue(result['dispatched'])
        secrets = {name: sorted((body.get('data') or {}).keys()) for name, body in self.transport.secrets.items()}
        return {'result': result, 'calls': list(self.transport.calls),
                'manifests': json.dumps(self.transport.jobs, sort_keys=True, default=str),
                'secrets': secrets, 'state': self.state(job.id)}

    def test_the_direct_path_and_the_split_send_the_same(self):
        direct = self.run_once(split=False)
        self.tearDown()
        self.setUp()
        split = self.run_once(split=True)
        self.assertEqual(direct['result'], split['result'])
        self.assertEqual(direct['calls'], split['calls'])
        self.assertEqual(direct['secrets'], split['secrets'])
        self.assertEqual(direct['manifests'], split['manifests'])
        self.assertEqual(direct['state'], split['state'])
        self.assertEqual(direct['state']['attempt'], 1)


if __name__ == '__main__':
    unittest.main()
