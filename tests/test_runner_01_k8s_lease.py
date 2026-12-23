"""RUNNER-01 part 4.4a, finding F1: the Kubernetes executor's runner lock (a Lease per runner id,
scan-runner/runner_agent/executors/kubernetes/lease.py), against the in-memory Kubernetes API
(tests/runner_01_k8s_support.FakeCluster, which keeps a Lease's resourceVersion and answers 409 to a stale write) and
injected clocks. No cluster, no thread, no sleep: each process is an executor with its own FakeTime, and the tests call
`lease.step()` where the renewal thread would.

Locked here, one test per case the design names:
* a free lock is taken at once and names the runner id; the agent takes it before its clean-up and its first job
  request, asks for no job while it is not held, releases it on the way out, and stops without cleaning up when it is
  stopped while waiting (or when taking the lock fails);
* a clean rollout: the old process released the Lease, the new one takes it at its first look;
* a pod deleted (or evicted, or drained) during a scan: the replacement waits while the old process renews, never cleans
  up before it holds the lock, and takes it once the old process released it after its job;
* a holder killed without releasing (SIGKILL, node lost): the replacement waits LEASE_DURATION_SECONDS on its own clock
  from the moment it first saw the Lease unchanged, then takes it and cleans up;
* clock skew: the holder's `renewTime` is never compared with the waiting process's clock; only a change of the Lease
  restarts the wait;
* the API server unreachable for the holder: within RENEW_DEADLINE_SECONDS nothing changes; after it, no job request
  and no Job created (also when the deadline passes while `start` writes the Secrets); a later renewal on the same
  resourceVersion takes up again without a clean-up; the running job's Job is still watched;
* the lock lost to another process: no job until it is taken again, and then a clean-up first;
* two Deployments with the same runner id: the second waits for as long as the first renews, and says so once;
* two processes creating the Lease at once: one wins, the other waits;
* a release does not touch a Lease that another process took since.
"""
import logging

import pytest

from tests import test_runner_01_k8s_executor as executor_tests
from tests.runner_01_agent_support import AGENT, FakeDashboard, FakeTime, InMemoryExecutor, Response, job_answer, \
    make_agent
from tests.runner_01_k8s_support import (NAMESPACE, RUNNER_ID, FakeCluster, RecordingSink, base, default_options,
                                         executor_module, lease_module, make_executor, protocol)

loop = AGENT['loop']
LEASE_NAME = f'scan-runner-lock-{RUNNER_ID}'
L = lease_module.LEASE_DURATION_SECONDS
RENEW = lease_module.RENEW_INTERVAL_SECONDS
DEADLINE = lease_module.RENEW_DEADLINE_SECONDS
RETRY = lease_module.RETRY_SECONDS


class Transport:
    """One process's way to the fake API server: `down` makes every Lease call of this process get no answer (503)."""

    def __init__(self, fake):
        self.fake = fake
        self.down = False

    def request(self, method, path, body=None):
        if self.down and '/leases' in path:
            return 503, {'kind': 'Status', 'reason': 'ServiceUnavailable'}
        return self.fake.request(method, path, body)


def _process(fake, pod, *, lock=False):
    """A second runner process of the same runner id (its own pod name, clock and transport), not holding the lock."""
    fake_time = FakeTime(start=50_000.0)                 # its clock has nothing to do with the first one's
    transport = Transport(fake)
    executor = make_executor(transport, default_options(), environ={'HOSTNAME': pod}, fake_time=fake_time, lock=lock)
    if not lock:
        assert executor.acquire_runner_lock(lambda: True) is False      # stopped at once: the lock object, no look
    return executor, fake_time, transport


def _holder(fake, pod='runner-a'):
    fake_time = FakeTime()
    transport = Transport(fake)
    executor = make_executor(transport, default_options(), environ={'HOSTNAME': pod}, fake_time=fake_time)
    return executor, fake_time, transport


def _mine(executor, fake):
    return fake.lease()['spec'].get('holderIdentity') == executor.lease.identity


def _job(fake, name='mscan-40-1'):
    labels = {'app.kubernetes.io/managed-by': 'secops-center', 'app.kubernetes.io/component': 'scan-runner',
              'secops.io/runner': str(RUNNER_ID), 'secops.io/manual-scan-job': '40'}
    fake.objects['jobs'][name] = {'metadata': {'name': name, 'labels': labels}, 'status': {'active': 1}}


# -- taking it ----------------------------------------------------------------------------------------------------------

def test_a_free_lock_is_taken_at_once_and_names_the_runner():
    fake = FakeCluster()
    executor, fake_time, _transport = _holder(fake)
    lease = fake.lease()
    assert list(fake.objects['leases']) == [LEASE_NAME]
    assert lease['metadata']['namespace'] == NAMESPACE
    assert lease['metadata']['labels'] == {'app.kubernetes.io/name': 'scan-runner-agent', 'secops.io/runner': '7'}
    assert lease['spec']['holderIdentity'].startswith('runner-a_') and lease['spec']['leaseDurationSeconds'] == L
    assert lease['spec']['renewTime'].endswith('Z') and lease['spec']['leaseTransitions'] == 0
    assert executor.lease.held() and executor.runner_lock_held()
    assert fake_time.sleeps == []


class _LockRecording(InMemoryExecutor):
    def __init__(self, take=True, fail=False):
        super().__init__()
        self.take = take
        self.fail = fail
        self.agent = None
        self.asked = 0

    def acquire_runner_lock(self, should_stop):
        self.calls.append('acquire')
        if self.fail:
            raise RuntimeError('made-up failure')
        if not self.take:
            self.agent.stop_requested = True          # a SIGTERM while waiting
            assert should_stop()
            return False
        return True

    def runner_lock_held(self):
        self.calls.append('held')
        self.asked += 1
        if self.asked == 2:
            self.agent.stop_requested = True
            return False
        return True

    def release_runner_lock(self):
        self.calls.append('release')


@pytest.mark.parametrize('case', ['held', 'stopped-while-waiting', 'failed'])
def test_the_agent_takes_the_lock_before_its_clean_up_and_first_request(case):
    dashboard = FakeDashboard()
    try:
        executor = _LockRecording(take=case != 'stopped-while-waiting', fail=case == 'failed')
        agent = make_agent(dashboard, executor, FakeTime())
        executor.agent = agent
        code = agent.run()
        requests = dashboard.calls('POST', protocol.PATH_REQUEST_JOB)
    finally:
        dashboard.close()
    if case == 'held':
        assert code == loop.EXIT_OK
        assert executor.calls == ['acquire', 'reap_orphans', 'held', 'held', 'release']
        assert len(requests) == 1                    # asked once while held, not after "not held"
    else:
        assert executor.calls == ['acquire']        # no clean-up, no request, nothing to release
        assert requests == []
        assert code == (loop.EXIT_LOCK_FAILED if case == 'failed' else loop.EXIT_OK)


def test_two_processes_creating_the_lease_at_once_one_wins():
    fake = FakeCluster()
    first, _t1, _tr1 = _process(fake, 'runner-a')
    second, _t2, _tr2 = _process(fake, 'runner-b')
    assert first.lease.api.get_lease(LEASE_NAME) is None and second.lease.api.get_lease(LEASE_NAME) is None
    # Both read "no Lease"; the second's create comes after the first's and gets 409.
    first.lease.step()
    original = second.lease.api.get_lease
    second.lease.api.get_lease = lambda name: None
    assert second.lease.step() == RETRY
    second.lease.api.get_lease = original
    assert first.lease.held() and not second.lease.held()
    second.lease.step()
    assert not second.lease.held() and _mine(first, fake)


# -- the cases of finding F1 --------------------------------------------------------------------------------------------

def test_a_clean_rollout_the_new_process_takes_the_released_lock_at_once():
    fake = FakeCluster()
    old, _old_time, _ = _holder(fake, 'runner-old')
    old.release_runner_lock()                       # Recreate: the old pod stopped (its job ended), then the new starts
    assert 'holderIdentity' not in fake.lease()['spec'] and fake.lease()['spec']['leaseDurationSeconds'] == 1
    new_time = FakeTime(start=9_000.0)
    new = make_executor(Transport(fake), default_options(), environ={'HOSTNAME': 'runner-new'}, fake_time=new_time)
    assert new.lease.held() and _mine(new, fake)
    assert new_time.sleeps == []                    # no wait
    assert fake.lease()['spec']['leaseTransitions'] == 1


def test_a_pod_deleted_during_a_scan_the_replacement_waits_until_the_old_process_released(caplog):
    caplog.set_level(logging.INFO, logger='runner_agent.executors.kubernetes')
    fake_time = FakeTime()
    fake = FakeCluster()
    answer, old, fake, _direct = executor_tests._setup('trivy/feed-off', fake=fake, fake_time=fake_time)
    handle = old.start(answer, RecordingSink())
    job_name = handle.prepared.job_name
    new, new_time, _ = _process(fake, 'runner-new')
    # The old process got SIGTERM and finishes its scan, renewing the lock; the replacement looks every RETRY seconds.
    for _ in range(int(3 * L / RETRY)):
        new.lease.step()
        new.reap_orphans()                          # never without the lock: does nothing
        assert not new.runner_lock_held()
        new_time.sleep(RETRY)
        fake_time.sleep(RETRY)
        if fake_time.now % RENEW < RETRY:
            old.lease.step()
        assert job_name in fake.objects['jobs']
    # The scan ends; the old process reports, cleans up and releases on its way out.
    fake.complete(job_name)
    fake_time.sleep(executor_module.OBSERVE_SECONDS)
    assert old.poll(handle).state == base.Status.SUCCESS
    old.cleanup(handle)
    old.release_runner_lock()
    assert new.lease.step() == RENEW and new.runner_lock_held()
    assert job_name not in fake.objects['jobs']     # the finished Job of the old process: cleaned up, as designed
    waits = [r for r in caplog.records if 'is held by' in r.getMessage()]
    assert len(waits) == 1                          # one line for the state, not one per look


def test_a_holder_killed_without_releasing_is_waited_for_one_lease_duration_then_cleaned_up(caplog):
    caplog.set_level(logging.INFO, logger='runner_agent.executors.kubernetes')
    fake = FakeCluster()
    killed, _killed_time, _ = _holder(fake, 'runner-killed')
    _job(fake)                                       # its scan's Job, still running on a node nobody hears from
    new, new_time, _ = _process(fake, 'runner-new')
    first_look = new_time.now
    while new_time.now - first_look < L:
        new.lease.step()
        assert not new.lease.held() and 'mscan-40-1' in fake.objects['jobs']
        new_time.sleep(RETRY)
    assert new_time.now - first_look == L
    new.lease.step()
    assert new.lease.held() and _mine(new, fake)
    assert new.runner_lock_held() and 'mscan-40-1' not in fake.objects['jobs']
    assert any('did not renew it for 60 seconds' in r.getMessage() for r in caplog.records)
    assert fake.lease()['spec']['leaseTransitions'] == 1


@pytest.mark.parametrize('renew_time', ['2000-01-01T00:00:00.000000Z', '2099-01-01T00:00:00.000000Z'])
def test_the_holders_clock_is_never_compared_only_a_change_restarts_the_wait(renew_time):
    fake = FakeCluster()
    _holder(fake, 'runner-skewed')
    fake.write_lease(renewTime=renew_time)          # a holder far behind or far ahead
    new, new_time, _ = _process(fake, 'runner-new')
    new.lease.step()
    new_time.sleep(L - RETRY)
    new.lease.step()
    assert not new.lease.held()                     # an old renewTime does not make it free
    fake.write_lease(renewTime=renew_time)          # the holder renews (a new resourceVersion), same skewed stamp
    new_time.sleep(RETRY)
    new.lease.step()
    assert not new.lease.held()                     # the wait starts again from this sight
    new_time.sleep(L - RETRY)
    new.lease.step()
    assert not new.lease.held()
    new_time.sleep(RETRY)
    new.lease.step()
    assert new.lease.held()


def test_the_api_server_unreachable_for_the_holder_stops_new_jobs_after_the_deadline():
    fake_time = FakeTime()
    fake = FakeCluster()
    answer, holder, fake, _direct = executor_tests._setup('trivy/feed-off', fake=fake, fake_time=fake_time)
    handle = holder.start(answer, RecordingSink())
    fake.fail[('PUT', 'leases')] = 503
    while fake_time.now - 1000.0 < DEADLINE - RETRY:
        fake_time.sleep(RETRY)
        assert holder.lease.step() == RETRY
        assert holder.runner_lock_held()            # within the deadline nothing changes
    fake_time.sleep(RETRY)
    holder.lease.step()
    assert not holder.lease.held() and not holder.runner_lock_held()
    # The running job is still watched and reported.
    fake.complete(handle.prepared.job_name)
    fake_time.sleep(executor_module.OBSERVE_SECONDS)
    assert holder.poll(handle).state == base.Status.SUCCESS
    # No new Job while the lock is not renewed (checked before anything is read or written).
    calls = len(fake.calls)
    with pytest.raises(executor_module.RunnerLockNotHeld):
        holder.start(answer, RecordingSink())
    assert len(fake.calls) == calls
    assert sorted(fake.objects['jobs']) == [handle.prepared.job_name]
    # The API server answers again and nobody took the Lease: renewed on the same version, no clean-up.
    del fake.fail[('PUT', 'leases')]
    assert holder.lease.step() == RENEW
    assert holder.runner_lock_held() and holder.lease.acquisitions == 1
    assert handle.prepared.job_name in fake.objects['jobs']


def test_no_job_is_created_when_the_deadline_passes_while_the_secrets_are_written():
    fake_time = FakeTime()
    fake = FakeCluster()
    answer, holder, fake, _direct = executor_tests._setup('trivy/feed-off', fake=fake, fake_time=fake_time)
    original = fake.request

    def slow(method, path, body=None):
        if method == 'POST' and '/secrets' in path:
            fake_time.sleep(DEADLINE)                # each write takes long; no renewal in between
        return original(method, path, body)

    fake.request = slow
    with pytest.raises(executor_module.RunnerLockNotHeld):
        holder.start(answer, RecordingSink())
    assert fake.objects['jobs'] == {} and fake.objects['secrets'] == {}


def test_a_lock_lost_to_another_process_is_taken_again_and_cleaned_up_after_first(caplog):
    caplog.set_level(logging.INFO, logger='runner_agent.executors.kubernetes')
    fake = FakeCluster()
    first, first_time, first_transport = _holder(fake, 'runner-a')
    second, second_time, _ = _process(fake, 'runner-b')
    first_transport.down = True                     # only the first process loses the API server
    second.lease.step()
    for _ in range(int(L / RETRY)):
        first_time.sleep(RETRY)
        first.lease.step()
        second_time.sleep(RETRY)
        second.lease.step()
    assert second.lease.held() and _mine(second, fake)
    _job(fake, 'mscan-40-2')                         # the second process's job
    first_transport.down = False
    first.lease.step()                              # 409, then a read: taken by the other
    assert not first.lease.held() and not first.runner_lock_held()
    assert any('was taken by runner-b_' in r.getMessage() for r in caplog.records)
    second.release_runner_lock()
    first.lease.step()
    assert first.lease.held() and first.lease.acquisitions == 2
    assert first.runner_lock_held()                 # cleans up first: what the other process left goes
    assert 'mscan-40-2' not in fake.objects['jobs']


def test_two_deployments_with_one_runner_id_the_second_waits_for_as_long_as_the_first_renews(caplog):
    caplog.set_level(logging.INFO, logger='runner_agent.executors.kubernetes')
    fake = FakeCluster()
    first, first_time, _ = _holder(fake, 'deployment-a-pod')
    second, second_time, _ = _process(fake, 'deployment-b-pod')
    for round_number in range(200):                # 1000 seconds
        second.lease.step()
        assert not second.lease.held() and not second.runner_lock_held()
        second_time.sleep(RETRY)
        first_time.sleep(RETRY)
        if round_number % 2:
            first.lease.step()
    assert first.lease.held() and _mine(first, fake)
    assert len([r for r in caplog.records if 'is held by deployment-a-pod_' in r.getMessage()]) == 1


def test_a_release_leaves_a_lease_another_process_took_since():
    fake = FakeCluster()
    first, _first_time, _ = _holder(fake, 'runner-a')
    fake.write_lease(holderIdentity='runner-b_00000000')
    first.release_runner_lock()
    assert fake.lease()['spec']['holderIdentity'] == 'runner-b_00000000'
    assert not first.lease.held()


def test_no_clean_up_and_no_job_request_without_the_lock():
    fake = FakeCluster()
    _holder(fake, 'runner-a')
    _job(fake)
    other, _other_time, _ = _process(fake, 'runner-b')
    other.reap_orphans()
    assert 'mscan-40-1' in fake.objects['jobs']
    assert not other.runner_lock_held()
    dashboard = FakeDashboard()
    try:
        dashboard.queue('POST', protocol.PATH_REQUEST_JOB, Response(201, job_answer()))
        agent = make_agent(dashboard, other, FakeTime())
        assert agent.run_once().kind == 'lock'
        assert dashboard.calls('POST', protocol.PATH_REQUEST_JOB) == []
    finally:
        dashboard.close()
