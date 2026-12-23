"""RUNNER-01 part 4.4a, finding F9: a scan pod that can never start fails its attempt early instead of holding the
Environment's slot until the Job's deadline (`executors/kubernetes/executor.py`: STUCK_WAITING, UNSCHEDULABLE).

Measured in the acceptance: an OSV-Scanner Job on a scanner data claim without `osv/` sat in `CreateContainerConfigError`
(a subPath missing on the read-only claim) until `activeDeadlineSeconds` (3599 s).

What this file pins, against the in-memory Kubernetes API and an injected clock:

* each counted waiting reason fails the attempt (`executor_error`) once it lasted its time, and not a moment before;
  `InvalidImageName` and `ErrImageNeverPull` at the first sight; the two pull words count as one wait; a wait that ends
  starts again from zero; `ContainerCreating`/`PodInitializing` (an image pull however slow) never count;
* an unschedulable pod likewise, after UNSCHEDULABLE_SECONDS;
* then the Job is deleted (its pods first) and seen gone, the step's trace gets the fixed line and the earlier steps'
  logs are read to their end; `cleanup` deletes the attempt's Secrets and not the Job a second time; a delete that is not
  seen through still ends the attempt, and `cleanup` deletes the Job again;
* the kubelet's message reaches only the runner's own log, on one line and cut to WAITING_MESSAGE_LOG_CHARS: never the
  trace or a stage record;
* the pod read is the pod `list` `poll` makes anyway: no other call (the Role draft grants `list` on pods, not `get`).
"""
import logging

import pytest

from tests.runner_01_k8s_support import base, executor_module, protocol, running, terminated, waiting
from tests.test_runner_01_k8s_executor import LINE, _started

Status = base.Status
JOB = 'mscan-41-2'
LOGGER = 'runner_agent.executors.kubernetes'
MESSAGE = ('failed to create subPath directory for volumeMount "scanner-db" of container "scanner-osv"\n'
           + 'p' * 400)


def stuck(name, reason, message=MESSAGE):
    return {'name': name, 'state': {'waiting': {'reason': reason, 'message': message}}}


def statuses(osv, semgrep=None):
    """The mixed case's containers: checkout done, OSV-Scanner in state `osv`, Semgrep in `semgrep`, the uploader to
    come."""
    return {'init': [terminated('checkout'), osv, semgrep or waiting('scanner-semgrep')],
            'main': [waiting('uploader')]}


def after(executor, handle, fake_time, seconds):
    """Move the clock by `seconds` (at least OBSERVE_SECONDS, so the cluster is asked) and poll."""
    assert seconds >= executor_module.OBSERVE_SECONDS
    fake_time.sleep(seconds)
    return executor.poll(handle)


def stop_line(reason, seconds):
    return executor_module.STUCK_TRACE_LINE.format(reason=reason, seconds=seconds)


def stop_lines(sink):
    return {name: [line for line in lines if 'could not start' in line] for name, lines in sink.logs.items()
            if any('could not start' in line for line in lines)}


def test_the_reasons_and_times_are_what_the_design_says():
    assert executor_module.STUCK_WAITING == {
        'InvalidImageName': ('invalid-image', 0), 'ErrImageNeverPull': ('never-pull', 0),
        'CreateContainerConfigError': ('container-config', 120),
        'ErrImagePull': ('image-pull', 600), 'ImagePullBackOff': ('image-pull', 600)}
    assert (executor_module.UNSCHEDULABLE, executor_module.UNSCHEDULABLE_SECONDS) == ('Unschedulable', 600)
    assert not set(executor_module.STUCK_WAITING) & executor_module.QUIET_WAITING_REASONS


def test_a_missing_subpath_fails_the_attempt_after_its_time_and_deletes_the_job(caplog):
    executor, fake, fake_time, sink, handle = _started()
    pod = fake.add_pod(JOB, handle.prepared.labels, **statuses(stuck('scanner-osv', 'CreateContainerConfigError')))
    fake.logs[(pod, 'checkout')] = [LINE.format(second=1, nanos=0, text='cloned')]
    first = fake_time.now
    assert executor.poll(handle).state == Status.RUNNING                 # first seen now
    for _ in range(59):                                                  # up to 118 s: still waiting its time
        assert after(executor, handle, fake_time, 2).state == Status.RUNNING
    assert fake_time.now - first == 118
    assert JOB in fake.objects['jobs'] and not fake.calls_to('DELETE', 'jobs')

    with caplog.at_level(logging.ERROR, logger=LOGGER):
        status = after(executor, handle, fake_time, 2)                   # 120 s
    assert (status.state, status.reason) == (Status.FAILED, protocol.REASON_EXECUTOR_ERROR)
    assert executor.poll(handle) is status                               # the end is kept
    assert JOB not in fake.objects['jobs'] and handle.job_gone
    assert fake.calls_to('DELETE', 'jobs')[0].endswith(f'/jobs/{JOB}?propagationPolicy=Foreground')

    # What a person can read: the reason word in the stage record, a fixed line in the trace; never the message.
    assert sink.stages['scanner-osv'] == {'reason': 'CreateContainerConfigError'}
    assert sink.logs['scanner-osv'] == [stop_line('CreateContainerConfigError', 120)]
    assert sink.logs['checkout'][-1].endswith(' cloned')
    everything = repr(sink.stages) + repr(sink.logs)
    assert 'subPath' not in everything and 'ppp' not in everything

    # What the operator reads: the runner's log names the step and the reason, the message on one line, cut.
    records = [record.getMessage() for record in caplog.records if 'could not start' in record.getMessage()]
    assert len(records) == 1
    text = records[0]
    assert 'step scanner-osv' in text and '(CreateContainerConfigError)' in text and JOB in text
    assert '\n' not in text and 'subPath directory for volumeMount' in text
    assert 'p' * 50 in text and 'p' * (executor_module.WAITING_MESSAGE_LOG_CHARS + 1) not in text
    message = text[text.index('failed to create'):]
    assert len(message) == executor_module.WAITING_MESSAGE_LOG_CHARS

    executor.cleanup(handle)
    assert fake.objects['secrets'] == {} and len(fake.calls_to('DELETE', 'jobs')) == 1


@pytest.mark.parametrize('reason', ['InvalidImageName', 'ErrImageNeverPull'])
def test_an_image_that_can_never_be_pulled_fails_at_first_sight(reason):
    executor, fake, fake_time, sink, handle = _started()
    fake.add_pod(JOB, handle.prepared.labels, **statuses(stuck('scanner-osv', reason, message='image not present')))
    status = executor.poll(handle)
    assert (status.state, status.reason) == (Status.FAILED, protocol.REASON_EXECUTOR_ERROR)
    assert JOB not in fake.objects['jobs']
    assert sink.logs['scanner-osv'] == [stop_line(reason, 0)]


def test_the_two_pull_words_are_one_wait_and_a_slow_pull_never_counts():
    executor, fake, fake_time, sink, handle = _started()
    pod = fake.add_pod(JOB, handle.prepared.labels, **statuses(waiting('scanner-osv', 'PodInitializing')))
    assert executor.poll(handle).state == Status.RUNNING
    for _ in range(3):                                                   # a pull however slow: a quiet reason
        assert after(executor, handle, fake_time, 1000).state == Status.RUNNING

    fake.set_statuses(pod, **statuses(stuck('scanner-osv', 'ErrImagePull')))
    first = fake_time.now + 2
    assert after(executor, handle, fake_time, 2).state == Status.RUNNING   # first seen
    words = ['ImagePullBackOff', 'ErrImagePull']
    for index in range(9):                                               # 60 s to 540 s, the word changing each time
        fake.set_statuses(pod, **statuses(stuck('scanner-osv', words[index % 2])))
        assert after(executor, handle, fake_time, 60).state == Status.RUNNING
    assert after(executor, handle, fake_time, 58).state == Status.RUNNING  # 598 s
    status = after(executor, handle, fake_time, 2)                       # 600 s
    assert fake_time.now - first == 600
    assert (status.state, status.reason) == (Status.FAILED, protocol.REASON_EXECUTOR_ERROR)
    assert sink.logs['scanner-osv'] == [stop_line(words[8 % 2], 600)]


def test_a_wait_that_ends_starts_again_from_zero():
    executor, fake, fake_time, sink, handle = _started()
    pod = fake.add_pod(JOB, handle.prepared.labels, **statuses(stuck('scanner-osv', 'CreateContainerConfigError')))
    fake.logs[(pod, 'scanner-osv')] = []
    assert executor.poll(handle).state == Status.RUNNING
    assert after(executor, handle, fake_time, 100).state == Status.RUNNING
    fake.set_statuses(pod, **statuses(running('scanner-osv')))
    assert after(executor, handle, fake_time, 10).state == Status.RUNNING   # the wait ended: forgotten
    fake.set_statuses(pod, **statuses(terminated('scanner-osv'),
                                      stuck('scanner-semgrep', 'CreateContainerConfigError')))
    assert after(executor, handle, fake_time, 10).state == Status.RUNNING   # a new wait: from zero
    assert after(executor, handle, fake_time, 110).state == Status.RUNNING  # 110 s of it, below 120
    status = after(executor, handle, fake_time, 10)                         # 120 s
    assert (status.state, status.reason) == (Status.FAILED, protocol.REASON_EXECUTOR_ERROR)
    assert stop_lines(sink) == {'scanner-semgrep': [stop_line('CreateContainerConfigError', 120)]}


def test_an_unschedulable_pod_fails_after_its_time(caplog):
    executor, fake, fake_time, sink, handle = _started()
    pod = fake.add_pod(JOB, handle.prepared.labels, init=[waiting('checkout'), waiting('scanner-osv')],
                       main=[waiting('uploader')])
    fake.objects['pods'][pod]['status']['conditions'] = [
        {'type': 'PodScheduled', 'status': 'False', 'reason': 'Unschedulable',
         'message': '0/3 nodes are available: 3 Insufficient memory. node-a node-b node-c'}]
    assert executor.poll(handle).state == Status.RUNNING
    seconds = executor_module.UNSCHEDULABLE_SECONDS
    assert after(executor, handle, fake_time, seconds - 2).state == Status.RUNNING
    with caplog.at_level(logging.ERROR, logger=LOGGER):
        status = after(executor, handle, fake_time, 2)
    assert (status.state, status.reason) == (Status.FAILED, protocol.REASON_EXECUTOR_ERROR)
    assert JOB not in fake.objects['jobs']
    first_step = handle.prepared.step_names[0]
    assert stop_lines(sink) == {first_step: [stop_line('Unschedulable', seconds)]}
    # The dashboard's fixed sentence needs the word: it is the pod's condition, so no container status carries it, and
    # the first step's stage record does (no times, no exit code, none of the scheduler's message).
    assert {name: record for name, record in sink.stages.items() if record} == {first_step: {'reason': 'Unschedulable'}}
    assert 'Insufficient memory' not in repr(sink.logs) + repr(sink.stages)
    assert any('the pod could not start (Unschedulable)' in record.getMessage() for record in caplog.records)


def test_a_pod_that_is_not_unschedulable_long_enough_sends_no_record():
    executor, fake, fake_time, sink, handle = _started()
    pod = fake.add_pod(JOB, handle.prepared.labels, init=[waiting('checkout')], main=[waiting('uploader')])
    fake.objects['pods'][pod]['status']['conditions'] = [
        {'type': 'PodScheduled', 'status': 'False', 'reason': 'Unschedulable', 'message': 'no room'}]
    assert executor.poll(handle).state == Status.RUNNING
    assert after(executor, handle, fake_time, executor_module.UNSCHEDULABLE_SECONDS - 2).state == Status.RUNNING
    assert not any(sink.stages.values())


def test_a_stuck_container_wait_does_not_add_the_unschedulable_word():
    executor, fake, fake_time, sink, handle = _started()
    fake.add_pod(JOB, handle.prepared.labels, **statuses(stuck('scanner-osv', 'InvalidImageName')))
    assert executor.poll(handle).state == Status.FAILED          # at first sight
    assert 'Unschedulable' not in repr(sink.stages)


def test_a_scheduled_pod_and_a_cleared_condition_do_not_count():
    executor, fake, fake_time, sink, handle = _started()
    pod = fake.add_pod(JOB, handle.prepared.labels, init=[waiting('checkout')], main=[waiting('uploader')])
    fake.objects['pods'][pod]['status']['conditions'] = [
        {'type': 'PodScheduled', 'status': 'False', 'reason': 'Unschedulable', 'message': 'no room'}]
    assert executor.poll(handle).state == Status.RUNNING
    assert after(executor, handle, fake_time, 500).state == Status.RUNNING
    fake.objects['pods'][pod]['status']['conditions'] = [{'type': 'PodScheduled', 'status': 'True'}]
    assert after(executor, handle, fake_time, 500).state == Status.RUNNING
    fake.objects['pods'][pod]['status']['conditions'] = [
        {'type': 'PodScheduled', 'status': 'False', 'reason': 'Unschedulable', 'message': 'no room'}]
    assert after(executor, handle, fake_time, 2).state == Status.RUNNING     # from zero again
    assert after(executor, handle, fake_time, 500).state == Status.RUNNING
    assert JOB in fake.objects['jobs']


def test_a_delete_that_is_not_seen_through_still_ends_the_attempt_and_cleanup_tries_again(caplog):
    executor, fake, fake_time, sink, handle = _started()
    fake.add_pod(JOB, handle.prepared.labels, **statuses(stuck('scanner-osv', 'InvalidImageName')))
    fake.never_gone = True
    with caplog.at_level(logging.ERROR, logger=LOGGER):
        status = executor.poll(handle)
    assert (status.state, status.reason) == (Status.FAILED, protocol.REASON_EXECUTOR_ERROR)
    assert not handle.job_gone
    assert any('was not seen gone' in record.getMessage() for record in caplog.records)
    executor.cleanup(handle)
    assert len(fake.calls_to('DELETE', 'jobs')) == 2 and fake.objects['secrets'] == {}


def test_the_pod_is_read_only_by_the_list_poll_makes_anyway():
    executor, fake, fake_time, sink, handle = _started()
    fake.add_pod(JOB, handle.prepared.labels, **statuses(stuck('scanner-osv', 'CreateContainerConfigError')))
    before = len(fake.calls)
    executor.poll(handle)
    pod_reads = [path for method, path in fake.calls[before:]
                 if method == 'GET' and '/pods' in path and '/log' not in path]
    assert len(pod_reads) == 1 and '?labelSelector=' in pod_reads[0]
