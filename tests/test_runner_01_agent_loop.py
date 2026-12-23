"""RUNNER-01 part 2.1: the runner agent's polling loop against a fake dashboard on 127.0.0.1, with an injected clock
and a scripted in-memory executor (tests/runner_01_agent_support.py). No real sleeps, no real signals, no database.

Locked here: the poll interval on 204 and the back-off on errors (bounds and jitter), the immediate re-ask after a
lost lease race, `PUT running` before anything else of a leased job, the keepalive, `canceling`, 403 on a job call,
the job's timeout, SIGTERM (finish, then exit) and a second signal (cancel, `runner_shutdown`), a contract the
dashboard does not serve, and no token in any log record.
"""
import logging
import signal

import pytest

from tests.runner_01_agent_support import (AGENT, CLONE_SECRET, JOB_TOKEN, RUNNER_TOKEN, FakeDashboard, FakeTime,
                                           InMemoryExecutor, Response, job_answer, make_agent, runner_config)

protocol = AGENT['protocol']
loop = AGENT['loop']
base = AGENT['executors.base']
Status = base.Status


@pytest.fixture
def dashboard():
    fake = FakeDashboard()
    try:
        yield fake
    finally:
        fake.close()


@pytest.fixture
def fake_time():
    return FakeTime()


def _job_calls(dashboard):
    """(method, state or Content-Range) of every job call, in order."""
    out = []
    for call in dashboard.requests:
        if call.method == 'PUT':
            out.append(('PUT', call.json()['state']))
        elif call.method == 'PATCH':
            out.append(('PATCH', call.headers['content-range']))
    return out


def _lease(dashboard, **kwargs):
    dashboard.queue('POST', protocol.PATH_REQUEST_JOB, Response(201, job_answer(**kwargs)))


def _logs(stage, *lines):
    def step(sink, executor):
        sink.log(stage, list(lines))
    return step


# -- polling ------------------------------------------------------------------------------------------------------------

def test_no_job_waits_the_check_interval_with_jitter(dashboard, fake_time):
    agent = make_agent(dashboard, InMemoryExecutor(), fake_time, random=lambda: 0.0)
    assert agent.run_once() == loop.Outcome('idle', 3)
    jittered = make_agent(dashboard, InMemoryExecutor(), fake_time, random=lambda: 1.0).run_once()
    assert jittered.kind == 'idle' and jittered.delay == pytest.approx(3 * (1 - loop.JITTER_FRACTION))
    body = dashboard.calls('POST', protocol.PATH_REQUEST_JOB)[0].json()
    assert body['token'] == RUNNER_TOKEN and body['info']['contract'] == protocol.CONTRACT
    assert body['info']['executor'] == 'in-process' and body['info']['features']['scanners'] == {'Trivy': '0.0.0'}


def test_errors_back_off_exponentially_up_to_the_ceiling(dashboard, fake_time):
    agent = make_agent(dashboard, InMemoryExecutor(), fake_time)
    for _ in range(7):
        dashboard.queue('POST', protocol.PATH_REQUEST_JOB, Response(502))
    delays = [agent.run_once().delay for _ in range(7)]
    assert delays == [6, 12, 24, 48, 60, 60, 60]
    assert max(delays) <= protocol.BACKOFF_MAX_SECONDS
    assert agent.run_once() == loop.Outcome('idle', 3)
    jittered = make_agent(dashboard, InMemoryExecutor(), fake_time, random=lambda: 1.0)
    dashboard.queue('POST', protocol.PATH_REQUEST_JOB, Response(500))
    assert 6 * (1 - loop.JITTER_FRACTION) <= jittered.run_once().delay <= 6


def test_a_lost_lease_race_asks_again_at_once(dashboard, fake_time):
    agent = make_agent(dashboard, InMemoryExecutor(), fake_time)
    for _ in range(loop.LEASE_RACE_RETRIES + 1):
        dashboard.queue('POST', protocol.PATH_REQUEST_JOB, Response(409))
    delays = [agent.run_once().delay for _ in range(loop.LEASE_RACE_RETRIES + 1)]
    assert delays == [0] * loop.LEASE_RACE_RETRIES + [3]


def test_a_contract_the_dashboard_does_not_serve(dashboard, fake_time, caplog):
    caplog.set_level(logging.INFO)
    agent = make_agent(dashboard, InMemoryExecutor(), fake_time)
    for _ in range(2):
        dashboard.queue('POST', protocol.PATH_REQUEST_JOB, Response(204, None, {protocol.HEADER_CONTRACT_RANGE: '3-4'}))
    first, second = agent.run_once(), agent.run_once()
    assert (first.kind, second.kind) == ('contract', 'contract') and second.delay > first.delay
    assert agent.contract_range == (3, 4)
    sentences = [r.getMessage() for r in caplog.records if 'contracts 3 to 4' in r.getMessage()]
    assert len(sentences) == 1 and f'speaks contract {protocol.CONTRACT}' in sentences[0]
    # A job answer in another contract is refused without running anything.
    executor = InMemoryExecutor()
    agent = make_agent(dashboard, executor, fake_time)
    _lease(dashboard, contract=protocol.CONTRACT - 1)
    assert agent.run_once().kind == 'job'
    assert executor.calls == []
    [put] = dashboard.calls('PUT', '/jobs/4812')
    assert put.json() == {'token': JOB_TOKEN, 'state': 'failed', 'failure_reason': 'runner_refused'}


def test_verify_at_start_reports_a_contract_out_of_range(dashboard, fake_time, caplog):
    caplog.set_level(logging.INFO)
    dashboard.verify_body = {**dashboard.verify_body, 'contract_min': 3, 'contract_max': 4}
    agent = make_agent(dashboard, InMemoryExecutor(), fake_time)
    result = agent.verify()
    assert result.runner_id == 7 and not result.accepts_contract()
    assert any('contracts 3 to 4' in r.getMessage() for r in caplog.records)


# -- one job ------------------------------------------------------------------------------------------------------------

def test_a_leased_job_reports_running_first_then_its_trace_and_success(dashboard, fake_time):
    def begin(sink, executor):
        sink.stage('checkout', {'started_at': '2026-12-20T10:00:00Z', 'ignored_key': 'x'})
        sink.stage('not-a-step', {'started_at': '2026-12-20T10:00:00Z'})
        sink.log('checkout', ['cloning'])
        sink.image('checkout', 'registry.example/runner@sha256:' + 'a' * 64)

    def end(sink, executor):
        sink.stage('checkout', {'finished_at': '2026-12-20T10:00:05Z', 'exit_code': 0})
        return Status.success()

    executor = InMemoryExecutor(polls=[begin, None, None, None, end])
    agent = make_agent(dashboard, executor, fake_time)
    _lease(dashboard)
    assert agent.run_once().kind == 'job'
    assert executor.calls[:2] == ['admit', 'start'] and executor.calls[-1] == 'cleanup'
    calls = _job_calls(dashboard)
    assert calls[0] == ('PUT', 'running')
    assert ('PATCH', f'0-{len(dashboard.trace[(4812, "checkout")]) - 1}') in calls
    assert calls[-1] == ('PUT', 'success')
    final = dashboard.calls('PUT', '/jobs/4812')[-1].json()
    assert final['token'] == JOB_TOKEN
    assert final['stages'] == {'checkout': {'started_at': '2026-12-20T10:00:00Z',
                                            'finished_at': '2026-12-20T10:00:05Z', 'exit_code': 0}}
    assert final['images'] == {'checkout': 'registry.example/runner@sha256:' + 'a' * 64}
    assert bytes(dashboard.trace[(4812, 'checkout')]).endswith(b' cloning\n')


def test_a_quiet_job_sends_a_keepalive(dashboard, fake_time):
    executor = InMemoryExecutor(polls=[None] * 70 + [Status.success()])
    agent = make_agent(dashboard, executor, fake_time)
    _lease(dashboard)
    agent.run_once()
    puts = [state for method, state in _job_calls(dashboard) if method == 'PUT']
    assert puts[0] == 'running' and puts[-1] == 'success'
    assert puts.count('running') == 3  # the acknowledgement, then one every 30 seconds of silence


def test_the_trace_resumes_where_the_dashboard_says(dashboard, fake_time):
    def lose(sink, executor):
        dashboard.rewind_trace(4812, 'scanner-trivy', 0)
        sink.log('scanner-trivy', ['2026-12-20T10:00:01Z second'])

    executor = InMemoryExecutor(polls=[_logs('scanner-trivy', '2026-12-20T10:00:00Z first'), None, None, None,
                                       lose, None, None, Status.success()])
    agent = make_agent(dashboard, executor, fake_time)
    _lease(dashboard)
    agent.run_once()
    held = bytes(dashboard.trace[(4812, 'scanner-trivy')])
    assert held == b'2026-12-20T10:00:00Z first\n2026-12-20T10:00:01Z second\n'
    patches = [value for method, value in _job_calls(dashboard) if method == 'PATCH']
    assert patches == ['0-26', '27-54', f'0-{len(held) - 1}']


def test_canceling_stops_the_job_and_reports_cancelled(dashboard, fake_time):
    def cancel_now(sink, executor):
        dashboard.job_status = protocol.JOB_STATUS_CANCELING
        sink.log('checkout', ['working'])

    executor = InMemoryExecutor(polls=[cancel_now])
    agent = make_agent(dashboard, executor, fake_time)
    _lease(dashboard)
    agent.run_once()
    assert executor.calls[-2:] == ['cancel', 'cleanup']
    assert _job_calls(dashboard)[-1] == ('PUT', 'cancelled')


def test_canceling_before_start_runs_nothing(dashboard, fake_time):
    dashboard.job_status = protocol.JOB_STATUS_CANCELING
    executor = InMemoryExecutor()
    agent = make_agent(dashboard, executor, fake_time)
    _lease(dashboard)
    agent.run_once()
    assert executor.calls == ['admit']
    assert [s for _m, s in _job_calls(dashboard)] == ['running', 'cancelled']


def test_a_403_on_a_job_call_drops_the_job(dashboard, fake_time):
    def taken(sink, executor):
        dashboard.forbid_job_calls = True
        sink.log('checkout', ['working'])

    executor = InMemoryExecutor(polls=[taken])
    agent = make_agent(dashboard, executor, fake_time)
    assert agent.process_job(job_answer()) == 'dropped'
    assert executor.calls[-2:] == ['cancel', 'cleanup']
    # The acknowledgement, then the trace call that got the 403; no state report after it.
    assert [method for method, _value in _job_calls(dashboard)] == ['PUT', 'PATCH']


def test_a_403_on_the_acknowledgement_starts_nothing(dashboard, fake_time):
    dashboard.forbid_job_calls = True
    executor = InMemoryExecutor()
    agent = make_agent(dashboard, executor, fake_time)
    assert agent.process_job(job_answer()) == 'dropped'
    assert executor.calls == ['admit']
    assert _job_calls(dashboard) == [('PUT', 'running')]


def test_a_refusal_by_the_executor_is_reported(dashboard, fake_time):
    executor = InMemoryExecutor(refuse='destination_refused')
    agent = make_agent(dashboard, executor, fake_time)
    assert agent.process_job(job_answer()) == 'failed'
    assert executor.calls == ['admit']
    put = dashboard.calls('PUT', '/jobs/4812')[-1].json()
    assert (put['state'], put['failure_reason']) == ('failed', 'destination_refused')


def test_a_job_that_runs_out_of_time_is_stopped(dashboard, fake_time):
    executor = InMemoryExecutor()
    agent = make_agent(dashboard, executor, fake_time)
    assert agent.process_job(job_answer(timeout=10)) == 'failed'
    assert 'cancel' in executor.calls
    put = dashboard.calls('PUT', '/jobs/4812')[-1].json()
    assert (put['state'], put['failure_reason']) == ('failed', 'timeout')


def test_job_calls_ride_out_a_dashboard_outage(dashboard, fake_time):
    def outage(sink, executor):
        for _ in range(3):
            dashboard.queue('PUT', '/jobs/4812', Response(503))
        sink.stage('checkout', {'started_at': '2026-12-20T10:00:00Z'})

    executor = InMemoryExecutor(polls=[outage] + [None] * 40 + [Status.success()])
    agent = make_agent(dashboard, executor, fake_time)
    assert agent.process_job(job_answer()) == 'success'
    assert 'cancel' not in executor.calls


# -- signals ------------------------------------------------------------------------------------------------------------

def test_sigterm_finishes_the_job_and_then_exits(dashboard, fake_time):
    agent = None

    def term(sink, executor):
        agent.handle_signal(signal.SIGTERM, None)

    executor = InMemoryExecutor(polls=[term, None, Status.success()])
    agent = make_agent(dashboard, executor, fake_time)
    _lease(dashboard)
    assert agent.run() == loop.EXIT_OK
    assert len(dashboard.calls('POST', protocol.PATH_REQUEST_JOB)) == 1
    assert 'cancel' not in executor.calls and executor.calls[0] == 'reap_orphans'
    assert _job_calls(dashboard)[-1] == ('PUT', 'success')


def test_a_second_signal_cancels_the_job(dashboard, fake_time):
    agent = None

    def twice(sink, executor):
        agent.handle_signal(signal.SIGTERM, None)
        agent.handle_signal(signal.SIGTERM, None)

    executor = InMemoryExecutor(polls=[twice])
    agent = make_agent(dashboard, executor, fake_time)
    _lease(dashboard)
    assert agent.run() == loop.EXIT_OK
    assert executor.calls[-2:] == ['cancel', 'cleanup']
    put = dashboard.calls('PUT', '/jobs/4812')[-1].json()
    assert (put['state'], put['failure_reason']) == ('failed', 'runner_shutdown')


def test_a_refused_token_at_start_exits_3(dashboard, fake_time):
    dashboard.queue('POST', protocol.PATH_VERIFY, Response(403))
    executor = InMemoryExecutor()
    agent = make_agent(dashboard, executor, fake_time)
    assert agent.run() == loop.EXIT_FORBIDDEN
    assert executor.calls == [] and dashboard.calls('POST', protocol.PATH_REQUEST_JOB) == []


def test_a_refused_token_while_polling_reads_the_token_again(dashboard, fake_time, tmp_path):
    token_file = tmp_path / 'token'
    token_file.write_text(RUNNER_TOKEN)
    cfg = runner_config(dashboard.url, source='environment', token_file=str(token_file))
    agent = make_agent(dashboard, InMemoryExecutor(), fake_time, cfg=cfg)
    dashboard.queue('POST', protocol.PATH_REQUEST_JOB, Response(403))
    assert agent.run_once() == loop.Outcome('forbidden', protocol.BACKOFF_MAX_SECONDS)
    fresh = 'srt_' + 'Z' * 20
    token_file.write_text(fresh)
    dashboard.queue('POST', protocol.PATH_REQUEST_JOB, Response(403))
    assert agent.run_once() == loop.Outcome('forbidden', 0)
    agent.run_once()
    assert dashboard.calls('POST', protocol.PATH_REQUEST_JOB)[-1].json()['token'] == fresh



# -- a locked licence ---------------------------------------------------------------------------------------------------

def test_a_locked_licence_while_polling_is_not_a_refused_token(dashboard, fake_time, tmp_path, caplog):
    token_file = tmp_path / 'token'
    token_file.write_text(RUNNER_TOKEN)
    cfg = runner_config(dashboard.url, source='environment', token_file=str(token_file))
    executor = InMemoryExecutor()
    agent = make_agent(dashboard, executor, fake_time, cfg=cfg)
    dashboard.licence_locked = True
    token_file.write_text('srt_' + 'Z' * 20)        # would be read if the 403 were taken for a refused token
    with caplog.at_level(logging.WARNING):
        assert agent.run_once() == loop.Outcome('licence', protocol.BACKOFF_MAX_SECONDS)
        assert agent.run_once() == loop.Outcome('licence', protocol.BACKOFF_MAX_SECONDS)
    assert len([r for r in caplog.records if 'licence' in r.getMessage()]) == 1     # said once, not per poll
    assert executor.calls == []
    dashboard.licence_locked = False
    assert agent.run_once().kind == 'idle'
    assert all(call.json()['token'] == RUNNER_TOKEN for call in dashboard.calls('POST', protocol.PATH_REQUEST_JOB))


def test_a_locked_licence_at_start_is_retried_not_fatal(dashboard, fake_time):
    dashboard.queue('POST', protocol.PATH_VERIFY, Response(403, {'error': 'licence_not_valid', 'reason': 'expired',
                                                                 'message': 'x'}))
    agent = make_agent(dashboard, InMemoryExecutor(), fake_time)
    assert agent.verify() is not None
    assert len(dashboard.calls('POST', protocol.PATH_VERIFY)) == 2


def test_a_locked_licence_in_the_middle_of_a_job_does_not_drop_it(dashboard, fake_time):
    def locked(sink, executor):
        dashboard.licence_locked = True
        sink.stage('checkout', {'started_at': '2026-12-20T10:00:00Z'})
        sink.log('checkout', ['working'])

    def unlocked(sink, executor):
        dashboard.licence_locked = False

    executor = InMemoryExecutor(polls=[locked] + [None] * 40 + [unlocked] + [None] * 5 + [Status.success()])
    agent = make_agent(dashboard, executor, fake_time)
    assert agent.process_job(job_answer()) == 'success'
    assert 'cancel' not in executor.calls
    assert _job_calls(dashboard)[-1] == ('PUT', 'success')


def test_a_refused_stage_record_still_reports_the_state(dashboard, fake_time):
    def staged(sink, executor):
        dashboard.queue('PUT', '/jobs/4812', Response(400, {'error': 'invalid_stage'}))
        sink.stage('checkout', {'started_at': '2026-12-20T10:00:00Z'})

    executor = InMemoryExecutor(polls=[staged] + [None] * 10 + [Status.success()])
    agent = make_agent(dashboard, executor, fake_time)
    assert agent.process_job(job_answer()) == 'success'
    puts = [call.json() for call in dashboard.calls('PUT', '/jobs/4812')]
    refused = next(i for i, body in enumerate(puts) if body.get('stages'))
    assert puts[refused + 1]['state'] == 'running' and 'stages' not in puts[refused + 1]
    assert puts[-1]['state'] == 'success'



# -- secrets ------------------------------------------------------------------------------------------------------------

def test_no_token_or_job_secret_in_any_log_record(dashboard, fake_time, caplog):
    caplog.set_level(logging.DEBUG)

    def leak(sink, executor):
        sink.log('checkout', [f'git clone https://oauth2:{CLONE_SECRET}@scm.example/x.git',
                              f'upload with {JOB_TOKEN}'])
        sink.stage('checkout', {'reason': f'failed with {CLONE_SECRET}'})
        return Status.failed('step_failed')

    executor = InMemoryExecutor(polls=[leak])
    agent = make_agent(dashboard, executor, fake_time)
    for status in (500, 403):
        dashboard.queue('POST', protocol.PATH_REQUEST_JOB, Response(status))
        agent.run_once()
    _lease(dashboard)
    agent.run_once()
    texts = [r.getMessage() for r in caplog.records] + [str(r.exc_info[1]) for r in caplog.records if r.exc_info]
    for secret in (RUNNER_TOKEN, JOB_TOKEN, CLONE_SECRET):
        assert not any(secret in text for text in texts)
        assert not any(secret in call.target for call in dashboard.requests)
    held = bytes(dashboard.trace[(4812, 'checkout')]).decode()
    assert CLONE_SECRET not in held and JOB_TOKEN not in held
    final = dashboard.calls('PUT', '/jobs/4812')[-1].json()
    assert final['failure_reason'] == 'step_failed' and CLONE_SECRET not in final['stages']['checkout']['reason']
