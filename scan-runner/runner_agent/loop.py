"""The polling loop (design 4.2 to 4.10, 6.1, 6.2): ask for a job, run it with the executor, report, ask again.

- No job (204): ask again after `check_interval`, shortened by up to JITTER_FRACTION at random so that runners started
  together drift apart.
- A failed call (5xx, 429, connection, TLS, timeout, malformed answer): exponential back-off from twice
  `check_interval`, never above BACKOFF_MAX_SECONDS (4.9), with the same jitter.
- A lost lease race (409): ask again at once, LEASE_RACE_RETRIES times, then wait `check_interval`.
- A refused token (403): the token is read again from its file (an operator may have written a new one); if it did
  not change, wait BACKOFF_MAX_SECONDS.
- A locked installation (403 with `licence_not_valid`): not a refused token. No job is asked for until the dashboard
  answers otherwise (ask again after BACKOFF_MAX_SECONDS), the token is neither read again nor given up, and the
  runner keeps running.
- A contract the dashboard does not serve (204 with the contract header, 4.10): say so once, back off; the runner
  keeps asking because the dashboard may be upgraded under it (RollingUpdate).
- One job at a time. For a job: contract check, `admit`, `PUT running` (acknowledges the lease within
  RUNNER_ACK_SECONDS), `start`, then until the executor ends: the trace at the trace interval, `PUT running` with the
  stage records when they change and at the latest every `keepalive` seconds (each of these renews the lease, 4.6),
  `Job-Status: canceling` stops the job and reports `cancelled` (4.8), a 403 stops the job and reports nothing (4.6,
  "zombie runner"), the job's `timeout` stops it and reports `failed`/`timeout`. Then the last trace, the final `PUT`
  and `cleanup`. A state report the dashboard refuses (400, 413) is sent again without its stage records and images;
  a stage whose trace it refuses (400) is not sent further.
- A locked installation while a job runs: the job is not given up for it. Its calls are retried like an outage while
  the job goes on; the dashboard decides what becomes of the job (its lease is not renewed while it is locked, so its
  reconciliation counts the runner as lost once the lease runs out, and a report delivered while locked ends the job
  as `dead_letter`). When the dashboard answers again, a 403 without the licence code means the job is no longer
  this runner's, and it is stopped as above.
- SIGTERM or SIGQUIT (and SIGINT): stop asking for jobs, finish the current one, exit. A second signal cancels the
  current job and reports `failed`/`runner_shutdown` (6.1).
- The executor's runner lock (part 4.4a; only the Kubernetes executor has one): taken after `verify` and `bind`, before
  `reap_orphans` and the first job request (waiting while another process of this runner holds it; a stop request
  ends the wait); asked before every job request (not held: wait `check_interval` and ask again); released on the way
  out, after the last job ended.

Time is injected (`clock`, `sleep`, `random`) so the loop can be driven without real waiting.
"""
import json
import logging
import math
import platform
import random as random_module
import signal
import sys
import threading
import time
from dataclasses import dataclass

from . import client as client_module
from . import protocol
from .executors.base import Refusal, Status
from .trace import TraceSender, job_secrets

log = logging.getLogger('runner_agent.loop')

#: Delays are shortened by up to this fraction at random (never lengthened, so the bounds hold).
JITTER_FRACTION = 0.2
#: Immediate re-asks after a lost lease race (409, "ask again at once", 4.1) before an ordinary wait.
LEASE_RACE_RETRIES = 3
#: Seconds between two `poll` calls while a job runs.
TICK_SECONDS = 1
#: The trace interval the dashboard may set (4.5 default 3 s) is kept within these bounds.
TRACE_INTERVAL_BOUNDS = (1, 30)
#: The keepalive the job answer may set (4.5 default 30 s) is kept within these bounds: at most half of
#: RUNNER_LEASE_SECONDS, so one lost keepalive does not lose the lease.
KEEPALIVE_BOUNDS = (5, protocol.RUNNER_LEASE_SECONDS // 2)
#: How long the last trace and the final state report are retried through a dashboard outage. Not in the design:
#: after this the lease runs out and the dashboard's reconciliation decides (4.6).
FINAL_REPORT_RETRY_SECONDS = 300
#: Exit codes of `run`.
#: After a refresh of the executor's idle work ends, the next one is not started for this long (it may have done nothing:
#: another replica held the lock, or a component is not due yet and another is).
REFRESH_PAUSE_SECONDS = 60
#: On a stop, how long the loop waits for the refresh to end (SIGTERM, five seconds, SIGKILL, five seconds, clean-up).
REFRESH_JOIN_SECONDS = 30

EXIT_OK = 0
EXIT_FORBIDDEN = 3
#: The executor failed while taking its runner lock (part 4.4a); the runner did not clean up or ask for a job.
EXIT_LOCK_FAILED = 4

STOP_SIGNALS = tuple(getattr(signal, name) for name in ('SIGTERM', 'SIGQUIT', 'SIGINT') if hasattr(signal, name))


@dataclass
class Outcome:
    #: idle, job, conflict, contract, forbidden, licence, error, ignored, stopped, lock
    kind: str
    delay: float


def _clamp(value, bounds, default):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        value = default
    low, high = bounds
    return max(low, min(high, value))


def _printable(value, limit=64):
    return ''.join(ch if ch.isprintable() else '?' for ch in str(value))[:limit]


class _Sink:
    """What the executor reports through (executors.base): stage records, log lines, images. Thread-safe."""

    _TIME_MAX_CHARS = protocol.STAGE_TIME_MAX_CHARS
    _REASON_MAX_CHARS = protocol.STAGE_REASON_MAX_CHARS

    def __init__(self, step_names, trace):
        self._steps = frozenset(step_names)
        self._trace = trace
        self._lock = threading.Lock()
        self._stages = {}
        self._images = {}
        self._dirty = False
        self._version = 0

    def stage(self, name, record):
        if name not in self._steps or not isinstance(record, dict):
            return
        clean = {}
        for key in protocol.STAGE_KEYS:
            if key not in record:
                continue
            value = record[key]
            if key == 'exit_code':
                if value is None or (isinstance(value, int) and not isinstance(value, bool)):
                    clean[key] = value
            elif value is None:
                clean[key] = None
            elif isinstance(value, str):
                limit = self._REASON_MAX_CHARS if key == 'reason' else self._TIME_MAX_CHARS
                clean[key] = (self._trace.mask(value) if key == 'reason' else value)[:limit]
        with self._lock:
            merged = {**self._stages.get(name, {}), **clean}
            if merged != self._stages.get(name):
                self._stages[name] = merged
                self._dirty = True
                self._version += 1

    def log(self, name, lines):
        if name in self._steps:
            self._trace.add(name, lines)

    def image(self, name, ref):
        if name in self._steps and isinstance(ref, str) and '@sha256:' in ref \
                and len(ref) <= protocol.IMAGE_REF_MAX_CHARS:
            with self._lock:
                if self._images.get(name) != ref:
                    self._images[name] = ref
                    self._dirty = True
                    self._version += 1

    @property
    def dirty(self):
        with self._lock:
            return self._dirty

    def snapshot(self):
        """(stages, images, version); `delivered(version)` after the dashboard took them."""
        with self._lock:
            return {k: dict(v) for k, v in self._stages.items()}, dict(self._images), self._version

    def delivered(self, version):
        with self._lock:
            if version == self._version:
                self._dirty = False


class _JobGone(Exception):
    """The dashboard answered 403 to a job call: this runner does not hold the job any more."""


class Agent:
    def __init__(self, cfg, client, executor, *, system_id, version='unknown', revision='unknown',
                 clock=time.monotonic, sleep=time.sleep, random=random_module.random, redact=None, now=None):
        self.cfg = cfg
        self.client = client
        self.executor = executor
        self.system_id = system_id
        self.version = version
        self.revision = revision
        self._clock = clock
        self._sleep = sleep
        self._random = random
        self._redact = redact
        self._now = now
        self.stop_requested = False
        self.abort_requested = False
        self._stop_logged = False
        self._abort_logged = False
        self.feed_mode = None
        self.contract_range = None
        self.verified = None
        self._failures = 0
        self._races = 0
        self._contract_refusals = 0
        self._info_warned = False
        self._licence_locked = False
        self.current_job_id = None
        self._refresh_thread = None
        self._refresh_not_before = 0.0

    # -- signals --------------------------------------------------------------------------------------------------------

    def handle_signal(self, signum=None, frame=None):
        """First signal: finish the current job, then stop. Second: cancel the current job too. Only flags are set
        here; the loop logs and acts on them."""
        if self.stop_requested:
            self.abort_requested = True
        self.stop_requested = True

    def install_signal_handlers(self):
        for signum in STOP_SIGNALS:
            signal.signal(signum, self.handle_signal)

    def _note_signals(self):
        if self.stop_requested and not self._stop_logged:
            self._stop_logged = True
            if self.current_job_id is None:
                log.info('Stop requested: no new jobs are asked for.')
            else:
                log.info('Stop requested: no new jobs are asked for; job %s finishes first.', self.current_job_id)
        if self.abort_requested and not self._abort_logged:
            self._abort_logged = True
            log.warning('Second stop request: the current job is cancelled.')

    # -- timing ---------------------------------------------------------------------------------------------------------

    def _jitter(self, seconds):
        return seconds * (1 - JITTER_FRACTION * self._random())

    def poll_delay(self):
        return self._jitter(self.cfg.check_interval)

    def backoff_delay(self, failures):
        base = self.cfg.check_interval * (2 ** max(1, min(failures, 16)))
        return self._jitter(min(protocol.BACKOFF_MAX_SECONDS, base))

    def _wait(self, seconds):
        """Sleep `seconds` in steps of at most one second, returning early when a stop is requested."""
        end = self._clock() + max(0.0, seconds)
        for _ in range(int(math.ceil(seconds)) + 2):
            remaining = end - self._clock()
            if remaining <= 0 or self.stop_requested:
                return
            self._sleep(min(1.0, remaining))

    # -- info -----------------------------------------------------------------------------------------------------------

    def info(self):
        try:
            features = self.executor.features() or {}
        except Exception:  # an executor's own failure must not stop the runner from asking
            log.exception('The executor could not list its features; none are announced.')
            features = {}
        info = {protocol.INFO_NAME: self.cfg.name, protocol.INFO_VERSION: self.version,
                protocol.INFO_REVISION: self.revision, protocol.INFO_PLATFORM: sys.platform,
                protocol.INFO_ARCHITECTURE: platform.machine() or 'unknown',
                protocol.INFO_EXECUTOR: getattr(self.executor, 'name', '') or self.cfg.executor,
                protocol.INFO_CONTRACT: protocol.CONTRACT, protocol.INFO_FEATURES: features}
        if len(json.dumps(info).encode('utf-8')) > protocol.INFO_MAX_BYTES:
            if not self._info_warned:
                self._info_warned = True
                log.warning('The runner description is larger than %s bytes; its features are left out.',
                            protocol.INFO_MAX_BYTES)
            info[protocol.INFO_FEATURES] = {}
        return info

    def _contract_sentence(self, low, high):
        return (f'The dashboard serves runner contracts {low} to {high}; this runner speaks contract '
                f'{protocol.CONTRACT}. It takes no jobs until the runner or the dashboard is updated.')

    # -- start-up -------------------------------------------------------------------------------------------------------

    def verify(self):
        """`runners/verify` until it answers (back-off on failures). Returns the VerifyResult, or None when stopped.
        Raises client.Forbidden when the token is refused even after reading it again."""
        failures = 0
        reread = False
        while not self.stop_requested:
            try:
                result = self.client.verify(self.cfg.token, self.system_id, self.info())
            except client_module.Forbidden:
                if not reread and self.cfg.reload_token():
                    reread = True
                    log.info('The runner token changed on disk; verifying again.')
                    continue
                raise
            except client_module.ClientError as exc:
                failures += 1
                log.warning('%s', exc)
                self._wait(self.backoff_delay(failures))
                continue
            self.verified = result
            if result.feed_mode is not None:
                self.feed_mode = result.feed_mode
            if not result.accepts_contract():
                log.error('%s', self._contract_sentence(result.contract_min, result.contract_max))
            log.info('Runner %s (%s) verified with the dashboard.', result.runner_id,
                     _printable(result.name or self.cfg.name))
            return result
        return None

    def run(self):
        """Verify, clean up after an earlier process, then poll until stopped. Returns an exit code."""
        try:
            if self.verify() is None:
                return EXIT_OK
        except client_module.Forbidden:
            log.error('The dashboard refused this runner\'s token (403): the runner was deleted or its token was '
                      'reset. Register again or write the new token.')
            return EXIT_FORBIDDEN
        try:
            # Part 4.2b: the runner id first (the Kubernetes executor's orphan clean-up selects on it).
            self.executor.bind(self.verified.runner_id)
        except Exception:
            log.exception('The executor could not take the runner id.')
        try:
            # Part 4.4a: the runner lock before the clean-up and the first job request (the Kubernetes executor waits
            # here while another process of this runner still holds it). Fails closed: no lock, no clean-up, no job.
            if not self.executor.acquire_runner_lock(lambda: self.stop_requested):
                self._note_signals()
                log.info('Runner stopped before it held the runner lock.')
                return EXIT_OK
        except Exception:
            log.exception('The executor could not take the runner lock; the runner stops.')
            return EXIT_LOCK_FAILED
        try:
            try:
                self.executor.reap_orphans()
            except Exception:
                log.exception('Cleaning up after an earlier runner process failed.')
            try:
                while not self.stop_requested:
                    outcome = self.run_once()
                    self._wait(outcome.delay)
            finally:
                self._stop_refresh()
            self._note_signals()
        finally:
            try:
                self.executor.release_runner_lock()
            except Exception:
                log.exception('The executor could not release the runner lock.')
        self._note_signals()
        log.info('Runner stopped.')
        return EXIT_OK

    # -- one poll -------------------------------------------------------------------------------------------------------

    def _maintain(self):
        """The executor's idle work (its scanner data, part 2.4), started in a thread of its own when it is due. Returns at
        once: the loop goes on asking for jobs at its normal interval while it runs, a job may run beside it, and what the
        runner announces on each request is computed then, from what is complete at that moment. Never two at once. A
        failure of the executor's check is logged and never stops the runner from asking."""
        thread = self._refresh_thread
        if thread is not None:
            if thread.is_alive():
                return
            self._refresh_thread = None
        if self.stop_requested or self._clock() < self._refresh_not_before:
            return
        try:
            due = self.executor.maintenance_due(self.feed_mode)
        except Exception:
            log.exception('The executor could not say whether it has idle work.')
            return
        if not due:
            return
        thread = threading.Thread(target=self._refresh, args=(self.feed_mode,), name='runner-idle-work', daemon=True)
        self._refresh_thread = thread
        thread.start()

    def _refresh(self, feed_mode):
        try:
            self.executor.maintain(feed_mode, self._refresh_should_stop)
        except Exception:
            log.exception('The executor\'s idle work failed.')
        finally:
            self._refresh_not_before = self._clock() + REFRESH_PAUSE_SECONDS

    def _refresh_should_stop(self):
        """The idle work stops when the runner is asked to stop, and when the dashboard says it is in feed mode: it may not
        download then (plan 7.4 rule 4)."""
        return self.stop_requested or self.feed_mode is True

    def _stop_refresh(self, timeout=REFRESH_JOIN_SECONDS):
        """On the way out: the idle work has been told to stop (`stop_requested`); wait for it, with a bound."""
        thread = self._refresh_thread
        if thread is None:
            return
        thread.join(timeout)
        if thread.is_alive():
            log.warning('The idle work did not end within %s seconds; the runner stops anyway.', timeout)
        else:
            self._refresh_thread = None

    def run_once(self):
        self._note_signals()
        if self.stop_requested:
            return Outcome('stopped', 0)
        self._maintain()
        if not self._lock_held():
            return Outcome('lock', self.poll_delay())
        try:
            result = self.client.request_job(self.cfg.token, self.system_id, self.info())
        except client_module.Forbidden:
            self._failures += 1
            if self.cfg.reload_token():
                log.info('The dashboard refused the runner token (403); a new token was read from disk.')
                return Outcome('forbidden', 0)
            log.error('The dashboard refused this runner\'s token (403): the runner was deleted or its token was '
                      'reset. Asking again in %s seconds.', protocol.BACKOFF_MAX_SECONDS)
            return Outcome('forbidden', self._jitter(protocol.BACKOFF_MAX_SECONDS))
        except client_module.LicenceLocked:
            if not self._licence_locked:
                self._licence_locked = True
                log.warning('The dashboard has no valid licence: no job is taken until it has one. The runner token '
                            'is kept; asking again every %s seconds.', protocol.BACKOFF_MAX_SECONDS)
            return Outcome('licence', self._jitter(protocol.BACKOFF_MAX_SECONDS))
        except client_module.ClientError as exc:
            self._failures += 1
            log.warning('%s', exc)
            return Outcome('error', self.backoff_delay(self._failures))
        if self._licence_locked:
            self._licence_locked = False
            log.info('The dashboard answers job requests again.')
        if result.feed_mode is not None:
            self.feed_mode = result.feed_mode
        if result.kind == 'conflict':
            self._failures = 0
            self._races += 1
            if self._races <= LEASE_RACE_RETRIES:
                return Outcome('conflict', 0)
            self._races = 0
            return Outcome('conflict', self.poll_delay())
        self._races = 0
        if result.kind == 'none':
            self._failures = 0
            if result.contract_range is not None:
                self._contract_refusals += 1
                if result.contract_range != self.contract_range:
                    log.error('%s', self._contract_sentence(*result.contract_range))
                self.contract_range = result.contract_range
                return Outcome('contract', self.backoff_delay(self._contract_refusals))
            self._contract_refusals = 0
            self.contract_range = None
            return Outcome('idle', self.poll_delay())
        self._failures = 0
        self._contract_refusals = 0
        handled = self.process_job(result.job)
        return Outcome('job' if handled != 'ignored' else 'ignored', 0)

    def _lock_held(self):
        """The executor's `runner_lock_held`; a failure of it counts as "not held" (no job without the lock)."""
        try:
            return bool(self.executor.runner_lock_held())
        except Exception:
            log.exception('The executor could not say whether it holds the runner lock; no job is asked for now.')
            return False

    # -- one job --------------------------------------------------------------------------------------------------------

    def process_job(self, job):
        """Run one leased job to its end. Returns the state reported (`success`, `failed`, `cancelled`), `dropped`
        (the job was given up without a final report) or `ignored` (an answer without an id or token)."""
        job_id = job.get(protocol.JOB_ID) if isinstance(job, dict) else None
        job_token = job.get(protocol.JOB_TOKEN) if isinstance(job, dict) else None
        if isinstance(job_id, bool) or not isinstance(job_id, int) or job_id <= 0 \
                or not isinstance(job_token, str) or not job_token:
            log.error('The dashboard sent a job answer without a job id or job token; it is ignored.')
            return 'ignored'
        self.current_job_id = job_id
        try:
            return self._process(job, job_id, job_token)
        finally:
            self.current_job_id = None

    def _process(self, job, job_id, job_token):
        runner_info = job.get(protocol.JOB_RUNNER_INFO) if isinstance(job.get(protocol.JOB_RUNNER_INFO), dict) else {}
        state = _JobState(
            job_id=job_id, job_token=job_token,
            trace_interval=_clamp(runner_info.get(protocol.RUNNER_INFO_TRACE_INTERVAL), TRACE_INTERVAL_BOUNDS,
                                  protocol.TRACE_UPDATE_INTERVAL_SECONDS),
            keepalive=_clamp(runner_info.get(protocol.RUNNER_INFO_KEEPALIVE), KEEPALIVE_BOUNDS,
                             protocol.KEEPALIVE_SECONDS))
        timeout = runner_info.get(protocol.RUNNER_INFO_TIMEOUT)
        timeout = timeout if isinstance(timeout, int) and not isinstance(timeout, bool) and timeout > 0 else None
        steps = job.get(protocol.JOB_STEPS) if isinstance(job.get(protocol.JOB_STEPS), list) else []
        step_names = [s.get(protocol.STEP_NAME) for s in steps
                      if isinstance(s, dict) and isinstance(s.get(protocol.STEP_NAME), str)]
        trace = TraceSender(self.client, job_id, job_token, secrets=job_secrets(job), redact=self._redact,
                            stage_limit=self.cfg.output_limit_bytes, now=self._now)
        sink = _Sink(step_names, trace)
        leased_at = self._clock()
        job_info = job.get(protocol.JOB_INFO) if isinstance(job.get(protocol.JOB_INFO), dict) else {}
        log.info('Job %s (attempt %s, %s scan of project %s, environment %s) leased.', job_id,
                 _printable(job.get(protocol.JOB_ATTEMPT)), _printable(job_info.get(protocol.JOB_INFO_KIND)),
                 _printable(job_info.get(protocol.JOB_INFO_PROJECT_ID)),
                 _printable(job_info.get(protocol.JOB_INFO_ENVIRONMENT_ID)))

        if job.get(protocol.JOB_CONTRACT) != protocol.CONTRACT:
            log.error('Job %s: the job answer is not in contract %s; the job is refused.', job_id, protocol.CONTRACT)
            return self._finish(state, trace, sink, protocol.STATE_FAILED, protocol.REASON_RUNNER_REFUSED)
        try:
            self.executor.admit(job)
        except Refusal as refusal:
            log.error('Job %s: refused by the executor (%s).', job_id, refusal.reason)
            return self._finish(state, trace, sink, protocol.STATE_FAILED, refusal.reason)
        except Exception:
            log.exception('Job %s: the executor failed while checking the job.', job_id)
            return self._finish(state, trace, sink, protocol.STATE_FAILED, protocol.REASON_EXECUTOR_ERROR)

        if not self._acknowledge(state, leased_at):
            return 'dropped'
        if state.canceling:
            log.info('Job %s was cancelled before it started.', job_id)
            return self._finish(state, trace, sink, protocol.STATE_CANCELLED)
        if self.abort_requested:
            return self._finish(state, trace, sink, protocol.STATE_FAILED, protocol.REASON_RUNNER_SHUTDOWN)

        try:
            handle = self.executor.start(job, sink)
        except Refusal as refusal:
            log.error('Job %s: refused by the executor (%s).', job_id, refusal.reason)
            return self._finish(state, trace, sink, protocol.STATE_FAILED, refusal.reason)
        except Exception:
            log.exception('Job %s: the executor could not start it.', job_id)
            return self._finish(state, trace, sink, protocol.STATE_FAILED, protocol.REASON_EXECUTOR_ERROR)
        log.info('Job %s started.', job_id)
        try:
            return self._watch(state, trace, sink, handle, timeout)
        finally:
            try:
                self.executor.cleanup(handle)
            except Exception:
                log.exception('Job %s: cleaning up after the job failed.', job_id)

    def _apply_answer(self, state, answer):
        if answer is None:
            return
        state.last_contact = self._clock()
        if answer.job_status == protocol.JOB_STATUS_CANCELING and not state.canceling:
            state.canceling = True
            log.info('Job %s: the dashboard asks to cancel it.', state.job_id)
        if answer.trace_interval:
            state.trace_interval = _clamp(answer.trace_interval, TRACE_INTERVAL_BOUNDS, state.trace_interval)

    def _put(self, state, job_state, sink, failure_reason=None):
        stages, images, version = sink.snapshot()
        try:
            answer = self.client.update_job(state.job_id, state.job_token, job_state, failure_reason=failure_reason,
                                            stages=stages or None, images=images or None)
        except client_module.BodyRefused:
            if not stages and not images:
                raise
            # The state matters more than the detail (4.4): the dashboard refused the records, not the state.
            log.warning('Job %s: the dashboard did not accept its stage records; the state is reported without them.',
                        state.job_id)
            answer = self.client.update_job(state.job_id, state.job_token, job_state, failure_reason=failure_reason)
        sink.delivered(version)
        state.last_put = self._clock()
        self._apply_answer(state, answer)
        return answer

    def _acknowledge(self, state, leased_at):
        """`PUT running` until the dashboard takes it, within RUNNER_ACK_SECONDS of the lease. False: job given up."""
        failures = 0
        empty_sink = _Sink((), None)
        while True:
            try:
                self._put(state, protocol.STATE_RUNNING, empty_sink)
                return True
            except client_module.Forbidden:
                log.warning('Job %s: the dashboard no longer gives this job to this runner (403); it is not started.',
                            state.job_id)
                return False
            except client_module.ClientError as exc:
                failures += 1
                log.warning('%s', exc)
                delay = self.backoff_delay(failures)
                if self._clock() + delay - leased_at >= protocol.RUNNER_ACK_SECONDS:
                    log.error('Job %s: the lease could not be acknowledged within %s seconds; the job is left to the '
                              'dashboard.', state.job_id, protocol.RUNNER_ACK_SECONDS)
                    return False
                self._sleep(delay)

    def _cancel(self, handle, job_id):
        """True when the executor confirmed that nothing of the job runs any more."""
        try:
            self.executor.cancel(handle)
            return True
        except Exception:
            log.exception('Job %s: stopping the job failed.', job_id)
            return False

    def _watch(self, state, trace, sink, handle, timeout):
        started = self._clock()
        next_flush = started + state.trace_interval
        failures = 0
        next_call = started
        while True:
            self._note_signals()
            if self.abort_requested:
                self._cancel(handle, state.job_id)
                return self._finish(state, trace, sink, protocol.STATE_FAILED, protocol.REASON_RUNNER_SHUTDOWN)
            if timeout is not None and self._clock() - started >= timeout:
                log.warning('Job %s: ran out of its %s seconds; it is stopped.', state.job_id, timeout)
                self._cancel(handle, state.job_id)
                return self._finish(state, trace, sink, protocol.STATE_FAILED, protocol.REASON_TIMEOUT)
            try:
                status = self.executor.poll(handle)
            except Exception:
                log.exception('Job %s: the executor could not say how the job is doing.', state.job_id)
                self._cancel(handle, state.job_id)
                return self._finish(state, trace, sink, protocol.STATE_FAILED, protocol.REASON_EXECUTOR_ERROR)
            if status.state == Status.SUCCESS:
                return self._finish(state, trace, sink, protocol.STATE_SUCCESS)
            if status.state == Status.FAILED:
                return self._finish(state, trace, sink, protocol.STATE_FAILED, status.reason)
            now = self._clock()
            if now >= next_call:
                try:
                    if now >= next_flush and trace.pending():
                        self._apply_answer(state, trace.flush())
                        next_flush = now + state.trace_interval
                    if (sink.dirty and now - state.last_put >= state.trace_interval) \
                            or now - state.last_contact >= state.keepalive:
                        self._put(state, protocol.STATE_RUNNING, sink)
                    failures = 0
                except client_module.Forbidden:
                    log.warning('Job %s: the dashboard no longer gives this job to this runner (403); it is stopped '
                                'and not reported.', state.job_id)
                    self._cancel(handle, state.job_id)
                    return 'dropped'
                except client_module.LicenceLocked:
                    failures += 1
                    if not state.licence_locked:
                        state.licence_locked = True
                        log.warning('Job %s: the dashboard has no valid licence; the job goes on and its reports are '
                                    'sent again when the dashboard answers.', state.job_id)
                    next_call = now + self.backoff_delay(failures)
                except client_module.ClientError as exc:
                    failures += 1
                    log.warning('%s', exc)
                    next_call = now + self.backoff_delay(failures)
            if state.canceling:
                if not self._cancel(handle, state.job_id):
                    # Part 4.2b: `cancelled` only once the job is seen stopped. Unconfirmed, nothing is reported: the
                    # dashboard keeps the job's slot until its lease runs out (4.8).
                    log.error('Job %s: the cancel could not be confirmed; it is not reported as cancelled.',
                              state.job_id)
                    return 'dropped'
                return self._finish(state, trace, sink, protocol.STATE_CANCELLED)
            self._sleep(TICK_SECONDS)

    def _finish(self, state, trace, sink, job_state, failure_reason=None):
        """The last trace and the final state report, retried through an outage for FINAL_REPORT_RETRY_SECONDS."""
        deadline = self._clock() + FINAL_REPORT_RETRY_SECONDS
        failures = 0
        trace_done = False
        while True:
            try:
                if not trace_done:
                    try:
                        if trace is not None and trace.pending():
                            trace.flush()
                    except (client_module.ProtocolError, client_module.RedirectRefused) as exc:
                        # The log is not worth losing the final report for; an outage (Unavailable) is retried.
                        log.warning('%s', exc)
                    trace_done = True
                self._put(state, job_state, sink, failure_reason)
                log.info('Job %s reported as %s%s.', state.job_id, job_state,
                         f' ({failure_reason})' if failure_reason else '')
                return job_state
            except client_module.Forbidden:
                log.warning('Job %s: the dashboard no longer gives this job to this runner (403); its end is not '
                            'reported.', state.job_id)
                return 'dropped'
            except client_module.ClientError as exc:
                failures += 1
                log.warning('%s', exc)
                delay = self.backoff_delay(failures)
                if self._clock() + delay > deadline:
                    log.error('Job %s: its end could not be reported within %s seconds; the dashboard decides when '
                              'the lease runs out.', state.job_id, FINAL_REPORT_RETRY_SECONDS)
                    return 'dropped'
                self._sleep(delay)


class _JobState:
    __slots__ = ('job_id', 'job_token', 'trace_interval', 'keepalive', 'canceling', 'last_contact', 'last_put',
                 'licence_locked')

    def __init__(self, job_id, job_token, trace_interval, keepalive):
        self.job_id = job_id
        self.job_token = job_token
        self.trace_interval = trace_interval
        self.keepalive = keepalive
        self.canceling = False
        self.last_contact = float('-inf')
        self.last_put = float('-inf')
        self.licence_locked = False

    def __repr__(self):
        return f'<job {self.job_id}>'
