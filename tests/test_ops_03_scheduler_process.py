"""OPS-03 part 2: the scheduler in its own process (services/scheduler_process.py, .docker/entrypoint.sh).

Plan: internal plan OPS-03, sections 3.3, 3.4, 3.6 and 3.7; decisions K8 (schema wait), K9
(Valkey unreachable), K10 (lock lost), K13 (watchdog tick), K14 (health port).

The process is driven with injected time, sleep, exit and lock, so nothing here waits for real seconds, exits the test
runner or reaches Valkey. One test starts the real module in a subprocess on an empty schema: it answers /health while
it waits for the schema and stops on SIGTERM, without ever starting a job. Every scheduler and health server a test
starts is stopped by the test.
"""
import json
import os
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import scheduler_process as sp
from services import scheduler_runtime as runtime
from tests import pg_support

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENTRYPOINT = os.path.join(REPO_ROOT, '.docker', 'entrypoint.sh')


class FakeClock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


class FakeGate:
    """The SchemaGate interface the process uses, answering from a script: each refresh takes the next entry,
    a list of pending names, or None for "migration_history could not be read"; `passed` follows SchemaGate's rule."""

    def __init__(self, clock, answers, wait_seconds=sp.SCHEMA_WAIT_SECONDS, poll_seconds=sp.SCHEMA_POLL_SECONDS):
        self.clock, self.answers = clock, list(answers)
        self.wait_seconds, self.poll_seconds = wait_seconds, poll_seconds
        self.started_at = clock()
        self.pending, self.error = None, None

    def refresh(self):
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        self.pending, self.error = (None, 'down') if answer is None else (tuple(answer), None)
        return self.pending == () or self.clock() - self.started_at >= self.wait_seconds

    @property
    def is_current(self):
        return self.pending == ()


class FakeLock:
    """LeaderLock's interface: `acquire` and `extend` answer from scripts (the last answer repeats)."""

    def __init__(self, acquire=(sp.ACQUIRED,), extend=(sp.OK,)):
        self.acquire_answers, self.extend_answers = list(acquire), list(extend)
        self.calls = []

    @staticmethod
    def _next(answers):
        return answers.pop(0) if len(answers) > 1 else answers[0]

    def acquire(self):
        self.calls.append('acquire')
        return self._next(self.acquire_answers)

    def extend(self):
        self.calls.append('extend')
        return self._next(self.extend_answers)

    def release(self):
        self.calls.append('release')
        return True


class _ProcessCase(unittest.TestCase):

    def setUp(self):
        runtime.reset()
        self.addCleanup(runtime.reset)
        self.clock = FakeClock()
        self.sleeps = []
        self.exits = []
        self.states = []
        self.app = MagicMock()
        self.app.config = {'CACHE': None}
        self.started = MagicMock(name='start_scheduler')
        self.scheduler = MagicMock(name='BackgroundScheduler')
        self.scheduler.running = True
        #: The sleep that ends the run: called with this many seconds for the n-th time, it reports a stop.
        self.stop_after = None

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.clock.now += seconds
        if self.stop_after is not None:
            wanted, count = self.stop_after
            if seconds == wanted and self.sleeps.count(wanted) >= count:
                return True
        return False

    def make(self, gate=None, lock=None):
        health = sp.Health(clock=self.clock)
        real_set = health.set

        def recording_set(state, pending_migrations=None):
            if not self.states or self.states[-1] != state:
                self.states.append(state)
            real_set(state, pending_migrations)
        health.set = recording_set
        process = sp.SchedulerProcess(
            self.app, lock=lock, health=health, schema_gate=gate or FakeGate(self.clock, [[]]),
            start_scheduler=self.started, scheduler=self.scheduler, clock=self.clock, sleep=self.sleep,
            grace_sleep=lambda seconds: setattr(self.clock, 'now', self.clock.now + seconds),
            exit=self.exits.append)
        return process, health


class SchemaGateTest(_ProcessCase):
    """Step 4, K8: the process never migrates; it waits for the web's migrations, at most 15 minutes."""

    def test_it_waits_for_the_schema_then_leads(self):
        gate = FakeGate(self.clock, [['200_new'], ['200_new'], []])
        self.stop_after = (runtime.LOCK_EXTEND_SECONDS, 1)
        process, health = self.make(gate=gate)
        self.assertEqual(process.run(), 0)
        self.started.assert_called_once_with()
        self.assertEqual(self.sleeps, [sp.SCHEMA_POLL_SECONDS, sp.SCHEMA_POLL_SECONDS, runtime.LOCK_EXTEND_SECONDS])
        self.assertEqual(self.states, [sp.WAITING_FOR_SCHEMA, sp.STANDBY, sp.LEADER, sp.STOPPING])

    def test_after_fifteen_minutes_behind_it_starts_anyway(self):
        """A failed migration does not stop the web, so it must not stop the jobs: 900 seconds, then on."""
        self.assertEqual(sp.SCHEMA_WAIT_SECONDS, 900)
        gate = FakeGate(self.clock, [['200_failed']])
        self.stop_after = (runtime.LOCK_EXTEND_SECONDS, 1)
        process, _health = self.make(gate=gate)
        process.run()
        self.started.assert_called_once_with()
        self.assertEqual(self.sleeps.count(sp.SCHEMA_POLL_SECONDS), sp.SCHEMA_WAIT_SECONDS // sp.SCHEMA_POLL_SECONDS)

    def test_a_database_that_does_not_answer_keeps_it_waiting_past_the_bound(self):
        gate = FakeGate(self.clock, [None])
        self.stop_after = (sp.SCHEMA_POLL_SECONDS, 200)   # 2000 seconds, well past the 900-second bound
        process, health = self.make(gate=gate)
        with self.assertLogs('services.scheduler_process', 'WARNING') as logs:
            self.assertEqual(process.run(), 0)
        self.started.assert_not_called()
        self.assertTrue(any('cannot read migration_history' in line for line in logs.output))
        self.assertEqual(self.states, [sp.WAITING_FOR_SCHEMA, sp.STOPPING])

    def test_the_real_gate_logs_the_missing_names_when_it_gives_up(self):
        """The process passes its bound to services/migration_service.SchemaGate, which names what is missing."""
        from flask import Flask
        from services.migration_service import SchemaGate
        gate = SchemaGate(Flask('gate'), wait_seconds=sp.SCHEMA_WAIT_SECONDS, poll_seconds=sp.SCHEMA_POLL_SECONDS,
                          clock=self.clock)
        self.stop_after = (runtime.LOCK_EXTEND_SECONDS, 1)
        process, _health = self.make(gate=gate)
        with patch('services.migration_service.pending_migrations', return_value=['200_failed']), \
                patch('services.migration_service.db'), \
                self.assertLogs('services.migration_service', 'ERROR') as logs:
            process.run()
        self.started.assert_called_once_with()
        self.assertTrue(any('200_failed' in line and 'Continuing' in line for line in logs.output))

    def test_main_forces_skip_migrations_and_disable_scheduler(self):
        """Step 1: the module-level create_app() must neither migrate nor compete in embedded mode; the environment
        cannot turn that off."""
        seen = {}

        def fake_build(flask_app, health, stop=None):
            seen['env'] = (os.environ.get('SKIP_MIGRATIONS'), os.environ.get('DISABLE_SCHEDULER'))
            seen['mode'] = runtime.mode()
            built = MagicMock()
            built.run.return_value = 0
            return built
        server = MagicMock()
        exits = []
        with patch.dict(os.environ, {'SKIP_MIGRATIONS': '0', 'DISABLE_SCHEDULER': ''}), \
                patch.object(sp, 'build_process', fake_build), \
                patch.object(sp, 'start_health_server', return_value=server) as start_server, \
                patch.dict(sys.modules, {'app': MagicMock()}), \
                patch('signal.signal') as set_signal, \
                patch('logging.basicConfig'), patch('logging.shutdown'):
            sp.main(['--health-port', '5002'], exit=exits.append)
        self.assertEqual(seen['env'], ('1', '1'))
        self.assertEqual(seen['mode'], runtime.MODE_PROCESS)
        self.assertEqual(start_server.call_args.args[1], 5002)
        self.assertEqual({c.args[0] for c in set_signal.call_args_list}, {signal.SIGTERM, signal.SIGINT})
        server.shutdown.assert_called_once_with()
        self.assertEqual(exits, [0])

    def test_health_port_argument(self):
        self.assertEqual(sp.parse_args([]).health_port, 5000)
        self.assertEqual(sp.parse_args(['--health-port', '5002']).health_port, 5002)


class LeaderElectionTest(_ProcessCase):
    """Steps 5 and 7: the same lock as the embedded mode; K9 and K10."""

    def test_standby_until_the_lock_is_free(self):
        lock = FakeLock(acquire=[sp.HELD, sp.HELD, sp.ACQUIRED])
        self.stop_after = (runtime.LOCK_EXTEND_SECONDS, 2)
        process, _health = self.make(lock=lock)
        self.assertEqual(process.run(), 0)
        self.started.assert_called_once_with()
        self.assertEqual(self.sleeps, [runtime.LOCK_RETRY_SECONDS, runtime.LOCK_RETRY_SECONDS,
                                       runtime.LOCK_EXTEND_SECONDS, runtime.LOCK_EXTEND_SECONDS])
        self.assertEqual(lock.calls, ['acquire', 'acquire', 'acquire', 'extend', 'release'])
        self.assertEqual(self.states, [sp.WAITING_FOR_SCHEMA, sp.STANDBY, sp.LEADER, sp.STOPPING])

    def test_without_a_valkey_url_it_leads_at_once(self):
        self.stop_after = (runtime.LOCK_EXTEND_SECONDS, 3)
        process, _health = self.make(lock=None)
        process.run()
        self.started.assert_called_once_with()
        self.assertEqual(self.exits, [])

    def test_valkey_unreachable_for_a_minute_makes_it_lead_without_the_lock_and_it_keeps_trying(self):
        """K9."""
        lock = FakeLock(acquire=[sp.UNREACHABLE] * 6 + [sp.ACQUIRED])
        self.stop_after = (runtime.LOCK_EXTEND_SECONDS, 4)
        process, _health = self.make(lock=lock)
        with self.assertLogs('services.scheduler_process', 'WARNING'):
            process.run()
        self.started.assert_called_once_with()
        # Unreachable at 0, 15, 30, 45 and 60 seconds: it leads after the fifth try, 60 seconds after the first.
        self.assertEqual(self.sleeps[:4], [runtime.LOCK_RETRY_SECONDS] * 4)
        self.assertEqual(sp.UNREACHABLE_LEADER_AFTER_SECONDS, 60)
        # Leading, it tries to take the lock every 20 seconds (one more unreachable, then acquired), then extends it.
        self.assertEqual(lock.calls, ['acquire'] * 7 + ['extend', 'release'])
        self.assertEqual(self.exits, [])

    def test_lock_taken_by_another_process_exits_1_without_releasing_it(self):
        """K10: Kubernetes restarts the process, which comes back as a standby."""
        lock = FakeLock(acquire=[sp.ACQUIRED], extend=[sp.OK, sp.LOST])
        process, health = self.make(lock=lock)
        with self.assertLogs('services.scheduler_process', 'ERROR'):
            process.run()
        self.assertEqual(self.exits, [1])
        self.scheduler.shutdown.assert_called_with(wait=False)
        self.assertNotIn('release', lock.calls)
        self.assertEqual(health.snapshot()[0], 503)

    def test_leading_without_the_lock_and_finding_it_held_exits_1(self):
        lock = FakeLock(acquire=[sp.UNREACHABLE] * 5 + [sp.HELD])
        process, _health = self.make(lock=lock)
        with self.assertLogs('services.scheduler_process', 'ERROR'):
            process.run()
        self.started.assert_called_once_with()
        self.assertEqual(self.exits, [1])

    def test_valkey_unreachable_while_leading_keeps_it_the_leader(self):
        """K10: unreachable is not lost."""
        lock = FakeLock(acquire=[sp.ACQUIRED], extend=[sp.UNREACHABLE, sp.UNREACHABLE, sp.OK])
        self.stop_after = (runtime.LOCK_EXTEND_SECONDS, 4)
        process, _health = self.make(lock=lock)
        with self.assertLogs('services.scheduler_process', 'WARNING'):
            self.assertEqual(process.run(), 0)
        self.assertEqual(self.exits, [])
        self.assertEqual(lock.calls, ['acquire', 'extend', 'extend', 'extend', 'release'])

    def test_a_stop_while_standing_by_never_starts_the_scheduler(self):
        lock = FakeLock(acquire=[sp.HELD])
        self.stop_after = (runtime.LOCK_RETRY_SECONDS, 2)
        process, _health = self.make(lock=lock)
        self.assertEqual(process.run(), 0)
        self.started.assert_not_called()
        self.assertNotIn('release', lock.calls)


class StopTest(_ProcessCase):
    """Step 8: SIGTERM."""

    def test_sigterm_stops_new_runs_releases_the_lock_and_waits_for_running_jobs(self):
        from apscheduler.events import EVENT_JOB_EXECUTED, EVENT_JOB_SUBMITTED, JobEvent
        lock = FakeLock()
        self.stop_after = (runtime.LOCK_EXTEND_SECONDS, 1)
        process, health = self.make(lock=lock)
        process._on_job_event(JobEvent(EVENT_JOB_SUBMITTED, 'intel_chain_job', None))
        ends_at = self.clock.now + 2 * runtime.LOCK_EXTEND_SECONDS + 3
        grace = []

        def grace_sleep(seconds):
            grace.append(seconds)
            self.clock.now += seconds
            if self.clock.now >= ends_at and process.running_jobs():
                process._on_job_event(JobEvent(EVENT_JOB_EXECUTED, 'intel_chain_job', None))
        process._grace_sleep = grace_sleep
        self.assertEqual(process.run(), 0)
        self.scheduler.shutdown.assert_called_once_with(wait=False)
        self.assertEqual(lock.calls[-1], 'release')
        self.assertEqual(health.snapshot()[0], 503)
        self.assertEqual(process.running_jobs(), 0)
        self.assertLess(sum(grace), sp.STOP_GRACE_SECONDS)

    def test_a_job_still_running_after_the_grace_does_not_hold_the_exit(self):
        from apscheduler.events import EVENT_JOB_SUBMITTED, JobEvent
        self.assertLess(sp.STOP_GRACE_SECONDS, 30, 'inside the pod default terminationGracePeriodSeconds')
        self.stop_after = (runtime.LOCK_EXTEND_SECONDS, 1)
        process, _health = self.make(lock=FakeLock())
        process._on_job_event(JobEvent(EVENT_JOB_SUBMITTED, 'intel_chain_job', None))
        before = None

        def grace_sleep(seconds):
            nonlocal before
            before = self.clock.now if before is None else before
            self.clock.now += seconds
        process._grace_sleep = grace_sleep
        with self.assertLogs('services.scheduler_process', 'WARNING') as logs:
            self.assertEqual(process.run(), 0)
        self.assertTrue(any('still running' in line for line in logs.output))
        self.assertLessEqual(self.clock.now - before, sp.STOP_GRACE_SECONDS + sp.STOP_POLL_SECONDS)

    def test_a_job_that_ends_before_its_submission_is_reported_counts_as_ended(self):
        from apscheduler.events import EVENT_JOB_EXECUTED, EVENT_JOB_SUBMITTED, JobEvent
        process, _health = self.make()
        process._on_job_event(JobEvent(EVENT_JOB_EXECUTED, 'pending_notifications_job', None))
        process._on_job_event(JobEvent(EVENT_JOB_SUBMITTED, 'pending_notifications_job', None))
        self.assertEqual(process.running_jobs(), 0)


class HealthTest(unittest.TestCase):
    """K13, K14: readiness never waits for leadership; a leader whose watchdog stopped ticking is not alive."""

    def test_states_and_codes(self):
        ages = {'age': 5}
        health = sp.Health(tick_age=lambda: ages['age'])
        for state in (sp.STARTING, sp.WAITING_FOR_SCHEMA, sp.STANDBY):
            health.set(state, 3 if state == sp.WAITING_FOR_SCHEMA else None)
            code, body = health.snapshot()
            self.assertEqual((code, body['state']), (200, state))
        self.assertEqual(health.snapshot()[1]['pending_migrations'], None)
        health.set(sp.WAITING_FOR_SCHEMA, 3)
        self.assertEqual(health.snapshot()[1]['pending_migrations'], 3)
        health.set(sp.LEADER)
        self.assertEqual(health.snapshot(), (200, {'state': 'leader', 'since': health.since.isoformat(),
                                                   'pending_migrations': None, 'last_tick_age_seconds': 5}))
        ages['age'] = runtime.WATCHDOG_STALE_SECONDS + 1
        self.assertEqual(health.snapshot()[0], 503)
        health.set(sp.STOPPING)
        self.assertEqual(health.snapshot()[0], 503)

    def test_tick_age_counts_from_leadership_until_the_first_tick(self):
        runtime.reset()
        self.addCleanup(runtime.reset)
        self.assertIsNone(runtime.tick_age(mono=100.0))
        runtime.mark_leader(mono=100.0)
        self.assertEqual(runtime.tick_age(mono=130.0), 30.0)
        runtime.tick(mono=150.0)
        self.assertEqual(runtime.tick_age(mono=170.0), 20.0)

    def test_the_health_server_answers_on_its_port(self):
        health = sp.Health(tick_age=lambda: 0)
        server = sp.start_health_server(health, port=0, host='127.0.0.1')
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f'http://127.0.0.1:{server.server_address[1]}'
        health.set(sp.STANDBY)
        with urllib.request.urlopen(base + '/health', timeout=5) as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(json.loads(response.read())['state'], 'standby')
        health.set(sp.STOPPING)
        with self.assertRaises(urllib.error.HTTPError) as stopping:
            urllib.request.urlopen(base + '/health', timeout=5)
        self.assertEqual(stopping.exception.code, 503)
        self.assertEqual(json.loads(stopping.exception.read())['state'], 'stopping')
        with self.assertRaises(urllib.error.HTTPError) as other:
            urllib.request.urlopen(base + '/', timeout=5)
        self.assertEqual(other.exception.code, 404)


class LeaderLockTest(unittest.TestCase):
    """The process's view of the lock: same key, lease and client timeouts as the embedded mode."""

    def test_built_on_the_embedded_modes_key_lease_and_timeouts(self):
        client = MagicMock()
        with patch('redis.Redis.from_url', return_value=client) as from_url:
            sp.LeaderLock.from_url('redis://valkey:6379/0')
        self.assertEqual(from_url.call_args.kwargs, {'socket_connect_timeout': 2, 'socket_timeout': 3})
        client.lock.assert_called_once_with('secops_scheduler_lock', timeout=60, thread_local=False)

    def test_answers(self):
        from redis.exceptions import ConnectionError as RedisConnectionError, LockNotOwnedError
        redis_lock = MagicMock()
        lock = sp.LeaderLock(redis_lock)
        redis_lock.acquire.return_value = True
        self.assertEqual(lock.acquire(), sp.ACQUIRED)
        redis_lock.acquire.return_value = False
        self.assertEqual(lock.acquire(), sp.HELD)
        redis_lock.acquire.side_effect = RedisConnectionError('refused')
        with self.assertLogs('services.scheduler_process', 'WARNING'):
            self.assertEqual(lock.acquire(), sp.UNREACHABLE)
        redis_lock.acquire.side_effect = None

        self.assertEqual(lock.extend(), sp.OK)
        redis_lock.extend.assert_called_with(60, replace_ttl=True)
        redis_lock.extend.side_effect = LockNotOwnedError('not owned')
        redis_lock.acquire.return_value = True
        with self.assertLogs('services.scheduler_process', 'WARNING'):
            self.assertEqual(lock.extend(), sp.OK, 'a lapsed lease nobody took is taken back')
        redis_lock.acquire.return_value = False
        with self.assertLogs('services.scheduler_process', 'WARNING'):
            self.assertEqual(lock.extend(), sp.LOST)
        redis_lock.extend.side_effect = RedisConnectionError('timeout')
        with self.assertLogs('services.scheduler_process', 'WARNING'):
            self.assertEqual(lock.extend(), sp.UNREACHABLE)


def _fake_bin(directory, name):
    path = os.path.join(directory, name)
    with open(path, 'w') as fh:
        fh.write('#!/bin/sh\nprintf "%s\\n" "$0" "$@" > "$ENTRYPOINT_RECORD"\n')
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
    return path


class EntrypointTest(unittest.TestCase):
    """Section 3.4: no argument is the web, exactly as before; `scheduler` is the process."""

    #: The command line of .docker/entrypoint.sh before OPS-03 (8782b71d), word for word, plus PERF-02-F1's access log
    #: format (gunicorn's default line and the request time in milliseconds).
    ACCESS_LOG_FORMAT = '%(h)s %(l)s %(u)s %(t)s "%(r)s" %(s)s %(b)s "%(f)s" "%(a)s" %(M)sms'
    WEB_ARGS = ['--bind', '0.0.0.0:5000', '--workers', '4', '--threads', '4', '--worker-class', 'gthread',
                '--timeout', '120', '--access-logfile', '-', '--access-logformat', ACCESS_LOG_FORMAT,
                '--error-logfile', '-', 'app:app']

    def setUp(self):
        self.bin = tempfile.mkdtemp(prefix='ops03-bin-')
        self.addCleanup(shutil.rmtree, self.bin, True)
        _fake_bin(self.bin, 'gunicorn')
        _fake_bin(self.bin, 'python')
        self.record = os.path.join(self.bin, 'record')

    def run_entrypoint(self, *args, env=None):
        environment = {'PATH': f'{self.bin}:/usr/bin:/bin', 'ENTRYPOINT_RECORD': self.record, **(env or {})}
        result = subprocess.run(['sh', ENTRYPOINT, *args], env=environment, capture_output=True, text=True,
                                timeout=30)
        recorded = None
        if os.path.exists(self.record):
            with open(self.record) as fh:
                recorded = fh.read().splitlines()
            os.remove(self.record)
        return result, recorded

    def test_the_script_parses(self):
        self.assertEqual(subprocess.run(['sh', '-n', ENTRYPOINT]).returncode, 0)

    def test_no_argument_runs_gunicorn_as_before(self):
        result, recorded = self.run_entrypoint()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(os.path.basename(recorded[0]), 'gunicorn')
        self.assertEqual(recorded[1:], self.WEB_ARGS)

    def test_web_and_the_worker_variables(self):
        _result, recorded = self.run_entrypoint('web', env={'GUNICORN_WORKERS': '2', 'GUNICORN_THREADS': '8'})
        self.assertEqual(recorded[1:5], ['--bind', '0.0.0.0:5000', '--workers', '2'])
        self.assertEqual(recorded[5:7], ['--threads', '8'])

    def test_scheduler_runs_the_process_module_with_its_arguments(self):
        result, recorded = self.run_entrypoint('scheduler', '--health-port', '5002')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(os.path.basename(recorded[0]), 'python')
        self.assertEqual(recorded[1:], ['-m', 'services.scheduler_process', '--health-port', '5002'])

    def test_an_unknown_role_fails(self):
        result, recorded = self.run_entrypoint('worker')
        self.assertEqual(result.returncode, 64)
        self.assertIn("unknown role 'worker'", result.stderr)
        self.assertIsNone(recorded)


def _free_port():
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


class RealProcessTest(unittest.TestCase):
    """`python -m services.scheduler_process` for real, on an empty schema (every migration pending): it loads the
    application, answers /health as `waiting_for_schema`, never migrates, takes no lock, starts no job, and exits 0 on
    SIGTERM."""

    SCHEMA = 'dbtest_ops03_proc'

    def setUp(self):
        pg_support.reset_schema(self.SCHEMA)
        self.addCleanup(pg_support.drop_schema, self.SCHEMA)

    def test_waits_for_the_schema_answers_health_and_stops_on_sigterm(self):
        port = _free_port()
        env = dict(os.environ)
        env.update({'DATABASE_URL': pg_support.schema_url(self.SCHEMA),
                    'NATIVE_DATABASE_URL': pg_support.schema_url(self.SCHEMA),
                    'SKIP_MIGRATIONS': '0', 'DISABLE_SCHEDULER': '', 'VALKEY_URL': '', 'CACHE_REDIS_URL': '',
                    'REDIS_URL': '', 'PYTHONUNBUFFERED': '1'})
        log = tempfile.TemporaryFile()
        self.addCleanup(log.close)
        proc = subprocess.Popen([sys.executable, '-m', 'services.scheduler_process', '--health-port', str(port)],
                                cwd=REPO_ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)

        def stop_by_pid():
            if proc.poll() is None:
                os.kill(proc.pid, signal.SIGKILL)
                proc.wait(10)
        self.addCleanup(stop_by_pid)

        body, deadline = None, time.monotonic() + 90
        while time.monotonic() < deadline and proc.poll() is None:
            try:
                with urllib.request.urlopen(f'http://127.0.0.1:{port}/health', timeout=2) as response:
                    body = json.loads(response.read())
                    if body['state'] == 'waiting_for_schema':
                        break
            except (urllib.error.URLError, ConnectionError, OSError):
                pass
            time.sleep(0.5)

        def output():
            log.seek(0)
            return log.read().decode('utf-8', 'replace')[-4000:]
        self.assertIsNotNone(body, output())
        self.assertEqual(body['state'], 'waiting_for_schema', output())
        # No migration_history table reads as "nothing applied": every migration this code knows is pending.
        from services.migration_service import known_migration_names
        self.assertEqual(body['pending_migrations'], len(known_migration_names()))

        os.kill(proc.pid, signal.SIGTERM)
        self.assertEqual(proc.wait(40), 0, output())
        text = output()
        self.assertNotIn('Scheduler started', text)
        self.assertNotIn('took the scheduler lock', text)
        self.assertIn('Scheduler process: stopped.', text)
        # It never migrated nor ran create_all(): the schema holds only what `reset_schema` left, which since
        # LOG-NOISE-01 is the `system_setting` table an installed database always has.
        from sqlalchemy import create_engine, inspect
        engine = create_engine(pg_support.schema_url(self.SCHEMA))
        try:
            self.assertEqual(inspect(engine).get_table_names(schema=self.SCHEMA), ['system_setting'])
        finally:
            engine.dispose()


if __name__ == '__main__':
    unittest.main()
