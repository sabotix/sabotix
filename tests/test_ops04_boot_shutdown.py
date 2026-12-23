"""OPS-04: three boot and shutdown defects of the embedded scheduler (internal plan OPS-03
section 1.3, items 4, 5 and 7).

1. SIGTERM. The scheduler worker's handler replaced gunicorn's own `handle_exit` and called `sys.exit(0)` from inside
   the signal, so that worker skipped gunicorn's graceful stop (finish the requests in flight within
   `graceful_timeout`). When the scheduler had been taken over by the background reclaim thread, `signal.signal`
   raised ValueError off the main thread into a bare `except: pass`, and no handler existed at all. Now one handler is
   installed at boot, on the main thread, chained to whatever handler was there, and it releases the lock whichever
   thread took it.
2. Migration wait. A worker that lost `pg_try_advisory_lock` skipped the migrations and booted at once: it served new
   code on a half-migrated schema, reported healthy, and could become the scheduler. Now `/ready` answers 503 and the
   scheduler lock is not competed for until `migration_history` lists every migration the code knows, or
   SCHEMA_WAIT_SECONDS are over (services/migration_service.py: SchemaGate). Nothing blocks the boot.
3. `flask run --debug` ran no scheduled job: the reloader's parent took the lock and flask_apscheduler's `start()` did
   nothing there, while the serving child found the lock taken. The lock is competed for only where the scheduler
   would really start.

Follow-up: the Valkey client the lock uses (boot acquire, heartbeat extend, SIGTERM release) has a connect and an answer
timeout of its own, so a Valkey that accepts the connection and never answers cannot hold those calls (app.py,
SCHEDULER_LOCK_*_SECONDS; `LockClientTimeoutTest`).
"""
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.test_scheduler_lock import _track_created_apps

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

#: A process that installs the hooks the way a gunicorn worker (or `flask run`) would, then waits for SIGTERM.
#: argv: mode ('gunicorn' installs a handler that only records the call, like gunicorn's handle_exit; 'default'
#: leaves SIG_DFL), marker file (the fake lock writes 'released' into it).
SIGTERM_SCRIPT = r'''
import os, signal, sys, time
mode, marker = sys.argv[1], sys.argv[2]
seen = {'prev': False}
if mode == 'gunicorn':
    def handle_exit(signum, frame):
        seen['prev'] = True
    signal.signal(signal.SIGTERM, handle_exit)
    signal.siginterrupt(signal.SIGTERM, False)
import app as app_module
flask_app = app_module.app

class Lock:
    def release(self):
        with open(marker, 'w') as fh:
            fh.write('released')

flask_app.scheduler_lock = Lock()
flask_app._lock_active = True
installed = app_module._install_scheduler_shutdown_hooks(flask_app, flask_app.apscheduler)
print('READY', installed, flush=True)
deadline = time.monotonic() + 30
while not seen['prev'] and time.monotonic() < deadline:
    time.sleep(0.05)
print('PREV_CALLED' if seen['prev'] else 'TIMEOUT', 'lock_active', flask_app._lock_active, flush=True)
import threading
print('THREADS', [t.name for t in threading.enumerate() if not t.daemon], flush=True)
'''


class _FakeClock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def _fake_redis(acquire_result):
    lock = MagicMock()
    lock.acquire.return_value = acquire_result
    client = MagicMock()
    client.lock.return_value = lock
    return client, lock


class _SchedulerEnabledCase(unittest.TestCase):
    """create_app() with the scheduler enabled, a fake Valkey, no real threads and no real scheduler start."""

    ENV = {'DISABLE_SCHEDULER': '', 'VALKEY_URL': 'redis://fake-host:6379/0', 'CACHE_REDIS_URL': '', 'REDIS_URL': ''}

    def setUp(self):
        self.env = patch.dict(os.environ, self.ENV)
        self.env.start()
        self.addCleanup(self.env.stop)
        _track_created_apps(self)

    def create(self, acquire_result=True, extra_patches=(), env=None):
        client, lock = _fake_redis(acquire_result)
        thread_cls = MagicMock(name='Thread')
        patches = [patch('redis.Redis.from_url', return_value=client),
                   patch('services.rate_limiter.init_rate_limiter'),
                   patch('app.threading.Thread', thread_cls),
                   patch('flask_apscheduler.APScheduler.start'),
                   patch('signal.signal'), *extra_patches]
        if env:
            patches.append(patch.dict(os.environ, env))
        started = [p.start() for p in patches]
        for p in patches:
            self.addCleanup(p.stop)
        self.patchers = patches
        from app import create_app
        app = create_app()
        return app, lock, thread_cls, started

    @staticmethod
    def fake_time(gate, on_sleep=None):
        """A gate whose clock moves only when it sleeps, so a test never waits out the real bound."""
        clock = _FakeClock()
        gate._clock, gate.started_at = clock, clock()

        def sleep(seconds):
            clock.advance(seconds)
            if on_sleep is not None:
                on_sleep()
        gate._sleep = sleep
        return clock

    @staticmethod
    def thread_targets(thread_cls):
        return [c.kwargs.get('target', c.args[0] if c.args else None) for c in thread_cls.call_args_list]


class SigtermHandlerTest(unittest.TestCase):
    """Defect 1."""

    def _run(self, mode):
        tmp = tempfile.mkdtemp()
        marker = os.path.join(tmp, 'lock')
        env = dict(os.environ, PYTHONPATH=os.pathsep.join(p for p in (REPO_ROOT, os.environ.get('PYTHONPATH')) if p))
        with open(os.path.join(tmp, 'stderr'), 'w') as stderr:
            proc = subprocess.Popen([sys.executable, '-c', SIGTERM_SCRIPT, mode, marker], cwd=REPO_ROOT, env=env,
                                    stdout=subprocess.PIPE, stderr=stderr, text=True)
            watchdog = threading.Timer(90, proc.kill)
            watchdog.start()
            try:
                ready = ''
                while not ready.startswith('READY'):
                    ready = proc.stdout.readline()
                    if ready == '':
                        break
                self.assertTrue(ready.startswith('READY'), 'the process never got to the hook: ' + ready)
                proc.send_signal(signal.SIGTERM)
                rest, _ = proc.communicate(timeout=60)
            finally:
                watchdog.cancel()
        released = os.path.exists(marker) and open(marker).read() == 'released'
        return ready.strip(), rest, proc.returncode, released

    def test_sigterm_releases_the_lock_and_still_runs_gunicorns_handler(self):
        """The lock goes back at signal time, and control returns to the previous handler and then to the main loop:
        gunicorn's handle_exit runs and its graceful stop is not skipped by an exit from inside the signal."""
        ready, rest, code, released = self._run('gunicorn')
        self.assertEqual(ready, 'READY True')
        self.assertTrue(released, 'the scheduler lock was not released on SIGTERM')
        self.assertIn('PREV_CALLED lock_active False', rest)
        self.assertEqual(code, 0, 'the process should end by itself once gunicorn-style shutdown completes')

    def test_sigterm_with_no_previous_handler_keeps_the_default_action(self):
        """Under `flask run` nothing installed a SIGTERM handler: the lock is released, then the signal's default
        action ends the process as it would have without the hook."""
        ready, rest, code, released = self._run('default')
        self.assertEqual(ready, 'READY True')
        self.assertTrue(released)
        self.assertNotIn('PREV_CALLED', rest)
        self.assertEqual(code, -signal.SIGTERM)

    def test_off_the_main_thread_the_hook_is_not_installed_and_nothing_raises(self):
        """The reclaim thread's takeover used to reach `signal.signal` off the main thread; it raised, silently."""
        import app as app_module
        app = MagicMock()
        result = {}
        before = signal.getsignal(signal.SIGTERM)
        with patch('atexit.register') as register:
            worker = threading.Thread(target=lambda: result.setdefault(
                'installed', app_module._install_scheduler_shutdown_hooks(app, None)))
            worker.start()
            worker.join(5)
        self.assertFalse(result['installed'])
        self.assertIs(signal.getsignal(signal.SIGTERM), before)
        register.assert_called_once()
        app.logger.warning.assert_called_once()

    def test_chained_handler_runs_the_release_then_the_previous_handler(self):
        import app as app_module
        calls = []
        handler = app_module._chain_to_previous_handler(lambda s, f: calls.append(('previous', s)),
                                                        lambda: calls.append('first'))
        handler(signal.SIGTERM, None)
        self.assertEqual(calls, ['first', ('previous', signal.SIGTERM)])

    def test_shutdown_pauses_a_running_scheduler_and_releases_a_valkey_lock(self):
        """Pause, not shutdown: no new job starts on a dying worker, and nothing joins a thread from a signal."""
        import app as app_module
        app = MagicMock()
        app.scheduler_lock = MagicMock(spec=['release'])
        app._lock_active = True
        scheduler = MagicMock()
        scheduler.running = True
        app_module._stop_scheduler_for_shutdown(app, scheduler)
        scheduler.pause.assert_called_once_with()
        scheduler.shutdown.assert_not_called()
        app.scheduler_lock.release.assert_called_once_with()
        self.assertFalse(app._lock_active)
        # A second call (atexit after SIGTERM) is harmless.
        app.scheduler_lock.release.side_effect = RuntimeError('not owned')
        app_module._stop_scheduler_for_shutdown(app, scheduler)


class BootInstallsTheHookTest(_SchedulerEnabledCase):
    """Defect 1, the takeover case: the hook is installed at boot whether or not this worker won the lock then."""

    def test_hook_installed_at_boot_even_when_the_lock_is_contested(self):
        app, lock, thread_cls, started = self.create(acquire_result=False)
        signal_patch = started[4]
        sigterm_calls = [c for c in signal_patch.call_args_list if c.args and c.args[0] == signal.SIGTERM]
        self.assertEqual(len(sigterm_calls), 1)
        self.assertIn('_reclaim_lock_in_background', [t.__name__ for t in self.thread_targets(thread_cls)])
        lock.acquire.assert_called_once_with(blocking=False)

    def test_no_hook_and_no_lock_when_the_scheduler_is_disabled(self):
        app, lock, thread_cls, started = self.create(env={'DISABLE_SCHEDULER': '1'})
        signal_patch = started[4]
        self.assertEqual([c for c in signal_patch.call_args_list if c.args and c.args[0] == signal.SIGTERM], [])
        lock.acquire.assert_not_called()

    def test_heartbeat_does_not_retake_a_lock_being_released(self):
        """SIGTERM while extend() is in flight: the reacquire that used to follow gave a dying process the lock for
        a whole lease, which atexit then could not give back."""
        app, lock, thread_cls, started = self.create(acquire_result=True)
        heartbeat = next(t for t in self.thread_targets(thread_cls) if t.__name__ == 'lock_heartbeat')

        def extend_fails_while_the_lock_is_released(*_args, **_kwargs):
            app._lock_active = False
            raise RuntimeError('Cannot extend a lock that is no longer owned')
        lock.extend.side_effect = extend_fails_while_the_lock_is_released
        with patch('time.sleep'):
            heartbeat()
        lock.acquire.assert_called_once_with(blocking=False)  # the boot-time acquire only


class LockClientTimeoutTest(_SchedulerEnabledCase):
    """The client the scheduler lock uses answers within a few seconds, whatever Valkey does (OPS-04 follow-up).

    Its boot acquire, the heartbeat's extend and the SIGTERM release share one client. redis-py 8.1 (locked) waits
    5 seconds for any answer, and 5.x (still allowed) without limit; the lock sets its own connect and answer
    timeouts (app.py: SCHEDULER_LOCK_CONNECT_TIMEOUT_SECONDS, SCHEDULER_LOCK_SOCKET_TIMEOUT_SECONDS), and nothing else
    about the client changes."""

    def lock_client_kwargs(self, acquire_result=True):
        """(app, lock, Thread mock, the keyword arguments the lock's client was built with)."""
        built = []

        def from_url(url, **kwargs):
            client, _lock = _fake_redis(acquire_result)
            built.append((kwargs, client))
            return client
        app, lock, thread_cls, _started = self.create(
            acquire_result=acquire_result, extra_patches=(patch('redis.Redis.from_url', side_effect=from_url),))
        lock_clients = [(kwargs, client) for kwargs, client in built if client.lock.called]
        self.assertEqual(len(lock_clients), 1, 'one client takes the scheduler lock')
        kwargs, client = lock_clients[0]
        self.assertEqual(client.lock.call_args.args[0], 'secops_scheduler_lock')
        return app, client, thread_cls, kwargs

    def test_the_lock_client_is_built_with_a_connect_and_an_answer_timeout_and_nothing_else(self):
        import app as app_module
        _app, _client, _threads, kwargs = self.lock_client_kwargs()
        self.assertEqual(kwargs, {'socket_connect_timeout': app_module.SCHEDULER_LOCK_CONNECT_TIMEOUT_SECONDS,
                                  'socket_timeout': app_module.SCHEDULER_LOCK_SOCKET_TIMEOUT_SECONDS})
        self.assertGreater(app_module.SCHEDULER_LOCK_CONNECT_TIMEOUT_SECONDS, 0)
        self.assertGreater(app_module.SCHEDULER_LOCK_SOCKET_TIMEOUT_SECONDS, 0)

    def test_the_timeouts_fit_the_lease_the_heartbeat_and_the_reclaim_retry(self):
        """The numbers are read from the code: the lease from the lock's own `timeout`, the heartbeat's and the reclaim
        loop's waits from the sleeps of the two functions."""
        import app as app_module
        call = (app_module.SCHEDULER_LOCK_CONNECT_TIMEOUT_SECONDS + app_module.SCHEDULER_LOCK_SOCKET_TIMEOUT_SECONDS)

        app, client, thread_cls, _kwargs = self.lock_client_kwargs(acquire_result=True)
        lease = client.lock.call_args.kwargs['timeout']
        heartbeat = next(t for t in self.thread_targets(thread_cls) if t.__name__ == 'lock_heartbeat')
        with patch('time.sleep', side_effect=lambda seconds: setattr(app, '_lock_active', False)) as sleep:
            heartbeat()
        beat = sleep.call_args_list[0].args[0]

        _app, _client, contested_threads, _kwargs = self.lock_client_kwargs(acquire_result=False)
        reclaim = next(t for t in self.thread_targets(contested_threads)
                       if t.__name__ == '_reclaim_lock_in_background')

        class Stop(Exception):
            pass
        with patch('time.sleep', side_effect=Stop) as sleep, self.assertRaises(Stop):
            reclaim()
        retry = sleep.call_args.args[0]

        self.assertEqual((lease, beat, retry), (60, 20, 15))        # what the comment at the constants reasons from
        # After the last good extension: the heartbeat's wait, a failed extend, a failed reacquire. The scheduler
        # has stopped by then, before the lease can run out and another process start its own.
        self.assertLess(beat + 2 * call, lease)
        # One reclaim attempt, however it ends, is shorter than the wait before the next.
        self.assertLess(call, retry)


class PendingMigrationsTest(unittest.TestCase):
    """Defect 2: the schema gate's question."""

    def setUp(self):
        from app import create_app
        self.app = create_app()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def forget(self, *names):
        from models import Migration
        self.db.session.query(Migration).filter(Migration.name.in_(names)).delete(synchronize_session=False)
        self.db.session.commit()

    def test_lists_what_the_history_lacks_in_order(self):
        from services import migration_service as ms
        self.assertEqual(ms.pending_migrations(), [])
        self.forget('183_unique_environment_name_per_project', '120_add_import_actor_provenance')
        self.assertEqual(ms.pending_migrations(),
                         ['120_add_import_actor_provenance', '183_unique_environment_name_per_project'])
        ms.run_migrations(self.app)
        self.assertEqual(ms.pending_migrations(), [])

    def test_the_list_the_runner_applies_is_the_list_the_gate_reads(self):
        from services import migration_service as ms
        names = ms.known_migration_names()
        self.assertEqual(names[0], '001_initial_rbac')
        self.assertEqual(names, sorted(names), 'migrations apply in name order')
        self.assertEqual(len(names), len(set(names)))


class ReadyEndpointTest(unittest.TestCase):
    """Defect 2: readiness. /health stays the liveness answer; /ready says whether the schema is current."""

    def setUp(self):
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.client = self.app.test_client()
        self.gate = self.app.extensions['schema_gate']
        self.clock = _FakeClock()
        self.gate._clock = self.clock
        self.gate.started_at = self.clock()

    def tearDown(self):
        from models import db
        with self.app.app_context():
            db.session.remove()

    def forget(self, name):
        from models import db, Migration
        with self.app.app_context():
            db.session.query(Migration).filter(Migration.name == name).delete(synchronize_session=False)
            db.session.commit()
            db.session.remove()

    def get(self):
        self.clock.advance(2)  # past the endpoint's one-second cache of the last read
        res = self.client.get('/ready')
        return res.status_code, res.get_json()

    def test_ready_once_every_migration_is_applied(self):
        code, body = self.get()
        self.assertEqual((code, body['status'], body['schema'], body['pending_migrations'], body['gave_up']),
                         (200, 'ready', 'current', 0, False))
        self.assertEqual(self.client.get('/health').status_code, 200)

    def test_not_ready_while_a_migration_is_missing_then_ready(self):
        self.forget('183_unique_environment_name_per_project')
        code, body = self.get()
        self.assertEqual((code, body['status'], body['schema'], body['pending_migrations']),
                         (503, 'not_ready', 'behind', 1))
        self.assertNotIn('183_unique_environment_name_per_project', str(body), 'the public endpoint names nothing')
        self.assertEqual(self.client.get('/health').status_code, 200, 'liveness is not readiness')
        from services import migration_service as ms
        ms.run_migrations(self.app)
        code, body = self.get()
        self.assertEqual((code, body['schema']), (200, 'current'))
        # Current stays current: no further reads.
        with patch.object(ms, 'pending_migrations') as reader:
            self.assertEqual(self.get()[0], 200)
        reader.assert_not_called()

    def test_ready_anyway_after_the_bound_with_an_error_logged_once(self):
        from services import migration_service as ms
        self.forget('183_unique_environment_name_per_project')
        self.assertEqual(self.get()[0], 503)
        self.clock.advance(ms.SCHEMA_WAIT_SECONDS)
        with self.assertLogs('services.migration_service', level='ERROR') as logs:
            code, body = self.get()
        self.assertEqual((code, body['status'], body['schema'], body['gave_up']), (200, 'ready', 'behind', True))
        self.assertGreaterEqual(body['waited_seconds'], ms.SCHEMA_WAIT_SECONDS)
        self.assertEqual(len([m for m in logs.output if '183_unique_environment_name_per_project' in m]), 1)
        with self.assertNoLogs('services.migration_service', level='ERROR'):
            self.assertEqual(self.get()[0], 200)

    def test_not_ready_while_the_history_cannot_be_read(self):
        from sqlalchemy.exc import OperationalError
        from services import migration_service as ms
        with patch.object(ms, 'pending_migrations',
                          side_effect=OperationalError('SELECT 1', {}, Exception('connection refused'))):
            code, body = self.get()
        self.assertEqual((code, body['schema'], body['pending_migrations']), (503, 'unknown', None))
        self.assertEqual(self.get()[0], 200, 'the next read succeeds')

    def test_a_read_within_a_second_is_not_repeated(self):
        from services import migration_service as ms
        self.get()
        self.forget('183_unique_environment_name_per_project')
        with patch.object(ms, 'pending_migrations', wraps=ms.pending_migrations) as reader:
            self.clock.advance(0.5)
            self.gate.pending = ('x',)  # a stale "behind" answer, to see whether it is re-read
            self.assertEqual(self.client.get('/ready').status_code, 503)
        reader.assert_not_called()


class SchedulerWaitsForTheSchemaTest(_SchedulerEnabledCase):
    """Defect 2: a worker that skipped the migrations does not compete for the scheduler lock until the schema is
    current (or the wait is over), and then competes exactly as before."""

    def setUp(self):
        super().setUp()
        from models import db, Migration
        self.forgotten = '183_unique_environment_name_per_project'
        with patch.dict(os.environ, {'DISABLE_SCHEDULER': '1'}):
            from app import create_app
            app = create_app()  # builds and migrates the schema, as the migrating sibling worker does
        with app.app_context():
            db.session.query(Migration).filter(Migration.name == self.forgotten).delete(synchronize_session=False)
            db.session.commit()
            db.session.remove()
        self.migrated_app = app
        from services import migration_service as ms
        self.real_run_migrations = ms.run_migrations  # create_skipping_worker patches the name

    def restore(self):
        self.real_run_migrations(self.migrated_app)

    def create_skipping_worker(self, acquire_result=True):
        # This worker "lost the advisory lock": run_migrations does nothing here.
        return self.create(acquire_result=acquire_result,
                           extra_patches=(patch('services.migration_service.run_migrations'),))

    def test_no_lock_attempt_while_the_schema_is_behind(self):
        with self.assertLogs('app', level='WARNING') as logs:
            app, lock, thread_cls, _ = self.create_skipping_worker()
        lock.acquire.assert_not_called()
        self.assertFalse(app.apscheduler.running)
        self.assertEqual(app.apscheduler.get_jobs(), [])
        gate = app.extensions['schema_gate']
        self.assertEqual(gate.pending, (self.forgotten,))
        self.assertTrue(any(self.forgotten in m for m in logs.output))
        names = [getattr(t, '__name__', '') for t in self.thread_targets(thread_cls)]
        self.assertIn('run', names, 'the schema gate thread')
        self.assertNotIn('_reclaim_lock_in_background', names)

    def test_the_lock_is_competed_for_once_the_schema_is_current(self):
        app, lock, thread_cls, started = self.create_skipping_worker()
        gate = app.extensions['schema_gate']
        self.fake_time(gate, on_sleep=self.restore)  # the sibling finishes while this worker waits
        gate_thread = next(t for t in self.thread_targets(thread_cls) if getattr(t, '__name__', '') == 'run')
        gate_thread()
        self.assertTrue(gate.is_current)
        lock.acquire.assert_called_once_with(blocking=False)
        started[3].assert_called_once()  # flask_apscheduler.APScheduler.start
        self.assertGreater(len(app.apscheduler.get_jobs()), 0, 'jobs registered on the schema they need')
        names = [getattr(t, '__name__', '') for t in self.thread_targets(thread_cls)]
        self.assertIn('lock_heartbeat', names)

    def test_after_the_bound_the_lock_is_competed_for_anyway(self):
        """A failed migration does not stop the web, so it must not stop the jobs either: ERROR, then on."""
        from services import migration_service as ms
        app, lock, thread_cls, started = self.create_skipping_worker()
        gate = app.extensions['schema_gate']
        clock = self.fake_time(gate)
        gate_thread = next(t for t in self.thread_targets(thread_cls) if getattr(t, '__name__', '') == 'run')
        with self.assertLogs('services.migration_service', level='ERROR') as logs:
            gate_thread()
        self.assertTrue(any(self.forgotten in m for m in logs.output))
        self.assertFalse(gate.is_current)
        self.assertTrue(gate.gave_up)
        self.assertGreaterEqual(clock.now - 1000.0, ms.SCHEMA_WAIT_SECONDS)
        lock.acquire.assert_called_once_with(blocking=False)
        started[3].assert_called_once()

    def test_a_contested_lock_after_the_wait_is_reclaimed_in_the_background_as_before(self):
        app, lock, thread_cls, _ = self.create_skipping_worker(acquire_result=False)
        gate = app.extensions['schema_gate']
        self.fake_time(gate, on_sleep=self.restore)
        gate_thread = next(t for t in self.thread_targets(thread_cls) if getattr(t, '__name__', '') == 'run')
        gate_thread()
        lock.acquire.assert_called_once_with(blocking=False)
        names = [getattr(t, '__name__', '') for t in self.thread_targets(thread_cls)]
        self.assertIn('_reclaim_lock_in_background', names)
        self.assertFalse(app.apscheduler.running)


class SchemaGateUnitTest(unittest.TestCase):
    """The gate on its own: forward-only state, the wait loop, the give-up."""

    def make(self, reads, wait_seconds=180, poll_seconds=5):
        from services import migration_service as ms
        app = MagicMock()
        app.app_context.return_value.__enter__ = lambda s: None
        app.app_context.return_value.__exit__ = lambda s, *a: None
        clock = _FakeClock()
        sleeps = []
        gate = ms.SchemaGate(app, wait_seconds=wait_seconds, poll_seconds=poll_seconds, clock=clock,
                             sleep=lambda s: (sleeps.append(s), clock.advance(s)))
        reader = patch.object(ms, 'pending_migrations', side_effect=list(reads))
        reader.start()
        self.addCleanup(reader.stop)
        session = patch.object(ms.db, 'session')
        session.start()
        self.addCleanup(session.stop)
        return gate, clock, sleeps

    def test_wait_polls_until_current_then_calls_on_passed(self):
        gate, clock, sleeps = self.make([['a'], ['a'], []])
        done = []
        self.assertFalse(gate.refresh())
        self.assertTrue(gate.wait(lambda: done.append(True)))
        self.assertEqual((sleeps, done, gate.status()['schema'], gate.status()['waited_seconds']),
                         ([5, 5], [True], 'current', 10))

    def test_wait_gives_up_at_the_bound(self):
        gate, clock, sleeps = self.make([['a']] * 100, wait_seconds=30, poll_seconds=10)
        done = []
        with self.assertLogs('services.migration_service', level='ERROR'):
            self.assertFalse(gate.wait(lambda: done.append(True)))
        self.assertEqual((sleeps, done, gate.gave_up), ([10, 10, 10], [True], True))

    def test_an_unreadable_history_is_not_current(self):
        gate, clock, sleeps = self.make([RuntimeError('down'), []])
        self.assertFalse(gate.refresh())
        self.assertEqual((gate.pending, gate.status()['schema']), (None, 'unknown'))
        self.assertIn('down', gate.error)
        clock.advance(1)
        self.assertTrue(gate.refresh())
        self.assertIsNone(gate.error)


class ReloaderTest(_SchedulerEnabledCase):
    """Defect 3: under FLASK_DEBUG only the reloader's serving child competes for the lock."""

    def test_where_flask_apscheduler_would_start(self):
        import app as app_module
        cases = [({}, True), ({'FLASK_DEBUG': '0'}, True), ({'FLASK_DEBUG': '1'}, False),
                 ({'FLASK_DEBUG': '1', 'WERKZEUG_RUN_MAIN': 'true'}, True), ({'FLASK_DEBUG': 'true'}, False)]
        for env, expected in cases:
            with self.subTest(env=env):
                clean = {k: v for k, v in os.environ.items() if k not in ('FLASK_DEBUG', 'WERKZEUG_RUN_MAIN')}
                with patch.dict(os.environ, {**clean, **env}, clear=True):
                    self.assertEqual(app_module._scheduler_starts_in_this_process(), expected)

    def test_the_reloader_parent_leaves_the_lock_alone(self):
        with patch('app._install_scheduler_shutdown_hooks') as hooks:
            app, lock, thread_cls, started = self.create(env={'FLASK_DEBUG': '1'})
        lock.acquire.assert_not_called()
        hooks.assert_not_called()
        started[3].assert_not_called()
        self.assertEqual([getattr(t, '__name__', '') for t in self.thread_targets(thread_cls)
                          if getattr(t, '__name__', '') in ('_reclaim_lock_in_background', 'lock_heartbeat', 'run')],
                         [])

    def test_the_serving_child_takes_the_lock_and_really_starts(self):
        """flask_apscheduler's own start() runs the scheduler here: the underlying BackgroundScheduler starts."""
        started_for_real = patch('apscheduler.schedulers.background.BackgroundScheduler.start')
        real_start = started_for_real.start()
        self.addCleanup(started_for_real.stop)
        app, lock, thread_cls, started = self.create(env={'FLASK_DEBUG': '1', 'WERKZEUG_RUN_MAIN': 'true'})
        started[3].assert_called_once()  # the boot path called flask_apscheduler's start()
        self.patchers[3].stop()  # now let its real start() decide, with the same environment
        self.addCleanup(self.patchers[3].start)
        lock.acquire.assert_called_once_with(blocking=False)
        app.apscheduler.start()
        real_start.assert_called_once()

    def test_python_app_py_runs_the_jobs_in_the_serving_child(self):
        """`python app.py` uses the reloader too; FLASK_DEBUG set for that path puts it on the same footing."""
        source = open(os.path.join(REPO_ROOT, 'app.py'), encoding='utf-8').read()
        setter = source.index("os.environ.setdefault('FLASK_DEBUG', '1')")
        self.assertLess(source.rindex("if __name__ == '__main__':", 0, setter), setter)
        self.assertLess(setter, source.index('\napp = create_app()'))


if __name__ == '__main__':
    unittest.main()
