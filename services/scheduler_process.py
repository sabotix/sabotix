"""The scheduler in its own process (OPS-03): `python -m services.scheduler_process [--health-port 5000]`.

`.docker/entrypoint.sh scheduler` runs it. One Python process, no gunicorn: it loads the same application as the web
(templates, Babel, mail, cache), answers `GET /health` on its own small HTTP server, waits until the schema is the one
this code expects, competes for the same Valkey/Redis lock as the embedded mode (`secops_scheduler_lock`) and, once it
holds it, registers and starts the same jobs (`app.extensions['secops_scheduler']`). It never migrates.

The order:

1. `DISABLE_SCHEDULER=1` and `SKIP_MIGRATIONS=1` are written before the application is loaded, so the module-level
   `create_app()` neither competes for the lock in embedded mode nor migrates nor calls `db.create_all()`. The web pods
   migrate, as before (decision K8). The environment cannot turn this off.
2. `/health` starts first, so a probe gets an answer while the application loads (`starting`).
3. SIGTERM and SIGINT only set a stop event (main thread).
4. Schema gate: `SchemaGate(app, wait_seconds=900, poll_seconds=10)` (services/migration_service.py). At most 15 minutes,
   then an ERROR naming the missing migrations, and on: a failed migration does not stop the web, so it must not stop
   the jobs (K8). A database that does not answer keeps it waiting. A process that has not passed the gate does not
   take the lock, so a scheduler that already runs elsewhere goes on.
5. Leader election: the lock is tried every 15 seconds. Without a Valkey URL the process leads at once (one replica; the
   per-run claims are the guarantee). A Valkey that is configured but unreachable for 60 seconds makes it lead without
   the lock, and it keeps trying to take the lock (K9). The `/tmp` file lock of the embedded mode is not used: it means
   nothing between pods.
6. Leader: the jobs are registered and APScheduler's own `BackgroundScheduler.start()` is called, not flask_apscheduler's,
   which returns without starting under `FLASK_DEBUG` (plan section 1.3.7). The lease is extended every 20 seconds.
7. Lock lost to another holder: ERROR and exit 1, without waiting for running jobs; Kubernetes restarts the process,
   which comes back as a standby. Valkey unreachable: stay the leader and keep trying (K10).
8. SIGTERM: `/health` answers 503, no new run starts, the lock is released at once (the next process takes it within its
   15-second retry), running jobs get at most STOP_GRACE_SECONDS, then exit 0. A job cut short keeps its `job_run` row
   "running" until its max runtime, as today.

`/health` (K14: `--health-port`, 5000 by default, the image's port; no new environment variable): 200 while `starting`,
`waiting_for_schema`, `standby`, and while `leader` with a watchdog tick no older than WATCHDOG_STALE_SECONDS; 503 while
`stopping` and for a leader whose tick is stale (K13). Readiness must never wait for leadership: a standby that never
turned Ready would keep a RollingUpdate from ending the old pod, the lock would never be freed, and `helm --atomic`
would roll the whole release back.

Plan: internal plan OPS-03, sections 3.3, 3.4, 3.6 and 3.7.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from services import scheduler_runtime as runtime

logger = logging.getLogger('services.scheduler_process')

DEFAULT_HEALTH_PORT = 5000
#: K8: how long the process waits for the web pods' migrations before it starts the jobs anyway, with an ERROR.
SCHEMA_WAIT_SECONDS = 900
SCHEMA_POLL_SECONDS = 10
#: K9: a configured Valkey that has not answered for this long no longer keeps every job from running.
UNREACHABLE_LEADER_AFTER_SECONDS = 60
#: How long running jobs may go on after SIGTERM: under the pod's default 30-second grace period, so the chart needs no
#: `terminationGracePeriodSeconds`.
STOP_GRACE_SECONDS = 25
STOP_POLL_SECONDS = 0.5

STARTING = 'starting'
WAITING_FOR_SCHEMA = 'waiting_for_schema'
STANDBY = 'standby'
LEADER = 'leader'
STOPPING = 'stopping'

# What one lock call says.
ACQUIRED = 'acquired'
HELD = 'held'              # Valkey answered: another process holds the lock
UNREACHABLE = 'unreachable'
OK = 'ok'
LOST = 'lost'


class Health:
    """The state `/health` reports. Thread-safe; holds no secret and no name the public endpoint should not show."""

    def __init__(self, clock=time.monotonic, tick_age=runtime.tick_age):
        self._clock = clock
        self._tick_age = tick_age
        self._lock = threading.Lock()
        self.state = STARTING
        self.since = datetime.now(timezone.utc)
        self.pending_migrations = None

    def set(self, state, pending_migrations=None):
        with self._lock:
            if state != self.state:
                self.state, self.since = state, datetime.now(timezone.utc)
                logger.info(f"Scheduler process: {state}")
            self.pending_migrations = pending_migrations

    def snapshot(self):
        """(HTTP status, JSON body)."""
        with self._lock:
            state, since, pending = self.state, self.since, self.pending_migrations
        age = self._tick_age() if state == LEADER else None
        body = {
            'state': state,
            'since': since.isoformat(),
            'pending_migrations': pending,
            'last_tick_age_seconds': None if age is None else int(age),
        }
        if state == STOPPING:
            return 503, body
        if state == LEADER and (age is None or age > runtime.WATCHDOG_STALE_SECONDS):
            return 503, body
        return 200, body


def start_health_server(health, port=DEFAULT_HEALTH_PORT, host='0.0.0.0'):
    """`GET /health` on a daemon thread; returns the server (its `server_address` holds the bound port)."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path.split('?', 1)[0] != '/health':
                self.send_error(404)
                return
            code, body = health.snapshot()
            data = json.dumps(body).encode('utf-8')
            self.send_response(code)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_args):
            # A probe every ten seconds would fill the log.
            pass

    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, name='scheduler-health', daemon=True).start()
    logger.info(f"Scheduler process: /health on port {server.server_address[1]}")
    return server


class LeaderLock:
    """The scheduler lock as the process sees it: three answers instead of exceptions."""

    def __init__(self, redis_lock):
        self._lock = redis_lock

    @classmethod
    def from_url(cls, url):
        import redis
        client = redis.Redis.from_url(url, socket_connect_timeout=runtime.LOCK_CONNECT_TIMEOUT_SECONDS,
                                      socket_timeout=runtime.LOCK_SOCKET_TIMEOUT_SECONDS)
        # thread_local=False: taken on the main thread, released from it too, but keep the embedded mode's setting.
        return cls(client.lock(runtime.LOCK_KEY, timeout=runtime.LOCK_LEASE_SECONDS, thread_local=False))

    def acquire(self):
        try:
            return ACQUIRED if self._lock.acquire(blocking=False) else HELD
        except Exception as exc:
            logger.warning(f"Scheduler process: lock acquire failed: {exc}")
            return UNREACHABLE

    def extend(self):
        """OK while this process still holds the lock; LOST when someone else does; UNREACHABLE when Valkey does not
        answer. A lease that lapsed with nobody taking it is taken back."""
        from redis.exceptions import LockError
        try:
            self._lock.extend(runtime.LOCK_LEASE_SECONDS, replace_ttl=True)
            return OK
        except LockError as exc:
            # Not owned any more: the lease ran out (a stall, a Valkey restart). Taking it back is fine while it is free.
            logger.warning(f"Scheduler process: lock extend failed ({exc}); trying to take it back")
            answer = self.acquire()
            return {ACQUIRED: OK, HELD: LOST}.get(answer, UNREACHABLE)
        except Exception as exc:
            logger.warning(f"Scheduler process: lock extend failed: {exc}")
            return UNREACHABLE

    def release(self):
        try:
            self._lock.release()
            return True
        except Exception as exc:
            logger.warning(f"Scheduler process: lock release failed: {exc}")
            return False


class SchedulerProcess:
    """The process's life after the application is loaded. Everything that waits, exits or talks to Valkey is
    injected, so a test drives it without real time, a real exit or a real lock."""

    def __init__(self, app, *, lock, health, schema_gate, start_scheduler, scheduler=None, stop_event=None,
                 clock=time.monotonic, sleep=None, grace_sleep=time.sleep, exit=os._exit):
        self.app = app
        self.lock = lock                  # LeaderLock, or None without a Valkey URL
        self.health = health
        self.schema_gate = schema_gate
        self._start_scheduler = start_scheduler
        self.scheduler = scheduler        # the underlying BackgroundScheduler, for shutdown and running-job counts
        self.stop = stop_event or threading.Event()
        self._clock = clock
        self._sleep = sleep or self.stop.wait   # returns True once a stop was requested
        self._grace_sleep = grace_sleep
        self._exit = exit
        self.holds_lock = False
        self.is_leader = False
        self._running = 0
        self._running_lock = threading.Lock()
        if scheduler is not None:
            from apscheduler.events import EVENT_JOB_ERROR, EVENT_JOB_EXECUTED, EVENT_JOB_SUBMITTED
            scheduler.add_listener(self._on_job_event, EVENT_JOB_SUBMITTED | EVENT_JOB_EXECUTED | EVENT_JOB_ERROR)

    # -- running jobs, for the stop grace ------------------------------------------------------------------------

    def _on_job_event(self, event):
        from apscheduler.events import EVENT_JOB_SUBMITTED
        with self._running_lock:
            # A fast job can report its end before its submission: the count may dip below zero for a moment.
            self._running += 1 if event.code == EVENT_JOB_SUBMITTED else -1

    def running_jobs(self):
        with self._running_lock:
            return max(0, self._running)

    def request_stop(self, *_args):
        self.stop.set()

    # -- the phases -------------------------------------------------------------------------------------------------

    def run(self):
        """Wait for the schema, become the leader, lead; returns the exit code once a stop was requested."""
        if not self.stop.is_set() and self._wait_for_schema() and self._become_leader():
            self._lead()
        return self._shutdown()

    def _publish_candidate(self, state):
        gate = self.schema_gate
        pending = None if gate.pending is None else list(gate.pending)
        runtime.publish(self.app, runtime.CANDIDATE_CACHE_KEY, {
            'host': runtime.identity().rsplit(':', 1)[0], 'pid': os.getpid(), 'state': state,
            'pending': pending, 'at': datetime.now(timezone.utc)})

    def _wait_for_schema(self):
        gate = self.schema_gate
        polls = 0
        while True:
            passed = gate.refresh()
            self.health.set(WAITING_FOR_SCHEMA, None if gate.pending is None else len(gate.pending))
            if passed and gate.pending is not None:
                # Current, or behind past SCHEMA_WAIT_SECONDS (the gate has logged the missing names as an ERROR).
                return True
            if passed:
                # The wait is over but migration_history cannot be read: a database that does not answer runs no job
                # anyway. Keep waiting until it does, then decide.
                if polls % max(1, 60 // max(1, gate.poll_seconds)) == 0:
                    logger.warning(f"Scheduler process: cannot read migration_history ({gate.error}); still waiting.")
            self._publish_candidate(WAITING_FOR_SCHEMA)
            polls += 1
            if self._sleep(gate.poll_seconds):
                return False

    def _become_leader(self):
        self.health.set(STANDBY)
        if self.lock is None:
            logger.info("Scheduler process: no Valkey/Redis configured; leading without a lock (the per-run claims "
                        "keep a second scheduler from doing any job twice).")
            return self._start()
        unreachable_since = None
        attempts = 0
        while True:
            answer = self.lock.acquire()
            if answer == ACQUIRED:
                self.holds_lock = True
                logger.info("Scheduler process: took the scheduler lock.")
                return self._start()
            if answer == HELD:
                unreachable_since = None
            else:
                now = self._clock()
                unreachable_since = now if unreachable_since is None else unreachable_since
                if now - unreachable_since >= UNREACHABLE_LEADER_AFTER_SECONDS:
                    logger.warning(f"Scheduler process: Valkey/Redis has not answered for "
                                   f"{int(now - unreachable_since)}s; leading without the lock and trying to take it "
                                   f"every {runtime.LOCK_EXTEND_SECONDS}s.")
                    return self._start()
            attempts += 1
            if attempts % 20 == 0:
                logger.info(f"Scheduler process: standby, the lock is still elsewhere after {attempts} tries.")
            self._publish_candidate(STANDBY)
            if self._sleep(runtime.LOCK_RETRY_SECONDS):
                return False

    def _start(self):
        runtime.forget(self.app, runtime.CANDIDATE_CACHE_KEY)
        self._start_scheduler()
        self.is_leader = True
        self.health.set(LEADER)
        runtime.publish(self.app, runtime.LEADER_CACHE_KEY, runtime.leader_record())
        return True

    def _lead(self):
        while not self._sleep(runtime.LOCK_EXTEND_SECONDS):
            if self.lock is None:
                continue
            if self.holds_lock:
                answer = self.lock.extend()
                if answer == UNREACHABLE:
                    logger.warning("Scheduler process: Valkey/Redis did not answer the lock extension; staying the "
                                   "leader and trying again.")
                    continue
            else:
                answer = self.lock.acquire()
                if answer == ACQUIRED:
                    self.holds_lock = True
                    logger.info("Scheduler process: took the scheduler lock it had been leading without.")
                    continue
                if answer == UNREACHABLE:
                    continue
            if answer == LOST or answer == HELD:
                self._lost()
                return

    def _lost(self):
        logger.error("Scheduler process: another process holds the scheduler lock now; exiting so that only one "
                     "scheduler runs. The restarted process comes back as a standby.")
        self.health.set(STOPPING)
        self.holds_lock = False
        self._stop_scheduler()
        self._exit(1)

    def _stop_scheduler(self):
        scheduler = self.scheduler
        try:
            if scheduler is not None and getattr(scheduler, 'running', False):
                scheduler.shutdown(wait=False)
        except Exception as exc:
            logger.warning(f"Scheduler process: scheduler shutdown failed: {exc}")

    def _shutdown(self):
        """SIGTERM (or SIGINT): no new run, the lock back at once, running jobs get STOP_GRACE_SECONDS. Returns 0."""
        self.health.set(STOPPING)
        self._stop_scheduler()
        if self.holds_lock and self.lock is not None:
            self.lock.release()
            self.holds_lock = False
        if self.is_leader:
            runtime.forget(self.app, runtime.LEADER_CACHE_KEY)
        else:
            runtime.forget(self.app, runtime.CANDIDATE_CACHE_KEY)
        deadline = self._clock() + STOP_GRACE_SECONDS
        while self.running_jobs() and self._clock() < deadline:
            self._grace_sleep(STOP_POLL_SECONDS)
        left = self.running_jobs()
        if left:
            logger.warning(f"Scheduler process: {left} job(s) still running after {STOP_GRACE_SECONDS}s; exiting "
                           f"anyway.")
        logger.info("Scheduler process: stopped.")
        return 0


def _redis_url():
    return os.environ.get('VALKEY_URL') or os.environ.get('CACHE_REDIS_URL') or os.environ.get('REDIS_URL')


def build_process(flask_app, health, stop=None):
    """The process as `main()` wires it: the schema gate with this process's bound, the lock when Valkey is
    configured, and the factory's start hook given APScheduler's own `start` (not flask_apscheduler's)."""
    from services.migration_service import SchemaGate
    gate = SchemaGate(flask_app, wait_seconds=SCHEMA_WAIT_SECONDS, poll_seconds=SCHEMA_POLL_SECONDS)
    url = _redis_url()
    lock = LeaderLock.from_url(url) if url else None
    underlying = flask_app.apscheduler.scheduler
    start_hook = flask_app.extensions['secops_scheduler']
    return SchedulerProcess(flask_app, lock=lock, health=health, schema_gate=gate,
                            start_scheduler=lambda: start_hook(start=underlying.start),
                            scheduler=underlying, stop_event=stop)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(prog='python -m services.scheduler_process',
                                     description='Run the scheduled jobs in this process (OPS-03).')
    parser.add_argument('--health-port', type=int, default=DEFAULT_HEALTH_PORT,
                        help=f'port of GET /health (default {DEFAULT_HEALTH_PORT}; 0 picks a free one)')
    return parser.parse_args(argv)


def main(argv=None, exit=os._exit):
    args = parse_args(argv)
    # Step 1: before the application is loaded, and not overridable from the environment.
    os.environ['DISABLE_SCHEDULER'] = '1'
    os.environ['SKIP_MIGRATIONS'] = '1'
    logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
    runtime.set_mode(runtime.MODE_PROCESS)

    health = Health()
    server = start_health_server(health, args.health_port)
    stop = threading.Event()

    def on_signal(*_args):
        # Set from a helper thread: the handler runs on the main thread, which may be holding the event's own lock at
        # that moment (inside `stop.wait`), and setting it here would wait on that lock forever.
        threading.Thread(target=stop.set, name='scheduler-stop', daemon=True).start()
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, on_signal)

    import app as app_module
    code = build_process(app_module.app, health, stop).run()
    try:
        server.shutdown()
    except Exception:
        pass
    logging.shutdown()
    # os._exit: a job still running after the grace keeps a non-daemon pool thread alive, which a normal interpreter
    # exit would wait for until Kubernetes kills the pod.
    exit(code)


if __name__ == '__main__':
    # Loaded as `__main__`: call main() through the module's own name, so there is one copy of its state.
    from services.scheduler_process import main as _main
    _main()
