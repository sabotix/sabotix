"""What the scheduler's two modes share (OPS-03): the lock's name and timings, the watchdog tick and the leader record.

The scheduler runs in one of two modes, from the same code and the same `TIMETABLE`:

- **embedded** (today's production, local development, single-container installs): `create_app()` starts it in the
  web worker that takes the Valkey/Redis lock (`app.py`, `_compete_for_scheduler_lock`);
- **process**: `python -m services.scheduler_process` (`.docker/entrypoint.sh scheduler`), one Python process without
  gunicorn, for a deployment that runs the scheduler in its own Deployment.

Both take the same lock key and the same claim tables, so the two can run side by side during a rollout or a rollback:
the lock picks who schedules, and every job's per-run claim stops a second scheduler from doing the work twice.

This module holds the state the watchdog job and the scheduler process's `/health` share. `python -m` loads
`services/scheduler_process.py` as `__main__`; state kept there would split in two the moment anything imported the
module by its name, so it lives here.

Plan: internal plan OPS-03.
"""
from __future__ import annotations

import logging
import os
import socket
import threading
import time
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

#: The Valkey/Redis key of the scheduler lock, in both modes.
LOCK_KEY = 'secops_scheduler_lock'
#: The lock's lease, how often its holder extends it and how often a process that does not hold it tries again.
LOCK_LEASE_SECONDS = 60
LOCK_EXTEND_SECONDS = 20
LOCK_RETRY_SECONDS = 15
#: How long one call on the lock's Valkey client may wait: 2 seconds to connect, 3 for the answer (OPS-04 follow-up;
#: the reasoning is at app.py, SCHEDULER_LOCK_SOCKET_TIMEOUT_SECONDS, which reads these).
LOCK_CONNECT_TIMEOUT_SECONDS = 2
LOCK_SOCKET_TIMEOUT_SECONDS = 3

#: Cache keys of the scheduler's records (`app.config['CACHE']`, Valkey in production), and how long one lives
#: without being written again. The leader writes its record on every watchdog tick (30 seconds), so a record that is
#: gone means no scheduler has been running jobs for at least a minute.
LEADER_CACHE_KEY = 'scheduler:leader'
CANDIDATE_CACHE_KEY = 'scheduler:candidate'
RECORD_TTL_SECONDS = 90

#: The watchdog job's interval is in services/schedule.py (`scheduler_watchdog_job`). A leader whose last tick is older
#: than this is stuck: every thread of APScheduler's pool is taken, or its scheduler thread is gone. The scheduler
#: process's `/health` then answers 503 and the liveness probe restarts it.
WATCHDOG_STALE_SECONDS = 120

MODE_EMBEDDED = 'embedded'
MODE_PROCESS = 'process'

_state_lock = threading.Lock()
_state = {
    'mode': MODE_EMBEDDED,
    'leader_since': None,       # aware UTC datetime: when this process started its scheduler
    'leader_since_mono': None,  # the same moment, time.monotonic()
    'last_tick_mono': None,     # time.monotonic() of the latest watchdog tick
    'last_tick_at': None,       # the same moment, aware UTC
}


def reset():
    """Forget this process's scheduler state (tests)."""
    with _state_lock:
        _state.update(mode=MODE_EMBEDDED, leader_since=None, leader_since_mono=None, last_tick_mono=None,
                      last_tick_at=None)


def set_mode(mode):
    with _state_lock:
        _state['mode'] = mode


def mode():
    return _state['mode']


def mark_leader(now=None, mono=None):
    """This process has just started its scheduler: called right after `start()`, in either mode."""
    with _state_lock:
        _state['leader_since'] = now or datetime.now(timezone.utc)
        _state['leader_since_mono'] = time.monotonic() if mono is None else mono


def is_leader():
    return _state['leader_since'] is not None


def identity():
    """'<host>:<pid>': in Kubernetes the host name is the pod's name."""
    return f'{socket.gethostname()}:{os.getpid()}'


def tick_age(mono=None):
    """Seconds since the latest watchdog tick (since leadership began, before the first one); None when this process
    does not run the scheduler."""
    now = time.monotonic() if mono is None else mono
    with _state_lock:
        base = _state['last_tick_mono'] if _state['last_tick_mono'] is not None else _state['leader_since_mono']
    return None if base is None else max(0.0, now - base)


_version = []


def _app_version():
    # Read once: the version comes from CHANGELOG.md and does not change while the process runs.
    if not _version:
        from utils.helpers import get_app_version
        _version.append(get_app_version())
    return _version[0]


def leader_record():
    """What the Job Health card shows about the process that runs the scheduler. No secret, no configuration value."""
    with _state_lock:
        state = dict(_state)
    return {
        'host': socket.gethostname(),
        'pid': os.getpid(),
        'mode': state['mode'],
        'since': state['leader_since'],
        'heartbeat_at': state['last_tick_at'],
        'version': _app_version(),
    }


def _cache(app):
    try:
        return app.config.get('CACHE')
    except Exception:
        return None


def publish(app, key, record, ttl=RECORD_TTL_SECONDS):
    """Write a record to the shared cache; a cache that does not answer costs a warning, never the caller's work."""
    cache = _cache(app)
    if cache is None:
        return False
    try:
        cache.set(key, record, timeout=ttl)
        return True
    except Exception as exc:
        logger.warning(f"Scheduler: could not write {key} to the cache: {exc}")
        return False


def forget(app, key):
    cache = _cache(app)
    if cache is None:
        return
    try:
        cache.delete(key)
    except Exception as exc:
        logger.warning(f"Scheduler: could not delete {key} from the cache: {exc}")


def tick(app=None, now=None, mono=None):
    """The watchdog job (`scheduler_watchdog_job`, every 30 seconds): record that the scheduler still runs jobs, and
    refresh the leader record. Runs in APScheduler's pool like every other job, so a pool whose threads are all taken
    stops ticking. Writes no database row."""
    with _state_lock:
        _state['last_tick_mono'] = time.monotonic() if mono is None else mono
        _state['last_tick_at'] = now or datetime.now(timezone.utc)
    if app is not None:
        publish(app, LEADER_CACHE_KEY, leader_record())


def cache_is_shared(app):
    """True when every process reads the same cache (Valkey/Redis): only then does a missing leader record mean that no
    scheduler runs. Each process has its own SimpleCache."""
    try:
        return str(app.config.get('CACHE_TYPE', '')).lower() in ('redis', 'rediscache',
                                                                'flask_caching.backends.rediscache')
    except Exception:
        return False


def scheduler_status(app):
    """The Job Health card's data: `status` is 'leader' (a record is there), 'none' (the cache is shared and no
    scheduler wrote to it within RECORD_TTL_SECONDS) or 'unknown' (each process has its own cache)."""
    cache = _cache(app)
    leader = candidate = None
    if cache is not None:
        try:
            leader = cache.get(LEADER_CACHE_KEY)
            candidate = cache.get(CANDIDATE_CACHE_KEY)
        except Exception as exc:
            logger.warning(f"Scheduler: could not read the scheduler records: {exc}")
            return {'status': 'unknown', 'leader': None, 'candidate': None, 'error': str(exc),
                    'ttl_seconds': RECORD_TTL_SECONDS}
    if leader:
        status = 'leader'
    elif cache_is_shared(app):
        status = 'none'
    else:
        status = 'unknown'
    return {'status': status, 'leader': leader or None, 'candidate': candidate or None, 'error': None,
            'ttl_seconds': RECORD_TTL_SECONDS}
