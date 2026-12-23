"""
Tests for app._try_reacquire_scheduler_lock.

Regression coverage for the Redis distributed scheduler lock's heartbeat:
previously, when redis_lock.extend() failed (its TTL lapsed in Redis during
a transient outage or a scheduling delay past the 60s lease), the code only
logged a warning and kept calling extend() on the same, now-unowned lock
forever — "Failed to extend Redis scheduler lock: Cannot extend a lock
that's no longer owned" every 20s, with no recovery and no safeguard
against a second process concurrently believing it also owns the lock
(the double-fire scenario the Job Health panel watches for).
"""
import os
import sys
import unittest
from unittest.mock import MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from app import _try_reacquire_scheduler_lock

from tests import pg_support


def _track_created_apps(test):
    """Stop what each `create_app()` in `test` starts, when the test ends.

    These classes turn `DISABLE_SCHEDULER` off, so an app whose lock
    "succeeds" (a fake Redis lock that acquires, or a patched file lock)
    starts a real APScheduler that would keep firing every job in this worker
    for the rest of the run (2026-09-28: it deadlocked later tests' schema
    resets). Cleanup shuts that scheduler down and ends the Redis heartbeat
    (its loop checks `_lock_active`). A reclaim thread for a lost lock loops
    until the fake lock is acquired, which these fakes never do; it touches
    no database and is left to the process.
    """
    import app as app_module
    from unittest.mock import patch

    real_create_app = app_module.create_app

    def create_and_track(*args, **kwargs):
        created = real_create_app(*args, **kwargs)
        test.addCleanup(_stop_background_work, created)
        return created
    patcher = patch.object(app_module, 'create_app', create_and_track)
    patcher.start()
    test.addCleanup(patcher.stop)


def _stop_background_work(created):
    created._lock_active = False
    scheduler = getattr(created, 'apscheduler', None)
    if scheduler is not None and scheduler.running:
        scheduler.shutdown(wait=False)


class TryReacquireSchedulerLockTestCase(unittest.TestCase):

    def test_reacquires_when_key_is_free(self):
        """The lock's TTL lapsed but nobody else grabbed it in the gap —
        re-acquiring must succeed."""
        redis_lock = MagicMock()
        redis_lock.acquire.return_value = True

        self.assertTrue(_try_reacquire_scheduler_lock(redis_lock))
        redis_lock.acquire.assert_called_once_with(blocking=False)

    def test_does_not_reacquire_when_another_holder_has_it(self):
        """Another process/pod acquired the key during the gap — this
        process must not claim to still hold the lock."""
        redis_lock = MagicMock()
        redis_lock.acquire.return_value = False

        self.assertFalse(_try_reacquire_scheduler_lock(redis_lock))

    def test_reacquire_attempt_erroring_counts_as_lock_lost(self):
        """A Redis connection error during the reacquire attempt itself must
        be treated as "we don't have it", not silently swallowed as success —
        the caller uses this to decide whether to keep running scheduled
        jobs."""
        redis_lock = MagicMock()
        redis_lock.acquire.side_effect = ConnectionError("connection refused")

        self.assertFalse(_try_reacquire_scheduler_lock(redis_lock))


class RedisContestedSkipsFileLockFallbackTestCase(unittest.TestCase):
    """Regression: a worker process that loses the Redis lock race used to
    then ALSO try the local file lock as a fallback — but a sibling worker
    in the same pod that DID win the Redis lock never touches the file lock
    (it doesn't need to), leaving it free for every losing worker to grab
    independently. Confirmed live: the same 5s-interval job executing twice
    per tick, and APScheduler itself logging "maximum number of running
    instances reached" — two schedulers running in one pod. The file lock
    must only be tried when Redis couldn't be consulted at all (unreachable/
    erroring), not when Redis gave a clear "someone else has it" answer."""

    def setUp(self):
        pg_support.reset_schema()
        os.environ["FLASK_SECRET_KEY"] = "test-secret"
        os.environ["VALKEY_URL"] = "redis://fake-host:6379/0"
        os.environ.pop("DISABLE_SCHEDULER", None)
        _track_created_apps(self)

    def tearDown(self):
        os.environ.pop("VALKEY_URL", None)
        # setUp pops DISABLE_SCHEDULER (needed so create_app() actually
        # exercises the real lock-acquisition path this class tests) --
        # restore conftest.py's suite-wide default here, or every test file
        # that runs later in the same process gets a fully-live scheduler on
        # every create_app() call, spawning real background threads (Redis
        # heartbeats, Renovate/Keycloak sync) that pile up and grind the
        # rest of the suite to a crawl. Confirmed live: a full run that
        # normally takes ~3 minutes took over an hour with this unset.
        os.environ["DISABLE_SCHEDULER"] = "1"

    def test_file_lock_not_attempted_when_redis_reports_another_holder(self):
        import fcntl
        from unittest.mock import patch, MagicMock as MM

        fake_redis_lock = MM()
        fake_redis_lock.acquire.return_value = False  # another worker/pod already holds it
        fake_redis_client = MM()
        fake_redis_client.lock.return_value = fake_redis_lock

        with patch('redis.Redis.from_url', return_value=fake_redis_client), \
             patch('fcntl.lockf') as mock_lockf:
            from app import create_app
            test_app = create_app()

        # fcntl.lockf is also used elsewhere (e.g. the migration-coordination
        # lock at /tmp/secops_migration.lock) — only the scheduler's own
        # /tmp/scheduler.lock attempt must be absent.
        scheduler_lock_calls = [
            c for c in mock_lockf.call_args_list
            if getattr(c.args[0], 'name', '') == '/tmp/scheduler.lock'
        ]
        self.assertEqual(scheduler_lock_calls, [])
        self.assertFalse(getattr(test_app, '_lock_active', False))

    def test_file_lock_still_attempted_when_redis_itself_errors(self):
        """Redis being genuinely unreachable is the one case the file lock
        fallback exists for — that path must still work. redis.Redis.from_url
        is also used separately by Flask-Caching's Redis backend (same
        VALKEY_URL enables both), so only the scheduler's own lock() call
        errors here — Flask-Caching's client construction must stay
        unaffected, matching a real Redis outage where the caching layer
        degrades separately rather than crashing create_app() outright."""
        from unittest.mock import patch, MagicMock as MM

        fake_redis_client = MM()
        fake_redis_client.lock.side_effect = ConnectionError("connection refused")

        with patch('redis.Redis.from_url', return_value=fake_redis_client), \
             patch('fcntl.lockf') as mock_lockf:
            from app import create_app
            create_app()

        scheduler_lock_calls = [
            c for c in mock_lockf.call_args_list
            if getattr(c.args[0], 'name', '') == '/tmp/scheduler.lock'
        ]
        self.assertEqual(len(scheduler_lock_calls), 1)


class SchedulerLockDoesNotBlockBootTestCase(unittest.TestCase):
    """Regression (two rounds):

    Round 1: the initial redis_lock.acquire() at create_app() startup used
    a one-shot, non-blocking check. A lock left behind by a process that
    died without releasing it (e.g. killed mid-deploy) reads as "held" to
    every worker that boots before its 60s lease naturally expires -- and
    since nothing ever retried, ALL of a pod's workers would give up on the
    scheduler permanently. Fixed by making the initial check block up to
    one lease lifetime (65s).

    Round 2: that fix caused a NEW regression -- blocking can't distinguish
    "lock abandoned by a dead process" from "lock actively held by a live
    sibling worker", so it made EVERY losing worker block for the full 65s
    on EVERY normal boot, not just the rare abandoned-lock case. Confirmed
    live: 3 of 4 gunicorn workers took ~80s just to get past this line
    before they could start serving requests -- "the app's startup has
    gotten slow" was reported live shortly after this shipped. Fixed
    properly: the initial check is fast and non-blocking again (matching
    pre-Round-1 behavior), and an abandoned lock is instead reclaimed by a
    background thread that retries past the 60s lease without ever
    blocking this worker's own boot."""

    def setUp(self):
        os.environ["FLASK_SECRET_KEY"] = "test-secret"
        os.environ["VALKEY_URL"] = "redis://fake-host:6379/0"
        os.environ.pop("DISABLE_SCHEDULER", None)
        _track_created_apps(self)

    def tearDown(self):
        os.environ.pop("VALKEY_URL", None)
        # setUp pops DISABLE_SCHEDULER (needed so create_app() actually
        # exercises the real lock-acquisition path this class tests) --
        # restore conftest.py's suite-wide default here, or every test file
        # that runs later in the same process gets a fully-live scheduler on
        # every create_app() call, spawning real background threads (Redis
        # heartbeats, Renovate/Keycloak sync) that pile up and grind the
        # rest of the suite to a crawl. Confirmed live: a full run that
        # normally takes ~3 minutes took over an hour with this unset.
        os.environ["DISABLE_SCHEDULER"] = "1"

    def test_initial_acquire_is_fast_non_blocking(self):
        from unittest.mock import patch, MagicMock as MM

        fake_redis_lock = MM()
        fake_redis_lock.acquire.return_value = True
        fake_redis_client = MM()
        fake_redis_client.lock.return_value = fake_redis_lock

        with patch('redis.Redis.from_url', return_value=fake_redis_client):
            from app import create_app
            create_app()

        fake_redis_lock.acquire.assert_called_once_with(blocking=False)

    def test_losing_worker_boots_without_blocking(self):
        """create_app() itself must return promptly when the lock is lost
        -- no synchronous wait on the outcome of the reclaim attempt."""
        import time
        from unittest.mock import patch, MagicMock as MM

        fake_redis_lock = MM()
        fake_redis_lock.acquire.return_value = False
        fake_redis_client = MM()
        fake_redis_client.lock.return_value = fake_redis_lock

        with patch('redis.Redis.from_url', return_value=fake_redis_client):
            from app import create_app
            start = time.monotonic()
            create_app()
            elapsed = time.monotonic() - start

        self.assertLess(elapsed, 5)

    def test_background_reclaim_thread_started_when_lock_is_lost(self):
        """The self-healing half of the fix: losing the initial check must
        still spin up a background thread that keeps trying, so an
        abandoned lock (as opposed to one genuinely held by a live sibling)
        eventually gets reclaimed by someone."""
        from unittest.mock import patch, MagicMock as MM

        fake_redis_lock = MM()
        fake_redis_lock.acquire.return_value = False
        fake_redis_client = MM()
        fake_redis_client.lock.return_value = fake_redis_lock

        # `app.threading.Thread` is the threading module's own Thread: patching it also breaks
        # threading.Timer, which the rate limiter's in-memory fallback starts at init (SEC-13).
        # The limiter is not what this test is about.
        with patch('redis.Redis.from_url', return_value=fake_redis_client), \
             patch('services.rate_limiter.init_rate_limiter'), \
             patch('app.threading.Thread') as mock_thread:
            from app import create_app
            create_app()

        target_names = [
            c.kwargs.get('target', c.args[0] if c.args else None).__name__
            for c in mock_thread.call_args_list
        ]
        self.assertIn('_reclaim_lock_in_background', target_names)

    def test_background_reclaim_retries_past_the_old_90s_deadline(self):
        """Regression: _reclaim_lock_in_background used to give up for good
        after a fixed 90s (6 attempts at 15s each) -- so a deploy overlap
        slower than that (a slow-draining old pod during a rolling update)
        permanently disabled the scheduler on the new pod for its entire
        lifetime, with nothing in the logs to explain why scan
        notifications had silently stopped (confirmed live, ~9h outage --
        the Redis lock was actually free the whole time, nothing was ever
        retrying to pick it up again). It must keep retrying indefinitely
        instead of giving up after a fixed number of attempts.

        Never lets the lock succeed -- this only proves the loop survives
        past the old 6-attempt cutoff, not the (already-covered) success
        path, so it doesn't need to touch the real scheduler startup."""
        from unittest.mock import patch, MagicMock as MM

        fake_redis_lock = MM()
        fake_redis_lock.acquire.return_value = False  # never succeeds
        fake_redis_client = MM()
        fake_redis_client.lock.return_value = fake_redis_lock

        captured = {}

        def fake_thread(target=None, **kwargs):
            m = MM()
            if target and target.__name__ == '_reclaim_lock_in_background':
                captured['target'] = target
            m.start = MM()
            return m

        with patch('redis.Redis.from_url', return_value=fake_redis_client), \
             patch('services.rate_limiter.init_rate_limiter'), \
             patch('app.threading.Thread', side_effect=fake_thread):
            from app import create_app
            create_app()

        self.assertIn('target', captured, "background reclaim thread was never started")

        # Stop the otherwise-infinite loop deterministically after enough
        # iterations to prove it survives past the old 6-attempt/90s
        # deadline. time.monotonic() is faked to advance by 15 "simulated"
        # seconds per iteration (matching the real sleep duration) so the
        # OLD code's `while time.monotonic() < deadline` check would
        # behave exactly as it does at real wall-clock speed -- mocking
        # only time.sleep without this would let the old code's loop spin
        # through far more than 6 iterations near-instantly too, since its
        # exit condition is elapsed time, not an iteration count, making
        # the old and new code indistinguishable under a naive mock.
        class _StopLoop(Exception):
            pass

        fake_clock = {'t': 0.0}
        call_count = {'n': 0}

        def _fake_monotonic():
            return fake_clock['t']

        def _sleep_then_stop(seconds):
            fake_clock['t'] += seconds
            call_count['n'] += 1
            if call_count['n'] > 15:
                raise _StopLoop()

        with patch('time.sleep', side_effect=_sleep_then_stop), \
             patch('time.monotonic', side_effect=_fake_monotonic):
            with self.assertRaises(_StopLoop):
                captured['target']()

        self.assertGreater(fake_redis_lock.acquire.call_count, 6,
                            "must keep retrying past the old 6-attempt/90s deadline")


if __name__ == '__main__':
    unittest.main()
