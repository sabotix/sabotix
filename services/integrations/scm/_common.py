"""services/integrations/scm/_common.py -- what the token-based SCM providers share (INTG-07 D21).

Moved out of `scm/github.py` when Azure DevOps arrived, without changing GitHub's behaviour (`scm/github.py` imports
them under their old names, and its tests are unchanged):

- `Pacer`: one connection's turn-taking in this process -- a least interval between requests, a hold that delays the
  next request, and a cool-down during which a call answers "rate limited" without a request. The state is one dict
  for every provider, keyed by the connection's key (`connection.key`: its id, or `legacy:<provider>`), so two
  providers never share a key. A provider subclasses it for its own interval (read at call time, so a test can patch
  the provider's constant) and its own reading of a rate-limit answer (`note`). INTG-08 part D: `note` takes an
  `on_headers` hook for a warning that arrives on a 200, and `hold_loops` / `loops_held_left` hold a connection's loops
  (not its single requests) for a while.
- `PEM_BLOCK`, `JWT_TEXT`: what is masked out of a provider's answer before it is logged, whatever the credential in
  use: a private key block and a JWT (an App's JWT, an installation token is not one; an Entra access token is).
  Defined in `services.integrations.http` (its redactor masks them too, sec-082b I5) and named here as before.
- `read_capped`: at most so many bytes of a streamed body, within `http.REQUEST_DEADLINE_SECONDS` (sec-082b L5).
- `shared_get` / `shared_set` / `shared_delete` / `shared_forget_all` (sec-082b L7): state that every worker and pod
  must see, in the application's shared cache (`app.config['CACHE']`: Valkey in production), always with a TTL, and in
  this process too. Outside an application context, without a cache, or when the cache fails, the process's own copy
  is what is read, as before. The Pacer keeps a cool-down and a loop hold there; the dependency walk its cursor, kept
  lists and hold (`dependency_updates`). The least interval between two requests stays per process: it is a pause of
  a second or so, and the walk that makes most requests runs in one process at a time (its per-run claim).
"""
import hashlib
import logging
import math
import threading
import time

from services.integrations.http import (JWT_TEXT, PEM_BLOCK, REQUEST_DEADLINE_SECONDS,  # noqa: F401 (re-exported)
                                        read_limited)

logger = logging.getLogger(__name__)

_PACE_LOCK = threading.Lock()
_PACE = {}

#: How long shared state lives in the cache without being written again (sec-082b L7; a code constant). The
#: dependency walk runs every ten minutes, so a day is many runs; a hold or a cool-down lives exactly as long as it
#: lasts.
SHARED_STATE_TTL_SECONDS = 24 * 60 * 60
_SHARED_PREFIX = 'scm_state'
_MISSING = object()


def shared_cache():
    """The application's shared cache (`app.config['CACHE']`), or None outside an application context or without
    one."""
    try:
        from flask import current_app, has_app_context
        if has_app_context():
            return current_app.config.get('CACHE')
    except Exception:
        pass
    return None


def _shared_key(cache, namespace, name):
    epoch = cache.get(f'{_SHARED_PREFIX}:{namespace}:epoch') or 0
    return f'{_SHARED_PREFIX}:{namespace}:{epoch}:{name}'


def shared_get(namespace, name):
    """The shared value of `name`, None when there is none, or `MISSING` when no shared cache can be read (the caller
    then reads its process's own copy)."""
    cache = shared_cache()
    if cache is None:
        return _MISSING
    try:
        return cache.get(_shared_key(cache, namespace, name))
    except Exception as exc:
        logger.warning('[SCM_SHARED_STATE] the shared cache could not be read (%s); this process\'s copy is used',
                       type(exc).__name__)
        return _MISSING


def shared_set(namespace, name, value, ttl):
    """Write `name` for every process, for `ttl` seconds (at least one). False when there is no shared cache or it
    failed."""
    cache = shared_cache()
    if cache is None:
        return False
    try:
        cache.set(_shared_key(cache, namespace, name), value, timeout=max(1, int(math.ceil(ttl))))
        return True
    except Exception as exc:
        logger.warning('[SCM_SHARED_STATE] the shared cache could not be written (%s); this process keeps its copy',
                       type(exc).__name__)
        return False


def shared_delete(namespace, name):
    cache = shared_cache()
    if cache is None:
        return
    try:
        cache.delete(_shared_key(cache, namespace, name))
    except Exception as exc:
        logger.warning('[SCM_SHARED_STATE] the shared cache could not be written (%s)', type(exc).__name__)


def shared_forget_all(namespace):
    """Every shared value of `namespace` is forgotten at once: its keys move to a new epoch, and the old ones expire
    with their TTL (a cache cannot list its keys). The epoch outlives them (twice their TTL); when it expires too, its
    namespace starts again at epoch 0, whose keys are long gone by then. Only the tests reset everything."""
    cache = shared_cache()
    if cache is None:
        return
    try:
        key = f'{_SHARED_PREFIX}:{namespace}:epoch'
        cache.set(key, int(cache.get(key) or 0) + 1, timeout=2 * SHARED_STATE_TTL_SECONDS)
    except Exception as exc:
        logger.warning('[SCM_SHARED_STATE] the shared cache could not be written (%s)', type(exc).__name__)


def is_missing(value):
    return value is _MISSING


def digest(text):
    """A short fixed-length name for `text` in a cache key (a repository path can be long and hold any character)."""
    return hashlib.sha256(str(text).encode('utf-8')).hexdigest()[:32]


def reset_pacing(connection_key=None):
    """Forget the pacing, hold and cool-down of one connection (every connection when None), here and in the shared
    cache."""
    with _PACE_LOCK:
        if connection_key is None:
            _PACE.clear()
        else:
            _PACE.pop(str(connection_key), None)
    if connection_key is None:
        shared_forget_all('pace')
    else:
        for name in ('cooldown', 'loops'):
            shared_delete('pace', f'{connection_key}:{name}')


class Pacer:
    """One connection's turn-taking: `interval()` seconds between requests, a hold that pushes the next request back,
    and a cool-down. `clock` is monotonic, `wall_clock` epoch seconds (for a reset time), `sleep` waits (tests).

    A subclass gives `interval()` and `note(response)`; this class never decides what a rate limit looks like."""

    def __init__(self, key, *, clock=None, wall_clock=None, sleep=None):
        self.key = str(key)
        self._clock = clock or time.monotonic
        self._wall_clock = wall_clock or time.time
        self._sleep = sleep or time.sleep

    def interval(self):
        """The least time between two requests of one connection."""
        return 0

    def note(self, response, on_headers=None):
        """Read `response` for a rate limit; the cool-down's seconds when one was started, else None.

        `on_headers(headers)`, when given, is called first with the answer's headers, whatever its status: a provider
        that warns before its limit is spent says so on a 200 (INTG-08: Bitbucket Cloud's `X-RateLimit-NearLimit`).
        A subclass that reads its answers itself (GitHub, Azure DevOps) does not call it, and nothing changes there."""
        if on_headers is not None:
            on_headers(getattr(response, 'headers', None))
        return None

    def _state(self):
        return _PACE.setdefault(self.key, {'cooldown_until': None, 'next_at': None})

    def _cooldown_key(self):
        """The key the cool-down is kept under: the connection's own, except an add form's test
        (`unsaved:<provider>:<random>`), whose key is new for each test: its cool-down is kept per provider
        (`unsaved:<provider>`), so a provider's 429 delays the next unsaved test for that provider, and touches no
        saved or legacy connection."""
        parts = self.key.split(':')
        if len(parts) >= 3 and parts[0] == 'unsaved':
            return f'unsaved:{parts[1]}'
        return self.key

    def _cooldown_state(self):
        return _PACE.setdefault(self._cooldown_key(), {'cooldown_until': None, 'next_at': None})

    def cooldown_left(self):
        """Seconds of cool-down left (rounded up), 0 when none: this process's, or another one's from the shared
        cache, whichever ends later."""
        with _PACE_LOCK:
            until = self._cooldown_state()['cooldown_until']
        left = until - self._clock() if until is not None else 0
        return _rounded_up(max(left, self._shared_left('cooldown')))

    def _shared_left(self, name):
        key = self._cooldown_key() if name == 'cooldown' else self.key
        until = shared_get('pace', f'{key}:{name}')
        if is_missing(until) or not isinstance(until, (int, float)):
            return 0
        return until - self._wall_clock()

    def _share(self, name, seconds):
        key = self._cooldown_key() if name == 'cooldown' else self.key
        shared_set('pace', f'{key}:{name}', self._wall_clock() + seconds, seconds + 1)

    def wait_turn(self):
        with _PACE_LOCK:
            state = self._state()
            now = self._clock()
            start = max(now, state['next_at'] or now)
            state['next_at'] = start + self.interval()
        if start > now:
            self._sleep(start - now)

    def start_cooldown(self, seconds):
        """No request for `seconds` from now: a call in that time answers "rate limited" without one."""
        with _PACE_LOCK:
            self._cooldown_state()['cooldown_until'] = self._clock() + seconds
        self._share('cooldown', seconds)

    def hold(self, seconds):
        """The next request waits until `seconds` from now (a call then waits, it is not refused)."""
        with _PACE_LOCK:
            state = self._state()
            until = self._clock() + seconds
            state['next_at'] = max(state['next_at'] or until, until)

    def hold_loops(self, seconds):
        """The connection's loops (a discovery's pages, a tree's pages, the dependency walk) stop for `seconds` from
        now; a single interactive request is not held. Read by `loops_held_left`."""
        with _PACE_LOCK:
            self._state()['loops_held_until'] = self._clock() + seconds
        self._share('loops', seconds)

    def loops_held_left(self):
        """Seconds the loops still wait (rounded up), 0 when none: this process's hold or another one's."""
        with _PACE_LOCK:
            until = self._state().get('loops_held_until')
        left = until - self._clock() if until is not None else 0
        return _rounded_up(max(left, self._shared_left('loops')))


def _rounded_up(left):
    return int(left) + (left % 1 > 0) if left > 0 else 0


def read_capped(response, limit, *, clock=None):
    """At most `limit` bytes of a streamed response body; the rest is never read. `IntegrationRequestError` when the
    body is still arriving `REQUEST_DEADLINE_SECONDS` after this read started, or breaks off (sec-082b L5)."""
    clock = clock or time.monotonic
    data, _over = read_limited(response, limit, deadline=clock() + REQUEST_DEADLINE_SECONDS, clock=clock)
    return data
