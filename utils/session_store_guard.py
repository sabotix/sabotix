"""A session store that cannot be read is "not signed in", never a 500.

Server-side sessions (Flask-Session over Valkey, `create_app`) read the store in `open_session`, before any route,
error handler or Flask-Login code runs. When the store is down, or has just restarted and drops the first pooled
connection, redis-py raises `ConnectionError`/`TimeoutError` there. `RequestContext.push()` then has no session at all
(`ctx.session` stays `None`); Flask answers 500 and, while it finalises that answer, Flask-Login's own `after_request`
hook (`_update_remember_cookie`) runs `"_remember" in session` against `None` and raises
`TypeError: argument of type 'NoneType' is not iterable`, which is what the log shows after the real error.

`guard_session_store(interface)` wraps the two store calls of one interface instance:

- `open_session`: an unreachable store (`redis.exceptions.ConnectionError`, which includes a Valkey that is still
  loading, and `TimeoutError`) or a stored record the serializer cannot decode (`pickle.UnpicklingError`, the library's
  "unreadable" signal) is answered with a fresh, empty session under a new id. Nothing is read from the store and no
  user id is invented, so every route sees an anonymous request and its own sign-in check decides: a page redirects to
  sign-in, an API route answers its 401.
- `save_session`: Flask-Login flashes "Please log in" on the way to the sign-in page, which is a session write, and
  that write would fail against the same store (also for a visitor with no cookie at all, whose session is new). A
  failed write is dropped (and no cookie is set) only for a session that was anonymous when it was opened (no
  `_user_id`; the fallback session always is) and still is. A sign-in during the outage (`login_user` sets
  `_user_id`) and any write to a session that was signed in when it was read fail as before, loudly.

Other exceptions are not caught. Only the exception class and the fact are logged, never the session content, the
session id or a cookie value. The `_generate_sid` call and the `session_class(sid=..., permanent=...)` signature are
Flask-Session 0.8.0's own (poetry.lock), the same ones `open_session` uses for a new visitor.
"""
import logging
import pickle

from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import TimeoutError as RedisTimeoutError

logger = logging.getLogger(__name__)

#: The store cannot be reached (redis-py wraps socket errors, a Valkey still loading its dataset and a read-only
#: replica in `ConnectionError`; a call that waited too long is `TimeoutError`).
STORE_UNREACHABLE = (RedisConnectionError, RedisTimeoutError)
#: A record is there but cannot be read (Flask-Session's serializer raises this when every decoder fails).
RECORD_UNREADABLE = (pickle.UnpicklingError,)

_GUARD_MARK = '_store_outage_guard'
_SESSION_MARK = '_opened_anonymous'


def guard_session_store(interface):
    """Wrap `interface.open_session` and `interface.save_session` (once) as described in the module docstring."""
    if getattr(interface, _GUARD_MARK, False):
        return interface
    real_open = interface.open_session
    real_save = interface.save_session

    def open_session(app, request):
        try:
            opened = real_open(app, request)
        except STORE_UNREACHABLE as exc:
            reason = 'unreachable'
            error = exc
        except RECORD_UNREADABLE as exc:
            reason = 'unreadable'
            error = exc
        else:
            setattr(opened, _SESSION_MARK, '_user_id' not in opened)
            return opened
        logger.warning('Session store %s on read (%s): this request is treated as signed out',
                       reason, type(error).__name__)
        fallback = interface.session_class(sid=interface._generate_sid(interface.sid_length),
                                           permanent=interface.permanent)
        setattr(fallback, _SESSION_MARK, True)
        return fallback

    def save_session(app, session, response):
        try:
            return real_save(app, session, response)
        except STORE_UNREACHABLE as exc:
            if not getattr(session, _SESSION_MARK, False) or '_user_id' in session:
                raise
            logger.warning('Session store unreachable on write (%s): the anonymous session is not saved',
                           type(exc).__name__)

    interface.open_session = open_session
    interface.save_session = save_session
    setattr(interface, _GUARD_MARK, True)
    return interface
