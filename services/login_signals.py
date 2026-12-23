"""LOGIN-05: the sign-in signals Job Health's Sign-in card shows, and the callback failure counters behind it.

- Successful and blocked sign-ins: the `login` and `login_blocked` audit rows (no new table). The window is a range on
  `audit_log.timestamp`, which `ix_audit_log_timestamp_id` (migration 123) serves; `action` is a filter on that range,
  so the read costs the window's rows, not the table.
- Callback failures: one counter per failure class and UTC clock hour in the shared cache,
  `auth:callback_fail:<class>:<YYYYMMDDHH>`, kept CALLBACK_COUNTER_TTL_SECONDS. No row per failure: the callback is
  anonymous and rate-limited, a row would be spammable. A cache failure never breaks the callback.
- The alias Continue sends (services/login_idp_hint.py) and the last probe result (services/login_probe.py).

The class is decided in `routes/auth._classify_callback_error`, from a fixed list: the OAuth `error` code of a
callback can be made up by anyone, so it is never a key of its own.
Plan: internal plan LOGIN-05.
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

logger = logging.getLogger(__name__)

#: The card's window, in hours. A code constant: nobody tunes it.
LOGIN_SIGNAL_WINDOW_HOURS = 24
#: How far back the card looks for the last successful sign-in when there was none in the window (a long holiday).
LAST_LOGIN_LOOKBACK_DAYS = 30
#: How long an hourly counter lives: two windows, so the card's window is always complete.
CALLBACK_COUNTER_TTL_SECONDS = 48 * 3600

CALLBACK_FAIL_KEY = 'auth:callback_fail:{cls}:{hour}'

#: The failure classes, in the order the card lists them.
#: - state: the OIDC state missing or not ours (a replayed or stale callback, a second tab, a bot);
#: - access_denied: the user cancelled or declined;
#: - expired: Keycloak's authentication_expired (temporarily_unavailable) or a used/expired code (invalid_grant);
#: - provider_error: Keycloak answered login_required, interaction_required or server_error;
#: - oauth_error: any other OAuth error code;
#: - exception: the token or discovery endpoint unreachable, an id_token that does not validate, anything unexpected.
CALLBACK_FAILURE_CLASSES = ('state', 'access_denied', 'expired', 'provider_error', 'oauth_error', 'exception')


def _hour(moment) -> str:
    return moment.astimezone(timezone.utc).strftime('%Y%m%d%H')


def callback_fail_key(cls, moment) -> str:
    return CALLBACK_FAIL_KEY.format(cls=cls, hour=_hour(moment))


def _cache(cache):
    if cache is not None:
        return cache
    from flask import current_app
    return current_app.config.get('CACHE')


def count_callback_failure(cls, now=None, cache=None):
    """INCR this hour's counter of `cls`, with its TTL. Never raises."""
    try:
        if cls not in CALLBACK_FAILURE_CLASSES:
            cls = 'exception'
        cache = _cache(cache)
        if cache is None:
            return
        key = callback_fail_key(cls, now or datetime.now(timezone.utc))
        backend = getattr(cache, 'cache', cache)
        client = getattr(backend, '_write_client', None)
        if client is not None:
            # Valkey/Redis (cachelib's RedisCache): one atomic INCR, and the TTL with it. cachelib's `inc` sets none.
            name = f"{backend._get_prefix() if hasattr(backend, '_get_prefix') else ''}{key}"
            pipe = client.pipeline()
            pipe.incr(name)
            pipe.expire(name, CALLBACK_COUNTER_TTL_SECONDS)
            pipe.execute()
            return
        # A per-process cache (local development): read and write, with the TTL.
        current = cache.get(key)
        cache.set(key, (current if isinstance(current, int) else 0) + 1, timeout=CALLBACK_COUNTER_TTL_SECONDS)
    except Exception as exc:
        logger.warning('Sign-in callback: the failure counter could not be written (%s).', type(exc).__name__)


def _window_hours(now, hours):
    """The UTC clock hours of the window: this hour and the `hours - 1` before it."""
    top = now.astimezone(timezone.utc).replace(minute=0, second=0, microsecond=0)
    return [top - timedelta(hours=n) for n in range(hours)]


def callback_failures(now=None, cache=None, hours=LOGIN_SIGNAL_WINDOW_HOURS):
    """{class: count} over the window, every class present; None when the cache cannot be read."""
    now = now or datetime.now(timezone.utc)
    try:
        cache = _cache(cache)
        if cache is None:
            return None
        keys = [callback_fail_key(cls, hour) for cls in CALLBACK_FAILURE_CLASSES for hour in _window_hours(now, hours)]
        values = cache.get_many(*keys)
    except Exception as exc:
        logger.warning('[JOB_HEALTH] Sign-in failure counters could not be read (%s).', type(exc).__name__)
        return None
    counts = dict.fromkeys(CALLBACK_FAILURE_CLASSES, 0)
    for key, value in zip(keys, values):
        if isinstance(value, int) and not isinstance(value, bool):
            counts[key.split(':')[2]] += value
    return counts


def _naive_utc(moment):
    return moment.astimezone(timezone.utc).replace(tzinfo=None)


def _aware(moment):
    return moment.replace(tzinfo=timezone.utc) if moment is not None and moment.tzinfo is None else moment


def sign_in_counts(session, now=None, hours=LOGIN_SIGNAL_WINDOW_HOURS):
    """{'logins', 'blocked', 'last_login'} from the audit log: successful and blocked sign-ins in the window, and the
    last successful one (aware UTC; looked up to LAST_LOGIN_LOOKBACK_DAYS back when the window has none)."""
    from sqlalchemy import func
    from models.dashboard import AuditLog

    now = now or datetime.now(timezone.utc)
    since = _naive_utc(now - timedelta(hours=hours))
    rows = (session.query(AuditLog.action, func.count(AuditLog.id), func.max(AuditLog.timestamp))
            .filter(AuditLog.timestamp >= since, AuditLog.action.in_(('login', 'login_blocked')))
            .group_by(AuditLog.action).all())
    found = {action: (count, last) for action, count, last in rows}
    logins, last_login = found.get('login', (0, None))
    if not logins:
        # Walks ix_audit_log_timestamp_id backwards from the window's start, at most the lookback.
        last_login = (session.query(AuditLog.timestamp)
                      .filter(AuditLog.action == 'login',
                              AuditLog.timestamp < since,
                              AuditLog.timestamp >= _naive_utc(now - timedelta(days=LAST_LOGIN_LOOKBACK_DAYS)))
                      .order_by(AuditLog.timestamp.desc(), AuditLog.id.desc())
                      .limit(1).scalar())
    return {'logins': logins, 'blocked': found.get('login_blocked', (0, None))[0], 'last_login': _aware(last_login)}


def sign_in_card(session, now=None, cache=None):
    """What the Sign-in card on Job Health shows. A part that cannot be read is None (the card says so); the card
    itself never fails the page."""
    from services.login_idp_hint import resolve_idp_hint
    from services.login_probe import LOGIN_PROBE_INTERVAL_MINUTES, last_result

    now = now or datetime.now(timezone.utc)
    try:
        counts = sign_in_counts(session, now=now)
    except Exception as exc:
        from utils.errors import log_internal_error
        log_internal_error('JOB_HEALTH_SIGN_IN', exc)
        session.rollback()
        counts = None
    failures = callback_failures(now=now, cache=cache)
    probe = last_result(cache=_cache(cache))
    return {
        'window_hours': LOGIN_SIGNAL_WINDOW_HOURS,
        'lookback_days': LAST_LOGIN_LOOKBACK_DAYS,
        'interval_minutes': LOGIN_PROBE_INTERVAL_MINUTES,
        'counts': counts,
        'failures': failures,
        'failure_total': sum(failures.values()) if failures else 0,
        'alias': resolve_idp_hint(),
        'probe': probe,
        'status': 'unknown' if probe is None else ('ok' if probe.ok else 'failed'),
    }
