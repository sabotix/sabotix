import os
import logging
import time
from flask import request, g
from flask_limiter import Limiter
from limits import RateLimitItemPerMinute
from limits.storage import MemoryStorage
from limits.strategies import MovingWindowRateLimiter

logger = logging.getLogger(__name__)

def get_client_ip():
    """
    Key function for Flask-Limiter.
    Identifies client by API Token (if authenticated via token) or client IP (request.remote_addr, see app.py ProxyFix).
    """
    if hasattr(g, 'api_token') and g.api_token and getattr(g.api_token, 'id', None):
        return f"token_{g.api_token.id}"
    
    # SEC-03: the address ProxyFix derived from the trusted hops, never the raw
    # header. The first X-Forwarded-For element is whatever the client sent, so
    # reading it let a client pick its own rate-limit and brute-force key.
    return request.remote_addr or '127.0.0.1'


#: Route limits (SEC-13). Sign-in routes are keyed by IP: the office NAT shares one, and its busiest minute in
#: production was 11 sign-ins. The import family is keyed by token after the token is accepted (the legacy shared key
#: by IP); its busiest minute was 31 imports, for one token and for the whole system.
LOGIN_LIMIT = "60 per minute"
CALLBACK_LIMIT = "60 per minute"
IMPORT_LIMIT = "120 per minute"
PREFLIGHT_LIMIT = "120 per minute"
#: RPT-01: scan report requests, keyed by the signed-in user (`user_key`), not by IP. A request only writes a queued
#: row, but each one costs a PDF render in the background; the queue also caps unfinished reports per person
#: (`scan_report_jobs.SCAN_REPORT_MAX_PENDING_PER_USER`).
SCAN_REPORT_REQUEST_LIMIT = "3 per minute"
#: RPT-01-F1: verify page posts, keyed by the signed-in user. A person checks a handful of files; a stream of numbers is
#: someone probing the page.
SCAN_REPORT_VERIFY_LIMIT = "10 per minute"
#: CIGEN-05: scan start requests on `POST /api/v3/scans/`, keyed by token after it is accepted. A start queues a
#: Kubernetes Job (the Environment already allows one active job); a pipeline starts a handful a minute at most.
SCAN_TRIGGER_LIMIT = "10 per minute"


def user_key():
    """Key function for limits on signed-in pages: the dashboard user, else the client address."""
    from flask_login import current_user
    user_id = getattr(current_user, 'id', None) if getattr(current_user, 'is_authenticated', False) else None
    return f"user_{user_id}" if user_id is not None else get_client_ip()

limiter = Limiter(
    key_func=get_client_ip,
    strategy="fixed-window",
    storage_uri="memory://",
    # SEC-13: while Valkey is unreachable, count per worker instead of answering 500 on every limited route.
    in_memory_fallback_enabled=True,
    # Retry-After and X-RateLimit-* on limited routes, so CI clients can back off.
    headers_enabled=True,
)

def init_rate_limiter(app):
    """
    Initializes Flask-Limiter with Valkey/Redis storage or in-memory fallback.
    """
    valkey_url = os.getenv('VALKEY_URL') or os.getenv('CACHE_REDIS_URL') or os.getenv('REDIS_URL')
    # Every app reads its own environment: the limiter is a module-level singleton, and an app built without a store
    # must not keep the store an earlier app in the same process named (tests build both kinds in one worker).
    limiter._storage_uri = valkey_url or 'memory://'

    limiter.init_app(app)
    app.config['LIMITER'] = limiter


# The import limits are checked inside the view, after require_token() has set g.api_token, so they key by token; a
# decorator would run first and key by IP. Flask-Limiter registers a context-manager limit under the line that
# enters it, so each limit keeps its own `with` line: two limits sharing one line would replace each other between
# concurrent requests.

def enforce_import_limit():
    """Count one v2 import, v2 reimport or v3 import against the caller's shared import bucket; 429 when over."""
    with limiter.shared_limit(IMPORT_LIMIT, scope='api_import'):
        pass


def enforce_preflight_limit():
    """Count one v3 preflight against the caller's preflight bucket; 429 when over."""
    with limiter.shared_limit(PREFLIGHT_LIMIT, scope='api_import_preflight'):
        pass


def enforce_scan_trigger_limit():
    """Count one v3 scan start against the caller's scan bucket; 429 when over."""
    with limiter.shared_limit(SCAN_TRIGGER_LIMIT, scope='api_scan_trigger'):
        pass


#: Failed API-key/token authentications allowed per client IP in any 60 seconds, counted across every
#: worker and pod (SEC-12).
AUTH_FAILURE_LIMIT_PER_MINUTE = 10

#: Used only while the shared storage is unreachable: the guard then counts per worker, as it did before SEC-12,
#: instead of switching off.
_local_auth_failure_storage = MemoryStorage()
_last_fallback_warning = None


def _hit_auth_failure_window(item, ip_address: str) -> bool:
    global _last_fallback_warning
    try:
        return MovingWindowRateLimiter(limiter.storage).hit(item, 'auth_failure', ip_address)
    except Exception as e:
        now = time.monotonic()
        if _last_fallback_warning is None or now - _last_fallback_warning >= 60:
            _last_fallback_warning = now
            logger.warning("Auth failure guard: shared rate-limit storage unavailable (%s); counting per worker", e)
        return MovingWindowRateLimiter(_local_auth_failure_storage).hit(item, 'auth_failure', ip_address)


def record_and_check_auth_failure(ip_address: str = None) -> tuple[bool, str]:
    """
    401 Hammering Guard:
    Tracks failed API-key/token authentication attempts per IP in the limiter's storage (Valkey/Redis in
    production), so the limit holds across workers and pods. Returns (allowed, error_message); allowed is False
    once the IP has AUTH_FAILURE_LIMIT_PER_MINUTE failures in the last 60 seconds. A refused attempt is not
    counted.
    """
    if not ip_address:
        ip_address = get_client_ip()

    item = RateLimitItemPerMinute(AUTH_FAILURE_LIMIT_PER_MINUTE)
    if not _hit_auth_failure_window(item, ip_address):
        return False, (f"Too many failed authentication attempts. "
                       f"Maximum {AUTH_FAILURE_LIMIT_PER_MINUTE} failures allowed per minute.")
    return True, ""
