import os
import logging
import threading
from flask import Flask, session
from flask_apscheduler import APScheduler
from datetime import datetime, date, timedelta, timezone
from dotenv import load_dotenv
from flask_login import LoginManager, current_user
from flask_wtf.csrf import CSRFProtect
from flask_caching import Cache

from models import db, User
from routes.auth import auth_bp, setup_oauth
from services.findings_service import FindingsService, DojoService
from services.analytics import take_snapshot
from utils.helpers import get_app_version, get_asset_version
from services.settings_service import parse_bool

# Blueprints
from routes.dashboard import dashboard_bp
from routes.projects import projects_bp
from routes.notes import notes_bp
from routes.performance import performance_bp
from routes.config import config_bp
from routes.reports import reports_bp
from routes.developer import developer_bp
from routes.teams import teams_bp

# The test suite sets SECOPS_SKIP_DOTENV (tests/conftest.py): a developer's .env
# carries real tokens and behaviour-changing filters, and must never reach it.
if not os.environ.get('SECOPS_SKIP_DOTENV'):
    load_dotenv()

# Mitigate SSRF vulnerability in reportlab (CVE-2020-28463) by restricting URL schemes & hosts globally
try:
    import reportlab.rl_config
    reportlab.rl_config.trustedSchemes = ['file', 'data']
    reportlab.rl_config.trustedHosts = ['localhost', '127.0.0.1']
except ImportError:
    pass


def _tag_markup_for_session(value):
    """Recursively replace markupsafe.Markup instances with a small tagged
    dict, so they survive msgspec's strict encoder (used by flask-session's
    Redis backend) instead of crashing the request. msgspec only accepts
    known builtin types — it doesn't auto-downcast str subclasses like
    Markup the way json.dumps effectively does — and flash(Markup(...)) is
    a real, intentional pattern in this app (see routes/config.py's API
    token creation message, routes/projects.py's issue-link messages) for
    flash messages that need an embedded, pre-escaped HTML fragment.
    """
    from markupsafe import Markup
    if isinstance(value, Markup):
        return {'__markup__': str(value)}
    if isinstance(value, dict):
        return {k: _tag_markup_for_session(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_tag_markup_for_session(v) for v in value]
    return value


def _untag_markup_from_session(value):
    """Inverse of _tag_markup_for_session, applied after decoding."""
    from markupsafe import Markup
    if isinstance(value, dict):
        if set(value.keys()) == {'__markup__'}:
            return Markup(value['__markup__'])
        return {k: _untag_markup_from_session(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_untag_markup_from_session(v) for v in value]
    return value


def _build_markup_safe_serializer(app, base_serializer_kwargs):
    """flask-session's RedisSessionInterface always constructs its own
    MsgSpecSerializer internally (no constructor hook to swap it in) — so
    this builds a drop-in subclass instance to assign onto
    app.session_interface.serializer after Session(app) runs."""
    from flask_session.base import MsgSpecSerializer

    class MarkupSafeSerializer(MsgSpecSerializer):
        def encode(self, session):
            tagged = _tag_markup_for_session(dict(session))
            return self.encoder.encode(tagged)

        def decode(self, serialized_data):
            data = super().decode(serialized_data)
            return _untag_markup_from_session(data)

    return MarkupSafeSerializer(**base_serializer_kwargs)


#: How late a cron run may start and still run (OPS-02 R9; APScheduler's default is 1 second). An hour keeps every
#: late run on the UTC date its claim is keyed by: every job with fixed hours starts at 03:00 Turkey time or later
#: (services/schedule.py).
from services.schedule import MISFIRE_GRACE_SECONDS as CRON_MISFIRE_GRACE_SECONDS  # noqa: E402

#: How long a call on the scheduler lock's Valkey client may wait (OPS-04 follow-up): 2 seconds to connect, 3 for the
#: answer. The boot acquire, the heartbeat's extend and the SIGTERM release all use that client, and a Valkey that
#: accepts the connection and never answers held each of them for as long as redis-py lets a call wait: 5 seconds in the
#: locked 8.1, without limit in the 5.x that pyproject.toml (`redis >= 5.0.0`) still allows. Written here, the bound does
#: not depend on the library. Against the lock's 60-second lease, 20-second heartbeat and 15-second reclaim retry
#: (`_compete_for_scheduler_lock`):
#: - A call takes at most 5 seconds (connect, then answer). The heartbeat sleeps 20, extends, and when that fails makes
#:   one reacquire attempt before it stops this process's scheduler: 20 + 5 + 5 = 30 seconds after the last good
#:   extension, 30 before the lease can run out and another process take the lock. The old scheduler has stopped before
#:   a new one can start; any bound under 20 seconds per call keeps that.
#: - The reclaim loop and the boot attempt wait at most 5 seconds (the loop's period is 15); SIGTERM's release holds the
#:   signal handler for at most 5 of gunicorn's 30 graceful-timeout seconds.
#: - No shorter: an extend that times out is followed by an acquire, which fails while the key is still this process's
#:   (SET NX) and then stops the scheduler. A healthy Valkey answers in milliseconds, so 3 seconds is a real stall.
from services import scheduler_runtime as _scheduler_runtime  # noqa: E402
SCHEDULER_LOCK_CONNECT_TIMEOUT_SECONDS = _scheduler_runtime.LOCK_CONNECT_TIMEOUT_SECONDS   # 2; the scheduler process
SCHEDULER_LOCK_SOCKET_TIMEOUT_SECONDS = _scheduler_runtime.LOCK_SOCKET_TIMEOUT_SECONDS     # 3; uses the same (OPS-03)
# The session store client (Flask-Session over Valkey): constants, not settings. A session read is one small GET on
# every request, so the bounds of the lock client fit it.
SESSION_STORE_CONNECT_TIMEOUT_SECONDS = 2
SESSION_STORE_SOCKET_TIMEOUT_SECONDS = 3


def _try_reacquire_scheduler_lock(redis_lock):
    """Attempt to regain a Redis distributed lock this process previously
    held but failed to extend (e.g. its TTL lapsed during a transient Redis
    blip or a GIL/scheduling delay past the 60s lease). Returns True if this
    process still/again holds the lock exclusively, False if another holder
    has it (or the attempt itself errored) — in which case the caller must
    stop running as scheduler to avoid two processes firing the same jobs.
    """
    try:
        return bool(redis_lock.acquire(blocking=False))
    except Exception:
        return False


def _scheduler_starts_in_this_process():
    """Whether flask_apscheduler's `start()` would start the scheduler in this process (OPS-04).

    Its `start()` returns without starting under `FLASK_DEBUG` unless `WERKZEUG_RUN_MAIN` says this is the reloader's
    serving child. `flask run --debug` loads the app in the reloader's parent as well, and that process used to take
    the scheduler lock, hold it for the life of the run and start nothing, while the child that serves found the lock
    taken: no scheduled job ran in local development. The lock is competed for only where the scheduler would really
    start. Under gunicorn FLASK_DEBUG is unset and the answer is always yes.
    """
    from flask.helpers import get_debug_flag
    from werkzeug.serving import is_running_from_reloader
    return not (get_debug_flag() and not is_running_from_reloader())


def _release_scheduler_lock(app):
    """Give the scheduler lock back, whichever kind this process holds (a Valkey/Redis lease or the file lock).

    Safe to call more than once and from any thread; never raises. `_lock_active` goes False first, so the Valkey
    heartbeat stops extending a lease this process is giving up and does not take it back (see `lock_heartbeat`).
    """
    import fcntl
    app._lock_active = False
    lock = getattr(app, 'scheduler_lock', None)
    if lock is None:
        return False
    try:
        if hasattr(lock, 'close'):
            fcntl.lockf(lock, fcntl.LOCK_UN)
            lock.close()
        elif hasattr(lock, 'release'):
            lock.release()
        return True
    except Exception as exc:
        app.logger.warning(f"Scheduler lock release failed: {exc}")
        return False


#: Seconds the boot-time issue sync waits for the services to initialise (a module constant so a test can shorten it).
STARTUP_ISSUE_SYNC_DELAY_SECONDS = 10


def _stop_scheduler_for_shutdown(app, scheduler):
    """What SIGTERM and exit do about the scheduler: no new job starts, and the lock goes back at once, so the next
    process takes over within its 15-second retry rather than after the 60-second lease.

    The scheduler is paused, not shut down: `BackgroundScheduler.shutdown()` joins its thread, and from a signal
    handler that join could wait on a lock the main thread itself holds. A paused scheduler starts nothing; the jobs
    already running finish as they did before (the interpreter joins their threads at exit).
    """
    startup_stop = app.extensions.get('issue_sync_startup_stop')
    if startup_stop is not None:
        startup_stop.set()  # a process that is going away does not start its delayed issue sync
    try:
        if scheduler is not None and getattr(scheduler, 'running', False):
            scheduler.pause()
    except Exception as exc:
        app.logger.warning(f"Scheduler pause at shutdown failed: {exc}")
    _release_scheduler_lock(app)


def _chain_to_previous_handler(previous, first):
    """A signal handler that runs `first()` and then does what the handler before it would have done.

    Under gunicorn the previous handler is the worker's own `handle_exit`, which only clears `alive`: the worker
    stops accepting, finishes the requests in flight within `graceful_timeout`, and exits through `sys.exit(0)`. The
    handler this replaces called `sys.exit(0)` itself, from inside the signal, and skipped all of that. SIG_DFL is
    honoured by restoring it and raising the signal again; SIG_IGN by doing nothing more.
    """
    import signal

    def handler(signum, frame):
        try:
            first()
        except Exception:
            pass
        if callable(previous):
            previous(signum, frame)
        elif previous != signal.SIG_IGN:
            signal.signal(signum, signal.SIG_DFL)
            os.kill(os.getpid(), signum)
    return handler


def _install_scheduler_shutdown_hooks(app, scheduler):
    """Release the scheduler lock at exit and on SIGTERM, chained to the handler already installed (OPS-04).

    Installed once at boot, on the main thread, before any lock is taken, so the release also covers a lock this
    process takes later from a background thread (the reclaim thread, the schema gate). `signal.signal` only works on
    the main thread: the old code called it from the reclaim thread, where it raised ValueError into a bare
    `except: pass`, and that worker had no handler at all. Off the main thread only the `atexit` hook exists and the
    log says so. Returns True when the SIGTERM hook is in place.
    """
    import atexit
    import signal
    import weakref

    # Both hooks name the app only weakly. `atexit.register(fn, app, scheduler)` keeps the app, its scheduler, its
    # engine and every compiled statement of it alive until the interpreter exits: in production that is the one app
    # anyway, but every `create_app()` of a test run with the scheduler lock enabled stayed in memory that way
    # (TEST-HARNESS-07). A dead app has nothing left to release.
    app_ref = weakref.ref(app)
    try:
        scheduler_ref = weakref.ref(scheduler)
    except TypeError:  # None
        scheduler_ref = lambda: None  # noqa: E731

    def stop_scheduler():
        live_app = app_ref()
        if live_app is not None:
            _stop_scheduler_for_shutdown(live_app, scheduler_ref())

    atexit.register(stop_scheduler)
    if threading.current_thread() is not threading.main_thread():
        app.logger.warning("Scheduler shutdown hook: not on the main thread, so no SIGTERM handler; the lock is "
                           "released at exit or falls with its lease.")
        return False
    try:
        previous = signal.getsignal(signal.SIGTERM)
        signal.signal(signal.SIGTERM,
                      _chain_to_previous_handler(previous, stop_scheduler))
        # signal.signal() turns this back on; gunicorn turns it off so a SIGTERM does not break the system call an
        # in-flight request is in.
        signal.siginterrupt(signal.SIGTERM, False)
        return True
    except Exception as exc:
        app.logger.warning(f"Scheduler shutdown hook: SIGTERM handler not installed: {exc}")
        return False


class UnsupportedDatabase(RuntimeError):
    """DATABASE_URL names a backend this application no longer supports."""


def _require_postgresql_uri(db_uri):
    """PostgreSQL is the only supported backend (DB-01).

    There used to be a `sqlite:///dashboard.db` fallback here. It made a missing
    or misspelled DATABASE_URL look like a working boot: the app came up, wrote
    a fresh empty file next to the code, and only revealed itself later as
    missing data. Failing at startup is the point -- a configuration mistake
    should never be survivable by silently choosing a different database.

    The message deliberately carries no password: it is reconstructed from the
    URL's parts rather than echoed back.
    """
    from sqlalchemy.engine import make_url
    from sqlalchemy.exc import ArgumentError

    if not (db_uri or '').strip():
        raise UnsupportedDatabase(
            'DATABASE_URL is not set. This application requires PostgreSQL; '
            'there is no local-file fallback.')
    try:
        parsed = make_url(db_uri.strip())
    except ArgumentError as exc:
        raise UnsupportedDatabase(
            f'DATABASE_URL is not a valid database URL: {exc}') from None

    backend = parsed.get_backend_name()
    if backend != 'postgresql':
        raise UnsupportedDatabase(
            f'DATABASE_URL names the {backend!r} backend, which is not supported. '
            'This application requires PostgreSQL.')
    return parsed.render_as_string(hide_password=False)


def _proxy_hops(name):
    """Hop count from the environment for ProxyFix; 0 (off) when unset or invalid.

    SEC-03. Off by default: without a proxy in front, trusting X-Forwarded-For
    lets every client choose its own address. A deployment behind a proxy sets
    the number of proxies it trusts (production: Traefik, 1).
    """
    raw = os.environ.get(name, '').strip()
    if not raw:
        return 0
    try:
        hops = int(raw)
    except ValueError:
        hops = -1
    if hops < 0:
        logging.getLogger(__name__).warning("%s must be a non-negative integer; ProxyFix stays off for it.", name)
        return 0
    return hops


def create_app(embedded_scheduler=None):
    """The application factory.

    `embedded_scheduler` (OPS-03): None reads `DISABLE_SCHEDULER` as before (unset: the worker that takes the lock runs
    the scheduler); False never competes for the lock nor starts anything, True does even when the variable is set.
    Either way the function that registers the jobs and starts the scheduler is `app.extensions['secops_scheduler']`,
    which the scheduler process (services/scheduler_process.py) calls once it is the leader.
    """
    app = Flask(__name__)
    # SEC-03: behind the ingress the app saw the proxy, not the client: http instead
    # of https (request.is_secure, url_for(_external=True)) and the proxy's
    # address. ProxyFix reads X-Forwarded-For / -Proto for the configured number of
    # trusted hops, counting from the right, so an entry a client adds on the left
    # is never used. Host is kept by Traefik; port and prefix are not forwarded.
    x_for, x_proto = _proxy_hops('PROXY_FIX_X_FOR'), _proxy_hops('PROXY_FIX_X_PROTO')
    if x_for or x_proto:
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=x_for, x_proto=x_proto, x_host=0, x_port=0, x_prefix=0)
    # Required in production; checked below, once the database can say whether
    # this is production (services/app_mode.py).
    app.secret_key = os.environ.get("FLASK_SECRET_KEY")
    app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=30)
    
    # Secure Session Cookie Configuration
    app.config['SESSION_COOKIE_HTTPONLY'] = True
    app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
    
    # Security Headers
    @app.after_request
    def set_security_headers(response):
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'SAMEORIGIN'
        # Deprecated; `1; mode=block` itself enables an XS-leak in the browsers
        # that still honour it. OWASP Secure Headers: send 0 (SEC-01).
        response.headers['X-XSS-Protection'] = '0'
        response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
        response.headers['Permissions-Policy'] = 'geolocation=(), camera=(), microphone=()'
        response.headers.setdefault('Cross-Origin-Opener-Policy', 'same-origin')
        response.headers.setdefault('Cross-Origin-Resource-Policy', 'same-origin')
        if 'Content-Security-Policy' not in response.headers:
            response.headers['Content-Security-Policy'] = (
                "default-src 'self'; "
                "img-src 'self' data: https:; "
                "style-src 'self' 'unsafe-inline'; "
                "script-src 'self' 'unsafe-inline' 'unsafe-eval'; "
                "font-src 'self' data:; "
                "connect-src 'self'; "
                "frame-ancestors 'self';"
            )
        if app.config.get('APP_MODE_SECURITY_STRICT'):
            response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
        return response
    
    # Configure Logging
    logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
    logger = logging.getLogger(__name__)
    
    # Database Configuration
    db_uri = _require_postgresql_uri(os.environ.get("DATABASE_URL"))
    app.config['SQLALCHEMY_DATABASE_URI'] = db_uri
    app.config['SQLALCHEMY_BINDS'] = {}

    # Engine options (OPS-01): 30-minute recycle, client TCP keepalives, 8 + 12 per worker.
    from services.db_connection_service import engine_options
    app.config['SQLALCHEMY_ENGINE_OPTIONS'] = engine_options(os.environ)
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    
    # Constants
    # Constants
    # The environment variable only: there is no built-in GitLab address (INTG-03, U2). Readers take the `GITLAB_URL`
    # setting first through SettingsService (services/integrations/connections.legacy_gitlab_url).
    app.config['GITLAB_URL'] = os.environ.get("GITLAB_URL", "").rstrip('/')
    app.config['GITLAB_API_TOKEN'] = os.environ.get("GITLAB_API_TOKEN")
    # App Public URL for Links
    app.config['DASHBOARD_URL'] = os.environ.get("DASHBOARD_URL", "").rstrip('/')
    
    # Initialize Extensions
    db.init_app(app)

    # Initialize Settings Service
    from services.settings_service import SettingsService
    settings_service = SettingsService(app)
    app.config['SETTINGS_SERVICE'] = settings_service

    # Application Mode (services/app_mode.py). Behaviour -- emails, chat -- reads
    # it database-first on every use; app.config['APP_MODE'] is the boot value,
    # kept for the cache namespace. The security posture is fixed here: strict
    # when the environment or the database says production, never relaxed by the
    # database, and decided by the environment alone when the database cannot
    # be read.
    from services import app_mode
    from services.db_connection_service import register_session_settings
    from services.settings_service import forget_request_memo

    @app.teardown_request
    def _end_settings_memo(_exc):
        # PERF-02: the settings memo lives on `g` and must end with its request. A request run inside an app context
        # that outlives it (a test, a CLI command) shares that context's `g`, so without this the memo carried over to
        # the next request and hid a setting written in between.
        forget_request_memo()

    with app.app_context():
        # PERF-02: `SET jit = off` on every connection this engine opens, before the first one is used.
        register_session_settings(db.engine)
        # OSS-01 G12: the boot settings below (APP_MODE, the exclusion lists, SIEM) are read before create_all(). On an
        # empty database every one of those reads failed with `relation "system_setting" does not exist`: six ERROR
        # lines per worker, and as many in PostgreSQL's log, on a healthy first start. One catalogue read asks first;
        # when the table is not there, the settings service answers from the environment without a statement until
        # create_all() below. An installation whose table exists gets this one statement per boot and nothing else.
        settings_table_present = settings_service.note_table_presence()
        app.config['APP_MODE'] = app_mode.current_mode(settings_service)
        security_strict = app_mode.security_strict(read_database=settings_table_present)
        db.session.remove()
    app.config['APP_MODE_SECURITY_STRICT'] = security_strict
    if not app.secret_key:
        if security_strict:
            raise RuntimeError("FLASK_SECRET_KEY environment variable is REQUIRED in production mode.")
        app.secret_key = "dev-only-insecure-key-not-for-production"
        logger.warning("Using insecure development secret key. Set FLASK_SECRET_KEY for production.")
    if security_strict:
        app.config['SESSION_COOKIE_SECURE'] = True
    
    # Excluded Product Types & Included Projects (Dynamic)
    # These will be fetched from SettingsService which fallbacks to Env vars
    with app.app_context():
        # Inject settings into config for backward compatibility where needed, 
        # but preferred way is to use settings_service.get()
        from services.project_policy_service import ProjectPolicyService
        app.config['EXCLUDED_TYPES'], app.config['INCLUDED_PROJECTS'] = \
            ProjectPolicyService.get_exclusion_settings(settings_service)
        app.config['PROJECT_POLICY_SERVICE'] = ProjectPolicyService


    # SIEM Forwarding
    with app.app_context():
        try:
            from services.siem_service import init_siem
            init_siem(app)
        except Exception:
            pass

    # Email Configuration
    # AIR-01 part 5: no server means mail is not configured; no public host is assumed (email_service).
    app.config['MAIL_SERVER'] = os.environ.get('MAIL_SERVER', '')
    app.config['MAIL_PORT'] = int(os.environ.get('MAIL_PORT', 587))
    app.config['MAIL_USE_TLS'] = parse_bool(os.environ.get('MAIL_USE_TLS'), True, key='MAIL_USE_TLS')
    app.config['MAIL_USERNAME'] = os.environ.get('MAIL_USERNAME')
    app.config['MAIL_PASSWORD'] = os.environ.get('MAIL_PASSWORD')
    app.config['MAIL_DEFAULT_SENDER'] = os.environ.get('MAIL_DEFAULT_SENDER', app.config['MAIL_USERNAME'] or 'noreply@localhost')
    
    from flask_mail import Mail
    mail = Mail(app)
    app.config['MAIL'] = mail
    
    # CSRF Protection
    csrf = CSRFProtect(app)
    
    # Caching Configuration
    # Use Valkey/Redis in production (VALKEY_URL / CACHE_REDIS_URL / REDIS_URL), fallback to simple in-memory cache
    from services.cache_scope_service import cache_key_prefix
    redis_url = os.environ.get('VALKEY_URL') or os.environ.get('CACHE_REDIS_URL') or os.environ.get('REDIS_URL')
    cache_config = {
        'CACHE_TYPE': 'redis' if redis_url else 'SimpleCache',
        'CACHE_DEFAULT_TIMEOUT': 60,  # 1 minute default TTL
        # Every key carries the database it describes, so two databases behind one Valkey never share an entry.
        'CACHE_KEY_PREFIX': cache_key_prefix(db_uri),
    }
    if redis_url:
        cache_config['CACHE_REDIS_URL'] = redis_url
    app.config.from_mapping(cache_config)
    cache = Cache(app)
    app.config['CACHE'] = cache
    # PERF-1: a commit that changes what the product aggregate reads moves its cache generation on.
    from services.products_cache import install as install_products_cache_hook
    install_products_cache_hook()

    # Server-Side Sessions (Redis) — the default Flask session is a signed
    # client-side cookie, capped at ~4KB by browsers. session['id_token']
    # (routes/auth.py, needed for Keycloak RP-initiated logout's
    # id_token_hint) is a raw OIDC JWT that grows with a user's group/role
    # claims; for users in many Keycloak groups this pushed the cookie past
    # the limit, the browser silently dropped it, and the next request came
    # in unauthenticated — a random, unexplained logout. Falls back to the
    # default cookie session when Redis isn't configured (local dev).
    if redis_url:
        import redis as redis_lib
        app.config['SESSION_TYPE'] = 'redis'
        # A store that accepts the connection and never answers must not hold a worker: the same bounds as the
        # scheduler lock client. A timeout is a `TimeoutError`, which the guard below treats as "signed out".
        app.config['SESSION_REDIS'] = redis_lib.Redis.from_url(
            redis_url, socket_connect_timeout=SESSION_STORE_CONNECT_TIMEOUT_SECONDS,
            socket_timeout=SESSION_STORE_SOCKET_TIMEOUT_SECONDS)
        app.config['SESSION_KEY_PREFIX'] = 'secops_session:'
        app.config['SESSION_USE_SIGNER'] = True
        app.config['SESSION_PERMANENT'] = True
        from flask_session import Session
        Session(app)
        # See _build_markup_safe_serializer's docstring: flask-session's
        # MsgSpecSerializer can't encode markupsafe.Markup, which a few
        # flash() calls in this app intentionally use.
        app.session_interface.serializer = _build_markup_safe_serializer(
            app, {'app': app, 'format': app.config.get('SESSION_SERIALIZATION_FORMAT', 'msgpack')}
        )
        # An unreachable or restarting store is "signed out", not a 500 (utils/session_store_guard.py).
        from utils.session_store_guard import guard_session_store
        guard_session_store(app.session_interface)


    with app.app_context():
        # Create all tables in the consolidated database.
        #
        # This is a schema write too, not just migrations: create_all() adds any
        # table a model declares but the database lacks. SKIP_MIGRATIONS=1 (see
        # the migration block below) therefore has to gate this as well, or a
        # read-only script would still create tables in whatever database
        # DATABASE_URL points at.
        try:
            if os.getenv('SKIP_MIGRATIONS', '0') != '1':
                db.create_all()
        except Exception as e:
            if "already exists" in str(e):
                # Silently suppress race condition when multiple workers start simultaneously.
                # PostgreSQL raises UniqueViolation when two workers try to CREATE TABLE at once —
                # this is harmless; the table was already created by the first worker.
                logger.debug(f"Table already exists (multi-worker race), skipping: {e}")
            else:
                logger.error(f"Database creation error: {e}")
                raise e
        # OSS-01 G12: from here on every settings read is sent, whatever the check at the top of the boot saw.
        settings_service.table_absent = False
        # Initialize Findings Service
        findings_service = FindingsService(db.session)
        app.config['FINDINGS_SERVICE'] = findings_service
        app.config['DOJO_SERVICE'] = findings_service
        
        # The GitLab bridge (INTG-03 part C2): the GitLab the legacy settings name (`GITLAB_URL`, else the environment
        # value below), served by the saved connection that took its host or by the virtual connection built from
        # `GITLAB_URL` + `GITLAB_API_TOKEN`. Its requests go through that connection's IntegrationHttp; without an
        # address it is "not configured" and sends nothing. Other connections get their own GitLabService
        # (`services.gitlab_service.service_for`).
        from services.gitlab_service import GitLabService
        app.config['GITLAB_SERVICE'] = GitLabService(
            settings_service=settings_service,
            default_url=app.config['GITLAB_URL']
        )

        # Initialize Keycloak Service (for admin group management)
        from services.keycloak_service import KeycloakService
        app.config['KEYCLOAK_SERVICE'] = KeycloakService(
            settings_service=settings_service
        )

    # Setup OAuth and Login Manager
    setup_oauth(app)
    login_manager = LoginManager()
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"

    from services import demo_mode

    @login_manager.user_loader
    def load_user(user_id):
        user = db.session.get(User, user_id)
        # ACCESS-S3: the role is read on every request, so an account an administrator deactivates while its owner is
        # signed in is anonymous from the next request on (sign-in refuses it the same way, routes/auth.py). Its grant
        # rows stay; the access resolvers also answer nothing for it (services/access_service.py).
        if user is not None and user.role == 'deactivated':
            # The session forgets the person too, so activating the account again does not bring an old cookie back.
            from flask import has_request_context, session as flask_session
            if has_request_context():
                flask_session.pop('_user_id', None)
                flask_session.pop('_fresh', None)
            return None
        # SITE-01: the shared account of a public demo reads more than its stored role; everybody else is `user` as it is.
        return demo_mode.account_for_request(user)

    # Interface language. BABEL_DEFAULT_LOCALE is only the last resort: the
    # admin's DEFAULT_LOCALE and the user's own choice are applied by
    # select_locale (services/locale_service.py, docs/i18n.md).
    from flask_babel import Babel
    from services.locale_service import select_locale
    app.config['BABEL_DEFAULT_LOCALE'] = 'en'
    app.config['BABEL_TRANSLATION_DIRECTORIES'] = os.path.join(app.root_path, 'translations')
    Babel(app, locale_selector=select_locale)

    # Register Blueprints
    app.register_blueprint(auth_bp, url_prefix='/auth')
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(projects_bp)
    app.register_blueprint(notes_bp)
    app.register_blueprint(performance_bp)
    app.register_blueprint(config_bp)
    app.register_blueprint(reports_bp)
    app.register_blueprint(developer_bp)
    app.register_blueprint(teams_bp)
    
    from routes.renovate import renovate_bp
    from routes.api import api_bp
    from routes.api_v2 import api_v2_bp
    from routes.api_v3 import api_v3_bp
    from routes.branding import branding_bp
    from routes.standards import standards_bp
    from routes.manual_scans import manual_scans_bp
    from routes.cve import cve_bp
    from routes.cwe import cwe_bp
    from routes.internal_advisories import internal_advisories_bp
    from routes.oss_licence_policy import oss_licence_policy_bp
    from routes.preferences import preferences_bp
    from routes.profile import profile_bp
    from routes.my_tokens import my_tokens_bp
    from routes.scan_runners import scan_runners_bp
    from routes.hints import hints_bp
    from routes.whats_new import whats_new_bp
    from routes.locale_prompt import locale_prompt_bp
    from routes.dast_routing import dast_routing_bp
    from routes.help import help_bp
    from routes.userdocs import userdocs_bp
    from routes.integration import integration_bp
    from routes.retro import retro_bp
    from routes.relocated_risk import relocated_risk_bp
    from routes.components import components_bp
    from routes.upgrade_plan import upgrade_plan_bp
    from routes.ci_upload_health import ci_upload_health_bp
    from routes.scan_deletion import scan_deletion_bp
    from routes.scan_definitions import scan_definitions_bp
    from routes.onboarding import onboarding_bp
    from routes.setup import setup_bp
    from routes.data_sources import data_sources_bp
    from routes.integration_connections import integration_connections_bp
    from routes.ai_gateway import ai_gateway_bp
    from routes.integration_webhooks import integration_webhooks_bp
    from routes.issue_bindings import issue_bindings_bp
    from routes.issue_rules import issue_rules_bp
    from routes.issue_target_defaults import issue_target_defaults_bp
    from routes.issue_target_approvals import issue_target_approvals_bp
    from routes.issue_target_preview import issue_target_preview_bp
    from routes.scope import scope_bp
    from routes.runner_api import runner_api_bp
    app.register_blueprint(renovate_bp)
    app.register_blueprint(api_bp)
    app.register_blueprint(api_v2_bp)
    app.register_blueprint(api_v3_bp)
    app.register_blueprint(branding_bp)
    app.register_blueprint(standards_bp)
    app.register_blueprint(manual_scans_bp)
    app.register_blueprint(help_bp)
    # DOCS-INFRA-01: the user guide's static site under /docs/, behind sign-in.
    app.register_blueprint(userdocs_bp)
    # DOCS-INFRA-03: the Help button's endpoint -> guide page map, read once here (never per request). A map that
    # does not validate is logged and left empty: Help then opens the guide's start page, and the routes-map test
    # fails the build.
    try:
        from services.userdocs_links import load_routes
        app.config['USERDOCS_ROUTES'] = load_routes()
    except Exception as exc:  # noqa: BLE001 - the dashboard must boot without its Help map
        logger.error("userdocs/routes.yml not loaded; Help opens the guide's start page: %s", exc)
        app.config['USERDOCS_ROUTES'] = {}
    app.register_blueprint(integration_bp)
    app.register_blueprint(cve_bp)
    app.register_blueprint(cwe_bp)
    app.register_blueprint(internal_advisories_bp)   # INV-03 part 2
    app.register_blueprint(oss_licence_policy_bp)   # LIC-01 part 1
    app.register_blueprint(preferences_bp)
    app.register_blueprint(profile_bp)   # PROFILE-01
    app.register_blueprint(my_tokens_bp)  # TOK-SELF-01: a person's own API tokens
    app.register_blueprint(scan_runners_bp)  # RUNNER-01 part 1.2: Settings > Runners
    # Before whats_new_bp: after-request handlers run in reverse order, and the hint placeholder must see whether
    # the what's-new window was placed on the same page (routes/hints.py).
    app.register_blueprint(hints_bp)
    app.register_blueprint(whats_new_bp)
    # After both (I18N-11): its after-request handler must run first, so the language dialog's placeholder is already
    # in the page when the what's-new window and the hints decide whether to add theirs.
    app.register_blueprint(locale_prompt_bp)
    app.register_blueprint(retro_bp)
    app.register_blueprint(dast_routing_bp)
    app.register_blueprint(relocated_risk_bp)
    app.register_blueprint(components_bp)
    app.register_blueprint(upgrade_plan_bp)
    app.register_blueprint(ci_upload_health_bp)
    app.register_blueprint(scan_deletion_bp)
    app.register_blueprint(scan_definitions_bp)
    app.register_blueprint(onboarding_bp)
    app.register_blueprint(setup_bp)  # ONBOARD-01 part A: Administration > Setup checklist
    app.register_blueprint(data_sources_bp)
    app.register_blueprint(integration_connections_bp)
    app.register_blueprint(ai_gateway_bp)
    app.register_blueprint(integration_webhooks_bp)
    app.register_blueprint(issue_bindings_bp)
    app.register_blueprint(issue_rules_bp)
    app.register_blueprint(issue_target_preview_bp)   # ISSUE-AUTOBIND-01 B: /config/issue-targets
    app.register_blueprint(issue_target_defaults_bp)   # ISSUE-AUTOBIND-01 C: /config/issue-target-default/...
    app.register_blueprint(issue_target_approvals_bp)  # ISSUE-AUTOBIND-01 D: /config/issue-target-approvals/...
    app.register_blueprint(scope_bp)   # SELECTOR-STD-01: /scope/options, the search behind ui.scope_select
    app.register_blueprint(runner_api_bp)   # RUNNER-01 part 1.3: /api/runner/v1, the pull runner's endpoints
    # PROD-05 (K18 b): the licence page, and the hook that sends everything else there while the installation has no
    # valid licence. The hook returns on its first line unless SECOPS_LICENCE_REQUIRED is set (services/licence_gate.py).
    from routes.licence import licence_bp
    from services import licence_gate as _licence_gate
    app.register_blueprint(licence_bp)
    _licence_gate.register(app)
    # PROD-05-F2: `flask licence install <file>` / `flask licence status` (services/licence_cli.py).
    from services import licence_cli as _licence_cli
    _licence_cli.register(app)
    # RUNNER-01 part 2.3: `flask scan-runner create` (services/scan_runner_cli.py), the first runner without a page.
    from services import scan_runner_cli as _scan_runner_cli
    _scan_runner_cli.register(app)
    # SEC-24 part A3: `flask settings-secrets status | seal | unseal | forget` (services/settings_secrets_cli.py).
    from services import settings_secrets_cli as _settings_secrets_cli
    _settings_secrets_cli.register(app)

    from services.rate_limiter import init_rate_limiter, limiter
    init_rate_limiter(app)

    # Our own 403 / 404 / 500 pages (ERR-01); JSON for API and XHR requests.
    from routes.errors import register_error_pages
    register_error_pages(app)

    # KC-03: a read-only role (manager) gets 403 for every non-GET request outside a fixed allow-list. Registered to
    # run first among the before-request handlers (services/read_only_guard.py).
    from services import read_only_guard
    read_only_guard.register(app)
    # SITE-01: what the shared demo account is sent never names another account (nothing without DEMO_SHARED_ACCOUNT).
    app.after_request(demo_mode.mask_response)

    csrf.exempt(api_bp)
    csrf.exempt(api_v2_bp)
    csrf.exempt(api_v3_bp)
    # RUNNER-01: a pull runner's machine POSTs, authorized by its runner token in the body.
    csrf.exempt(runner_api_bp)
    # The runner callback is a machine POST authorized by its job-scoped
    # credential. Exempted by view location: `CSRFProtect.exempt` records the
    # view on the instance it is called on, and this is the app's instance.
    csrf.exempt('routes.manual_scans.submit_report')
    # INTG-09 part D: a provider's webhook delivery is a machine POST authorized by its signature (or Azure's basic
    # credential) against the connection's own secret; no session, no CSRF token.
    csrf.exempt('routes.integration_webhooks.receive')

    # Healthcheck
    @app.route('/health')
    @limiter.exempt
    def health():
        return {"status": "healthy", "timestamp": datetime.now(timezone.utc).isoformat()}, 200

    # Readiness (OPS-04): 200 only once the database has every migration this code knows, or the wait for it is
    # over (services/migration_service.py: SchemaGate). A worker that lost the migration lock at boot answers 503
    # here while its sibling is still migrating, so a rollout does not send traffic to new code on an old schema.
    # The liveness probe stays on /health: a container waiting for the schema is alive, and restarting it would
    # abort the migration a sibling worker in it is running.
    @app.route('/ready')
    @limiter.exempt
    def ready():
        gate = app.extensions.get('schema_gate')
        passed = gate is None or gate.refresh(max_age=1.0)
        body = {"status": "ready" if passed else "not_ready", "timestamp": datetime.now(timezone.utc).isoformat()}
        if gate is not None:
            body.update(gate.status())
        return body, (200 if passed else 503)

    # Context Processors
    @app.context_processor
    def inject_global_vars():
        from datetime import date, timedelta
        from services.locale_service import format_ldate
        # Generate last 24 months for the dropdown
        months = []
        now = datetime.now(timezone.utc)
        curr_y, curr_m = now.year, now.month
        for i in range(24):
            m = curr_m - i
            y = curr_y
            while m <= 0:
                m += 12
                y -= 1
            month_val = f"{y}-{m:02d}"
            month_label = format_ldate(date(y, m, 1), 'yMMMM')
            months.append({'value': month_val, 'label': month_label})

        # Resolve current user's Native App User ID for profile link
        _current_user_native_id = None
        from flask import has_request_context
        if has_request_context() and current_user and getattr(current_user, 'is_authenticated', False):
            try:
                from services.findings_service import find_native_user_by_email
                _native_user = find_native_user_by_email(db.session, current_user.email)  # LOGIN-07-F1: ignores case
                _current_user_native_id = _native_user.id if _native_user else None
            except Exception:
                pass

        # Personal queue count for the sidebar badge: /my-queue's own total (BUG-01). The query that stood
        # here joined through the legacy engagement and named a column NativeProject does not have; `except:
        # pass` hid the error and the badge never showed. A failure still only hides the badge, but it is logged,
        # and the session is rolled back so the rest of the request can use it.
        my_queue_count = 0
        if has_request_context() and current_user and getattr(current_user, 'is_authenticated', False):
            try:
                from routes.dashboard import my_queue_count as _my_queue_count
                my_queue_count = _my_queue_count(current_user, app.config['DOJO_SERVICE'])
            except Exception:
                app.logger.exception("Sidebar my-queue count failed for user %s", getattr(current_user, 'id', None))
                db.session.rollback()

        from services.branding_service import BrandingService
        from services.product_identity import LICENCE_NAME
        branding = BrandingService.get_branding_context()

        # INT-03 part 6: the licence band above every page (K10 = 1), for a signed-in person only: a render without a
        # request (a mail, a report) never pays for it. Its inputs come from the shared cache (a warm cache costs no
        # query); the role and the text are applied after that read, so no text is cached. A failure hides the band
        # and is logged; the session is rolled back only after a database error, which leaves nothing to keep.
        intel_band = None
        if has_request_context() and current_user and getattr(current_user, 'is_authenticated', False):
            try:
                from services.licence_service import intel_band as _intel_band
                intel_band = _intel_band(current_user)
            except Exception as exc:
                app.logger.exception("Licence band failed for user %s", getattr(current_user, 'id', None))
                from sqlalchemy.exc import SQLAlchemyError
                if isinstance(exc, SQLAlchemyError):
                    db.session.rollback()

        from flask_babel import get_locale
        from services.locale_service import LOCALE_NAMES, SUPPORTED_LOCALES
        _user_locale = None
        if has_request_context() and current_user and getattr(current_user, 'is_authenticated', False):
            _user_locale = getattr(current_user, 'locale', None)

        # KC-03: the two questions a menu asks about a role, answered once from utils/roles (not spelled as role
        # tuples in the template). False for an anonymous render.
        from utils.roles import is_read_only as _is_read_only, reads_everything as _reads_everything
        _signed_in = has_request_context() and current_user and getattr(current_user, 'is_authenticated', False)

        return dict(
            current_user=current_user,
            # SITE-01: the public demo's card asking for a star; None for every account but the shared one.
            demo_ask=demo_mode.ask_card(current_user) if _signed_in else None,
            reads_everything=bool(_signed_in and _reads_everything(current_user)),
            read_only_role=bool(_signed_in and _is_read_only(current_user)),
            # No dashboard_url here (SET-05): it was the boot value, so a URL set on the
            # settings page never reached the one page link that used it, and reading the
            # setting on every render for one link is the wrong trade. finding_details
            # passes it; emails and reports pass their own.
            app_version=get_app_version(),
            my_queue_count=my_queue_count,
            available_months=months,
            now=datetime.now,
            timedelta=timedelta,
            current_user_native_id=_current_user_native_id,
            site_name=branding['site_name'],
            header_html=branding['header_html'],
            footer_html=branding['footer_html'],
            # OSS-01 R-02 (AGPL section 13): the footer's licence name and "Source code" link ('' = no link).
            licence_name=LICENCE_NAME,
            source_code_url=branding.get('source_url') or '',
            # The website link of the header, the footer and the sign-in page ('' = no link).
            website_url=branding.get('website_url') or '',
            has_custom_logo=branding['has_custom_logo'],
            has_custom_favicon=branding['has_custom_favicon'],
            intel_band=intel_band,
            current_locale=str(get_locale() or 'en'),
            default_locale=branding.get('default_locale') or 'en',
            supported_locales=SUPPORTED_LOCALES,
            locale_names=LOCALE_NAMES,
            user_locale=_user_locale,
        )

    # Sprite yolu bir Jinja GLOBAL'i olarak veriliyor, context processor
    # değişkeni olarak değil: partials/components.html ve partials/icons.html
    # `{% from ... import %}` ile BAĞLAMSIZ import ediliyor, o yüzden
    # app_version gibi context processor değişkenleri makro gövdesinde
    # görünmüyor. Jinja global'leri görünüyor.
    # url_for() kullanmıyor bilerek: makrolar request context'i olmayan
    # yerlerden de render ediliyor (makro birim testleri, render_template_string).
    # static_url_path uygulama nesnesinde duruyor, bağlam gerektirmiyor.
    @app.template_global()
    def sprite_url():
        return asset_url('icons/lucide.svg')

    # Aynı gerekçeyle global: asset_url() bağlamsız import edilen makroların
    # içinden de çağrılabilmeli. Sürüm artık dosyanın kendi içerik hash'i;
    # get_app_version() yalnız GÖSTERİM içindir (topbar rozeti, changelog
    # başlığı) ve cache-busting için kullanılmamalıdır -- gerekçesi
    # utils/helpers.get_asset_version'ın başında yazılı.
    # CVP-02: bir değer ancak geçerli bir CVE id'siyse /cve/ linki alır; href
    # normalize edilmiş id'yi taşır. Serbest metin (elle açılan bulgu) bir
    # "CVE-../.." değeriyle /cve/ dışına link üretemesin diye. Global, çünkü
    # cve_link makrosu bağlamsız import ediliyor.
    # ADV-12: GitHub advisory id'leri (GHSA-…) de aynı kuralla /cve/ linki alır.
    @app.template_global()
    def cve_page_id(value):
        from services.cve_page_service import normalize_page_id
        return normalize_page_id(value)

    # CVP-09: a value is a CWE number only when it normalizes to one (`89`, `CWE-89`); the page link carries the
    # number, never the stored text, so free text from a hand-made finding cannot make a link out of /cwe/.
    @app.template_global()
    def cwe_page_number(value):
        from services.cwe_page_service import normalize_cwe_id
        return normalize_cwe_id(value) if isinstance(value, str) else None

    @app.template_global()
    def asset_url(filename):
        return f"{app.static_url_path}/{filename}?v={get_asset_version(filename, app.static_folder)}"

    # OPS-02 R15: a template that says when a job runs takes the time from the timetable ('05:15'), so the text
    # cannot drift from the scheduler again.
    @app.template_global()
    def schedule_clock(job_id):
        from services.schedule import clock
        return clock(job_id)

    # Kenar çubuğu bağlantıları için: topbar'daki ay kapsamı seçicisi her
    # sayfada duruyor ama 41 nav öğesinden yalnızca 3'ü ?month'u taşıyordu,
    # yani kapsam seçip başka bir sayfaya geçmek onu sessizce düşürüyordu.
    # Kaynağı request.args — current_month'u yalnız 4 rota şablona veriyor.
    @app.template_global()
    def nav_url(endpoint, **values):
        from flask import has_request_context, request, url_for
        if has_request_context() and 'month' not in values:
            month = request.args.get('month')
            if month:
                values['month'] = month
        return url_for(endpoint, **values)

    # NAV-01: the sidebar menu for this request, from the registry (services/navigation.py). The two role answers
    # are the context processor's, passed in by templates/partials/sidebar.html.
    @app.template_global()
    def sidebar_sections(read_only_role=False, reads_everything=False, badges=None):
        from services.navigation import build_sidebar, current_state
        return build_sidebar(current_state(read_only_role, reads_everything), badges)

    # NAV-01 part 3 (K4): the links of the sidebar footer's icon row (Data sources), from the same registry.
    @app.template_global()
    def sidebar_footer_links(read_only_role=False, reads_everything=False):
        from services.navigation import build_footer, current_state
        return build_footer(current_state(read_only_role, reads_everything))

    # DOCS-INFRA-03: the Help button. `doc_url()` is the guide page for the current page (or for `endpoint`), in the
    # reader's language; `view_args` override the request's (`doc_url('config.settings', category='mail')`). An
    # endpoint the map (userdocs/routes.yml) does not name gets the guide's start page.
    @app.template_global()
    def doc_url(endpoint=None, anchor=None, **view_args):
        from flask import request
        from routes.userdocs import reader_language
        from services.userdocs_links import endpoint_href
        if endpoint is None:
            endpoint = request.endpoint
            view_args = {**(request.view_args or {}), **view_args}
        return endpoint_href(app.config.get('USERDOCS_ROUTES') or {}, endpoint, reader_language(), anchor, view_args)

    # DOCS-INFRA-03: a fixed guide page ('findings/finding-page#status'), for a What's new entry or a hint. None for
    # a path of the wrong shape, so the template draws no link.
    @app.template_global()
    def doc_page_url(path):
        from routes.userdocs import reader_language
        from services.userdocs_links import page_href
        return page_href(reader_language(), path)

    # I18N-06: base.html'deki #i18nMessages bloğu; SecOps.t metinleri buradan okur.
    @app.template_global()
    def js_messages():
        from services import locale_service
        return locale_service.js_messages()

    @app.template_global()
    def resolve_taxonomy(code_or_tag):
        from services.taxonomy_service import TaxonomyService
        return TaxonomyService.resolve(code_or_tag)

    @app.template_global()
    def owasp_summary(version, code):
        # OWASP-09b: the finding card shows the guide's own summary, translated at render time.
        from services.standards_data import localized_summary
        return localized_summary(version, code)

    @app.template_global()
    def verify_owasp_claim(cwe_val, tag_or_code):
        from services.taxonomy_service import TaxonomyService
        return TaxonomyService.verify_claim(cwe_val, tag_or_code)

    # Scheduler
    #
    # Every cron hour is Turkey time (services/schedule.py: TIMEZONE). Without this the scheduler used the
    # container's local zone -- UTC, since nothing sets TZ in .docker/ or .k8s/
    # -- so jobs commented "23:00 Turkey time" actually fired at 02:00 the next
    # morning. Turkey has been on a fixed UTC+3 since 2016 with no DST, so a
    # named zone here has no seasonal surprises.
    from services.schedule import TIMEZONE as SCHEDULER_TIMEZONE
    app.config.setdefault('SCHEDULER_TIMEZONE', SCHEDULER_TIMEZONE)
    scheduler = APScheduler()
    scheduler.init_app(app)
    
    # Lock Mechanism to prevent multiple workers from running scheduler
    import fcntl
    
    # Database Migrations — run on every worker startup (idempotent, lock-free).
    #
    # SKIP_MIGRATIONS=1 lets a read-only one-off script (e.g.
    # the maintainers' one-off score-repair script's dry run) build the app for its models and
    # session WITHOUT silently migrating whatever DATABASE_URL happens to point
    # at. Booting the factory to *read* a database must not be a schema change:
    # that exact surprise applied two migrations to a shared dev Postgres during
    # a dry run.
    if os.getenv('SKIP_MIGRATIONS', '0') != '1':
        try:
            from services import migration_service
            # MIG-01: a migration blocked past the boot's retry budget by another transaction's lock stops the run
            # (nothing after it runs out of order); this process then keeps retrying in the background until the
            # schema is current, under the same advisory lock, instead of waiting for a restart.
            if migration_service.run_migrations(app) == migration_service.RUN_LOCK_TIMEOUT:
                migration_service.start_lock_timeout_retry(app)
        except Exception as e:
            app.logger.error(f"Failed to run database migrations: {e}")
    else:
        app.logger.info("SKIP_MIGRATIONS=1 — skipping startup migrations.")

    # The schema gate (OPS-04). run_migrations takes `pg_try_advisory_lock`: one worker migrates, the others skip
    # without waiting and used to serve, report ready and take the scheduler lock on whatever schema the migrating
    # worker had reached. /ready and the scheduler decision below ask this gate instead: `passed` once
    # migration_history lists every migration this code knows, or once SCHEMA_WAIT_SECONDS are over. It reads the
    # database only when asked, so nothing blocks the boot (gunicorn's --timeout 120 kills a worker that does).
    from services.migration_service import SchemaGate
    app.extensions['schema_gate'] = SchemaGate(app)

    # Distributed Lock (Valkey/Redis) or Local File Lock to prevent duplicate schedulers in multi-worker / multi-pod environments
    # DISABLE_SCHEDULER lets one-off scripts (e.g. sync_dd.py) use create_app() for db/model
    # access without starting background jobs — those poll for real GitLab/email side effects
    # that must not fire against a mid-migration database.
    # OPS-03: the web pods of a deployment whose scheduler runs in its own process set it too (K7), and so does that
    # process itself before it loads this module (services/scheduler_process.py).
    if embedded_scheduler is None:
        disable_scheduler = os.environ.get('DISABLE_SCHEDULER', '').lower() in ('1', 'true', 'yes')
    else:
        disable_scheduler = not embedded_scheduler
    from services import scheduler_runtime

    def _compete_for_scheduler_lock():
        """One non-blocking try for the scheduler lock, now. Returns True when this process holds it.

        Runs on the boot path when the schema is current, or from the schema gate's thread once it is (OPS-04).
        A Valkey/Redis lock another process holds is retried in the background forever (`_reclaim_lock_in_background`);
        the file lock is the fallback for when Valkey cannot be consulted at all.
        """
        lock_acquired = False
        # True only when Redis itself is reachable and authoritatively reports
        # another holder already has the lock — as opposed to Redis being
        # unreachable/erroring. This distinction matters: a worker process that
        # loses the Redis race must NOT then also try the local file lock,
        # since a sibling worker in the same pod/container that DID win the
        # Redis lock never touches the file lock at all (it doesn't need to) —
        # leaving it free for every losing worker to independently grab, each
        # starting its own scheduler and double-firing every job. The file lock
        # is a fallback for when Redis can't be consulted at all, not a second
        # vote to take when Redis already gave a clear answer.
        redis_lock_contested = False
        redis_url = None if disable_scheduler else (os.environ.get('VALKEY_URL') or os.environ.get('CACHE_REDIS_URL') or os.environ.get('REDIS_URL'))

        if redis_url:
            try:
                import redis
                # Only the two timeouts, and only on this client: the cache and the session keep the library's
                # defaults. The numbers are explained at SCHEDULER_LOCK_SOCKET_TIMEOUT_SECONDS.
                r_client = redis.Redis.from_url(
                    redis_url,
                    socket_connect_timeout=SCHEDULER_LOCK_CONNECT_TIMEOUT_SECONDS,
                    socket_timeout=SCHEDULER_LOCK_SOCKET_TIMEOUT_SECONDS)
                # thread_local=False: redis-py's Lock stores its token in
                # threading.local() by default, so the SAME Lock object can't be
                # extended/released from a different thread than the one that
                # acquired it — but the heartbeat below runs in its own daemon
                # thread. Without this, every extend() raises
                # "'_thread._local' object has no attribute 'token'".
                redis_lock = r_client.lock(scheduler_runtime.LOCK_KEY, timeout=scheduler_runtime.LOCK_LEASE_SECONDS,
                                           thread_local=False)

                # Start heartbeat daemon thread to keep Redis lock active. Defined
                # up front (not just on the immediate-success path below) so the
                # background reclaim thread further down can reuse it too.
                def lock_heartbeat():
                    import time
                    while getattr(app, '_lock_active', True):
                        time.sleep(20)
                        try:
                            if hasattr(redis_lock, 'extend'):
                                redis_lock.extend(60, replace_ttl=True)
                        except Exception as e:
                            # extend() raising "not owned" means the lock's
                            # TTL already lapsed in Redis (transient outage,
                            # or this process was stalled past the 60s
                            # lease) — retrying extend() forever on a lock
                            # we no longer hold just repeats this warning
                            # every 20s without fixing anything. Try to
                            # reclaim it once; if another process has since
                            # taken it, this process MUST stop running
                            # scheduled jobs, or two processes end up firing
                            # the same jobs (the "double-fire" the Job
                            # Health panel watches for).
                            app.logger.warning(f"Failed to extend Redis scheduler lock, attempting to reacquire: {e}")
                            if not getattr(app, '_lock_active', True):
                                # The lock is being given back (SIGTERM, exit): taking it again here would
                                # leave a dying process holding it for a full lease.
                                break
                            if _try_reacquire_scheduler_lock(redis_lock):
                                app.logger.info("Reacquired Redis scheduler lock.")
                            else:
                                app.logger.error(
                                    "Lost the Redis scheduler lock and could not reacquire it "
                                    "(another worker/pod likely holds it now) — stopping this "
                                    "process's scheduler to avoid running jobs twice."
                                )
                                app._lock_active = False
                                try:
                                    scheduler.shutdown(wait=False)
                                except Exception as shutdown_err:
                                    app.logger.error(f"Error shutting down scheduler after lock loss: {shutdown_err}")

                # Fast, non-blocking check. A blocking wait here (previously
                # blocking_timeout=65, to reclaim a lock abandoned by a process
                # killed mid-deploy) can't tell "abandoned" apart from "actively
                # held by a live sibling worker" — so it made EVERY losing worker
                # block for the full 65s on EVERY normal boot, not just the rare
                # abandoned-lock case. Confirmed live: 3 of 4 gunicorn workers
                # took ~80s just to get past this line before they could start
                # serving requests. Reclaiming an abandoned lock is instead
                # handled by a background thread below, which doesn't delay this
                # worker's boot at all.
                lock_acquired = redis_lock.acquire(blocking=False)
                if lock_acquired:
                    app.scheduler_lock = redis_lock
                    app.logger.info("Scheduler started (Valkey/Redis Distributed Lock acquired with 60s lease)")
                    app._lock_active = True
                    threading.Thread(target=lock_heartbeat, daemon=True).start()
                else:
                    redis_lock_contested = True
                    app.logger.info("Scheduler skipped (Another worker/pod holds Valkey/Redis lock)")

                    # Self-heal in the background: a lock left behind by a
                    # process that died without releasing it (e.g. killed
                    # mid-deploy) reads as "held" until its 60s lease naturally
                    # expires. Retries forever, off the boot path, so an
                    # abandoned lock still gets reclaimed by SOME worker instead
                    # of the whole pod running with zero scheduled jobs until a
                    # manual restart -- a bounded deadline here previously meant
                    # any deploy overlap slower than ~90s (e.g. a slow-draining
                    # old pod during a rolling update) permanently disabled the
                    # scheduler on the new pod for its entire lifetime, with
                    # nothing in the logs to explain why scan notifications had
                    # silently stopped (confirmed live, ~9h outage).
                    def _reclaim_lock_in_background():
                        import time
                        attempt = 0
                        while True:
                            time.sleep(15)
                            attempt += 1
                            try:
                                if redis_lock.acquire(blocking=False):
                                    app.scheduler_lock = redis_lock
                                    app.logger.info(f"Scheduler started (Valkey/Redis Distributed Lock reclaimed in background after {attempt * 15}s)")
                                    app._lock_active = True
                                    threading.Thread(target=lock_heartbeat, daemon=True).start()
                                    _start_scheduler_and_register_jobs()
                                    return
                            except Exception as e:
                                app.logger.warning(f"Background scheduler lock reclaim attempt failed: {e}")
                            if attempt % 20 == 0:  # ~every 5 minutes
                                app.logger.warning(f"Still waiting on Valkey/Redis scheduler lock after {attempt * 15}s -- no scheduled jobs running on this pod.")

                    threading.Thread(target=_reclaim_lock_in_background, daemon=True).start()
            except Exception as e:
                app.logger.warning(f"Valkey/Redis lock acquisition failed: {e}. Falling back to file lock.")
                lock_acquired = False

        if not lock_acquired and not disable_scheduler and not redis_lock_contested:
            try:
                f_lock = open("/tmp/scheduler.lock", "w")
                fcntl.lockf(f_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                app.scheduler_lock = f_lock
                lock_acquired = True
                app.logger.info("Scheduler started (Local File Lock acquired)")
            except (IOError, OSError):
                app.logger.info("Scheduler skipped (Another worker holds file lock)")
                lock_acquired = False
        return lock_acquired

    def _start_scheduler_and_register_jobs(start=None):
        # Called with the lock held: from the boot path below (this worker won the lock at boot, on a current
        # schema), from _reclaim_lock_in_background above (an abandoned lock reclaimed after boot), or from the schema
        # gate's thread (the lock taken once the schema this code expects was there, OPS-04).
        #
        # OPS-03: the scheduler process calls it too, as app.extensions['secops_scheduler'], with `start` set to the
        # underlying BackgroundScheduler's: flask_apscheduler's own start() returns without starting anything under
        # FLASK_DEBUG outside the reloader's child, and that process has no reloader. The embedded path passes nothing.
        (start or scheduler.start)()
        scheduler_runtime.mark_leader()

        # SET-05: report once which stored on/off settings read differently
        # under the single parser. Read-only; the scheduler owner runs it so a
        # deploy records one run, not one per worker.
        with app.app_context():
            try:
                from services.settings_meaning_check import run_settings_meaning_check
                run_settings_meaning_check(app.config['SETTINGS_SERVICE'])
            except Exception as e:
                app.logger.error(f"Settings meaning check failed: {e}")
                db.session.rollback()
            finally:
                db.session.remove()

        # Register tasks only if this worker is the scheduler.
        #
        # OPS-02 R15: every job's trigger is in services/schedule.py (TIMETABLE), the one place its time is written;
        # the labels that say when a job runs, Job Health's cadences and the interval claims below read it too.
        from services.schedule import cadence, catch_up_time, trigger_of
        from services import licence_gate

        def _task(job_id):
            kind, fields = trigger_of(job_id)
            if kind == 'cron':
                # OPS-02 R9: APScheduler's default misfire grace is one second. A cron run whose thread starts later
                # than that (a busy pool, a paused process) is dropped with only a "was missed by" warning, and a daily
                # job does not run that day. Every cron job claims its slot on each run (its day, its week or its
                # window), so a late run cannot be a second one; missed fire times coalesce into one run. Given here,
                # at registration (OPS-03 part 4): set afterwards, a job registered with a time already past was
                # judged with the one-second default in between.
                fields = dict(fields, misfire_grace_time=CRON_MISFIRE_GRACE_SECONDS, coalesce=True)
                # OPS-03 part 4 (K12): a daily job whose slot passed within that grace before this scheduler started
                # runs once at boot, a minute in (services/schedule.py: catch_up_time). Its claim decides whether
                # that run does anything; the trigger's own next slot follows as usual.
                catch_up = catch_up_time(job_id)
                if catch_up is not None:
                    fields['next_run_time'] = catch_up
                    app.logger.info(f"Scheduler: {job_id} catches up at {catch_up:%H:%M:%S} (its slot passed within "
                                    f"the last {CRON_MISFIRE_GRACE_SECONDS // 60} minutes before this start).")
            register = scheduler.task(kind, id=job_id, **fields)

            def _gated(function):
                # PROD-05 (K18 b): a job of an installation without a valid licence returns before it takes its
                # claim (services/licence_gate.py). Nothing changes while SECOPS_LICENCE_REQUIRED is unset.
                return register(licence_gate.gated_job(app, job_id, function))
            return _gated

        # Every 15 minutes, not every 1 — every historical/trend query in the
        # app groups this data by day or week (nothing ever reads minute-level
        # detail), so per-minute snapshots were 15-60x more data than anything
        # consumes, and directly caused get_all_product_trends() to scan
        # millions of rows on every cache-cold page load (confirmed: 16.6M
        # ProductSnapshot rows after ~6 months at the old cadence).
        @_task('take_snapshot_job')
        def scheduled_snapshot():
            with app.app_context():
                try:
                    from services.job_claim_service import claim_time_window
                    from services.job_health_service import job_run
                    # Per-run claim: one snapshot per 15-minute window on every worker and pod.
                    if not claim_time_window(db.session, 'take_snapshot', cadence('take_snapshot_job')):
                        return
                    with job_run('take_snapshot'):
                        # Fetch filters dynamically from DB
                        from services.project_policy_service import ProjectPolicyService
                        exc, inc = ProjectPolicyService.get_exclusion_settings(app.config['SETTINGS_SERVICE'])
                        take_snapshot(app.config['DOJO_SERVICE'], exc, inc)
                except Exception as e:
                    app.logger.error(f"Scheduler: Snapshot job failed: {e}")
                    db.session.rollback()

        # PERF-2c: closed ISO weeks are compacted once a night.  Migration 235 creates only the empty table so boot
        # never scans snapshot history; at most 26 missing weeks are filled by one claimed run.
        @_task('snapshot_rollup_job')
        def scheduled_snapshot_rollup():
            with app.app_context():
                try:
                    from services.job_claim_service import claim_date, utc_today
                    from services.job_health_service import job_run
                    from services.snapshot_rollup_service import fill_missing_closed_weeks
                    if not claim_date(db.session, 'snapshot_weekly_rollup', utc_today()):
                        app.logger.info("Snapshot rollup: today's run is already claimed.")
                        return
                    with job_run('snapshot_weekly_rollup') as outcome:
                        inserted, weeks = fill_missing_closed_weeks(db.session)
                        outcome.report(succeeded=weeks, processed=inserted)
                except Exception as e:
                    app.logger.error(f"Scheduler: Snapshot rollup job failed: {e}")
                    db.session.rollback()

        # Weekly retention cleanup — snapshots older than 13 weeks & job runs older than 90 days, delivered issue
        # obligations, closed DAST routing sources older than 90 days.
        @_task('prune_snapshots_job')
        def scheduled_snapshot_prune():
            with app.app_context():
                try:
                    from services.analytics import prune_old_snapshots
                    from services.job_claim_service import claim_date, utc_today, week_start
                    from services.job_health_service import prune_old_job_runs, job_run
                    # One pass per week on every worker and pod: two at once delete the same rows.
                    if not claim_date(db.session, 'prune_job_runs', week_start(utc_today())):
                        app.logger.info("Weekly prune: this week's run is already claimed.")
                        return
                    with job_run('prune_job_runs') as outcome:
                        prune_old_snapshots(retention_weeks=13)
                        prune_old_job_runs(days=90)
                        # Expired AI response cache rows. Bounded per pass for
                        # the same reason the job-run pruning is (task 18): a
                        # batched loop with no run budget holds the maintenance
                        # slot until it happens to finish.
                        from services.ai_budget_service import prune_expired_cache
                        removed = prune_expired_cache(db.session)
                        outcome.report(succeeded=1, processed=removed)
                        # Delivered issue-tracker obligations (INTG-02 follow-up): nothing else deletes them. Its
                        # own guard, so a failure here is a failed run in Job Health but does not skip the rest.
                        try:
                            from services.issue_delivery_service import prune_delivered_issue_obligations
                            issue_rows = prune_delivered_issue_obligations(db.session)
                            outcome.report(processed=issue_rows)
                            if issue_rows:
                                app.logger.info("Issue outbox: deleted %s delivered obligation(s) past retention.",
                                                issue_rows)
                        except Exception as prune_error:
                            app.logger.error(f"Scheduler: issue outbox prune failed: {prune_error}")
                            db.session.rollback()
                            outcome.report(failed=1)
                        # DAST-04 K11 (a): closed routing sources past their retention. Same guard.
                        try:
                            from services.dast_route_sources import DAST_SOURCE_RETENTION_DAYS, prune_closed_sources
                            source_rows = prune_closed_sources(db.session)
                            outcome.report(processed=source_rows)
                            if source_rows:
                                app.logger.info("DAST routing sources: deleted %s closed row(s) older than %s days.",
                                                source_rows, DAST_SOURCE_RETENTION_DAYS)
                        except Exception as prune_error:
                            app.logger.error(f"Scheduler: DAST routing source prune failed: {prune_error}")
                            db.session.rollback()
                            outcome.report(failed=1)
                except Exception as e:
                    app.logger.error(f"Scheduler: Prune job failed: {e}")
                    db.session.rollback()

        def _startup_job_allowed(label):
            """PROD-05 (R1): the threads started at boot call the job bodies directly, not through `gated_job`, so
            they ask the licence gate themselves: a locked installation (or one whose licence cannot be read) runs
            none of them. Without SECOPS_LICENCE_REQUIRED this is one environment read. Call it inside an app context."""
            if licence_gate.jobs_allowed(db.session):
                return True
            db.session.rollback()
            app.logger.info(f"Startup {label} skipped: the installation has no valid licence")
            return False

        # Renovate MR cache refresh - runs on startup and every 10 minutes, while
        # RENOVATE_REFRESH_ENABLED is on (AIR-05). Both runs claim the same
        # 10-minute window, so a second scheduler, or a startup run right after
        # the last pod's refresh, does not scan GitLab again.
        from routes.renovate import refresh_renovate_cache, renovate_refresh_enabled

        def _run_renovate_refresh():
            if not renovate_refresh_enabled(app):
                return   # off: no GitLab call, no claim and no run recorded (AIR-05)
            from services.job_claim_service import claim_time_window
            from services.job_health_service import job_run
            if not claim_time_window(db.session, 'renovate_refresh', cadence('refresh_renovate_job')):
                return
            with job_run('renovate_refresh') as outcome:
                refreshed = refresh_renovate_cache(app)
                if refreshed:
                    outcome.report(succeeded=1)
                elif refreshed is False:    # None: the switch went off between the two reads
                    outcome.report(failed=1)

        @_task('refresh_renovate_job')
        def scheduled_renovate_refresh():
            with app.app_context():
                try:
                    _run_renovate_refresh()
                except Exception as e:
                    app.logger.error(f"Scheduler: Renovate refresh failed: {e}")
                    db.session.rollback()

        # Trigger initial refresh in background
        def delayed_renovate_refresh():
            import time
            time.sleep(5)  # Wait for services to fully initialize
            with app.app_context():
                try:
                    if not _startup_job_allowed('Renovate refresh'):
                        return
                    _run_renovate_refresh()
                except Exception as e:
                    app.logger.error(f"Startup Renovate refresh failed: {e}")
                    db.session.rollback()

        threading.Thread(target=delayed_renovate_refresh, daemon=True).start()

        # Keycloak user/group sync — was previously triggered synchronously,
        # inline, on every single load of /config/users, the product and
        # product-type Access Management pages, and the team detail page
        # (each doing its own `KeycloakService(...).sync_local_users(...)`
        # call), fanning out a live Keycloak API round-trip per user on
        # every page view — the actual cause of those pages taking ~5s to
        # render. Moved to the same periodic-refresh pattern as Renovate;
        # those 4 call sites now just read the local User table.
        # The startup run and the 15-minute runs claim the same window: one sync
        # per window on every worker and pod, and the startup run is recorded too.
        def _run_keycloak_sync():
            from services.job_claim_service import claim_time_window
            from services.job_health_service import job_run
            from services.keycloak_service import KeycloakService
            from services.settings_service import SettingsService
            if not claim_time_window(db.session, 'keycloak_sync_job', cadence('keycloak_sync_job')):
                return
            with job_run('keycloak_sync_job') as outcome:
                missing = KeycloakService(SettingsService()).sync_local_users(db.session)
                if isinstance(missing, list) and missing:
                    # KC-03: a role group the realm lacks fails every role change to that role. The sync itself
                    # worked, so the run is partial and the panel names the group (a role group's name, no value).
                    outcome.report(succeeded=1, failed=len(missing))
                    outcome.note('Keycloak role group(s) missing as a top-level group in the realm: '
                                 + ', '.join(missing))

        @_task('keycloak_sync_job')
        def scheduled_keycloak_sync():
            with app.app_context():
                try:
                    _run_keycloak_sync()
                except Exception as e:
                    app.logger.error(f"Scheduler: Keycloak sync failed: {e}")
                    db.session.rollback()

        def delayed_keycloak_sync():
            import time
            time.sleep(5)
            with app.app_context():
                try:
                    if not _startup_job_allowed('Keycloak sync'):
                        return
                    _run_keycloak_sync()
                except Exception as e:
                    app.logger.error(f"Startup Keycloak sync failed: {e}")
                    db.session.rollback()

        threading.Thread(target=delayed_keycloak_sync, daemon=True).start()

        # The lock's release at exit and on SIGTERM is installed once at boot, on the main thread, whichever thread
        # later takes the lock: _install_scheduler_shutdown_hooks (OPS-04).

        # Stale Scan Check: hourly, only between 08:00 and 18:00 Turkey time (OPS-02 S3), so no warning goes out at
        # night. A 24-hour dedup window per project still prevents repeat emails.
        from services.analytics import check_stale_scans

        @_task('stale_scan_check_job')
        def scheduled_stale_check():
            with app.app_context():
                try:
                    from services.job_health_service import job_run
                    with job_run('stale_scan_check'):
                        # Fetch filters dynamically from DB
                        from services.project_policy_service import ProjectPolicyService
                        exc, inc = ProjectPolicyService.get_exclusion_settings(app.config['SETTINGS_SERVICE'])
                        check_stale_scans(app.config['DOJO_SERVICE'], exc, inc)
                except Exception as e:
                    app.logger.error(f"Scheduler: Stale check job failed: {e}")
                    db.session.rollback()

        # Issue Link Sync — safety-net sweep only. The common case (a finding's
        # status changing) is already handled event-driven via
        # utils.async_sync.trigger_finding_sync, called synchronously right after
        # the status flip in routes/projects.py. This sweep just catches anything
        # that trigger didn't cover (a missed call, a background-thread failure,
        # a direct DB write) — it doesn't need to run every minute.
        #
        # The startup sweep and the 20-minute sweeps claim the same window, so one
        # sweep per window walks the links instead of two making every tracker call
        # twice. The window is not what keeps the "Auto-closed"/"Auto-reopened"
        # comment single: sync_single_finding claims each status change on the link
        # itself, which also covers the threads trigger_finding_sync starts.
        from services.issue_sync_service import sync_issue_status

        def _run_issue_sync():
            from services.job_claim_service import claim_time_window
            from services.job_health_service import job_run
            if not claim_time_window(db.session, 'issue_sync', cadence('issue_sync_job')):
                return
            with job_run('issue_sync') as outcome:
                # The sweep counts each link's outcome into `outcome` (INTG-01, H12): a refused change is a failed
                # link, and a sweep with failed links is partial or failed on Job Health, not green.
                sync_issue_status(app, outcome=outcome)

        @_task('issue_sync_job')
        def scheduled_issue_sync():
            with app.app_context():
                try:
                    _run_issue_sync()
                except Exception as e:
                    app.logger.error(f"Scheduler: issue sync failed: {e}")
                    db.session.rollback()

        # The 10-second wait is on an Event, not `time.sleep`, so a stop (the shutdown hook below, a test's end) ends the
        # thread at once without running the sweep. Not stopped, it waits the full delay and does the same work.
        issue_sync_stop = threading.Event()
        app.extensions['issue_sync_startup_stop'] = issue_sync_stop

        def delayed_issue_sync():
            if issue_sync_stop.wait(STARTUP_ISSUE_SYNC_DELAY_SECONDS):  # Wait for services to initialize
                return
            with app.app_context():
                try:
                    if not _startup_job_allowed('issue sync'):
                        return
                    _run_issue_sync()
                except Exception as e:
                    app.logger.error(f"Startup issue sync failed: {e}")
                    db.session.rollback()

        issue_sync_thread = threading.Thread(target=delayed_issue_sync, daemon=True)
        issue_sync_thread.stop_event = issue_sync_stop  # how the test harness stops it (conftest)
        issue_sync_thread.start()

        # INTG-09 part A1: the tracker poll. Every 10 minutes (TIMETABLE: minutes 9,19,...,59) each issue tracker
        # connection's linked issues are read with the provider's batch read, within the connection's hourly budget,
        # and the state the tracker has is written on the link (K8 a: shown, never applied to the finding). The
        # per-run claim is the deployment-wide guard; the budget columns are added atomically,
        # so a "Poll now" from a page (part B) cannot double-spend either.
        @_task('tracker_poll_job')
        def scheduled_tracker_poll():
            with app.app_context():
                try:
                    from services.job_claim_service import claim_time_window
                    from services.job_health_service import job_run
                    from services.tracker_poll_service import poll_all
                    if not claim_time_window(db.session, 'tracker_poll', cadence('tracker_poll_job')):
                        return
                    with job_run('tracker_poll') as outcome:
                        # Each link read is counted into `outcome`; a paused or failed connection makes the run
                        # partial (INTG-01 H12: not green).
                        poll_all(app, outcome=outcome)
                except Exception as e:
                    app.logger.error(f"Scheduler: tracker poll failed: {e}")
                    db.session.rollback()

        # INTG-12 part A: the issue rules. Every 20 minutes (TIMETABLE: minutes 14,34,54; since ISSUE-EVENTS-01 the sweep
        # and the age-in path, `issue_rule_hints_job` below reacts to an import) each enabled rule looks for
        # the findings it matches and, for a live rule, stages one `issue_create` obligation per finding in the issue
        # delivery queue below; a dry-run rule only writes `would_create` decisions. The engine never calls a tracker.
        # It returns before its claim while ISSUE_RULES_ENABLED is off (the default) or no rule is on, and records
        # nothing then (CONDITIONAL_JOBS). The per-run claim is the deployment-wide guard; the
        # decision table's unique (rule, finding) and the outbox's unique event_key make a double run harmless anyway.
        @_task('issue_rules_job')
        def scheduled_issue_rules():
            with app.app_context():
                try:
                    from services import issue_rule_service
                    from services.job_claim_service import claim_time_window
                    from services.job_health_service import job_run
                    if not issue_rule_service.rules_needed(db.session):
                        return
                    if not claim_time_window(db.session, 'issue_rules', cadence('issue_rules_job')):
                        return
                    with job_run('issue_rules') as outcome:
                        issue_rule_service.run_issue_rules(app, outcome=outcome)
                except Exception as e:
                    app.logger.error(f"Scheduler: issue rules failed: {type(e).__name__}")
                    db.session.rollback()

        # ISSUE-EVENTS-01 part C: the issue rules' hints. A scan import (and a reopen) queues one hint per Project in
        # the lifecycle outbox (destination `issue_rules`), claimable a minute later; this run claims its minute, takes
        # the due hints with the outbox's batch claim and runs every enabled rule covering each hinted Project, with
        # the sweep's caps, grouping and decision uniqueness. It stages obligations only; the delivery job below
        # writes to the trackers. The per-run claim is the deployment-wide guard; the outbox
        # leases, the rule row lock and the decision's unique key keep a double run harmless anyway. Recorded only
        # when a tick served a hint, plus a heartbeat (HEARTBEAT_JOBS, OPS-02).
        @_task('issue_rule_hints_job')
        def scheduled_issue_rule_hints():
            with app.app_context():
                try:
                    from services import issue_rule_service
                    from services.job_claim_service import claim_time_window
                    from services.job_health_service import job_run
                    if not claim_time_window(db.session, 'issue_rule_hints', cadence('issue_rule_hints_job')):
                        return
                    with job_run('issue_rule_hints') as outcome:
                        issue_rule_service.run_issue_rule_hints(app, outcome=outcome)
                except Exception as e:
                    app.logger.error(f"Scheduler: issue rule hints failed: {type(e).__name__}")
                    db.session.rollback()

        # INTG-02 part B: the issue trackers' delivery queue. Every tracker write that is not a person's own single
        # click is an obligation in the outbox (destination `issue_tracker`, plus the lifecycle outbox's `issue`
        # rows): the syncs trigger_finding_sync queues (a thread per finding before), the risk acceptance's comment
        # and due date, the comments a sync could not post, and the bulk action's creations. One run a minute
        # delivers them at the trackers' pace (60 writes a minute on GitLab) for at most 45 seconds, and retries a
        # refused call with the outbox's backoff. The per-run claim is the deployment-wide guard; the outbox's own
        # leases keep two runs from delivering one obligation twice either way.
        @_task('issue_delivery_job')
        def scheduled_issue_delivery():
            with app.app_context():
                try:
                    from services.issue_delivery_service import deliver_issue_obligations
                    from services.job_claim_service import claim_time_window
                    from services.job_health_service import job_run
                    if not claim_time_window(db.session, 'issue_delivery', cadence('issue_delivery_job')):
                        return
                    # Recorded only when a tick delivered, retired or failed something, plus a heartbeat
                    # (HEARTBEAT_JOBS, OPS-02).
                    with job_run('issue_delivery') as outcome:
                        deliver_issue_obligations(app, outcome=outcome)
                except Exception as e:
                    app.logger.error(f"Scheduler: issue delivery failed: {e}")
                    db.session.rollback()

        # INTG-09 part D: the inbound webhooks' hints. The endpoint (routes/integration_webhooks.py) only verifies and
        # queues an outbox row per delivery; this run claims its minute and reads each named issue from the tracker
        # (a webhook is a hint, D7: nothing in a body is written). The per-run claim is the deployment-wide guard;
        # the outbox's leases keep two runs from reading one hint twice either way. It runs
        # whether or not INTEGRATION_WEBHOOKS_ENABLED is on: with the switch off nothing is queued and the tick is idle.
        @_task('webhook_dispatch_job')
        def scheduled_webhook_dispatch():
            with app.app_context():
                try:
                    from services.integrations.webhooks.service import dispatch_webhook_events
                    from services.job_claim_service import claim_time_window
                    from services.job_health_service import job_run
                    if not claim_time_window(db.session, 'webhook_dispatch', cadence('webhook_dispatch_job')):
                        return
                    # Recorded only when a tick read, ignored or failed something, plus a heartbeat (HEARTBEAT_JOBS).
                    with job_run('webhook_dispatch') as outcome:
                        dispatch_webhook_events(app, outcome=outcome)
                except Exception as e:
                    app.logger.error(f"Scheduler: webhook dispatch failed: {e}")
                    db.session.rollback()

        # RPT-01 part 3 (K3): the scan report queue. A request only writes a `queued` row; this run makes the PDFs.
        # Every scheduler may run it at the same minute: each report is claimed by its own
        # atomic UPDATE with a lease and its result is written only by the lease owner (services/scan_report_jobs.py),
        # so no time-window claim is needed. A minute with nothing queued, no expired lease and no e-mail owed returns
        # before job_run and records nothing (CONDITIONAL_JOBS).
        @_task('scan_report_jobs_job')
        def scheduled_scan_report_jobs():
            with app.app_context():
                try:
                    from services import scan_report_jobs
                    from services.job_health_service import job_run
                    if not scan_report_jobs.has_work(db.session):
                        return
                    with job_run('scan_report_jobs') as outcome:
                        scan_report_jobs.run_sweep(db.session, outcome=outcome)
                except Exception as e:
                    app.logger.error(f"Scheduler: scan report sweep failed: {e}")
                    db.session.rollback()

        # RPT-04 (K5 a): scheduled scan reports, once a day at the timetable's time. The day's claim (`claim_date`)
        # and each due schedule's row claim (a conditional UPDATE on `next_run_at`) decide who enqueues; the run that
        # loses the day records nothing. The reports themselves are made by scan_report_jobs_job above.
        @_task('scan_report_schedule_job')
        def scheduled_scan_report_schedules():
            with app.app_context():
                try:
                    from services.scan_report_schedule_service import run_daily
                    run_daily(db.session)
                except Exception as e:
                    app.logger.error(f"Scheduler: scheduled scan reports failed: {type(e).__name__}")
                    db.session.rollback()

        # RPT-02 part 3 (K6-K8 a): scan report file retention, once a day at the timetable's time. While
        # SCAN_REPORT_FILE_RETENTION_DAYS is 0 (the default is 90) it returns before its claim and records nothing
        # (CONDITIONAL_JOBS). On, the day's claim (`claim_date`) decides which worker prunes, and each batch (locked
        # SKIP LOCKED, then a conditional UPDATE) commits with its audit row (services/scan_report_retention.py).
        @_task('scan_report_maintenance_job')
        def scheduled_scan_report_maintenance():
            with app.app_context():
                try:
                    from services.scan_report_retention import run_daily as prune_report_files
                    prune_report_files(db.session)
                except Exception as e:
                    app.logger.error(f"Scheduler: scan report retention failed: {type(e).__name__}")
                    db.session.rollback()

        # RPT-02 part 4 (K9 a): scan metadata of old manual scan imports, read afterwards from their stored receipts.
        # No import left to fill: returns before the day's claim and records nothing. Otherwise the day's claim
        # (`claim_date`), then one conditional UPDATE per import (`scan_metadata IS NULL`) inside `job_run`.
        @_task('scan_metadata_backfill_job')
        def scheduled_scan_metadata_backfill():
            with app.app_context():
                try:
                    from services.scan_metadata_backfill import run_daily
                    run_daily(db.session)
                except Exception as e:
                    app.logger.error(f"Scheduler: scan metadata backfill failed: {type(e).__name__}")
                    db.session.rollback()

        # AI Review Catch-Up — safety-net sweep only, same shape as
        # issue_sync_job above. The common case (a new finding on import) is
        # already handled event-driven via trigger_batch_ai_review in
        # services/import_service.py; this just catches anything that missed
        # it (a dispatch failure, a mid-deploy timing race, AI Review being
        # briefly disabled) without requiring a human to notice and re-run
        # it manually — see run_ai_review_catchup_sweep's docstring.
        from services.ai_review_service import run_ai_review_catchup_sweep

        @_task('ai_review_jobs_job')
        def scheduled_ai_review_jobs():
            """The worker that makes the durable AI review queue a queue.

            Without it a job was written down and nothing picked it up unless
            the process that created it happened to survive: a pod restart took
            the in-process thread with it and the row sat `queued` forever. This
            claims whatever is due — including work whose lease expired because
            its worker died — under the deployment-wide concurrency ceiling.
            """
            with app.app_context():
                try:
                    from services.ai_review_service import process_ai_review_jobs
                    from services.ai_review_jobs import escalate_stale_jobs
                    from services.job_health_service import job_run
                    # Recorded only when a tick reports work, plus a heartbeat (HEARTBEAT_JOBS, OPS-02).
                    with job_run('ai_review_jobs') as outcome:
                        stats = process_ai_review_jobs(app)
                        # The worker catches its own per-job errors and returns
                        # counts, so no exception escapes even when every job it
                        # claimed failed. Reporting the counts is what makes the
                        # health record describe the WORK rather than the
                        # dispatch: a run that failed everything is not a
                        # success, and one that failed half of it is neither.
                        outcome.report(succeeded=stats.get('succeeded', 0),
                                       failed=stats.get('failed', 0),
                                       skipped=stats.get('skipped', 0),
                                       processed=stats.get('claimed', 0))
                        # Work that has outlived any reasonable retry is a person's
                        # problem, not more traffic. Escalating it here is what puts
                        # it in front of the manual review queue (lifecycle-13).
                        escalated = escalate_stale_jobs(db.session)
                    if stats['claimed'] or escalated:
                        app.logger.info(
                            "AI review worker: claimed %s (%s ok, %s failed, %s skipped); "
                            "escalated %s stale.",
                            stats['claimed'], stats['succeeded'], stats['failed'],
                            stats['skipped'], escalated)
                except Exception as e:
                    app.logger.error(f"Scheduler: AI review worker failed: {e}")
                    db.session.rollback()

        @_task('ai_review_catchup_job')
        def scheduled_ai_review_catchup():
            with app.app_context():
                try:
                    from services.job_health_service import job_run
                    # Recorded only when the sweep queued work, plus a heartbeat (HEARTBEAT_JOBS, OPS-02).
                    with job_run('ai_review_catchup') as outcome:
                        queued = run_ai_review_catchup_sweep(app)
                        if queued:
                            outcome.report(succeeded=queued, processed=queued)
                except Exception as e:
                    app.logger.error(f"Scheduler: AI review catch-up job failed: {e}")
                    db.session.rollback()

        # Phase 7a: Process Pending Scan Notifications (Every 5 seconds)
        from services.notification_service import NotificationService
        
        @_task('pending_notifications_job')
        def scheduled_pending_notifications():
            with app.app_context():
                from services.job_health_service import job_run
                # Recorded only when a tick took a batch, plus a heartbeat every few minutes: an idle tick wrote a
                # run every 5 seconds, 77% of all runs (HEARTBEAT_JOBS, OPS-02).
                with job_run('process_pending_notifications') as outcome:
                    outcome.report(processed=NotificationService.process_pending_notifications(app))
        
        # The weekly reports (OPS-02 S4). Each report's day and time are Mail settings (by default Monday 05:00 for
        # the manager report and 08:00 for the developer report, Turkey time). A save lands in whichever worker served
        # it and cannot reschedule this scheduler, so the job checks every five minutes whether a report is due; the
        # report claims its week before it is sent (claim_weekly_report), so it goes out once a week on every worker
        # and pod, and a changed day or time applies from the next check. The manager report first: when both are due
        # at the same check, the two are never built at the same time.
        from services.report_service import ReportService, claim_weekly_report

        @_task('weekly_reports_job')
        def scheduled_weekly_reports():
            with app.app_context():
                try:
                    from services.job_health_service import job_run
                    if claim_weekly_report(db.session, app.config['SETTINGS_SERVICE'], 'weekly_manager_report'):
                        with job_run('weekly_manager_report') as outcome:
                            # The sends report what went out: every send failing is a failed run, some a partial one.
                            ReportService(app).send_weekly_report(is_scheduled=True, outcome=outcome)
                except Exception as e:
                    app.logger.error(f"Scheduler: Weekly manager report failed: {e}")
                    db.session.rollback()
            with app.app_context():
                try:
                    from services.job_health_service import job_run
                    if claim_weekly_report(db.session, app.config['SETTINGS_SERVICE'], 'weekly_developer_report'):
                        with job_run('weekly_developer_report') as outcome:
                            # One count per developer: every send failing is a failed run, some a partial one.
                            ReportService(app).send_all_developer_reports(outcome=outcome)
                except Exception as e:
                    app.logger.error(f"Scheduler: Weekly developer report failed: {e}")
                    db.session.rollback()

        # SLA Breach Daily Digest (daily, services/schedule.py)
        @_task('sla_breach_digest_job')
        def scheduled_sla_breach_digest():
            with app.app_context():
                try:
                    from services.job_claim_service import claim_date, utc_today
                    from services.job_health_service import job_run
                    # The day's claim before the health record (OPS-03 part 4): the per-project claims already kept
                    # a second run from sending twice, but it still recorded a second `sla_digest` run, which Job
                    # Health shows as a double fire. A boot within an hour after 09:00 runs the job again (catch-up).
                    if not claim_date(db.session, 'sla_digest', utc_today()):
                        app.logger.info("SLA breach digest: today's run is already claimed.")
                        return
                    with job_run('sla_digest'):
                        from services.analytics import check_sla_breaches
                        app.logger.info("Running SLA Breach Daily Digest...")
                        check_sla_breaches(app.config['DOJO_SERVICE'])
                except Exception as e:
                    app.logger.error(f"Scheduler: SLA breach digest job failed: {e}")
                    db.session.rollback()

        # PROD-05-C2: while the installation has no valid licence, one e-mail a day to the administrators (daily,
        # services/schedule.py). The job is licence-exempt (licence_gate.LICENCE_EXEMPT_JOBS) because it has work only
        # while locked; it returns before its claim when SECOPS_LICENCE_REQUIRED is off or the installation is open.
        @_task('licence_lock_mail_job')
        def scheduled_licence_lock_mail():
            with app.app_context():
                try:
                    from services.licence_lock_mail_service import run_daily
                    run_daily(db.session)
                except Exception as e:
                    app.logger.error(f"Scheduler: licence lock notice job failed: {type(e).__name__}")
                    db.session.rollback()

        # TOK-SELF-01: the e-mail to an API token's creator 14 days and 1 day before it expires (daily,
        # services/schedule.py). `run_expiry_notices` claims the day first and each notice on its token row.
        @_task('api_token_expiry_notice_job')
        def scheduled_api_token_expiry_notice():
            with app.app_context():
                try:
                    from services.self_service_token_service import run_expiry_notices
                    run_expiry_notices(db.session)
                except Exception as e:
                    app.logger.error(f"Scheduler: API token expiry notice job failed: {type(e).__name__}")
                    db.session.rollback()

        # Risk Acceptance Expiration Job, daily at 03:05 Turkey time (OPS-02 S2). At 00:00 it ran with the UTC date,
        # still the day before, so an acceptance ending on day D expired a day late, at 00:00 of D+2. From 03:00 the
        # UTC date, the application's one "today", is the Turkish date: an acceptance ending on day D expires in the
        # 03:05 run of D+1.
        @_task('ra_expiration_check_job')
        def scheduled_ra_expiration():
            with app.app_context():
                try:
                    from services.finding_state_service import claim_daily_ra_expiration_slot, expire_risk_acceptances
                    from services.job_claim_service import utc_today
                    from services.job_health_service import job_run

                    today = utc_today()
                    if not claim_daily_ra_expiration_slot(db.session, today=today):
                        app.logger.info("RA expiration check slot already claimed today; skipping.")
                        return

                    with job_run('ra_expiration_check_job'):
                        app.logger.info("Checking for expired Risk Acceptances...")
                        dojo_service = app.config.get('DOJO_SERVICE')
                        from utils.audit import system_actor
                        stats = expire_risk_acceptances(db.session, today=today, dojo_service=dojo_service,
                                                        actor=system_actor('Risk acceptance expiry'))
                        app.logger.info(
                            f"Risk Acceptance expiration complete: {stats['expired_ras_found']} expired RAs, "
                            f"{stats['findings_reopened']} findings reopened, {stats['findings_kept_closed']} kept closed."
                        )
                except Exception as e:
                    app.logger.error(f"Scheduler: Risk Acceptance expiration job failed: {e}")
                    db.session.rollback()

        @_task('review_case_sweep_job')
        def scheduled_review_case_sweep():
            """Turn conditions that need a person into cases with owners and due dates.

            Before this job the conditions existed and reached nobody: a false
            positive's `review_date` was a reminder nothing read, an AI job that
            exhausted its retries parked in a status with no queue in front of
            it, and a verification made against a commit and a scan that have
            both since been replaced stayed silently true.

            Each sweep is idempotent (cases are addressed by `case_key`) and
            bounded, so a missed run catches up on the next one rather than
            replaying work.
            """
            with app.app_context():
                try:
                    from services import review_case_service
                    from services.job_health_service import job_run
                    # Per-run claim BEFORE the health record, so a process that
                    # loses the claim does not report a run it never made. The
                    # startup scheduler lock decides which process owns the
                    # scheduler; it can be held by two pods during a rollover,
                    # which is exactly the window this closes.
                    if not review_case_service.claim_daily_sweep_slot(db.session):
                        app.logger.info("Review case sweep: today's run is already claimed.")
                        return
                    with job_run('review_case_sweep'):
                        # The producers run through the helper the tests exercise: this body
                        # used to list them itself and left out the risk-acceptance one (BUG-07).
                        sweeps = review_case_service.run_daily_sweeps(db.session, already_claimed=True)
                        fp, jobs, stale, ra = (sweeps['false_positives'], sweeps['ai_jobs'],
                                               sweeps['stale_verifications'], sweeps['risk_acceptances'])
                        # Outbox obligations that keep being claimed and never
                        # finish. The DELIVERY loop is task 16's consumer; this
                        # is only the retirement of work that is provably not
                        # progressing, and it runs here so a crash loop becomes
                        # a visible dead letter rather than a permanent query.
                        from services import outbox_service
                        retired = outbox_service.dead_letter_stuck_claims(db.session)
                        if retired:
                            app.logger.error("Outbox: retired %s obligation(s) stuck in a "
                                             "claim/crash loop.", retired)
                        # SIEM obligations are one per audit row: keep them bounded.
                        from services.siem_service import prune_siem_outbox
                        siem_deleted, siem_retired = prune_siem_outbox(
                            db.session, settings=app.config.get('SETTINGS_SERVICE'))
                        if siem_deleted or siem_retired:
                            app.logger.info("SIEM outbox: deleted %s delivered, retired %s "
                                            "undelivered past retention.", siem_deleted, siem_retired)
                    app.logger.info(
                        "Review case sweep: %s FP re-reviews due (%s new), %s exhausted AI jobs "
                        "(%s new), %s verifications checked (%s new stale), %s risk acceptances "
                        "due for revalidation (%s new).",
                        fp['due'], fp['cases'], jobs['jobs'], jobs['cases'],
                        stale['checked'], stale['cases'], ra['due'], ra['cases'])
                except Exception as e:
                    app.logger.error(f"Scheduler: review case sweep failed: {e}")
                    db.session.rollback()

        # Daily at 03:35 Turkey time (OPS-02 S2): freeze the outcomes of SLA deadlines that passed yesterday (MTQ-06).
        # At 00:30 the UTC date was still the day before, and the day before yesterday was frozen.
        @_task('sla_outcome_freeze_job')
        def scheduled_sla_outcome_freeze():
            with app.app_context():
                try:
                    from services.job_claim_service import utc_today
                    from services.metrics_flow_service import run_sla_outcome_freeze
                    run_sla_outcome_freeze(app, today=utc_today())
                except Exception as e:
                    app.logger.error(f"Scheduler: SLA outcome freeze job failed: {e}")
                    db.session.rollback()

        # The nightly threat intel chain (OPS-02 S1, R3), 05:15 Turkey time: EPSS and KEV, the advisory download and
        # its sweeps (the sweeps alone on a day the download does not run, R4), No-Fix, then the automatic risk
        # acceptance rules, each step starting when the one before it ends. They were four separate jobs in the wrong
        # order: No-Fix at 08:00 and the content sweep at ~08:17 read the day-old KEV list; the new one came at 08:30.
        @_task('intel_chain_job')
        def scheduled_intel_chain():
            try:
                from services.intel_chain_service import run_intel_chain
                run_intel_chain(app)
            except Exception as e:
                app.logger.error(f"Scheduler: threat intel chain failed: {e}")

        # PARSE-06: parser health, once a day. One daily claim; the computation and
        # the stored snapshot run inside one job_run (parser_health_service.run_daily).
        @_task('parser_health_job')
        def scheduled_parser_health():
            with app.app_context():
                try:
                    from services.parser_health_service import run_daily
                    run_daily(db.session)
                except Exception as e:
                    app.logger.error(f"Scheduler: parser health job failed: {e}")
                    db.session.rollback()

        # Orphaned scan streams: findings in a stream no import belongs to any
        # more can never be closed. Adopt the unambiguous renames every day, then
        # close what is left once its successor has run SCAN_STREAM_AUTO_ADOPT_MIN_ROUNDS
        # times (stream-10). The two switches are independent (K6); the daily claim
        # and each step's job_run live in run_daily_stream_sweep.
        @_task('scan_stream_auto_adopt_job')
        def scheduled_scan_stream_auto_adopt():
            with app.app_context():
                try:
                    from services.scan_stream_service import run_daily_stream_sweep
                    run_daily_stream_sweep(db.session, app.config.get('SETTINGS_SERVICE'))
                except Exception as e:
                    app.logger.error(f"Scheduler: scan stream auto-adoption failed: {e}")
                    db.session.rollback()

        # SCANS-10: upload health, once a day after the 06:45 stream adoption, so an
        # adopted stream is not reported late. One daily claim; retention and the
        # digest each in their own job_run (services/upload_rejection_service.run_daily).
        @_task('stream_upload_health_job')
        def scheduled_stream_upload_health():
            with app.app_context():
                try:
                    from services.upload_rejection_service import run_daily
                    run_daily(db.session)
                except Exception as e:
                    app.logger.error(f"Scheduler: upload health job failed: {e}")
                    db.session.rollback()

        # OPS-01: how close the server is to max_connections. Claims its 5-minute window per run.
        @_task('db_connection_watch_job')
        def scheduled_db_connection_watch():
            try:
                from services.db_connection_service import run_connection_watch
                run_connection_watch(app)
            except Exception as e:
                app.logger.error(f"Scheduler: database connection watch failed: {e}")

        # LOGIN-05: the unauthenticated sign-in probe. Claims its 15-minute window per run and records a Job Health
        # run; does nothing while the Keycloak client is not configured.
        @_task('login_probe_job')
        def scheduled_login_probe():
            try:
                from services.login_probe import run_login_probe_job
                run_login_probe_job(app)
            except Exception as e:
                app.logger.error(f"Scheduler: sign-in probe failed: {type(e).__name__}")

        # Manual scans: dispatch what is queued and reconcile what is running.
        # The 1-minute cadence is only how often the worker LOOKS; the sweep's
        # own atomic slot claim (keyed on MANUAL_SCAN_RECONCILE_INTERVAL_SECONDS)
        # decides whether this pass does the work, so a second scheduler cannot
        # double-fire it and the effective interval stays configurable.
        @_task('manual_scan_reconcile_job')
        def scheduled_manual_scan_reconcile():
            with app.app_context():
                try:
                    from services.manual_scan_service import get_settings
                    from services.scan_runner_service import run_reconcile_sweep
                    # The toggle blocks enqueue/dispatch, not recovery. Running
                    # jobs, revoked credentials and Secrets still need their
                    # reconcile/cleanup pass after an operator disables intake.
                    summary = run_reconcile_sweep(app, session=db.session,
                                                  settings=get_settings(app))
                    if not summary.get('claimed'):
                        app.logger.debug(
                            "Manual scan reconcile: another worker holds this sweep slot.")
                except Exception as e:
                    app.logger.error(f"Scheduler: manual scan reconcile failed: {e}")
                    db.session.rollback()

        @_task('scan_schedule_dispatch_job')
        def scheduled_scan_schedule_dispatch():
            with app.app_context():
                try:
                    from services.job_health_service import job_run
                    from services.scan_schedule_service import run_due_schedules
                    # Recorded only when a tick claims a schedule, plus a heartbeat (HEARTBEAT_JOBS, OPS-02).
                    with job_run('scan_schedule_dispatch') as outcome:
                        result = run_due_schedules(app, session=db.session)
                        outcome.report(succeeded=result['queued'],
                                       failed=result['failed'],
                                       processed=result['claimed'])
                except Exception as e:
                    app.logger.error(f"Scheduler: scheduled scan dispatch failed: {e}")
                    db.session.rollback()

        # OPS-03: the scheduler's liveness tick and the leader record Job Health shows
        # (services/scheduler_runtime.py). In memory and in the cache only; no claim, nothing to do twice.
        @_task('scheduler_watchdog_job')
        def scheduler_watchdog():
            scheduler_runtime.tick(app)

        # The cron jobs' misfire grace and coalescing are given at registration (`_task`, OPS-02 R9, OPS-03 part 4).


    # OPS-03: registering the jobs and starting the scheduler, without the embedded mode's lock, SIGTERM and atexit
    # handling. The scheduler process calls it once it holds the lock (services/scheduler_process.py); the job list
    # stays in one place.
    app.extensions['secops_scheduler'] = _start_scheduler_and_register_jobs

    # Who runs the scheduler (OPS-04). Nothing for DISABLE_SCHEDULER (one-off scripts, tests, and the web pods once
    # OPS-03 moves the scheduler to its own process), nor for the reloader's parent under FLASK_DEBUG, where
    # flask_apscheduler would not start it anyway. Otherwise this process is a candidate: the shutdown hooks go in
    # first (main thread, before any lock exists), and the lock is competed for now if the schema is current, or
    # from the schema gate's thread once it is. A worker that lost the migration lock must not become the scheduler
    # on the half-migrated schema its sibling is still building.
    if disable_scheduler:
        pass
    elif not _scheduler_starts_in_this_process():
        app.logger.info("Scheduler: FLASK_DEBUG is set and this is not the reloader's serving child "
                        "(WERKZEUG_RUN_MAIN), where flask_apscheduler starts; under `flask run --debug` the serving "
                        "child runs the scheduled jobs.")
    else:
        _install_scheduler_shutdown_hooks(app, scheduler)

        def _start_scheduler_when_schema_current():
            if _compete_for_scheduler_lock():
                _start_scheduler_and_register_jobs()

        schema_gate = app.extensions['schema_gate']
        if schema_gate.refresh():
            _start_scheduler_when_schema_current()
        else:
            missing = ', '.join(schema_gate.pending) if schema_gate.pending else f'unknown ({schema_gate.error})'
            app.logger.warning(f"Scheduler: waiting for the schema before taking the scheduler lock; pending: {missing}")
            schema_gate.wait_in_background(_start_scheduler_when_schema_current)

    # Register Template Filters
    @app.template_filter('utc_to_ist')
    def utc_to_ist(dt):
        """Converts a UTC datetime to Europe/Istanbul time."""
        if not dt:
            return dt
        import pytz
        utc = pytz.utc
        ist = pytz.timezone('Europe/Istanbul')
        
        # Ensure dt is aware. Note: datetime.date does not have tzinfo.
        if not hasattr(dt, 'tzinfo'):
            return dt
            
        if dt.tzinfo is None:
            dt = utc.localize(dt)
            
        return dt.astimezone(ist)

    @app.template_filter('strftime')
    def _jinja2_filter_datetime(date, fmt=None):
        if not date:
            return ''
        return date.strftime(fmt)

    # Month/day names in the active locale; keeps the wall-clock time (docs/i18n.md).
    from services.locale_service import enum_label, format_ldate, sla_label, upper_locale, verification_label
    app.add_template_filter(format_ldate, 'ldate')
    app.add_template_filter(sla_label, 'sla_label')
    app.add_template_filter(verification_label, 'verification_label')
    app.add_template_filter(upper_locale, 'upper_locale')
    # A stream label is English data; the untitled placeholder is translated when shown.
    from services.scan_stream_service import display_stream_label
    app.add_template_filter(display_stream_label, 'stream_label')
    # On/off settings are shown the way the code reads them (SET-05).
    app.add_template_filter(lambda value, default=False: parse_bool(value, default), 'setting_on')
    # Stored values (severity, role, risk_level) -> translated display label.
    app.add_template_filter(enum_label, 'enum_label')
    # SCANCFG-01 phase 6: the coverage matrix chip's tooltip from a run's stored settings.
    from services.scan_left_out import title as left_out_title
    app.add_template_filter(left_out_title, 'left_out_title')
    # CPE-02-F4: an ecosystem as OSV spells it (go -> Go, pypi -> PyPI) on the product history line; a name, not a label.
    from services.advisory_ecosystems import osv_ecosystem_name
    app.add_template_filter(osv_ecosystem_name, 'ecosystem_name')
    # I18N-06: the parser health snapshot stores reason codes; the sentence is made at render time.
    from services.parser_health_service import reason_text
    app.add_template_filter(reason_text, 'parser_reason')
    # I18N-09: a stored English scan error shown in the viewer's language from its {msgid, params}.
    from utils.stored_text import i18n_text, scope_warning_text
    app.add_template_filter(i18n_text, 'i18n_text')
    # SECRETS-01 D5: which sentence a `not_applicable` AI review row gets on the page (secret scanner or no evidence).
    # Imported when used, like `describe_model_used` below: the AI review module is not loaded at app creation.
    def _ai_not_applicable_kind(review):
        from services.ai_review_service import ai_not_applicable_kind
        return ai_not_applicable_kind(review)
    app.add_template_filter(_ai_not_applicable_kind, 'ai_not_applicable_kind')
    app.add_template_global(scope_warning_text, 'scope_warning_text')
    # ADV-15 (e): the content check's card and dry-run panel say where each list came from and why a pair was not
    # compared. Globals, because the macros that draw them are imported without context.
    from services.content_source_service import pair_view, summary_breakdown
    app.add_template_global(pair_view, 'content_pair_view')
    app.add_template_global(summary_breakdown, 'content_summary_breakdown')

    @app.template_filter('linkify_refs')
    def linkify_refs(value):
        """Render a finding's `refs` field: escape it, then make URLs clickable.

        This field was previously printed with |safe. Across 77,065 findings
        carrying references there is not one HTML tag, so |safe bought
        nothing and risked everything — and it actively broke output:
        Apache mailing-list URLs end in `@<dev.mail.archive>`, which a
        browser parses as an unknown tag and drops, truncating the line.
        Scanners also emit no anchors at all, so every URL was plain text
        the user had to select and copy.
        """
        import re
        from markupsafe import Markup, escape

        if not value:
            return Markup('')

        url_re = re.compile(r'https?://[^\s<>"\']+')
        out = []
        pos = 0
        for m in url_re.finditer(value):
            out.append(str(escape(value[pos:m.start()])))
            raw = m.group(0)
            # Trailing punctuation belongs to the sentence, not the URL.
            trail = ''
            while raw and raw[-1] in '.,;:)]}\'"':
                trail = raw[-1] + trail
                raw = raw[:-1]
            href = str(escape(raw))
            out.append('<a href="' + href + '" target="_blank" rel="noopener noreferrer">' + href + '</a>')
            if trail:
                out.append(str(escape(trail)))
            pos = m.end()
        out.append(str(escape(value[pos:])))
        return Markup(''.join(out))

    @app.template_filter('severity_class')
    def severity_class(severity, prefix='bg'):
        """Canonical severity -> Bootstrap color mapping (Critical=danger,
        High=warning, Medium=info, else=secondary), shared by every template
        that renders a severity badge/label -- previously each template
        hand-copied its own Critical/High/Medium if/elif chain, some as
        'bg-danger', some as 'text-danger', all independently editable and
        prone to drifting from each other."""
        # bg-warning/bg-info are light backgrounds -- text-dark keeps them
        # legible. The templates being consolidated here disagreed with each
        # other on whether Medium (bg-info) got text-dark too; standardizing
        # on "yes" (matching my_queue.html) since it reads better either way.
        colors = {'Critical': 'danger', 'High': 'warning', 'Medium': 'info'}
        color = colors.get(severity, 'secondary')
        dark_text = ' text-dark' if prefix == 'bg' and severity in ('High', 'Medium') else ''
        return f'{prefix}-{color}{dark_text}'

    @app.template_filter('model_provenance')
    def model_provenance(model_used):
        """Render a stored AIReview.model_used as "model · who we called → what ran".

        Both call sites previously did `model_used.split('/')[-1]`, which strips
        the provider prefix -- the only part recording who WE called. That made
        "openrouter:google/gemini-3.7-flash via Google AI Studio" display as
        "gemini-3.7-flash via Google AI Studio", reading as a direct Google call
        when the request actually went to OpenRouter."""
        from services.ai_review_service import describe_model_used
        d = describe_model_used(model_used)
        if not d:
            return 'Unknown'
        if not d['provider']:
            # Legacy rows predate provider recording -- claim nothing.
            return d['model']
        if d['upstream']:
            return f"{d['model']} · {d['provider']} → {d['upstream']}"
        return f"{d['model']} · {d['provider']}"

    # SEC-04: a stored URL in an href keeps only http(s)/mailto/same-site paths.
    from utils.safe_links import safe_href
    app.add_template_filter(safe_href, 'safe_href')

    # FREV-01 (review C1): the CI checkout prefix is shortened for display only; stored values keep it.
    from utils.display_paths import ci_path
    app.add_template_filter(ci_path, 'ci_path')

    @app.template_filter('safe_html')
    def render_safe_html(value):
        """Render a stored HTML field without trusting it.

        Finding descriptions, mitigations and reproduction steps are assembled
        from scanner output:
        the SARIF parser embeds a verbatim slice of the scanned repository, and
        rule help text is third-party content. Both were rendered with |safe,
        so a snippet out of an HTML template or a JS file executed in the
        analyst's browser. utils.sanitizer's allowlist was written for exactly
        these fields (it keeps pre/code/h4 so code blocks still render) but
        had never been wired to them.

        `steps_to_reproduce` carries the same scanner-derived content and was
        left on |safe in the first pass. The route sanitizes it through
        `format_dd_text`, so nothing was exploitable, but that put the guard in
        the route rather than the template: a second render path, or a refactor
        that drops that call, would reopen the hole. Sanitizing here as well is
        idempotent and keeps the guarantee where the rendering happens.

        This also covers the descriptions analysts edit by hand, which reach
        the same fields through the finding edit form.
        """
        if not value:
            return ""
        from markupsafe import Markup
        from utils.sanitizer import sanitize_html
        return Markup(sanitize_html(str(value)))

    @app.template_filter('markdown')
    def render_markdown(text):
        if not text:
            return ""
        import markdown
        from markupsafe import Markup
        from utils.sanitizer import clean_links_safely

        # 1. Convert to HTML
        html = markdown.markdown(text, extensions=['fenced_code', 'tables', 'nl2br'])
        
        # 2. Sanitize
        allowed_tags = [
            'p', 'br', 'strong', 'em', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 
            'ul', 'ol', 'li', 'code', 'pre', 'blockquote', 'hr', 'a',
            'table', 'thead', 'tbody', 'tr', 'th', 'td'
        ]
        # `rel` is set by the filter below, never taken from the text.
        allowed_attrs = {
            'a': ['href', 'title', 'target'],
            'code': ['class'],
            'pre': ['class']
        }
        # Every external link (and any link with a target) gets rel="noopener noreferrer": upstream advisory text
        # reaches this filter, and a target without it lets the opened page reach window.opener.
        clean_html = clean_links_safely(html, allowed_tags, allowed_attrs, external=True)
        
        return Markup(clean_html)

    return app

if __name__ == '__main__':
    # `python app.py` runs under the reloader (app.run below), whose parent process loads this module too. FLASK_DEBUG
    # makes that parent leave the scheduler lock alone, as `flask run --debug` does, so the serving child
    # (WERKZEUG_RUN_MAIN) runs the jobs with the code it loaded, and a reload restarts them with the new code.
    os.environ.setdefault('FLASK_DEBUG', '1')

app = create_app()



if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5001, use_reloader=True)
