"""OPS-01: the application's database connections -- how the pool is built, and how close to the server's limit
they are (organizer decisions K2, K3, K5 = b, 2026-09-30; internal plan OPS-01).

Why these values:
- `POOL_RECYCLE_SECONDS` 1800 (was 120). A 2-minute recycle reopened every used connection every 2 minutes, and
  each close was a chance to leave an orphan on the server when the close never arrived (production, 2026-09-30:
  ~215 server-side orphans). `pool_pre_ping` still catches a dead connection at checkout.
- Client TCP keepalives 60/10/3: an idle pooled connection sends a probe every minute, which keeps its
  IPVS/conntrack entry alive (kube-proxy IPVS drops idle entries after 900 s), so its later close reaches the
  server; and the client notices a dead server on its own.
- Pool 8 + 12 per worker: 4 workers x 20 x 2 pods = 160 of production's 297 usable slots; observed use is ~10 per
  worker. `DB_POOL_SIZE` / `DB_MAX_OVERFLOW` / `DB_POOL_TIMEOUT` still override.
The recycle and keepalive values are code constants: nobody tunes them on a running system.
"""
import logging
from datetime import datetime, timezone

from sqlalchemy import event, text

logger = logging.getLogger(__name__)

#: PERF-02: server settings applied to every connection the application opens, right after it is opened.
#: `jit = off`: PostgreSQL's JIT compiler kicks in for any plan whose estimated cost passes `jit_above_cost`
#: (default 100000), which every aggregate over `n_finding` does. Compiling the expressions costs more than
#: running them at the sizes here -- on a production-size dump the dashboard aggregate took 328 ms with JIT and
#: 160 ms without, and three metrics-flow statements 801/590/462 ms with and 74/188/197 ms without; the compile
#: is paid again on every execution and in every parallel worker, since nothing here is a prepared statement.
#: Results are identical either way: JIT changes how an expression is evaluated, never what it evaluates to.
#: It is a session SET rather than `connect_args['options']` because the test harness carries its `search_path`
#: in the URL's libpq `options`, which a `connect_args` entry would overwrite.
SESSION_SETTINGS = (('jit', 'off'),)


def apply_session_settings(dbapi_connection, connection_record=None):
    """`connect` listener: SET each of `SESSION_SETTINGS` on the new DBAPI connection.

    The SET gets its own committed transaction: a non-LOCAL SET inside a transaction that is later rolled back is
    undone with it, and rolling back is the first thing the pool does with a connection handed back to it.
    """
    cursor = dbapi_connection.cursor()
    try:
        for name, value in SESSION_SETTINGS:
            cursor.execute(f'SET {name} = {value}')
    finally:
        cursor.close()
    dbapi_connection.commit()


def register_session_settings(engine):
    """Attach `apply_session_settings` to the engine's `connect` event (once per engine)."""
    if not event.contains(engine, 'connect', apply_session_settings):
        event.listen(engine, 'connect', apply_session_settings)

POOL_RECYCLE_SECONDS = 1800
CLIENT_KEEPALIVES = {'keepalives': 1, 'keepalives_idle': 60, 'keepalives_interval': 10, 'keepalives_count': 3}
DEFAULT_POOL_SIZE = 8
DEFAULT_MAX_OVERFLOW = 12
DEFAULT_POOL_TIMEOUT = 60
#: `.docker/entrypoint.sh`'s default.
DEFAULT_GUNICORN_WORKERS = 4

WARNING_RATIO = 0.8
CRITICAL_RATIO = 0.9

WATCH_JOB_NAME = 'db_connection_watch'
WATCH_INTERVAL_SECONDS = 300


def _int(env, key, default):
    try:
        return int(env.get(key, default))
    except (TypeError, ValueError):
        return default


def engine_options(env):
    """SQLALCHEMY_ENGINE_OPTIONS for the application's one engine."""
    return {
        'pool_pre_ping': True,
        'pool_recycle': POOL_RECYCLE_SECONDS,
        'pool_size': _int(env, 'DB_POOL_SIZE', DEFAULT_POOL_SIZE),
        'max_overflow': _int(env, 'DB_MAX_OVERFLOW', DEFAULT_MAX_OVERFLOW),
        'pool_timeout': _int(env, 'DB_POOL_TIMEOUT', DEFAULT_POOL_TIMEOUT),
        'connect_args': dict(CLIENT_KEEPALIVES),
    }


def pool_ceiling(env):
    """How many connections one pod can open: workers x (pool size + overflow). Multiply by the replicas for the
    deployment; the app does not know its replica count."""
    options = engine_options(env)
    per_worker = options['pool_size'] + options['max_overflow']
    workers = _int(env, 'GUNICORN_WORKERS', DEFAULT_GUNICORN_WORKERS)
    return {'workers': workers, 'per_worker': per_worker, 'per_pod': workers * per_worker}


def usage_level(sessions, available):
    if not available or available <= 0:
        return 'unknown'
    ratio = sessions / available
    if ratio >= CRITICAL_RATIO:
        return 'critical'
    if ratio >= WARNING_RATIO:
        return 'warning'
    return 'ok'


def connection_usage(session):
    """Client sessions on the server against the slots ordinary roles may use. One cheap read with the
    application's own role: `pg_stat_activity` rows are visible without superuser, and nothing here is secret."""
    row = session.execute(text(
        "SELECT (SELECT count(*) FROM pg_stat_activity WHERE backend_type = 'client backend') AS sessions, "
        "(SELECT count(*) FROM pg_stat_activity WHERE backend_type = 'client backend' "
        " AND usename = current_user) AS app_sessions, "
        "current_setting('max_connections')::int AS max_connections, "
        "current_setting('superuser_reserved_connections')::int AS reserved")).one()
    available = row.max_connections - row.reserved
    return {'sessions': row.sessions, 'app_sessions': row.app_sessions, 'max_connections': row.max_connections,
            'reserved': row.reserved, 'available': available, 'level': usage_level(row.sessions, available)}


def describe(usage):
    return (f"Database connections at {round(100 * usage['sessions'] / usage['available'])}% "
            f"({usage['sessions']} of {usage['available']} usable slots; {usage['app_sessions']} from this "
            f"application)")


def run_connection_watch(app, now=None):
    """The 5-minute check. Claims its window first (Scheduler rule: a claim per run, not only the boot-time lock),
    then records a Job Health run; at the warning threshold the run carries the message and the log a warning.
    Returns the usage, or None when another worker holds this window."""
    from models import db
    from services.job_claim_service import claim_time_window
    from services.job_health_service import JobHealthMessage, job_run

    now = now or datetime.now(timezone.utc)
    with app.app_context():
        if not claim_time_window(db.session, WATCH_JOB_NAME, WATCH_INTERVAL_SECONDS, now=now):
            return None
        usage = None
        try:
            with job_run(WATCH_JOB_NAME) as outcome:
                usage = connection_usage(db.session)
                db.session.rollback()   # a read; end the transaction before job_run's bookkeeping commits
                if usage['level'] in ('warning', 'critical'):
                    message = describe(usage)
                    logger.warning('[DB] %s', message)
                    raise JobHealthMessage(message)
                outcome.report(succeeded=1)
        except JobHealthMessage:
            pass
        return usage
