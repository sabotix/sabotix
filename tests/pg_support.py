"""The PostgreSQL test target: resolution, safety checks and per-worker schemas.

DB-01 makes PostgreSQL the only supported database, so tests no longer point at
a throwaway SQLite file. They point here instead.

Two things this module refuses to do, both deliberate:

*   It never inherits the developer's `DATABASE_URL`. A shell or `.env` value is
    usually the real dev database, and a suite that resets schemas must not be
    able to find it by accident. The test target comes from its own variable.
*   It never touches a schema it did not create. Every reset is scoped to a
    schema whose name starts with `TEST_SCHEMA_PREFIX`, inside a database whose
    host, name and owner match the disposable contract.

Isolation is per *schema*: each pytest-xdist worker gets its own schema and its
own `search_path`, so parallel workers cannot see or drop one another's tables.
Where the test role may create databases (the VM's per-run container), each
worker also gets a database of its own (`use_worker_database`, HARNESS-TPL); a
role without CREATEDB keeps the one database.
"""
import collections
import os
import re
import time
import uuid
import zlib

from sqlalchemy import create_engine, make_url, text
from sqlalchemy.exc import DBAPIError, OperationalError

#: SQLSTATE raised when `lock_timeout` expires. Matched on the code rather than
#: the message so a localised server still takes the explanatory branch.
LOCK_NOT_AVAILABLE = '55P03'

#: Schemas the reset helpers are allowed to drop. Anything else is refused.
TEST_SCHEMA_PREFIX = 'dbtest_'

#: The database the disposable contract allows. Matches the release runbook.
ALLOWED_DATABASE = 'lifecycle_release_test'

#: The role the disposable contract allows.
ALLOWED_USERNAME = 'lifecycle_test'

ALLOWED_HOSTS = ('127.0.0.1', 'localhost')

#: A pytest-xdist worker's own database (`use_worker_database`): the allowed name, the run's id and the worker's name.
#: The guard accepts it because the harness makes it from the allowed database and drops it at the end of the run.
WORKER_DATABASE_RE = re.compile(r'^' + ALLOWED_DATABASE + r'_[a-z0-9]{8}_[a-z0-9]{1,16}$')

#: `0` keeps every worker in the one database (a schema each), as before HARNESS-TPL.
PER_WORKER_DATABASE_ENV = 'TEST_DATABASE_PER_WORKER'

#: CI runners reach their PostgreSQL service by alias rather than on loopback,
#: so the host allowlist needs one explicit addition there. It is opt-in and
#: names a single host: the default stays closed, so an absent-minded
#: `TEST_DATABASE_URL` pointing at a cluster is still refused.
ALLOW_HOST_ENV = 'TEST_DATABASE_ALLOW_HOST'


def allowed_hosts():
    extra = (os.environ.get(ALLOW_HOST_ENV) or '').strip()
    return ALLOWED_HOSTS + ((extra,) if extra else ())

_MISSING = """No PostgreSQL test database configured.

DB-01 removed the SQLite fallback, so database-backed tests need a real
PostgreSQL target. Point TEST_DATABASE_URL at the disposable localhost
database (never at a cluster or your development database):

    export TEST_DATABASE_URL='postgresql://{user}:<password>@localhost:5432/{db}'

Pure unit tests that never touch the database keep running without it.
""".format(user=ALLOWED_USERNAME, db=ALLOWED_DATABASE)


class UnsafeTestDatabase(RuntimeError):
    """The configured target is not the disposable database."""


def base_url(required=True):
    """The configured test database URL, or None when unset and not required.

    `LIFECYCLE_TEST_PG_URL` is still honoured: the release checks already use
    that name, and having two variables disagree about the same database would
    be worse than accepting both.
    """
    url = (os.environ.get('TEST_DATABASE_URL')
           or os.environ.get('LIFECYCLE_TEST_PG_URL') or '').strip()
    if not url:
        if required:
            raise UnsafeTestDatabase(_MISSING)
        return None
    return _assert_disposable(url)


#: Query parameters the test URL may carry. Everything else is refused, because
#: libpq reads keywords like `host`, `hostaddr`, `dbname`, `user`, `service` and
#: `passfile` from the query string and they OVERRIDE the authority section this
#: module validates. A URL whose authority reads
#: `lifecycle_test@localhost/lifecycle_release_test` can therefore connect to a
#: completely different server as a different role, which would put the schema
#: resets outside the disposable database entirely. An allowlist is used rather
#: than a list of dangerous keys so a future libpq keyword cannot reopen this.
#:
#: `options` is deliberately NOT allowed on an input URL: this module builds it
#: itself in `schema_url()`, so accepting one from outside only offers a way to
#: alter the session the resets run in.
SAFE_QUERY_KEYS = frozenset({'sslmode', 'sslrootcert', 'connect_timeout',
                             'application_name'})


def _resolve_url(url=None):
    """The validated URL for any caller, including one that supplied its own.

    `reset_schema(url=...)` and `drop_schema(url=...)` used to hand an explicit
    URL straight to `create_engine`, skipping every check `base_url()` performs.
    A caller could therefore point a schema drop at any database at all. There is
    now one way in, and it validates.
    """
    if url is None:
        return base_url()
    return _assert_disposable(url)


def _assert_disposable(url):
    """Refuse anything that is not the agreed disposable localhost database."""
    parsed = make_url(url)
    unsafe = sorted(set(parsed.query) - SAFE_QUERY_KEYS)
    if unsafe:
        raise UnsafeTestDatabase(
            f'The test database URL may not carry the query parameter(s) '
            f'{unsafe}: libpq lets keywords such as host, dbname and user in the '
            f'query string override the address this guard just checked, so the '
            f'URL would connect somewhere other than it appears to. Permitted: '
            f'{sorted(SAFE_QUERY_KEYS)}.')
    if parsed.get_backend_name() != 'postgresql':
        raise UnsafeTestDatabase(
            f'The test database must be PostgreSQL, got {parsed.get_backend_name()!r}.')
    permitted = allowed_hosts()
    if parsed.host not in permitted:
        raise UnsafeTestDatabase(
            f'The test database must be on one of {permitted}, got {parsed.host!r}. '
            f'Cluster and remote databases are never valid test targets; set '
            f'{ALLOW_HOST_ENV} to name a CI service host.')
    if parsed.database != ALLOWED_DATABASE and not WORKER_DATABASE_RE.match(parsed.database or ''):
        raise UnsafeTestDatabase(
            f'The test database must be {ALLOWED_DATABASE!r} (or a worker database made from it, '
            f'{WORKER_DATABASE_RE.pattern}), got {parsed.database!r}.')
    if parsed.username != ALLOWED_USERNAME:
        raise UnsafeTestDatabase(
            f'The test role must be {ALLOWED_USERNAME!r}, got {parsed.username!r}.')
    return url


def worker_schema():
    """This process's schema name.

    pytest-xdist exports PYTEST_XDIST_WORKER (`gw0`, `gw1`, …); a plain run has
    no worker id and uses a single `main` schema.
    """
    worker = os.environ.get('PYTEST_XDIST_WORKER', 'main')
    safe = ''.join(char for char in worker if char.isalnum() or char == '_')
    return f'{TEST_SCHEMA_PREFIX}{safe or "main"}'


#: No test may wait this long for a lock. A test that blocks on another
#: session's lock has already found a bug; waiting longer only hides which test
#: it was. Concurrency tests that need a tighter bound set their own
#: `SET LOCAL statement_timeout`, which is unaffected by this ceiling.
STATEMENT_LOCK_TIMEOUT_MS = 30_000

#: A transaction left open with no statement running is abandoned, not slow.
#: PostgreSQL terminates it, which releases its locks and lets the rest of the
#: suite proceed instead of every later test queueing behind it forever. The
#: bound is generous so a genuinely slow test body is never mistaken for one.
IDLE_IN_TRANSACTION_TIMEOUT_MS = 120_000


def schema_url(schema=None, url=None, lock_timeout_ms=STATEMENT_LOCK_TIMEOUT_MS,
               idle_in_transaction_timeout_ms=IDLE_IN_TRANSACTION_TIMEOUT_MS):
    """URL pointing to a test schema, with fail-fast options baked in.

    Options ensure statement locks fail after 30s and idle transactions after 120s:
    a blocked test is indistinguishable from a slow one. With these set, the
    leak surfaces as a failing test that names the row it could not lock.
    """
    schema = schema or worker_schema()
    url = _resolve_url(url)
    parsed = make_url(url)
    # `pg_catalog` is named so that the per-schema advisory-lock functions (`_install_advisory_lock_namespace`)
    # come before the built-ins. Left implicit, `pg_catalog` is searched first and the functions never apply.
    opts = [f'-csearch_path={schema},pg_catalog']
    if lock_timeout_ms:
        opts.append(f'-clock_timeout={lock_timeout_ms}')
    if idle_in_transaction_timeout_ms:
        opts.append(f'-cidle_in_transaction_session_timeout={idle_in_transaction_timeout_ms}')
    options = ' '.join(opts)
    query = dict(parsed.query)
    query['options'] = options
    return parsed.set(query=query).render_as_string(hide_password=False)


#: A test schema is exactly the prefix plus word characters. The prefix check on
#: its own was not a safety property: the name is interpolated into DDL, so
#: `dbtest_x"; DROP SCHEMA public CASCADE; --` satisfied `startswith` and still
#: closed the quoted identifier and appended a second statement.
SCHEMA_NAME_RE = re.compile(r'^' + TEST_SCHEMA_PREFIX + r'[A-Za-z0-9_]{1,50}$')


def _guard_schema(schema):
    if not isinstance(schema, str) or not SCHEMA_NAME_RE.match(schema):
        raise UnsafeTestDatabase(
            f'Refusing to touch schema {schema!r}: a test schema name must match '
            f'{SCHEMA_NAME_RE.pattern} -- the prefix alone is not enough, because '
            f'the name is interpolated into DDL.')
    return schema


def _quote_identifier(schema):
    """Quote a validated schema name for DDL.

    `SCHEMA_NAME_RE` already excludes quotes, so the escape here can never fire;
    it stays because the quoting and the validation should not have to be read
    together to see that the DDL is safe.
    """
    return '"' + schema.replace('"', '""') + '"'


#: How long a reset waits for the schema lock before giving up. A reset only
#: has to outwait connections that are on their way back to the pool, so a
#: short ceiling is enough; anything longer is a leak, not contention.
LOCK_TIMEOUT = '15s'


def lock_namespace(schema=None):
    """The signed 32-bit number that tells this worker's advisory locks from every other worker's.

    PostgreSQL advisory locks belong to the database, not to a schema, and every worker's schema starts its ids at 1.
    A lock name built from ids (`stream:2:2:OWASP Dependency Check:platform`) is therefore the same lock in every
    worker, and one worker's slow transaction made another's `pg_advisory_xact_lock` wait out the 30 s `lock_timeout`
    and fail (the VM run of train 0.8.2: `test_stream_03_repair_plan`, three tests, `LockNotAvailable`).
    """
    value = zlib.crc32(_guard_schema(schema or worker_schema()).encode('utf-8'))
    return value - (1 << 32) if value >= (1 << 31) else value


def lock_objid(key, schema=None):
    """The `objid` the second key of a two-integer advisory lock shows in `pg_locks` for a test's own session.

    `key` is the signed 32-bit second key the application passes; the namespace is folded into it (see
    `_install_advisory_lock_namespace`). The first key (`classid`) is untouched, and so are the one-integer locks'
    `objid` (their namespace goes into the upper half, `classid`).
    """
    return (key ^ lock_namespace(schema)) % (1 << 32)


#: Each advisory-lock function the application or a test calls, with its return type; the one-integer and the
#: two-integer form of each is generated from it.
_ADVISORY_FUNCTIONS = (
    ('pg_advisory_xact_lock', 'void'),
    ('pg_try_advisory_xact_lock', 'boolean'),
    ('pg_advisory_lock', 'void'),
    ('pg_try_advisory_lock', 'boolean'),
    ('pg_advisory_unlock', 'boolean'),
)


def _install_advisory_lock_namespace(connection, schema, namespace_of=None):
    """Create this schema's own `pg_advisory_*lock` functions, which fold `lock_namespace` into the key.

    `search_path` (`schema_url`) names the schema before `pg_catalog`, so an unqualified `pg_advisory_xact_lock(...)`
    in the application, in a migration or in a test resolves to the function here, which calls the built-in with a
    key no other worker's schema produces. Nothing in the application changes and nothing is rewritten: production
    has no such functions and calls the built-ins. Both sides of a test that waits on a lock (the code and the
    observer connection) go through the same `search_path`, so they still meet on the same key.

    The one-integer form puts the namespace into the upper 32 bits (the keys here are 32-bit, so the lower half, the
    `objid` a test reads from `pg_locks`, stays as the application passed it). The two-integer form XORs it into the
    second key; `lock_objid` gives that value back to a test that reads `pg_locks`.

    `namespace_of` names the schema whose namespace the functions fold in when it is not `schema` itself: the schema
    template (`tests/schema_template.py`) builds a copy under a spare name and renames it into place afterwards.
    """
    for statement in advisory_lock_namespace_statements(schema, namespace_of):
        connection.execute(text(statement))


def advisory_lock_namespace_statements(schema, namespace_of=None):
    """The CREATE FUNCTION statements of `_install_advisory_lock_namespace`."""
    quoted = _quote_identifier(_guard_schema(schema))
    namespace = lock_namespace(namespace_of or schema)
    statements = []
    for name, returns in _ADVISORY_FUNCTIONS:
        call = f'pg_catalog.{name}'
        statements.append(
            f'CREATE FUNCTION {quoted}.{name}(bigint) RETURNS {returns} LANGUAGE sql AS '
            f"'SELECT {call}($1 # ({namespace}::bigint << 32))'")
        statements.append(
            f'CREATE FUNCTION {quoted}.{name}(integer, integer) RETURNS {returns} LANGUAGE sql AS '
            f"'SELECT {call}($1, $2 # ({namespace}::integer))'")
    return statements


class TestDatabaseBusy(RuntimeError):
    """Something still holds locks on the schema we were asked to reset."""


#: Called, in order and with no arguments, at the start of every reset. The conftest registers one that closes every
#: session the application still holds (TEST-HARNESS-01); this module is imported before the app and knows nothing of
#: it. A hook that raises is ignored: the reset itself, and its error message, are the better report.
_before_reset = []

#: The tests that ran on this worker since the last successful reset, oldest first (the conftest records them). When
#: a reset times out, the culprit is almost always one of these, usually the last to fail.
_tests_since_reset = []
_TESTS_SINCE_RESET_KEPT = 25


def before_reset(hook):
    """Register `hook` to run before every reset; returns it, so it works as a decorator."""
    _before_reset.append(hook)
    return hook


def note_test(nodeid):
    """Record that `nodeid` ran on this worker, for the TestDatabaseBusy message."""
    _tests_since_reset.append(nodeid)
    del _tests_since_reset[:-_TESTS_SINCE_RESET_KEPT]


def _since_reset_report():
    if not _tests_since_reset:
        return ''
    lines = '\n'.join(f'  {nodeid}' for nodeid in _tests_since_reset)
    return f'\n\nTests run on this worker since the last successful reset (oldest first):\n{lines}'


def _blocker_report(connection, schema):
    """Describe whoever is holding the schema, for the timeout message.

    Worth the extra query: without it a blocked reset says only 'lock timeout',
    and the useful facts -- which statement is stuck and how long it has been
    idle in a transaction -- are only visible while the run is still wedged.
    """
    try:
        rows = connection.execute(text("""
            SELECT pid, state, now() - xact_start AS held, left(query, 120)
            FROM pg_stat_activity
            WHERE datname = current_database() AND pid <> pg_backend_pid()
              AND state IS DISTINCT FROM 'idle'
            ORDER BY xact_start
            LIMIT 5
        """)).fetchall()
    except Exception:
        return ''
    if not rows:
        return ''
    lines = '\n'.join(
        f'  pid {pid} [{state}] held {held}: {query}' for pid, state, held, query in rows)
    return f'\n\nConnections still on this database:\n{lines}'


def _create_settings_table(connection, schema):
    """Create `system_setting` in the fresh schema, as an installed database already has it (LOG-NOISE-01).

    `create_app()` reads APP_MODE, EXCLUDED_TYPES, INCLUDED_PROJECTS and the SIEM settings first, and only afterwards runs
    `db.create_all()` and the migrations. A database that has ever booted has the table, so production never takes that
    path; an empty test schema did, and every `reset_schema()` + `create_app()` logged six `relation "system_setting" does
    not exist` ERRORs with their tracebacks (80 times in a 726-test run) plus the "database could not be read at boot"
    warning, which hid the real errors in the summary. The table is built from the model, so it is exactly what
    `create_all()` would have made and the boot's `create_all()` and migration 004 find it already there.
    """
    from sqlalchemy.schema import CreateTable
    from models.dashboard import SystemSetting
    connection.execute(text(f'SET search_path TO {_quote_identifier(schema)}, pg_catalog'))
    try:
        connection.execute(CreateTable(SystemSetting.__table__))
    finally:
        connection.execute(text('RESET search_path'))


def reset_schema(schema=None, url=None):
    """Drop and recreate this worker's schema, leaving it empty and owned by us.

    This is the equivalent of the old per-test SQLite file: a clean database
    with no tables. Callers create the tables afterwards, the same way the
    application does at startup.

    Every registered `before_reset` hook runs first; the conftest's closes the
    application's sessions in every app context, including ones a test whose
    setUp raised left behind (TEST-HARNESS-01).

    The drop takes an exclusive lock, so it waits for every other connection
    that still holds one. Under SQLite an abandoned connection cost nothing;
    here one session left `idle in transaction` will block the drop, and
    without a timeout the run hangs indefinitely rather than failing. The
    timeout converts that into an immediate, explanatory error.
    """
    schema = _guard_schema(schema or worker_schema())
    for hook in list(_before_reset):
        try:
            hook()
        except Exception:
            pass
    engine = create_engine(_resolve_url(url), isolation_level='AUTOCOMMIT')
    try:
        with engine.connect() as connection:
            connection.execute(text(f"SET lock_timeout = '{LOCK_TIMEOUT}'"))
            try:
                connection.execute(text(f'DROP SCHEMA IF EXISTS {_quote_identifier(schema)} CASCADE'))
            except OperationalError as exc:
                if getattr(getattr(exc, 'orig', None), 'pgcode', None) != LOCK_NOT_AVAILABLE:
                    raise
                raise TestDatabaseBusy(
                    f'Could not reset schema {schema!r} within {LOCK_TIMEOUT}: another '
                    f'connection still holds a lock on it. Most likely cause: a test left a '
                    f'session open; see the first failing test on this worker, usually the '
                    f'last one listed below. The harness closes the application\'s own '
                    f'sessions before every reset, so what is left is a connection of the '
                    f'test\'s own (an engine it created, a raw connection, a thread) that it '
                    f'did not close.'
                    + _since_reset_report()
                    + _blocker_report(connection, schema)) from None
            connection.execute(text(f'CREATE SCHEMA {_quote_identifier(schema)}'))
            _install_advisory_lock_namespace(connection, schema)
            _create_settings_table(connection, schema)
            _tests_since_reset.clear()
    finally:
        engine.dispose()
    return schema


def drop_schema(schema=None, url=None):
    """Remove this worker's schema entirely, for end-of-session cleanup."""
    schema = _guard_schema(schema or worker_schema())
    engine = create_engine(_resolve_url(url), isolation_level='AUTOCOMMIT')
    try:
        with engine.connect() as connection:
            connection.execute(text(f'DROP SCHEMA IF EXISTS {_quote_identifier(schema)} CASCADE'))
    finally:
        engine.dispose()
    return schema


#: (the database the run was given, this worker's database name), once `use_worker_database` made one.
_worker_database = None

#: SQLSTATEs of `CREATE DATABASE` that are worth a retry or a cleanup.
_OBJECT_IN_USE = '55006'
_DUPLICATE_DATABASE = '42P04'


def use_worker_database():
    """Give this pytest-xdist worker a database of its own, and point `TEST_DATABASE_URL` at it (HARNESS-TPL).

    All workers used to share one database, a schema each. PostgreSQL's `CREATE INDEX CONCURRENTLY` waits for the
    older transactions of its whole database, so a migration on one worker waited for the open transactions of the
    others (at 14 workers about 2.4 sessions at any moment, VM measurement of 2026-10-24), and the system catalogs were
    shared too. A database per worker ends both. Its name carries the run's id (`PYTEST_XDIST_TESTRUNUID`), so two runs
    on one server never share one, and the worker's name; `drop_worker_database` removes it at the end of the run.

    Only under xdist, only when the role may create databases (a role without CREATEDB keeps the shared database, a
    schema per worker, as before), and not when `TEST_DATABASE_PER_WORKER=0`. Returns the new URL or None.
    """
    global _worker_database
    worker = os.environ.get('PYTEST_XDIST_WORKER')
    if not worker or os.environ.get(PER_WORKER_DATABASE_ENV, '1') == '0':
        return None
    url = base_url(required=False)
    if url is None or make_url(url).database != ALLOWED_DATABASE:
        return None
    run = re.sub(r'[^a-z0-9]', '', (os.environ.get('PYTEST_XDIST_TESTRUNUID') or '').lower())
    run = (run + uuid.uuid4().hex)[:8]
    name = f"{ALLOWED_DATABASE}_{run}_{re.sub(r'[^a-z0-9]', '', worker.lower())[:16] or 'w'}"
    if not WORKER_DATABASE_RE.match(name):
        return None
    engine = create_engine(url, isolation_level='AUTOCOMMIT')
    try:
        with engine.connect() as connection:
            allowed = connection.execute(text(
                'SELECT rolcreatedb OR rolsuper FROM pg_roles WHERE rolname = current_user')).scalar()
            if not allowed:
                return None
            for attempt in range(20):
                try:
                    connection.execute(text(f'CREATE DATABASE {_quote_identifier(name)} TEMPLATE template1'))
                    break
                except DBAPIError as exc:
                    code = getattr(getattr(exc, 'orig', None), 'pgcode', None)
                    if code == _DUPLICATE_DATABASE:
                        connection.execute(text(f'DROP DATABASE {_quote_identifier(name)} WITH (FORCE)'))
                    elif code != _OBJECT_IN_USE or attempt == 19:
                        raise
                    else:
                        # template1 is busy while another worker's CREATE DATABASE copies it
                        time.sleep(0.1 * (attempt + 1))
    finally:
        engine.dispose()
    worker_url = make_url(url).set(database=name).render_as_string(hide_password=False)
    _worker_database = (url, name)
    os.environ['TEST_DATABASE_URL'] = worker_url
    return worker_url


def drop_worker_database():
    """Remove this worker's database (`use_worker_database`), ending any connection still on it."""
    global _worker_database
    if _worker_database is None:
        return
    url, name = _worker_database
    _worker_database = None
    if not WORKER_DATABASE_RE.match(name):
        return
    engine = create_engine(_assert_disposable(url), isolation_level='AUTOCOMMIT')
    try:
        with engine.connect() as connection:
            connection.execute(text(f'DROP DATABASE IF EXISTS {_quote_identifier(name)} WITH (FORCE)'))
    finally:
        engine.dispose()


def is_configured():
    """True when a usable test database is configured.

    Lets collection-time code decide whether database-backed tests can run at
    all, without raising during import.
    """
    try:
        return base_url(required=False) is not None
    except UnsafeTestDatabase:
        return False


IndexDetail = collections.namedtuple('IndexDetail', 'unique valid definition')


def index_details(connection, table=None):
    """{index name: IndexDetail(unique, valid, CREATE INDEX text)} of `table` in the current schema (FLAKE-214).

    `table` is resolved by `to_regclass()` through the connection's `search_path`, which is this worker's schema, so only
    this schema's indexes are read and `pg_get_indexdef()` runs on those rows alone. Without `table`, every index of the
    current schema. Never query the `pg_indexes` view in a test: it deparses the indexes of every worker's schema (and
    its `indexdef` in a WHERE runs before any schema filter), so another worker's `DROP SCHEMA` fails the read with
    "could not open relation with OID". `connection` is an engine connection or a session.
    """
    if table is None:
        scope = "ic.relnamespace = (SELECT oid FROM pg_namespace WHERE nspname = current_schema())"
        params = {}
    else:
        scope = "i.indrelid = to_regclass(:table)"
        params = {'table': table}
    rows = connection.execute(text(
        "SELECT ic.relname, i.indisunique, i.indisvalid, pg_get_indexdef(i.indexrelid) "
        "FROM pg_index i JOIN pg_class ic ON ic.oid = i.indexrelid WHERE " + scope), params).all()
    return {row[0]: IndexDetail(bool(row[1]), bool(row[2]), row[3]) for row in rows}


def index_definitions(connection, table=None):
    """{index name: CREATE INDEX text}; see `index_details`."""
    return {name: detail.definition for name, detail in index_details(connection, table).items()}


def index_names(connection, table=None):
    """The index names of `table` (or of the whole current schema); see `index_details`."""
    return set(index_details(connection, table))
