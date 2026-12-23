"""
Shared test configuration.
Sets forced env vars before any app import. The suite does not read the
developer's .env at all (SECOPS_SKIP_DOTENV below): a test that needs an
environment variable sets it itself.
"""
import os

# TEST-ENV: app.py skips load_dotenv() when this is set. Without it every key a
# test does not force here came from the developer's .env -- real GitLab and
# Keycloak secrets, and filters such as EXCLUDED_TYPES -- so a test's result
# depended on the machine, and a test that forgot a mock used a real token.
os.environ["SECOPS_SKIP_DOTENV"] = "1"

from tests import pg_support

# Force-assign before any app import — setdefault would not override shell/dotenv values.
# DB-01: PostgreSQL is the only supported backend, so the test target is this
# worker's own schema in the disposable localhost database. Resolving it here
# (rather than letting DATABASE_URL through) is what stops a developer's real
# database from ever becoming the test target.
# HARNESS-TPL: under xdist each worker first gets a database of its own when the role may create one (no cross-worker
# `CREATE INDEX CONCURRENTLY` waits, no shared catalogs); `pytest_unconfigure` drops it. TEST_DATABASE_PER_WORKER=0 or a
# role without CREATEDB keeps the shared database with a schema per worker.
pg_support.use_worker_database()
_TEST_SCHEMA = pg_support.reset_schema()
_TEST_DB_URL = pg_support.schema_url(_TEST_SCHEMA)
os.environ["DATABASE_URL"] = _TEST_DB_URL
os.environ["NATIVE_DATABASE_URL"] = _TEST_DB_URL
os.environ["API_KEY"] = "test-secret-token"
os.environ["FLASK_SECRET_KEY"] = "test-secret"
# SEC-24: a fixed settings encryption key ("7e57" repeated: a test key, not a real one), and never a previous key
# from the developer's shell. A test that needs no key or another key changes the environment and calls
# services.secret_seal.load_keys() again.
os.environ["SETTINGS_ENCRYPTION_KEY"] = "7e57" * 16
os.environ.pop("SETTINGS_ENCRYPTION_KEY_PREVIOUS", None)
os.environ["APP_MODE"] = "development"
# The suite asserts English text. A developer's .env with DEFAULT_LOCALE=tr must
# not turn every page into Turkish (I18N-01).
os.environ["DEFAULT_LOCALE"] = "en"
os.environ["MAIL_SERVER"] = "localhost"
os.environ["CACHE_TYPE"] = "SimpleCache"
# The factory selects Redis by URL, not CACHE_TYPE. Empty all aliases before
# dotenv loads, otherwise local tests can touch a shared cache/session store.
os.environ["VALKEY_URL"] = ""
os.environ["CACHE_REDIS_URL"] = ""
os.environ["REDIS_URL"] = ""
# Without this, every test that calls create_app() starts a real APScheduler
# background thread (interval jobs as short as 5s) against the per-test
# in-memory DB. Once that DB is torn down the thread spins forever logging
# "no such table" errors, burning CPU for the rest of the run and — worse —
# racing real test bodies for the shared SQLAlchemy session, which was
# causing ~8 unrelated tests to fail intermittently.
os.environ["DISABLE_SCHEDULER"] = "1"
# TEST-HARNESS-02: run_migrations takes a database-wide advisory lock, but every
# xdist worker migrates its own schema. Without this, two workers booting an app
# at the same moment made the second skip its migrations ("Another worker/pod
# is currently running migrations"), and a test relying on the boot migrations
# (85 files) ran on an unmigrated schema. run_migrations treats TESTING as "no
# lock"; tests/test_migration_run_safety.py removes it where it tests the lock.
os.environ["TESTING"] = "1"

import socket
import weakref

import pytest
from sqlalchemy import event
from sqlalchemy.engine import Engine
from flask.signals import request_started


def _each_request_loads_its_own_user(sender, **extra):
    """Drop Flask-Login's cached user at the start of every request (TEST-HARNESS-08).

    Flask-Login keeps the user it resolved in `g._login_user`. A test that holds one app context open across several
    test-client requests shares `g`, so an anonymous user cached by an earlier request (the KC-03 read-only guard reads
    `current_user` on every request) survived into the next request and hid the session cookie that signed the test in.
    In production every request has its own app context and so its own `g`; this gives a test request the same start.
    It fires only for a real request dispatch: `test_request_context()` with `login_user()` works as before, and a test
    that patches `flask_login.utils._get_user` is not affected.
    """
    from flask import g
    g.pop('_login_user', None)


# Connected once, when pytest imports this conftest (once per process, so once per xdist worker). The signal holds a
# module-level function weakly and this one lives as long as the module; it refers to no app.
request_started.connect(_each_request_loads_its_own_user)

#: Every engine the suite has actually opened a connection on. A test that calls
#: create_app() builds an engine and never disposes it, so its pooled
#: connections stay open for as long as the engine is reachable. With SQLite
#: that was free; against a real server each one occupies a backend, and a few
#: hundred tests is enough to exhaust `max_connections` and fail the rest of the
#: run for a reason that has nothing to do with the tests.
_engines_opened = weakref.WeakSet()


@event.listens_for(Engine, 'engine_connect')
def _remember_engine(connection, *_):
    _engines_opened.add(connection.engine)


def _forget_dialect_instances():
    """Empty the caches that keep dead engines' dialects reachable (TEST-HARNESS-07), starting with the
    `functools.lru_cache`s on SQLAlchemy's PostgreSQL dialect class.

    `PGDialect._columns_query`, `_has_table_query`, `_table_oids_query` and five more are `@lru_cache()` methods, so
    the dialect instance is part of every key: each engine that ever reflected or checked a table stays reachable from
    the class, with its type memos, until 128 newer ones push it out. A test run builds engines by the hundred
    (every `create_app()` and every `reset_schema()`), so each worker kept 128 dead dialects per cache -- the single
    biggest holder of otherwise unreachable SQLAlchemy types that the measurement found. Production has one engine.
    """
    try:
        from sqlalchemy.dialects.postgresql.base import PGDialect
    except Exception:
        return
    for cls in PGDialect.__mro__:
        for value in list(vars(cls).values()):
            clear = getattr(value, 'cache_clear', None)
            if callable(clear):
                clear()
    # Every mapper keeps a compiled-statement cache (100 entries) keyed by dialect instance, and mappers live as long
    # as the process, so the compiled statements of every engine the run has built stay reachable through them.
    try:
        from sqlalchemy.orm import mapperlib
        for registry in list(mapperlib._all_registries()):
            for mapper in list(registry.mappers):
                cache = mapper.__dict__.get('_compiled_cache')
                if cache is not None:
                    cache.clear()
    except Exception:
        pass


def _close_pooled_connections():
    """Hand every engine's pooled connections back to the server."""
    for engine in list(_engines_opened):
        try:
            engine.dispose()
        except Exception:
            pass
    _forget_dialect_instances()


@pg_support.before_reset
def close_every_app_session():
    """Roll back and close the session of every app context on this thread's stack, not only the current one.

    Runs before every schema reset, whoever calls it (`empty_the_database()` or a test's own
    `pg_support.reset_schema()`). `db.session.remove()` alone is not enough: it releases the session of the *current*
    app context only. A setUp that pushed a context, ran a query and raised never reaches its tearDown, so its
    session stays idle in a transaction under whatever context is current later -- and a class whose setUp fails
    once per test leaves one per test, stacked. Each holds a lock the reset's DROP SCHEMA waits for (TEST-HARNESS-01:
    one such setUp failed 22 files on its worker, 2026-09-29). Nothing a session holds survives the reset anyway.

    Only this thread's contexts: Flask-SQLAlchemy keys its scoped sessions by app context, and a background thread
    the code under test started (the post-import advisory verdict, for one) runs in a context of its own. Closing
    its session under it made the thread open a fresh one and sit idle in a transaction -- the first version of this
    hook did exactly that and blocked the reset it was meant to clear.
    """
    try:
        from models import db
    except Exception:
        return  # before the app is importable there is nothing to close
    registry = getattr(getattr(db.session, 'registry', None), 'registry', None)
    if not isinstance(registry, dict):
        return
    for key in [id(ctx) for ctx in _app_context_stack()]:
        session = registry.pop(key, None)
        if session is None:
            continue
        for release in (session.rollback, session.close):
            try:
                release()
            except Exception:
                pass


def empty_the_database():
    """Return this worker's schema to the state a fresh SQLite file was in.

    Releasing the sessions first is not optional: the drop needs an exclusive
    lock, and a session that is still checked out holds one. The reset closes
    every application session itself (`close_every_app_session`, above); the
    pooled connections are handed back here.
    """
    _close_pooled_connections()
    pg_support.reset_schema()


def _app_context_stack():
    """The pushed app contexts, innermost first (Flask keeps them as a chain of context-variable tokens)."""
    import contextvars
    from flask.globals import _cv_app
    stack, ctx = [], _cv_app.get(None)
    while ctx is not None and ctx not in stack:
        stack.append(ctx)
        tokens = getattr(ctx, '_cv_tokens', None)
        previous = tokens[-1].old_value if tokens else None
        ctx = None if previous is contextvars.Token.MISSING else previous
    return stack


def pop_app_contexts_left_above(marker, left_by):
    """Pop every app context pushed above `marker` (the context that was current when `left_by` started).

    An app context left pushed keeps its session reachable, and the next test's `create_app()` then runs inside it.
    Popping runs Flask's app-context teardown, which removes that context's session. Contexts at or below `marker`
    belong to an enclosing class or module and are left alone; when `marker` is no longer on the stack at all,
    nothing is popped rather than guessing.
    """
    stack = _app_context_stack()
    if marker is not None and marker not in stack:
        return []
    popped = []
    for ctx in stack:
        if ctx is marker:
            break
        try:
            ctx.pop()
        except Exception:
            break
        popped.append(ctx)
    if popped:
        import logging
        logging.getLogger(__name__).warning(
            '%s left %d app context(s) pushed (a setUp/setUpClass that raised skips its tearDown); popped them',
            left_by, len(popped))
    return popped


def _current_app_context():
    from flask.globals import _cv_app
    return _cv_app.get(None)


#: Class attributes each collected test class had before any test ran (TEST-HARNESS-07), by class. Whatever a class has
#: beyond these when its last test is done was put there by its own setUpClass or tests.
_class_attributes_at_collection = {}


def pytest_collection_modifyitems(config, items):
    # Volume tests (marker `volume`, e.g. tests/test_cwe_page_perf.py) seed ~100,000 rows and measure; a normal run
    # deselects them (not skips: a skipped test reads as green). `--run-volume` or RUN_VOLUME_TESTS=1 runs them.
    if not (config.getoption('--run-volume') or os.environ.get('RUN_VOLUME_TESTS') == '1'):
        kept = [item for item in items if item.get_closest_marker('volume') is None]
        if len(kept) != len(items):
            config.hook.pytest_deselected(items=[item for item in items if item not in kept])
            items[:] = kept
    for item in items:
        cls = getattr(item, 'cls', None)
        if cls is not None and cls not in _class_attributes_at_collection:
            _class_attributes_at_collection[cls] = frozenset(vars(cls))


def _is_heavy(value):
    """An application, an engine, a connection, a session, a test client or a context: what pins a whole app."""
    from flask import Flask
    from flask.ctx import AppContext, RequestContext
    from flask.testing import FlaskClient
    from sqlalchemy.engine import Connection, Engine
    from sqlalchemy.orm import Session, scoped_session
    heavy = (Flask, AppContext, RequestContext, FlaskClient, Engine, Connection, Session, scoped_session)
    if isinstance(value, heavy):
        return True
    if isinstance(value, (list, tuple, set, frozenset)):
        return any(isinstance(item, heavy) for item in value)
    if isinstance(value, dict):
        return any(isinstance(item, heavy) for item in value.values())
    return False


def release_class_references(cls):
    """Drop the applications and engines a finished test class still holds in its own attributes (TEST-HARNESS-07).

    `cls.app = create_app()` in setUpClass (114 files) is never undone, and pytest keeps every collected class alive
    for the whole session, so each such class pinned its Flask app -- with its Jinja environment, compiled templates,
    SQLAlchemy engine and mapper caches -- until the worker exited. One worker held 20 apps after six modules and
    grew by 2.5 GB over a full run. Only attributes added after collection and holding an app, engine, session, client or
    context are removed, and only once the class's tearDownClass has run, so nothing a test can still read goes.
    """
    before = _class_attributes_at_collection.get(cls)
    if before is None:
        return []
    dropped = []
    for name in [name for name, value in list(vars(cls).items()) if name not in before and _is_heavy(value)]:
        try:
            delattr(cls, name)
            dropped.append(name)
        except Exception:
            pass
    return dropped


@pytest.hookimpl(wrapper=True)
def pytest_runtest_teardown(item, nextitem):
    """After the last test of a class, once its tearDownClass has run, release what the class's attributes hold."""
    result = yield
    cls = getattr(item, 'cls', None)
    if cls is not None and (nextitem is None or getattr(nextitem, 'cls', None) is not cls):
        release_class_references(cls)
    return result


@pytest.fixture(autouse=True)
def release_what_the_test_left(request):
    """After every test: pop the app contexts it left pushed, even when its setUp raised (TEST-HARNESS-01).

    unittest runs setUp, the test and tearDown inside pytest's call phase and skips tearDown when setUp raises, so
    `ctx.pop()` and `db.session.remove()` never run. This fixture's teardown runs regardless.
    """
    marker = _current_app_context()
    pg_support.note_test(request.node.nodeid)
    # ISSUE-ASSIGN-01: the GitLab e-mail lookups are remembered per process; a test starts with none.
    from services import gitlab_service
    gitlab_service._USER_CACHE.clear()
    yield
    pop_app_contexts_left_above(marker, request.node.nodeid)


@pytest.fixture(scope='class', autouse=True)
def release_what_the_class_left(request):
    """After every class: the same for setUpClass/tearDownClass. When setUpClass raises, tearDownClass is skipped,
    and a context the class pushed would stay for every later test on the worker."""
    marker = _current_app_context()
    yield
    pop_app_contexts_left_above(marker, request.node.nodeid)


@pytest.fixture(autouse=True)
def reclaim_connections_after_each_test():
    """Hand this test's pooled connections back before the next one runs.

    Every `create_app()` builds an engine whose pool holds its connections open
    for as long as the engine is reachable, and 104 test files reset the schema
    by calling `pg_support.reset_schema()` directly rather than going through
    `empty_the_database()`, so tying the reclaim to the reset missed almost all
    of them. A full run then climbed past the server's 100 connections and the
    remainder of the suite failed with "remaining connection slots are reserved
    for roles with the SUPERUSER attribute" -- an error that says nothing about
    the tests and replaced ~340 real results with noise.

    Disposing per test is the only placement that bounds this no matter how a
    test chooses to reset. It closes pooled connections only; one still checked
    out by a live session is untouched, so this cannot pull the rug from under
    a fixture that is still using it.
    """
    yield
    _close_pooled_connections()


@pytest.fixture(scope='session', autouse=True)
def drop_all_means_reset_the_schema():
    """Point `db.drop_all()` at the schema reset.

    `drop_all()` only drops what SQLAlchemy has a model for. It once could not do the job at all: two tables,
    `n_project_team` and `n_project_prioritization_engine`, were created by migrations without a model, and their
    foreign keys to `n_project` made PostgreSQL refuse the teardown with `DependentObjectsStillExist`. DB-02
    (migration 225) dropped both and `tests/test_db_02_schema_model_drift.py` keeps the gap from reopening, so that
    reason is gone. The substitution stays on purpose: 61 test files call `drop_all()` and their teardowns mean "the
    next test starts empty", which also covers tables a test made itself and the migration history. Removing it
    changes every one of them and needs a full-suite run to prove (follow-up in internal plan).
    """
    from models import db
    original = db.drop_all
    db.drop_all = lambda *args, **kwargs: empty_the_database()
    try:
        yield
    finally:
        db.drop_all = original


@pytest.fixture(scope='session', autouse=True)
def boot_schema_comes_from_the_worker_template(request):
    """Replay the boot's `db.create_all()` and migrations from copies of the schema they built (HARNESS-TPL).

    Every `reset_schema()` + `create_app()` used to rebuild the schema from nothing: `create_all()` and every
    migration, about 1.5 s on an idle VM and 2-5 s in a full run, several thousand times per run. The first such boots
    on a worker still run for real; `tests/schema_template.py` copies what they built (the migrations once two real
    runs agreed), and every later boot that starts from the same state, with the worker's own environment, the same
    `app.config` and nothing in the application patched, gets a copy instead; every 100th runs for real and is compared
    with the copy. Anything else runs the real code, so a test that patches a migration, changes the environment or
    reaches the migrations from another state sees the real migrations; the migration tests that import
    `run_migrations` at module level always call the real function. TEST_SCHEMA_TEMPLATE=0 turns it off;
    TEST_SCHEMA_TEMPLATE_STATS=1 reports per worker how often each path was taken (a warning at the end of the run).
    """
    if os.environ.get('TEST_SCHEMA_TEMPLATE', '1') == '0':
        yield None
        return
    import functools
    import warnings
    from models import db
    from services import migration_service
    from tests import schema_template
    template = schema_template.WorkerTemplate(_TEST_SCHEMA, pg_support.base_url(), _TEST_DB_URL).start()
    # IMPACT_MAP=1: a replayed boot runs no application code, so the template hands the tracer what the real one reaches.
    template.tracer = getattr(request.config.pluginmanager.get_plugin('impact_tracer'), 'tracer', None)
    original_create_all = db.create_all
    original_run = migration_service.run_migrations

    @functools.wraps(original_run)
    def run_migrations(app, *args, **kwargs):
        return template.run_migrations(original_run, app, *args, **kwargs)

    def create_all(*args, **kwargs):
        return template.create_all(original_create_all, *args, **kwargs)

    db.create_all = create_all
    migration_service.run_migrations = run_migrations
    pg_support.before_reset(template.drop_pending)
    try:
        yield template
    finally:
        db.create_all = original_create_all
        if migration_service.run_migrations is run_migrations:
            migration_service.run_migrations = original_run
        if template.drop_pending in pg_support._before_reset:
            pg_support._before_reset.remove(template.drop_pending)
        # A worker database of its own is dropped whole in pytest_unconfigure; dropping its schemas first only slows
        # the worker's end of run.
        template.close(drop=pg_support._worker_database is None)
        if os.environ.get('TEST_SCHEMA_TEMPLATE_STATS') == '1':
            warnings.warn(UserWarning(
                f'HARNESS-TPL {pg_support.worker_schema()}: {dict(sorted(template.stats.items()))} seconds '
                f'{ {k: round(v, 2) for k, v in sorted(template.seconds.items())} }'
                f'{" disabled: " + template.disabled if template.disabled else ""}'
                f'{" findings: " + repr(template.findings) if template.findings else ""}'))


@pytest.fixture(scope='module', autouse=True)
def isolate_module_schema(request):
    """Give every test module an empty database, the way it used to get one.

    Before DB-01 each module assigned `sqlite:///:memory:` at import time, so a
    module could not see anything an earlier module had written. Pointing them
    all at one PostgreSQL schema silently removed that isolation: the second
    module to insert a user with a fixed id hit a duplicate key, and the failure
    pointed at the test rather than at the sharing.

    Module scope restores exactly the old granularity -- no finer. Classes that
    build their fixtures in `setUpClass`, and modules whose tests deliberately
    build on one another, keep working; a module that wants a clean slate per
    test still calls `pg_support.reset_schema()` in its own `setUp`.

    At the end of the module, an app context the module left pushed is popped, so the next module's first
    `create_app()` does not run inside it (TEST-HARNESS-01).
    """
    empty_the_database()
    marker = _current_app_context()
    yield
    pop_app_contexts_left_above(marker, request.node.nodeid)


@pytest.fixture(autouse=True)
def schedulers_end_with_their_test(request, monkeypatch):
    """Shut down any APScheduler a test started and left running.

    `DISABLE_SCHEDULER=1` keeps `create_app()` from starting one, but a test
    that exercises the scheduler lock turns it off, and a scheduler it starts
    runs every registered job in this worker until the process exits: the
    5-second pending-notifications job wrote `scheduled_job_run` into later
    tests' schemas and deadlocked their `DROP SCHEMA` (2026-09-28, dev 0.7.2
    and `multitenancy` full suites). A test that starts a scheduler must stop
    it; this stops the ones that do not, and names the test.
    """
    import logging
    from flask_apscheduler import APScheduler
    started = []
    real_start = APScheduler.start

    def recording_start(self, *args, **kwargs):
        started.append(self)
        return real_start(self, *args, **kwargs)
    monkeypatch.setattr(APScheduler, 'start', recording_start)
    yield
    for scheduler in started:
        if scheduler.running:
            scheduler.shutdown(wait=False)
            logging.getLogger(__name__).warning(
                '%s left an APScheduler running; stopped it at teardown', request.node.nodeid)


@pytest.fixture(autouse=True)
def no_legacy_api_key_audit():
    """Many tests authenticate with the shared API_KEY; its hourly `legacy_api_key_used` audit row would land in the
    audit counts of whichever test came first in a process. Off here, on in tests/test_api_key_legacy_use.py."""
    from services import api_token_service
    api_token_service._RECORD_LEGACY_USE = False
    api_token_service._legacy_use.update(count=0, since=None, last_row=None)
    yield
    api_token_service._RECORD_LEGACY_USE = True
    api_token_service._legacy_use.update(count=0, since=None, last_row=None)


@pytest.fixture(autouse=True)
def reset_rate_limiter():
    """
    The limiter is a module-level singleton over `memory://`, so its fixed
    windows survive app teardown and accumulate across test files. Token-authed
    requests all key to the same client (LegacyTokenWrapper.id is 0, which the
    key func treats as falsy and falls back to the IP), so without this reset a
    later test file trips 429 on requests it never made.
    """
    from services import rate_limiter
    try:
        rate_limiter.limiter.reset()
    except Exception:
        pass
    # The 401 brute-force guard counts in the same storage (SEC-12), so the
    # reset above clears it too; its outage fallback is a store of its own.
    rate_limiter._local_auth_failure_storage.reset()
    yield


def _restore_environment(snapshot):
    """Put `os.environ` back to `snapshot`; returns the keys that had drifted (changed, added or removed)."""
    drifted = sorted(k for k in set(os.environ) | set(snapshot) if os.environ.get(k) != snapshot.get(k))
    for key in drifted:
        if key in snapshot:
            os.environ[key] = snapshot[key]
        else:
            os.environ.pop(key, None)
    return drifted


@pytest.fixture(autouse=True)
def environment_is_restored_after_each_test():
    """A test that edits `os.environ` and does not undo it changes every later test of its worker (TEST-FLAKY-01).

    Several test files pop `API_KEY` in a setUp or tearDown, so the `API_KEY` set above was gone for the rest of that
    worker, and whether a later test saw it depended on which files xdist had placed before it. Whatever a test, its
    setUp or its tearDown leaves in the environment is put back here, like the rate limiter's windows above.
    """
    snapshot = dict(os.environ)
    yield
    _restore_environment(snapshot)


@pytest.fixture(scope='class', autouse=True)
def environment_is_restored_after_each_class():
    """The same for what a `setUpClass` or a class-level patch left behind."""
    snapshot = dict(os.environ)
    yield
    _restore_environment(snapshot)


@pytest.fixture(autouse=True)
def deny_external_test_connections(monkeypatch):
    """Unit/route tests must mock external I/O, never use developer secrets.

    The database is the one exception, and only at the address `pg_support`
    already vetted: on a CI runner the PostgreSQL service answers to an alias
    rather than to loopback, so refusing everything but localhost would block
    the suite's own database.
    """
    permitted = {'127.0.0.1', '::1', 'localhost', *pg_support.allowed_hosts()}
    original = socket.socket.connect

    def local_only(sock, address):
        if isinstance(address, tuple) and address[0] not in permitted:
            raise AssertionError(f'External network is disabled in tests: {address[0]}')
        return original(sock, address)
    monkeypatch.setattr(socket.socket, 'connect', local_only)


def pytest_configure(config):
    """Do not keep SQLAlchemy's `LegacyAPIWarning` for the whole session (TEST-HARNESS-07).

    pytest stores every warning (a `WarningMessage` plus a `WarningReport`) until the end-of-run summary, and 36,454
    warnings of the 81-file benchmark were collected, 34,625 of them this one (`Query.get()` and friends, SQLAlchemy
    2.0): about 60 MB per 1,400 tests in the worker, which is several hundred MB at the size of the whole suite
    (measured on the cloud branch cloud/test-mem-growth-2). Only this one category is ignored; every other warning is kept and shown.
    Set TEST_KEEP_LEGACY_WARNINGS=1 to see it again, for instance when working on the Query.get() call sites.
    """
    if os.environ.get('TEST_KEEP_LEGACY_WARNINGS') != '1':
        config.addinivalue_line('filterwarnings', 'ignore::sqlalchemy.exc.LegacyAPIWarning')
    # DOCS-INFRA-01: tests/test_userdocs_build.py builds the user guide; it needs the poetry `docs` group and says so
    # when it is missing. `-m "not docs_build"` leaves it out. This module has one pytest_configure: a second
    # definition replaces the first, which is how the warning filter above was lost in the 0.8.8 train.
    config.addinivalue_line("markers", "docs_build: builds the user guide with MkDocs (needs the poetry docs group)")
    config.addinivalue_line("markers", "volume: seeds a realistic data volume and measures; runs only with "
                                       "--run-volume (or RUN_VOLUME_TESTS=1), never in the normal suite")
    # IMPACT_MAP=1: record which source files each test file executes (tests/impact_tracer.py). Not imported otherwise.
    if os.environ.get('IMPACT_MAP') == '1':
        from tests import impact_tracer
        impact_tracer.maybe_install(config)


class LingeringThreadWarning(UserWarning):
    """A thread a test started was still running when the test ended (TEST-HARNESS-04)."""


#: Threads that run for the life of the process by design: joining them would only wait out the budget. Matched
#: against the thread's name; Python names an unnamed thread "Thread-N (<target>)". A scheduler that outlives its
#: test is `schedulers_end_with_their_test`'s business.
_LONG_LIVED_THREADS = ('APScheduler', 'SiemWorker', '(lock_heartbeat)', '(_reclaim_lock_in_background)')

#: Seconds, for all of one test's threads together; TEST_THREAD_JOIN_TIMEOUT overrides it.
_THREAD_JOIN_BUDGET = float(os.environ.get('TEST_THREAD_JOIN_TIMEOUT', '10'))


def _is_long_lived(thread):
    return any(marker in (thread.name or '') for marker in _LONG_LIVED_THREADS)


#: thread -> the `stop_event` of the `LockTimeoutRetry` that runs on it (`migration_retry_threads_can_be_stopped`).
_migration_retry_stops = weakref.WeakKeyDictionary()


@pytest.fixture(scope='session', autouse=True)
def migration_retry_threads_can_be_stopped():
    """Remember how to stop the MIG-01 background retry, so a test's end can stop it.

    `create_app()` starts `LockTimeoutRetry` on a daemon thread when its boot migration hits a lock timeout (a
    30-minute loop that wakes every 30 s and runs the pending migrations). In a test that is a thread on the worker's
    schema: nothing joins it (it sleeps in `stop_event.wait(30)`), so it outlived its test and woke up in a later one,
    after that test's `reset_schema()` had emptied `migration_history`, and migrated alongside the test's own
    `run_migrations()`. The VM run of train 0.8.2 (`test_adv_12_ghsa_only_findings`, `test_the_finding_page_shows_
    where_the_cve_came_from`) shows both runs interleaved in one log: `duplicate key ... migration_history_name_key`
    on 070, then `no schema has been selected` / `relation "dashboard_user" does not exist` once the reset dropped the
    schema under the other run. Three tests of that run carried a `migration-lock-retry` LingeringThreadWarning.

    The class's own `stop_event` is the product's way to end it (`LockTimeoutRetry.run` returns when it is set), so
    this only records which event belongs to which thread; `_join_threads_started_since` sets it before it joins.
    Product code is unchanged. Tests that start the retry themselves (`test_migration_lock_timeout_retry`) pass their
    own event and set it themselves; setting it a second time is a no-op.
    """
    from services.migration_service import LockTimeoutRetry
    original = LockTimeoutRetry.start

    def start(self, *args, **kwargs):
        thread = original(self, *args, **kwargs)
        _migration_retry_stops[thread] = self.stop_event
        return thread

    LockTimeoutRetry.start = start
    try:
        yield
    finally:
        LockTimeoutRetry.start = original


def _join_threads_started_since(before, label):
    """Join the threads started since `before` (a set of threads), within one budget; name the ones still alive."""
    import threading
    import time
    import warnings
    started = [t for t in threading.enumerate()
               if t not in before and t is not threading.current_thread() and not _is_long_lived(t)]
    for thread in started:
        # `stop_event` on the thread: the app's own way to end it (the scheduler's `delayed_issue_sync` waits on one)
        stop = _migration_retry_stops.get(thread) or getattr(thread, 'stop_event', None)
        if stop is not None:
            stop.set()
    deadline = time.monotonic() + _THREAD_JOIN_BUDGET
    for thread in started:
        thread.join(max(0.0, deadline - time.monotonic()))
    lingering = [t.name for t in started if t.is_alive()]
    if lingering:
        warnings.warn(LingeringThreadWarning(
            f'{label} left {len(lingering)} thread(s) running after {_THREAD_JOIN_BUDGET:g}s: '
            f'{", ".join(sorted(lingering))}'))
    return lingering


# Defined last on purpose: autouse fixtures of one scope tear down in reverse order of definition, so this join runs
# before the others release connections, and before any later reset can drop the schema under a live thread.
@pytest.fixture(autouse=True)
def background_threads_end_with_their_test(request):
    """Wait for the threads a test started before the next one touches the schema (TEST-HARNESS-04).

    An import starts daemon threads that keep working after the test returns: the post-import advisory verdict (and,
    since ADV-13, the content check in the same thread), No-Fix dispatch, AI review, issue sync, priority recompute.
    One still inside a transaction when the next test resets the schema deadlocked `DROP SCHEMA ... CASCADE`
    (release-train 0.7.8 full suite, test_lifecycle_07 teardown, 2026-09-29); one that starts after the reset writes
    into, or fails against, a schema that is not its test's.

    Every thread started during the test is joined, within one budget for all of them. A thread still alive after it
    is named in a LingeringThreadWarning rather than failing the test: the test's own result is not in question, and
    the warning says which code keeps the thread alive. Long-lived loops (`_LONG_LIVED_THREADS`) are left alone.
    Product code is unchanged: nothing here makes a trigger run synchronously.
    """
    import threading
    before = set(threading.enumerate())
    yield
    _join_threads_started_since(before, request.node.nodeid)


@pytest.fixture(scope='class', autouse=True)
def background_threads_end_with_their_class(request):
    """The same for threads a class's setUpClass started: they run before any test of the class takes its snapshot,
    so the per-test join never sees them (the scheduler's delayed startup threads, when a setUpClass registers the
    jobs)."""
    import threading
    before = set(threading.enumerate())
    yield
    _join_threads_started_since(before, request.node.nodeid)


def pytest_unconfigure(config):
    """Drop this worker's own database (HARNESS-TPL, `pg_support.use_worker_database`); nothing when it has none."""
    try:
        pg_support.drop_worker_database()
    except Exception as exc:  # the run's result stands; a database left behind is named here
        import logging
        logging.getLogger(__name__).warning('could not drop the worker database: %s', exc)


def pytest_addoption(parser):
    parser.addoption("--run-volume", action="store_true", default=False,
                     help="also run the `volume` tests (about 100,000 seeded rows; e.g. tests/test_cwe_page_perf.py)")
    # DOCS-INFRA-02: tests/test_userdocs_inventory.py writes userdocs/inventory.json instead of comparing it, and prints
    # it into the log (run with -s and without -n; userdocs/tools/build_inventory.py --from-log takes it out).
    parser.addoption("--userdocs-write", action="store_true", default=False,
                     help="regenerate userdocs/inventory.json (tests/test_userdocs_inventory.py; use -s, no -n)")
