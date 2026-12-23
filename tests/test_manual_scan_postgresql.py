"""Concurrency checks that only mean anything on PostgreSQL.

Every test now runs on PostgreSQL (DB-01), so this file is no longer the
"opt-in" one. What keeps it separate is that its tests are about *races* --
two sessions, two threads, one row -- and those need genuinely concurrent
transactions rather than assertions about a single session's behaviour.

It used to reset `public` on the shared database, which would have let two
parallel suites delete each other's tables. It now uses this worker's own
schema, like the rest of the suite.
"""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from threading import Barrier, Event

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from tests import pg_support


@pytest.fixture(scope='module')
def pg_app():
    """A migrated application over an empty schema, for this module only."""
    pg_support.reset_schema()

    from app import create_app
    from models import db
    app = create_app()
    app.config['TESTING'] = True
    with app.app_context():
        assert db.engine.dialect.name == 'postgresql'
        yield app
        db.session.remove()
        db.engine.dispose()


def _environment_id():
    from models import db
    from models.native import NativeEnvironment, NativeProduct, NativeProject
    portfolio = NativeProduct(name='manual-scan-pg')
    db.session.add(portfolio)
    db.session.flush()
    project = NativeProject(name='manual-scan-pg', prod_type_id=portfolio.id)
    db.session.add(project)
    db.session.flush()
    environment = NativeEnvironment(name='Development', product_id=project.id)
    db.session.add(environment)
    db.session.commit()
    return environment.id


def test_postgresql_migration_has_current_manual_scan_schema(pg_app):
    from sqlalchemy import inspect
    from models import db

    inspector = inspect(db.engine)
    assert {
        'manual_scan_job', 'manual_scan_task', 'manual_scan_report',
        'manual_scan_credential', 'manual_scan_active_slot',
    } <= set(inspector.get_table_names())
    columns = {column['name'] for column in inspector.get_columns('manual_scan_job')}
    assert 'resources_cleaned_at' in columns


def test_postgresql_allows_only_one_active_slot_insert(pg_app):
    from models import db
    from models.manual_scan import ManualScanActiveSlot

    environment_id = _environment_id()
    barrier = Barrier(2, timeout=10)
    # Resolved here, in the app context: db.engine goes through current_app,
    # which the pool's worker threads do not have.
    engine = db.engine
    insert_slot = db.insert(ManualScanActiveSlot)

    def reserve(worker):
        with Session(engine) as session:
            session.execute(text("SET statement_timeout = '10s'"))
            session.commit()
            barrier.wait()
            try:
                session.execute(insert_slot.values(
                    environment_id=environment_id,
                    job_id=None,
                    generation=worker,
                ))
                session.commit()
                return True
            except IntegrityError:
                session.rollback()
                return False

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = [future.result(timeout=20)
                    for future in [pool.submit(reserve, 1), pool.submit(reserve, 2)]]

    assert sorted(outcomes) == [False, True]


def test_postgresql_gives_the_reconcile_window_to_exactly_one_worker(pg_app):
    """Two replicas sweeping the same window: exactly one takes the claim.

    `run_reconcile_sweep(force=True)` skips this claim entirely, so a forced
    run can never stand as evidence for it. The race lives in the conditional
    UPDATE's rowcount, which only means anything under a real concurrent
    dialect -- hence PostgreSQL rather than the SQLite suite.
    """
    from datetime import timedelta

    from models import db
    from models.dashboard import ScheduledJobClaim
    from services import manual_scan_service as ms
    from services.scan_runner_service import (RECONCILE_JOB_NAME,
                                              _claim_reconcile_slot)

    engine = db.engine
    interval = 120
    now = ms._now()

    with Session(engine) as cleanup:
        cleanup.query(ScheduledJobClaim).filter_by(
            job_name=RECONCILE_JOB_NAME).delete()
        cleanup.commit()

    barrier = Barrier(2, timeout=10)

    def sweep(moment):
        with Session(engine) as session:
            session.execute(text("SET statement_timeout = '10s'"))
            session.commit()
            barrier.wait()
            return _claim_reconcile_slot(session, moment, interval)

    with ThreadPoolExecutor(max_workers=2) as pool:
        first_window = [future.result(timeout=20) for future in
                        [pool.submit(sweep, now), pool.submit(sweep, now)]]

    # One worker dispatches this window; the other returns an unclaimed summary.
    assert sorted(first_window) == [False, True]

    # The window is time-based, so the next one has to be claimable again --
    # a claim that stuck would wedge the sweep permanently.
    barrier.reset()
    later = now + timedelta(seconds=interval + 1)
    with ThreadPoolExecutor(max_workers=2) as pool:
        second_window = [future.result(timeout=20) for future in
                         [pool.submit(sweep, later), pool.submit(sweep, later)]]

    assert sorted(second_window) == [False, True]


def test_project_exclusion_final_gate_orders_policy_and_portfolio_writes(pg_app):
    """The final gate and both policy inputs have one commit order.

    A second read without locks still leaves a check/commit race.  This uses
    independent sessions and threads to prove that both an exclusion-setting
    change and a portfolio move wait until the admitted transaction finishes.
    """
    from models import db, SystemSetting
    from models.native import NativeProduct, NativeProject
    from services.project_policy_service import ProjectPolicyService

    allowed_portfolio = NativeProduct(name='policy-gate-allowed')
    excluded_portfolio = NativeProduct(name='policy-gate-excluded')
    db.session.add_all([allowed_portfolio, excluded_portfolio])
    db.session.flush()
    project = NativeProject(name='policy-gate-project', prod_type_id=allowed_portfolio.id)
    db.session.add(project)
    setting = db.session.get(SystemSetting, 'EXCLUDED_TYPES')
    if setting is None:
        setting = SystemSetting(key='EXCLUDED_TYPES', value='unrelated-portfolio')
        db.session.add(setting)
    else:
        setting.value = 'unrelated-portfolio'
    db.session.commit()

    engine = db.engine
    project_id = project.id
    excluded_portfolio_id = excluded_portfolio.id

    def hold_final_gate(ready, release):
        with Session(engine) as session:
            verdict = ProjectPolicyService.lock_and_evaluate_project(session, project_id)
            assert not verdict.is_excluded
            ready.set()
            assert release.wait(timeout=10)
            session.commit()

    def change_policy(started, finished):
        with Session(engine) as session:
            started.set()
            ProjectPolicyService.acquire_policy_mutation_lock(session)
            row = session.get(SystemSetting, 'EXCLUDED_TYPES')
            row.value = 'policy-gate-allowed'
            session.commit()
            finished.set()

    gate_ready = Event()
    release_gate = Event()
    writer_started = Event()
    writer_finished = Event()
    with ThreadPoolExecutor(max_workers=2) as pool:
        gate_future = pool.submit(hold_final_gate, gate_ready, release_gate)
        assert gate_ready.wait(timeout=10)
        writer_future = pool.submit(change_policy, writer_started, writer_finished)
        assert writer_started.wait(timeout=10)
        assert not writer_finished.wait(timeout=0.25)
        release_gate.set()
        gate_future.result(timeout=10)
        writer_future.result(timeout=10)
    assert writer_finished.is_set()

    # Reset the setting so the next gate admits the project, then prove its
    # FOR UPDATE row lock orders a concurrent portfolio reassignment too.
    db.session.get(SystemSetting, 'EXCLUDED_TYPES').value = 'policy-gate-excluded'
    db.session.commit()

    def move_project(started, finished):
        with Session(engine) as session:
            started.set()
            moving = session.get(NativeProject, project_id)
            moving.prod_type_id = excluded_portfolio_id
            session.commit()
            finished.set()

    gate_ready = Event()
    release_gate = Event()
    writer_started = Event()
    writer_finished = Event()
    with ThreadPoolExecutor(max_workers=2) as pool:
        gate_future = pool.submit(hold_final_gate, gate_ready, release_gate)
        assert gate_ready.wait(timeout=10)
        writer_future = pool.submit(move_project, writer_started, writer_finished)
        assert writer_started.wait(timeout=10)
        assert not writer_finished.wait(timeout=0.25)
        release_gate.set()
        gate_future.result(timeout=10)
        writer_future.result(timeout=10)
    assert writer_finished.is_set()

    db.session.expire_all()
    moved = db.session.get(NativeProject, project_id)
    assert moved.prod_type_id == excluded_portfolio_id


# -- DAST-02 review: one environment per (project, name) under racing writers -----------------------------------------

def _name_lock_waited(engine, project_id, name, done, timeout=20):
    """True once some backend waits for the environment-name lock on (`project_id`, `name`); False when `done` is
    set first (the other side never had to wait) or the time runs out. pg_locks is read in autocommit, one fresh
    snapshot per poll; a two-integer advisory lock shows its keys as classid/objid (objsubid 2)."""
    import time
    from services.scan_stream_service import ENVIRONMENT_LOCK_CLASS, environment_lock_key
    # The lock functions of a test schema fold the worker's namespace into the second key (pg_support).
    objid = pg_support.lock_objid(environment_lock_key(project_id, name))
    deadline = time.monotonic() + timeout
    with engine.connect().execution_options(isolation_level='AUTOCOMMIT') as conn:
        while time.monotonic() < deadline:
            if done.is_set():
                return False
            waiting = conn.execute(text(
                "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted "
                "AND classid = :classid AND objid = :objid AND objsubid = 2"),
                {'classid': ENVIRONMENT_LOCK_CLASS, 'objid': objid}).scalar()
            if waiting:
                return True
            time.sleep(0.05)
    return False


def test_postgresql_two_routed_imports_create_one_target_environment(pg_app):
    """The routed import's get-or-create (`ImportService._target_environment`) takes the environment-name lock, reads
    again, then creates: an import that missed another's uncommitted environment waits for it and uses it. The unique
    index on (product_id, name) (migration 183) would refuse a second row; the lock is what turns that refusal into
    the same environment for both."""
    import uuid
    from models import db
    from models.native import NativeEnvironment, NativeProduct, NativeProject
    from services.import_service import ImportService

    tag = uuid.uuid4().hex[:8]
    portfolio = NativeProduct(name=f'env-lock-{tag}')
    db.session.add(portfolio)
    db.session.flush()
    project = NativeProject(name=f'env-lock-{tag}', prod_type_id=portfolio.id)
    db.session.add(project)
    db.session.commit()
    project_id = project.id
    engine = db.engine
    first_created, release_first, second_done = Event(), Event(), Event()

    def create(session):
        session.execute(text("SET LOCAL lock_timeout = '20s'"))
        environment, created = ImportService(session)._target_environment(
            session.get(NativeProject, project_id), 'dast')
        return environment.id, created

    def first():
        with Session(engine) as session:
            result = create(session)
            first_created.set()                 # created, not committed: invisible to the second session
            assert release_first.wait(timeout=20)
            session.commit()
            return result

    def second():
        try:
            with Session(engine) as session:
                result = create(session)
                session.commit()
                return result
        finally:
            second_done.set()

    with ThreadPoolExecutor(max_workers=2) as pool:
        first_future = pool.submit(first)
        try:
            assert first_created.wait(timeout=20)
            second_future = pool.submit(second)
            waited = _name_lock_waited(engine, project_id, 'dast', second_done)
        finally:
            release_first.set()
        first_id, first_new = first_future.result(timeout=30)
        second_id, second_new = second_future.result(timeout=30)

    count = db.session.query(NativeEnvironment).filter_by(product_id=project_id, name='dast').count()
    assert (first_new, second_new, second_id, count) == (True, False, first_id, 1)
    assert waited, "the second import did not wait for the first one's environment-name lock"


def test_postgresql_a_move_and_a_routed_import_create_one_environment_without_deadlock(pg_app):
    """A routed import creates its target environment under the name lock, then takes its stream locks, and at its
    commit barrier FOR UPDATE on the target Project's row. A move of a new rule into that Project takes the same name
    lock, then its stream locks, and only then writes the rule (whose foreign key takes a key-share lock on that row).
    Racing to create the environment, the move waits for the import and moves into the import's environment: one
    environment, both succeed, no deadlock. The move runs through the routing page's route, as in production."""
    import io
    import threading
    import uuid
    from contextlib import contextmanager
    from datetime import date
    from unittest.mock import patch
    from models import db, User
    from models.native import NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeTest
    from services import scan_stream_service
    from services.dast_route_service import save_route
    from services.import_service import ImportService
    from tests.test_dast_01_import_routing import HOST, _zap

    tag = uuid.uuid4().hex[:8]
    shop = NativeProduct(name=f'race-shop-{tag}')
    db.session.add(shop)
    db.session.flush()
    gateway = NativeProject(name=f'race-gateway-{tag}', prod_type_id=shop.id)
    billing = NativeProject(name=f'race-billing-{tag}', prod_type_id=shop.id)
    admin = User(id=f'race-admin-{tag}', name='race admin', email=f'race-admin-{tag}@example.com')
    admin.role = 'admin'
    db.session.add_all([gateway, billing, admin])
    db.session.commit()
    shop_id, gateway_name, billing_id, admin_id = shop.id, gateway.name, billing.id, admin.id

    def upload(payload, build):
        return ImportService(db.session).import_scan(
            product_name=gateway_name, project_name='dast', environment_name='dast', scan_type='ZAP Scan',
            file_obj=io.BytesIO(payload), filename='zap.xml', branch_tag='main', service='web',
            commit_hash=build * 40, build_id=build, scan_date=date.today())

    real_hold = scan_stream_service.hold_stream_locks
    importer, import_paused, release_import, move_done = [], Event(), Event(), Event()

    @contextmanager
    def pausing_hold(session, *keys):
        # The import stops between creating billing's environment and its stream locks.
        if threading.get_ident() in importer:
            import_paused.set()
            if not release_import.wait(timeout=30):
                raise AssertionError('the import was never released')
        with real_hold(session, *keys):
            yield

    def run_import():
        importer.append(threading.get_ident())
        with pg_app.app_context():
            try:
                return upload(_zap(f'{HOST}/api/billing/x'), '2').id
            finally:
                db.session.remove()

    def run_move():
        client = pg_app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = admin_id
            sess['_fresh'] = True
        try:
            return client.post(f'/product/{shop_id}/dast-routing/rules',
                               data={'host': 'app.example.com', 'path_prefix': '/api/users', 'target_project_id': billing_id,
                                     'enabled': 'on', 'move': 'on'}).status_code
        finally:
            move_done.set()

    quiet = [patch('services.notification_service.NotificationService.schedule_scan_notification'),
             patch('services.ai_review_service.trigger_batch_ai_review')]
    csrf = pg_app.config.get('WTF_CSRF_ENABLED')
    pg_app.config['WTF_CSRF_ENABLED'] = False
    for patcher in quiet:
        patcher.start()
    try:
        upload(_zap(f'{HOST}/api/users/1'), '1')        # no rule yet: the move's finding stays in the gateway
        save_route(db.session, product_id=shop_id, host='app.example.com', path_prefix='/api/billing',
                   target_project_id=billing_id)
        db.session.commit()
        engine = db.engine
        with patch('services.scan_stream_service.hold_stream_locks', pausing_hold):
            with ThreadPoolExecutor(max_workers=2) as pool:
                import_future = pool.submit(run_import)
                try:
                    assert import_paused.wait(timeout=30)
                    move_future = pool.submit(run_move)
                    waited = _name_lock_waited(engine, billing_id, 'dast', move_done)
                finally:
                    release_import.set()
                import_id = import_future.result(timeout=60)
                move_status = move_future.result(timeout=60)
    finally:
        for patcher in quiet:
            patcher.stop()
        pg_app.config['WTF_CSRF_ENABLED'] = csrf

    db.session.expire_all()
    environments = db.session.query(NativeEnvironment).filter_by(product_id=billing_id, name='dast').all()
    moved = (db.session.query(NativeFinding).join(NativeTest, NativeFinding.test_id == NativeTest.id)
             .filter(NativeFinding.file_path == f'{HOST}/api/users/1').one())
    assert len(environments) == 1
    assert (import_id is not None, move_status) == (True, 302)
    assert moved.test.environment_id == environments[0].id
    assert waited, "the move did not wait for the import's environment-name lock"


# -- Migration 183: one environment per (project, name), whoever creates it -------------------------------------------
#
# Every writer that creates an environment goes through `scan_stream_service.get_or_create_environment` (or, for a
# rename, reads the unique index's refusal). Each test below races two writers of the same (project, name) through one
# path: the first creates its row and holds it uncommitted, the second starts, and the test checks that the second
# waited for the first, then that there is one row and neither side failed (the environment page answers "already
# exists", never a 500). Each one was red with its own fix reverted (internal plan).

def _race_project(tag, *, portfolio_name=None, project_name=None):
    """A committed portfolio and project: (portfolio id, project id, project name)."""
    from models import db
    from models.native import NativeProduct, NativeProject
    portfolio = NativeProduct(name=portfolio_name or f'env-race-{tag}')
    db.session.add(portfolio)
    db.session.flush()
    project = NativeProject(name=project_name or f'env-race-{tag}', prod_type_id=portfolio.id)
    db.session.add(project)
    db.session.commit()
    return portfolio.id, project.id, project.name


def _scan_tool_id(name):
    """The scanner row `name`, committed first, so two racing imports do not both create it."""
    from models import db
    from models.native import NativeScanTool
    tool = db.session.query(NativeScanTool).filter_by(name=name).first()
    if tool is None:
        tool = NativeScanTool(name=name)
        db.session.add(tool)
        db.session.commit()
    return tool.id


def _race(first, second, waited):
    """Run `first(created, release)` until it has written its row, uncommitted, and set `created`; then `second()`
    while the first still holds it. `waited(done)` says whether the second came to wait on the first (`done` is set
    when the second returns). The first commits after `release`. Returns (first's result, second's result, waited)."""
    created, release, second_done = Event(), Event(), Event()

    def run_second():
        try:
            return second()
        finally:
            second_done.set()

    with ThreadPoolExecutor(max_workers=2) as pool:
        first_future = pool.submit(first, created, release)
        second_future, did_wait = None, False
        try:
            assert created.wait(timeout=20), 'the first writer never wrote its row'
            second_future = pool.submit(run_second)
            did_wait = waited(second_done)
        finally:
            release.set()
        first_result = first_future.result(timeout=60)
        second_result = second_future.result(timeout=60)
    return first_result, second_result, did_wait


def _backend_waited(engine, query, params, done, timeout=20):
    """True once `query`, a count over pg_locks, finds a waiting backend; False when `done` is set first (the other
    side never had to wait) or the time runs out. Read in autocommit, one fresh snapshot per poll."""
    import time
    deadline = time.monotonic() + timeout
    with engine.connect().execution_options(isolation_level='AUTOCOMMIT') as conn:
        while time.monotonic() < deadline:
            if done.is_set():
                return False
            if conn.execute(text(query), params).scalar():
                return True
            time.sleep(0.05)
    return False


def _any_name_lock_waited(engine, pairs, done):
    """True once some backend waits for the environment-name lock of any of these (project id, name) pairs."""
    from services.scan_stream_service import ENVIRONMENT_LOCK_CLASS, environment_lock_key
    objids = sorted({pg_support.lock_objid(environment_lock_key(project_id, name)) for project_id, name in pairs})
    return _backend_waited(engine, (
        "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted AND classid = :classid "
        "AND objid::bigint = ANY(CAST(:objids AS bigint[])) AND objsubid = 2"),
        {'classid': ENVIRONMENT_LOCK_CLASS, 'objids': objids}, done)


def _statement_waited(engine, statement, done):
    """True once a backend running a statement that starts with `statement` waits for a lock: an INSERT or UPDATE on
    n_environment waiting for the transaction that holds the same key in the unique index, or a FOR SHARE read of the
    DAST rules waiting for a move that holds its rule FOR UPDATE."""
    return _backend_waited(engine, (
        "SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid "
        "WHERE NOT l.granted AND a.query ILIKE :statement"),
        {'statement': f'{statement}%'}, done)


def _environment_count(project_id, name):
    from models import db
    from models.native import NativeEnvironment
    db.session.expire_all()
    return db.session.query(NativeEnvironment).filter_by(product_id=project_id, name=name).count()


@contextmanager
def _first_writer_stops_after_its_environment_insert(first_thread, events):
    """While active, the thread in `first_thread` stops right after the flush that inserted an environment, before its
    transaction commits: its row is written and invisible to everyone else. It sets `events['created']` and goes on
    at `events['release']`. A session event, so it stops the first writer whichever code path inserts the row."""
    import threading
    from sqlalchemy import event
    from models.native import NativeEnvironment

    def after_flush(session, _context):
        if (threading.get_ident() in first_thread and not events['created'].is_set()
                and any(isinstance(obj, NativeEnvironment) for obj in session.new)):
            events['created'].set()
            if not events['release'].wait(timeout=30):
                raise AssertionError('the first writer was never released')

    event.listen(Session, 'after_flush', after_flush)
    try:
        yield
    finally:
        event.remove(Session, 'after_flush', after_flush)


def _first(first_thread, events, work):
    """`_race`'s first writer: `work()` in this thread, which `_first_writer_stops_after_its_environment_insert`
    stops once it has inserted its environment."""
    import threading

    def first(created, release):
        first_thread.append(threading.get_ident())
        events.update(created=created, release=release)
        return work()
    return first


def test_postgresql_two_v2_uploads_create_one_upload_environment(pg_app):
    """v2 (`ImportService._resolve_by_name`) creates a missing upload environment under its name lock: the second
    upload waits for the first and resolves to its environment."""
    import io
    import uuid
    from models import db
    from services.import_service import ImportService

    tag = uuid.uuid4().hex[:8]
    _portfolio_id, project_id, project_name = _race_project(tag)
    _scan_tool_id('Trivy Scan')
    engine = db.engine
    first_thread, events = [], {}

    def resolve():
        with Session(engine) as session:
            session.execute(text("SET LOCAL lock_timeout = '20s'"))
            _project, environment, _tool = ImportService(session)._resolve_by_name(
                project_name, 'Staging', 'Staging', 'Trivy Scan', io.BytesIO(b''), None, 'https://git.example/app')
            session.commit()
            return environment.id

    with _first_writer_stops_after_its_environment_insert(first_thread, events):
        first_id, second_id, waited = _race(
            _first(first_thread, events, resolve), resolve,
            lambda done: _any_name_lock_waited(engine, [(project_id, 'Staging')], done))
    assert (second_id, _environment_count(project_id, 'Staging')) == (first_id, 1)
    assert waited, "the second v2 upload did not wait for the first one's environment-name lock"


def test_postgresql_two_v3_uploads_create_one_upload_environment(pg_app):
    """v3 (`ImportService._materialize_target`): both targets were resolved with no environment; the first creates it,
    the second waits, finds it and reports it as existing (`created['environment']` False)."""
    import uuid
    from models import db
    from models.native import NativeProduct, NativeProject, NativeScanTool
    from services.import_service import ImportService, ImportTarget

    tag = uuid.uuid4().hex[:8]
    portfolio_id, project_id, project_name = _race_project(tag)
    tool_id = _scan_tool_id('Trivy Scan')
    engine = db.engine
    first_thread, events = [], {}

    def materialize():
        with Session(engine) as session:
            session.execute(text("SET LOCAL lock_timeout = '20s'"))
            target = ImportTarget(
                portfolio=session.get(NativeProduct, portfolio_id), project=session.get(NativeProject, project_id),
                project_name=project_name, environment=None, environment_name='Staging',
                scan_tool=session.get(NativeScanTool, tool_id), parser_name='Trivy Scan',
                repository_url='https://git.example/app')
            _project, environment, _tool = ImportService(session)._materialize_target(target)
            session.commit()
            return environment.id, target.created['environment']

    with _first_writer_stops_after_its_environment_insert(first_thread, events):
        (first_id, first_new), (second_id, second_new), waited = _race(
            _first(first_thread, events, materialize), materialize,
            lambda done: _any_name_lock_waited(engine, [(project_id, 'Staging')], done))
    assert (first_new, second_new, second_id) == (True, False, first_id)
    assert _environment_count(project_id, 'Staging') == 1
    assert waited, "the second v3 upload did not wait for the first one's environment-name lock"


def test_postgresql_two_discovery_imports_create_one_environment(pg_app):
    """The GitLab discovery import (`apply_rows`): two review screens both saw no environment. The first import
    creates it; the second waits, finds it and counts it as reused, and both commit."""
    import uuid
    from models import db
    from models.native import NativeProduct, NativeProject
    from services.gitlab_discovery_service import DiscoveryRow, apply_rows, ci_identity
    from utils.audit import system_actor

    tag = uuid.uuid4().hex[:8]
    portfolio_id, project_id, _name = _race_project(tag, portfolio_name=f'grp{tag}', project_name=f'grp{tag}-app')
    detail = {'id': 1, 'path_with_namespace': f'grp{tag}/app', 'namespace_full_path': f'grp{tag}', 'name': 'app',
              'web_url': f'https://gitlab.example/grp{tag}/app', 'default_branch': 'main'}
    engine = db.engine
    first_thread, events = [], {}

    def discover():
        with pg_app.app_context(), Session(engine) as session:
            session.execute(text("SET LOCAL lock_timeout = '20s'"))
            # A row as the review screen planned it: the project exists, the environment did not.
            row = DiscoveryRow(detail=detail, ci=ci_identity(detail), portfolio_choice=str(portfolio_id),
                               portfolio_name=f'grp{tag}', project_name=f'grp{tag}-app',
                               environment_name='Development')
            row.portfolio = session.get(NativeProduct, portfolio_id)
            row.project = session.get(NativeProject, project_id)
            return apply_rows(session, [row], system_actor('env-race-test'))

    with _first_writer_stops_after_its_environment_insert(first_thread, events):
        first_summary, second_summary, waited = _race(
            _first(first_thread, events, discover), discover,
            lambda done: _any_name_lock_waited(engine, [(project_id, 'Development')], done))
    assert (first_summary['created']['environments'], first_summary['reused']['environments']) == (1, 0)
    assert (second_summary['created']['environments'], second_summary['reused']['environments']) == (0, 1)
    assert _environment_count(project_id, 'Development') == 1
    assert waited, "the second discovery import did not wait for the first one's environment-name lock"


def _page_client(app, tag):
    """A factory of test clients logged in as a new admin (one client per thread)."""
    from models import db, User
    admin = User(id=f'env-race-admin-{tag}', name='env race admin', email=f'env-race-admin-{tag}@example.com')
    admin.role = 'admin'
    db.session.add(admin)
    db.session.commit()
    admin_id = admin.id

    def client():
        test_client = app.test_client()
        with test_client.session_transaction() as sess:
            sess['_user_id'] = admin_id
            sess['_fresh'] = True
        return test_client
    return client


def test_postgresql_two_environment_page_creates_make_one_and_refuse_the_other(pg_app):
    """The environment page's create action: the first request creates 'Staging'; the second, sent before the first
    committed, waits for its name lock, then answers "already exists" instead of a 500 or a second row."""
    import uuid
    from models import db

    tag = uuid.uuid4().hex[:8]
    _portfolio_id, project_id, _name = _race_project(tag)
    client_for = _page_client(pg_app, tag)
    engine = db.engine
    first_thread, events = [], {}

    def post():
        response = client_for().post(
            f'/config/products/{project_id}/environments',
            data={'action': 'create', 'name': 'Staging', 'type': 'ci_cd', 'status': 'active'},
            follow_redirects=True)
        return response.status_code, response.get_data(as_text=True)

    csrf = pg_app.config.get('WTF_CSRF_ENABLED')
    pg_app.config['WTF_CSRF_ENABLED'] = False
    try:
        with _first_writer_stops_after_its_environment_insert(first_thread, events):
            (first_status, first_page), (second_status, second_page), waited = _race(
                _first(first_thread, events, post), post,
                lambda done: _any_name_lock_waited(engine, [(project_id, 'Staging')], done))
    finally:
        pg_app.config['WTF_CSRF_ENABLED'] = csrf

    assert (first_status, second_status) == (200, 200)
    assert 'created successfully' in first_page
    assert 'already exists in this project' in second_page
    assert _environment_count(project_id, 'Staging') == 1
    assert waited, "the second create did not wait for the first one's environment-name lock"


def test_postgresql_a_rename_onto_a_name_being_created_is_refused_not_a_500(pg_app):
    """The environment page's rename takes no name lock; the unique index is its guard. Renaming 'Alpha' to 'Beta'
    while an upload holds a new, uncommitted 'Beta' waits for the upload, then answers "already exists": 'Alpha'
    keeps its name and gets no name-history row, and there is one 'Beta'."""
    import uuid
    from models import db
    from models.native import NativeEnvironment, NativeEnvironmentNameHistory
    from services.scan_stream_service import get_or_create_environment

    tag = uuid.uuid4().hex[:8]
    _portfolio_id, project_id, _name = _race_project(tag)
    alpha = NativeEnvironment(product_id=project_id, name='Alpha')
    db.session.add(alpha)
    db.session.commit()
    alpha_id = alpha.id
    client_for = _page_client(pg_app, tag)
    engine = db.engine

    def first(created, release):
        with Session(engine) as session:
            environment, new = get_or_create_environment(session, project_id, 'Beta')
            created.set()
            assert release.wait(timeout=20)
            session.commit()
            return environment.id, new

    def rename():
        response = client_for().post(
            f'/config/products/{project_id}/environments',
            data={'action': 'edit', 'id': alpha_id, 'name': 'Beta', 'type': 'ci_cd', 'status': 'active'},
            follow_redirects=True)
        return response.status_code, response.get_data(as_text=True)

    csrf = pg_app.config.get('WTF_CSRF_ENABLED')
    pg_app.config['WTF_CSRF_ENABLED'] = False
    try:
        (beta_id, beta_new), (status, page), waited = _race(
            first, rename, lambda done: _statement_waited(engine, 'UPDATE n_environment', done))
    finally:
        pg_app.config['WTF_CSRF_ENABLED'] = csrf

    assert (beta_new, status) == (True, 200)
    assert 'already exists in this project' in page
    db.session.expire_all()
    assert db.session.get(NativeEnvironment, alpha_id).name == 'Alpha'
    assert db.session.query(NativeEnvironmentNameHistory).filter_by(environment_id=alpha_id).count() == 0
    assert _environment_count(project_id, 'Beta') == 1
    assert waited, 'the rename did not wait on the unique index for the uncommitted environment'


def test_postgresql_an_environment_inserted_without_the_name_lock_is_found_not_duplicated(pg_app):
    """A writer that inserts without the name lock (a pod of the previous release during the rolling update does):
    `get_or_create_environment` misses its uncommitted row, its insert waits on the unique index, and when that
    writer commits the unique violation stays inside the savepoint. The caller gets the other writer's environment,
    and its own transaction, with the work it had pending, still commits."""
    import uuid
    from models import db
    from models.native import NativeEnvironment, NativeProduct
    from services.scan_stream_service import get_or_create_environment

    tag = uuid.uuid4().hex[:8]
    _portfolio_id, project_id, _name = _race_project(tag)
    engine = db.engine

    def first(created, release):
        with Session(engine) as session:
            environment = NativeEnvironment(product_id=project_id, name='Legacy')
            session.add(environment)
            session.flush()
            created.set()
            assert release.wait(timeout=20)
            session.commit()
            return environment.id

    def second():
        with Session(engine) as session:
            session.execute(text("SET LOCAL lock_timeout = '20s'"))
            pending = NativeProduct(name=f'env-race-side-{tag}')
            session.add(pending)
            session.flush()
            environment, new = get_or_create_environment(session, project_id, 'Legacy')
            session.commit()
            return environment.id, new, pending.id

    first_id, (second_id, second_new, pending_id), waited = _race(
        first, second, lambda done: _statement_waited(engine, 'INSERT INTO n_environment', done))
    assert (second_new, second_id) == (False, first_id)
    assert _environment_count(project_id, 'Legacy') == 1
    assert db.session.get(NativeProduct, pending_id) is not None
    assert waited, "get_or_create_environment's insert did not wait on the unique index"


def test_postgresql_two_routed_uploads_into_each_others_projects_create_one_environment_each(pg_app):
    """Two DAST uploads, each into a Project the other's findings are routed to, both creating the environment 'dast'
    in both Projects for the first time. Each upload locks every environment name it may create (its own and the
    rule targets') in one sorted batch, after the rule rows (`ImportService._upload_environment`). The first stops
    once its own environment exists, before routing: had it locked only its own name, the second would now create
    its own, then wait for the first's as a target, and the first, routing, would wait for the second's: a deadlock.
    With the batch the second waits for the first as a whole: one 'dast' per Project, both imports succeed."""
    import io
    import threading
    import uuid
    from datetime import date
    from unittest.mock import patch
    from models import db
    from models.native import NativeEnvironment, NativeFinding, NativeTest
    from services.dast_route_service import save_route
    from services.import_service import ImportService
    from tests.test_dast_01_import_routing import HOST, _zap

    tag = uuid.uuid4().hex[:8]
    shop_id, alpha_id, alpha_name = _race_project(tag, portfolio_name=f'cross-shop-{tag}',
                                                  project_name=f'cross-alpha-{tag}')
    from models.native import NativeProject
    beta = NativeProject(name=f'cross-beta-{tag}', prod_type_id=shop_id)
    db.session.add(beta)
    db.session.commit()
    beta_id, beta_name = beta.id, beta.name
    save_route(db.session, product_id=shop_id, host='app.example.com', path_prefix='/api/billing', target_project_id=beta_id)
    save_route(db.session, product_id=shop_id, host='app.example.com', path_prefix='/api/users', target_project_id=alpha_id)
    db.session.commit()
    _scan_tool_id('ZAP Scan')
    engine = db.engine

    real_route = ImportService._import_with_routing
    first_thread, events = [], {}

    def pausing_route(self, *args, **kwargs):
        # The first upload stops with its own environment created and uncommitted, before it routes.
        if threading.get_ident() in first_thread and not events['created'].is_set():
            events['created'].set()
            if not events['release'].wait(timeout=30):
                raise AssertionError('the first upload was never released')
        return real_route(self, *args, **kwargs)

    def upload(project_name, payload, build):
        with pg_app.app_context():
            try:
                return ImportService(db.session).import_scan(
                    product_name=project_name, project_name='dast', environment_name='dast', scan_type='ZAP Scan',
                    file_obj=io.BytesIO(payload), filename='zap.xml', branch_tag='main', service='web',
                    commit_hash=build * 40, build_id=build, scan_date=date.today()).id
            finally:
                db.session.remove()

    def first(created, release):
        first_thread.append(threading.get_ident())
        events.update(created=created, release=release)
        return upload(alpha_name, _zap(f'{HOST}/api/billing/x'), 'a')     # into alpha, routed to beta

    def second():
        return upload(beta_name, _zap(f'{HOST}/api/users/1'), 'b')        # into beta, routed to alpha

    quiet = [patch('services.notification_service.NotificationService.schedule_scan_notification'),
             patch('services.ai_review_service.trigger_batch_ai_review')]
    for patcher in quiet:
        patcher.start()
    try:
        with patch.object(ImportService, '_import_with_routing', pausing_route):
            first_import, second_import, waited = _race(
                first, second,
                lambda done: _any_name_lock_waited(engine, [(alpha_id, 'dast'), (beta_id, 'dast')], done))
    finally:
        for patcher in quiet:
            patcher.stop()

    assert first_import is not None and second_import is not None
    assert (_environment_count(alpha_id, 'dast'), _environment_count(beta_id, 'dast')) == (1, 1)
    # Scoped to this shop: the module's schema is shared, and another test reports the same URLs.
    routed = sorted((finding.file_path, finding.test.environment.product_id) for finding in (
        db.session.query(NativeFinding).join(NativeTest, NativeFinding.test_id == NativeTest.id)
        .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
        .filter(NativeEnvironment.product_id.in_([alpha_id, beta_id]))))
    assert routed == [(f'{HOST}/api/billing/x', beta_id), (f'{HOST}/api/users/1', alpha_id)]
    assert waited, "the second upload did not wait for the first one's environment-name locks"


def test_postgresql_a_move_holding_its_rule_and_an_upload_into_its_target_create_one_environment(pg_app):
    """The order the DAST-02 review left open (internal plan DAST-02): a move that edits an existing
    rule holds that rule FOR UPDATE, then locks the target environment's name, then creates it. An upload straight
    into the rule's target Project, creating the same environment as its own, reads the rules FOR SHARE before it
    creates anything (`ImportService._upload_environment`). So it waits for the move instead of holding the
    environment the move then waits for: one environment, both succeed. The move stops right after taking its rule,
    the moment the other order would deadlock in."""
    import io
    import threading
    import uuid
    from datetime import date
    from unittest.mock import patch
    from models import db
    from models.native import NativeEnvironment, NativeFinding, NativeProject, NativeTest
    from services import dast_route_move_service, scan_stream_service
    from services.dast_route_service import save_route
    from services.import_service import ImportService
    from tests.test_dast_01_import_routing import HOST, _zap
    from utils.audit import system_actor

    tag = uuid.uuid4().hex[:8]
    shop_id, gateway_id, gateway_name = _race_project(tag, portfolio_name=f'order-shop-{tag}',
                                                      project_name=f'order-gateway-{tag}')
    billing = NativeProject(name=f'order-billing-{tag}', prod_type_id=shop_id)
    db.session.add(billing)
    db.session.commit()
    billing_id, billing_name = billing.id, billing.name
    _scan_tool_id('ZAP Scan')
    engine = db.engine

    def upload(project_name, payload, build):
        with pg_app.app_context():
            try:
                return ImportService(db.session).import_scan(
                    product_name=project_name, project_name='dast', environment_name='dast', scan_type='ZAP Scan',
                    file_obj=io.BytesIO(payload), filename='zap.xml', branch_tag='main', service='web',
                    commit_hash=build * 40, build_id=build, scan_date=date.today()).id
            finally:
                db.session.remove()

    quiet = [patch('services.notification_service.NotificationService.schedule_scan_notification'),
             patch('services.ai_review_service.trigger_batch_ai_review')]
    for patcher in quiet:
        patcher.start()
    try:
        upload(gateway_name, _zap(f'{HOST}/api/users/1'), '1')        # no rule yet: the finding stays in the gateway
        route = save_route(db.session, product_id=shop_id, host='app.example.com', path_prefix='/api/billing',
                           target_project_id=billing_id)
        db.session.commit()
        route_id = route.id

        real_lock = scan_stream_service.lock_environment_names
        first_thread, events = [], {}

        def pausing_lock(session, pairs):
            # The move stops holding its rule FOR UPDATE, before it locks billing's 'dast'.
            if threading.get_ident() in first_thread and not events['created'].is_set():
                events['created'].set()
                if not events['release'].wait(timeout=30):
                    raise AssertionError('the move was never released')
            return real_lock(session, pairs)

        def first(created, release):
            first_thread.append(threading.get_ident())
            events.update(created=created, release=release)
            with pg_app.app_context():
                try:
                    _route, move = dast_route_move_service.save_rule(
                        db.session, shop_id, host='app.example.com', path_prefix='/api/users', target_project_id=billing_id,
                        route_id=route_id, move=True, actor=system_actor('env-race-move'))
                    db.session.commit()
                    return move.id if move is not None else None
                finally:
                    db.session.remove()

        def second():
            return upload(billing_name, _zap(f'{HOST}/home'), '2')     # straight into billing, its own 'dast'

        with patch.object(scan_stream_service, 'lock_environment_names', pausing_lock):
            move_id, import_id, waited = _race(
                first, second, lambda done: _statement_waited(engine, 'SELECT n_dast_route', done))
    finally:
        for patcher in quiet:
            patcher.stop()

    assert move_id is not None and import_id is not None
    assert _environment_count(billing_id, 'dast') == 1
    # This module's schema is shared by its tests, and another one reports the same URL: scope to this shop.
    moved = (db.session.query(NativeFinding).join(NativeTest, NativeFinding.test_id == NativeTest.id)
             .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
             .filter(NativeFinding.file_path == f'{HOST}/api/users/1',
                     NativeEnvironment.product_id.in_([gateway_id, billing_id])).one())
    assert (moved.test.environment.product_id, moved.test.environment.name) == (billing_id, 'dast')
    assert waited, "the upload did not wait for the move's rule row before creating its environment"


def test_postgresql_two_issue_creations_for_one_finding_open_one_issue(pg_app):
    """INTG-02 part A (R1): two real requests to the single "Create issue" form for one finding, sent at the same
    moment, make one tracker call and one link. The claim (`issue_link` inserted in `creating` before the tracker
    is called) is what decides: the request that loses the unique index reads the claim and is told the issue is
    being created (or is already linked, when it arrives after the completion). Before the claim both requests
    passed the "already linked" check, both created an issue, and the second insert was a 500 (H9). The tracker is
    a slow fake, so the second claim attempt lands while the first request's tracker call is still running."""
    import threading
    import time
    import uuid
    from datetime import date
    from unittest.mock import patch
    from models import db
    from models.dashboard import IssueLink
    from models.native import NativeEnvironment, NativeFinding, NativeTest

    tag = uuid.uuid4().hex[:8]
    _portfolio_id, project_id, _name = _race_project(tag, portfolio_name=f'issue-race-{tag}',
                                                     project_name=f'issue-race-{tag}')
    tool_id = _scan_tool_id('Trivy Scan')
    environment = NativeEnvironment(name=f'issue-race-{tag}', product_id=project_id)
    db.session.add(environment)
    db.session.flush()
    test = NativeTest(environment_id=environment.id, scan_tool_id=tool_id, scan_date=date.today())
    db.session.add(test)
    db.session.flush()
    finding = NativeFinding(test_id=test.id, title=f'issue race {tag}', severity='High', date=date.today(),
                            active=True, verified=False)
    db.session.add(finding)
    # INTG-05 part A (K16 a): the form opens issues only in the project's own target; `g/p` is a legacy project
    # mapping, which the bridge offers until the project has a binding.
    from models.dashboard import ProjectMapping
    db.session.add(ProjectMapping(product_name=f'issue-race-{tag}', gitlab_path='g/p'))
    db.session.commit()
    finding_id = finding.id
    client_for = _page_client(pg_app, f'issue-{tag}')

    class SlowTracker:
        def __init__(self):
            self.calls = []
            self.guard = threading.Lock()

        def create_issue(self, project_ref, title, description, **kwargs):
            with self.guard:
                self.calls.append(description)
            time.sleep(0.5)
            return True, {'number': '42', 'url': 'https://gitlab.example/g/p/-/issues/42',
                          'issue_id': '4200', 'project_id': 7}

    tracker = SlowTracker()
    barrier = Barrier(2, timeout=10)

    def post():
        client = client_for()
        barrier.wait()
        response = client.post(f'/finding/{finding_id}/issue',
                               data={'tracker_type': 'gitlab', 'project_path': 'g/p', 'title': 'T',
                                     'description': 'B'})
        with client.session_transaction() as sess:
            flashes = [(category, str(message)) for category, message in sess.get('_flashes', [])]
        return response.status_code, flashes

    csrf = pg_app.config.get('WTF_CSRF_ENABLED')
    pg_app.config['WTF_CSRF_ENABLED'] = False
    try:
        with patch('services.issue_tracker.registry.get_tracker', return_value=tracker):
            with ThreadPoolExecutor(max_workers=2) as pool:
                outcomes = [future.result(timeout=30) for future in [pool.submit(post), pool.submit(post)]]
    finally:
        pg_app.config['WTF_CSRF_ENABLED'] = csrf

    assert [status for status, _flashes in outcomes] == [302, 302], outcomes
    assert len(tracker.calls) == 1, 'the tracker was called more than once for one finding'
    assert f'<!-- secops-finding:{finding_id} -->' in tracker.calls[0]
    db.session.expire_all()
    links = db.session.query(IssueLink).filter_by(finding_id=finding_id).all()
    assert [(link.link_state, link.issue_number, link.tracker_issue_id) for link in links] == [('linked', '42', '4200')]
    messages = [message for _status, flashes in outcomes for _category, message in flashes]
    assert len(messages) == 2, outcomes
    assert sum('Issue created' in message for message in messages) == 1, messages
    assert sum('already being created' in message or 'already linked' in message for message in messages) == 1, \
        messages
