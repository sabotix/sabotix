"""Opt-in REAL PostgreSQL release checks; never accepts cluster database URLs.

Run against a disposable, localhost-only container using LIFECYCLE_TEST_PG_URL.
No production credentials, external providers or data repair are involved.
"""
import os
import re
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone
from threading import Barrier

import pytest

from tests import pg_support
from sqlalchemy import make_url, text
from sqlalchemy.orm import Session


@pytest.fixture(scope='module')
def pg_app():
    # Emptied per module so repeated runs cannot inherit claims/budgets from
    # the last one. `pg_support` scopes this to the worker's own schema; the
    # previous `DROP SCHEMA public` would have taken a parallel suite with it.
    url = pg_support.schema_url(pg_support.reset_schema())
    from unittest.mock import patch
    with patch.dict(os.environ, DATABASE_URL=url, NATIVE_DATABASE_URL=url,
                    DISABLE_SCHEDULER='1', SKIP_MIGRATIONS='0', CACHE_TYPE='SimpleCache'):
        from app import create_app
        from models import db
        app = create_app()
        app.config['TESTING'] = True
        with app.app_context():
            assert db.engine.dialect.name == 'postgresql'
            yield app
            db.session.remove()
            db.engine.dispose()


def finding(app):
    from models import db
    from models.native import NativeProduct, NativeProject, NativeEnvironment, NativeTest, NativeFinding
    portfolio = NativeProduct(name='PG-'+uuid.uuid4().hex)
    db.session.add(portfolio); db.session.flush()
    project = NativeProject(name=portfolio.name, prod_type_id=portfolio.id)
    db.session.add(project); db.session.flush()
    env = NativeEnvironment(name='Development', product_id=project.id)
    db.session.add(env); db.session.flush()
    test = NativeTest(environment_id=env.id, title='PG release', scan_date=date.today())
    db.session.add(test); db.session.flush()
    row = NativeFinding(test_id=test.id, title='PG finding', severity='High',
                        active=True, date=date.today(), risk_level='medium')
    db.session.add(row); db.session.commit()
    return row


def race(app, operation):
    """Separate connections, synchronized starts, bounded server-side waits."""
    from models import db
    engine = db.engine
    barrier = Barrier(2, timeout=10)
    def worker(n):
        with app.app_context(), Session(engine) as session:
            session.execute(text("SET statement_timeout = '10s'"))
            session.commit()
            barrier.wait()
            return operation(session, n)
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(worker, n) for n in range(2)]
        return [f.result(timeout=20) for f in futures]


def test_pg_current_migrations_clean_restart_and_lost_history(pg_app):
    from models import db, Migration
    from services import migration_service
    from pathlib import Path
    registered = set(re.findall(r"\('(\d{3}_[a-z0-9_]+)',", Path(migration_service.__file__).read_text()))
    def verify():
        migration_service.run_migrations(pg_app)
        assert registered <= {r.name for r in db.session.query(Migration).all()}
    verify()
    verify()
    f = finding(pg_app)
    fid, title = f.id, f.title
    db.session.query(Migration).delete(); db.session.commit()
    verify()
    verify()
    assert db.session.get(type(f), fid).title == title
    # Simulate a real pre-092 schema, not only a missing history row.
    db.session.rollback()
    with db.engine.begin() as connection:
        connection.execute(text('ALTER TABLE n_finding DROP COLUMN sla_start_date'))
        connection.execute(text("DELETE FROM migration_history WHERE name = '092_sla_restart_anchor'"))
    verify()
    verify()
    db.session.expire_all()
    assert db.session.get(type(f), fid).title == title
    assert db.session.get(type(f), fid).sla_start_date is None


def test_pg_sla_policy_correlated_sql(pg_app):
    from models import db, SLAProjectConfig
    from services.findings_service import FindingsService
    f = finding(pg_app)
    pid = f.test.environment.product_id
    f.sla_expiration_date = date.today()-timedelta(days=2)
    policy = SLAProjectConfig(product_id=pid, severity='High', enabled=True, days=14)
    db.session.add(policy); db.session.commit()
    service = FindingsService(db.session)
    assert service.get_finding_counts(product_id=pid)['sla_breached'] == 1
    policy.enabled = False; db.session.commit()
    assert service.get_finding_counts(product_id=pid)['sla_breached'] == 0
    # The policy is a SLA concern only: the aggregate summaries still count the finding, scoped by project, on PostgreSQL.
    assert service.get_findings_summary_stats(product_ids=[pid])['active'] == 1
    assert service.get_findings_summary_totals(product_ids=[pid])['active'] == 1


def test_pg_outbox_concurrent_producers_and_claims(pg_app):
    from models import db
    from models.native import NativeLifecycleOutbox
    from services import outbox_service as service
    key = 'pg:'+uuid.uuid4().hex
    def produce(session, n):
        rows = service.enqueue(session, event_type='finding.changed', event_key=key,
                               destinations=['notification'], payload={'finding_id': 1})
        session.commit()
        return len(rows)
    race(pg_app, produce)
    assert db.session.query(NativeLifecycleOutbox).filter_by(event_key=key).count() == 1
    counts = race(pg_app, lambda s, n: len(service.claim_batch(s, owner=f'pg-{n}', limit=1)))
    assert sum(counts) == 1


def test_pg_budget_only_one_worker_gets_last_capacity(pg_app):
    from models import db
    from services import ai_budget_service as service
    from models.native import NativeAITokenBudget
    settings = pg_app.config['SETTINGS_SERVICE']
    settings.set('AI_REVIEW_DAILY_TOKEN_BUDGET', '100')
    settings.set('AI_REVIEW_PROJECT_DAILY_TOKEN_BUDGET', '100')
    def reserve(session, n):
        reservation = service.reserve(session, 100, project_id=998)
        return reservation.granted
    assert sum(race(pg_app, reserve)) == 1
    db.session.expire_all()
    rows = db.session.query(NativeAITokenBudget).all()
    assert all(r.reserved_tokens == 100 for r in rows)
    # Also execute PG settle/release SQL, not merely compile it.
    for r in rows:
        service._release(db.session, r.scope, r.period, 100, spent=30)
    db.session.commit()
    assert all(r.reserved_tokens == 0 and r.spent_tokens == 30 for r in rows)


def test_pg_ai_capacity_and_expired_owner_fencing(pg_app):
    from models import db
    from services import ai_review_jobs as service
    f = finding(pg_app)
    pg_app.config['SETTINGS_SERVICE'].set('AI_REVIEW_MAX_CONCURRENT_JOBS', '1')
    jobs = [service.enqueue(db.session, finding_id=f.id, flow='false_p',
                            decision_ref=f'pg:{n}')[0] for n in range(2)]
    result = race(pg_app, lambda s, n: [j.id for j in service.claim_batch(s, owner=f'pg-{n}', limit=1)])
    assert sum(map(len, result)) == 1
    jid = next(ids[0] for ids in result if ids)
    db.session.expire_all()
    from models.dashboard import AIReviewJob
    job = db.session.get(AIReviewJob, jid)
    owner = job.lease_owner
    assert service.hold_for_mutation(db.session, jid, owner)
    db.session.rollback()
    job.lease_expires_at = datetime.now(timezone.utc).replace(tzinfo=None)-timedelta(seconds=1)
    db.session.commit()
    assert not service.hold_for_mutation(db.session, jid, owner)
    db.session.rollback()
    replacement = service.claim_job(db.session, jid, owner='replacement')
    assert replacement == 'replacement'
    assert not service.hold_for_mutation(db.session, jid, owner)
    db.session.rollback()
    assert service.hold_for_mutation(db.session, jid, replacement)
    db.session.rollback()


def test_pg_same_key_case_producers(pg_app):
    from models import db
    from models.native import NativeReviewCase
    from services.review_case_service import open_case, CASE_TYPES
    fid = finding(pg_app).id
    case_type = next(iter(CASE_TYPES))
    def create(session, n):
        case = open_case(session, fid, case_type, 'PG race', source_ref='release')
        session.commit()
        return case.id
    ids = race(pg_app, create)
    assert ids[0] == ids[1]
    assert db.session.query(NativeReviewCase).filter_by(finding_id=fid).count() == 1
    db.session.rollback()
    from services.review_case_service import resolve_case
    def resolve(session, n):
        row = resolve_case(session, ids[0], resolution=f'worker {n}')
        session.commit()
        return row is not None
    assert sum(race(pg_app, resolve)) == 1


def assert_write_is_locked(engine, statement):
    """A second PostgreSQL connection cannot cross the mutation fence."""
    from sqlalchemy.exc import OperationalError
    with Session(engine) as rival:
        rival.execute(text("SET LOCAL lock_timeout = '150ms'"))
        with pytest.raises(OperationalError, match='lock timeout'):
            rival.execute(statement)
        rival.rollback()


def test_pg_nofix_identity_write_held_until_decision_commit(pg_app):
    from models import db
    from models.native import NativeNoFixAutoRA
    from services.no_fix_auto_ra_service import _hold_identity
    f = finding(pg_app)
    row = NativeNoFixAutoRA(finding_id=f.id, ecosystem='npm', package_name='package',
                           installed_version='1.0', identity_version=1)
    db.session.add(row); db.session.commit()
    rid = row.id
    assert _hold_identity(db.session, row, 1)
    assert_write_is_locked(db.engine, db.update(NativeNoFixAutoRA).where(
        NativeNoFixAutoRA.id == rid).values(identity_version=2))
    db.session.rollback()
    row.identity_version = 2; db.session.commit()
    assert not _hold_identity(db.session, row, 1)
    db.session.rollback()


def test_pg_delivery_holds_parent_and_rolls_back_child_atomically(pg_app):
    from models import db
    from models.native import NativePendingNotification as P, NativePendingNotificationDelivery as D
    from services.notification_service import _fenced_delivery_write
    f = finding(pg_app)
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    parent = P(product_id=f.test.environment.product_id, scheduled_send_at=now,
               claim_owner='original', claim_expires_at=now+timedelta(minutes=5))
    db.session.add(parent); db.session.flush()
    child = D(pending_notification_id=parent.id, channel='email')
    db.session.add(child); db.session.commit()
    pid, cid = parent.id, child.id
    assert _fenced_delivery_write(db.session, child, {'status': 'delivered'}, 'original', now)
    assert_write_is_locked(db.engine, db.update(P).where(P.id == pid).values(claim_owner='rival'))
    db.session.rollback()
    assert db.session.get(D, cid).status == 'pending'
    parent.claim_owner = 'rival'; db.session.commit()
    assert not _fenced_delivery_write(db.session, child, {'status': 'delivered'}, 'original', now)
    db.session.rollback()


def test_pg_auto_fp_lease_blocks_rival_and_stale_verdict(pg_app):
    from models import db
    from models.dashboard import AIReview, AIReviewJob
    from services import ai_review_jobs as jobs, ai_review_service as ai
    from unittest.mock import patch
    f = finding(pg_app)
    # Previous capacity test leaves an intentionally running job; this test
    # claims its own job explicitly with enough configured local capacity.
    pg_app.config['SETTINGS_SERVICE'].set('AI_REVIEW_MAX_CONCURRENT_JOBS', '10')
    review = AIReview(finding_id=f.id, status_type='AUTO_TRIAGE', verdict='flagged',
                      user_email='pg-test@example.invalid', user_name='PG Test',
                      confidence=.99, reason_code='advisory_package_mismatch', reasoning='PG evidence')
    db.session.add(review); db.session.commit()
    job, _ = jobs.enqueue(db.session, finding_id=f.id, flow='AUTO_TRIAGE', review_id=review.id,
                          evidence_fingerprint=jobs.evidence_fingerprint(f))
    owner = jobs.claim_job(db.session, job.id)
    jid = job.id
    assert owner
    assert jobs.hold_for_mutation(db.session, jid, owner)
    assert_write_is_locked(db.engine, db.update(AIReviewJob).where(
        AIReviewJob.id == jid).values(lease_owner='rival'))
    db.session.rollback()
    with patch.object(ai, 'get_auto_fp_gate_status', return_value={'eligible': True}), \
         patch('utils.async_sync.trigger_finding_sync'):
        f.description = 'Evidence changed during model call'; db.session.commit()
        assert not ai._maybe_auto_apply_false_positive(pg_app, pg_app.config['DOJO_SERVICE'],
                                                       f, review, job_id=jid, job_owner=owner)
        assert not f.false_p
        job.evidence_fingerprint = jobs.evidence_fingerprint(f); db.session.commit()
        assert ai._maybe_auto_apply_false_positive(pg_app, pg_app.config['DOJO_SERVICE'],
                                                   f, review, job_id=jid, job_owner=owner)
        db.session.refresh(f)
        assert f.false_p and not f.active


def test_pg_concurrent_import_retry_has_one_observation_set(pg_app):
    from models import db
    from models.native import NativeScanTool, NativeFindingObservation
    from services.import_service import ImportService
    from test_lifecycle_20_release_gate import TRIVY_TWO, _file
    from unittest.mock import patch
    f = finding(pg_app)
    project_name = f.test.environment.product.name
    if not db.session.query(NativeScanTool).filter_by(name='Trivy Scan').first():
        db.session.add(NativeScanTool(name='Trivy Scan')); db.session.commit()
    def upload(session, n):
        imported = ImportService(session).import_scan(
            product_name=project_name, project_name='Development', environment_name='Development',
            scan_type='Trivy Scan', file_obj=_file(TRIVY_TWO), filename='report.json',
            branch_tag='dev', build_id='100', commit_hash='a'*40)
        return imported.id
    with patch('services.notification_service.NotificationService.schedule_scan_notification'), \
         patch('services.ai_review_service.trigger_batch_ai_review'), \
         patch('services.no_fix_auto_ra_service.trigger_no_fix_check'):
        ids = race(pg_app, upload)
    assert ids[0] == ids[1]
    assert db.session.query(NativeFindingObservation).filter_by(test_import_id=ids[0]).count() == 2


def test_pg_budget_cache_hit_does_not_commit_caller_decision(pg_app):
    from models import db
    from models.native import NativeFinding
    from services import ai_review_service as ai
    from unittest.mock import patch
    f = finding(pg_app)
    fid, original = f.id, f.title
    f.title = 'Uncommitted human decision'
    with patch('services.ai_budget_service.read_cache', return_value={
            'verdict': 'confirmed', 'reasoning': 'cached test evidence'}), \
         patch.object(ai, '_provider_config_fingerprint', return_value={}):
        result = ai._call_llm_with_budget('cached test')
    assert result.verdict == 'confirmed'
    with Session(db.engine) as independent:
        assert independent.get(NativeFinding, fid).title == original
    db.session.rollback()
    assert f.title == original


def _intg03_schema(connection):
    """What migrations 202 and 203 leave: the table, the two columns, and the foreign key with its validation."""
    table = connection.execute(text("SELECT to_regclass('n_integration_connection') IS NOT NULL")).scalar()
    columns = {(row[0], row[1]) for row in connection.execute(text(
        "SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = current_schema() "
        "AND (table_name, column_name) IN (('issue_link', 'connection_id'), ('n_environment', 'scm_repository_id'))"
    )).all()}
    fk = connection.execute(text(
        "SELECT convalidated, confdeltype FROM pg_constraint WHERE conname = 'fk_issue_link_connection' "
        "AND conrelid = to_regclass('issue_link')")).first()
    return table, columns, None if fk is None else (bool(fk[0]), fk[1])


INTG03_DONE = (True, {('issue_link', 'connection_id'), ('n_environment', 'scm_repository_id')}, (True, 'n'))


def test_pg_intg03_migrations_202_203_from_nothing_twice_and_without_locks(pg_app):
    """INTG-03 part B: 202 creates `n_integration_connection` and 203 adds `issue_link.connection_id` (with
    `fk_issue_link_connection`, NOT VALID then VALIDATE, ON DELETE SET NULL) and `n_environment.scm_repository_id`.
    Each runs twice; a run that finds its work done reads the catalog only, so it takes no lock behind a reader of
    the tables; a foreign key left NOT VALID by an interrupted run is validated by the next."""
    import threading
    from models import db
    from services.migration_service import (_migrate_202_create_integration_connection,
                                            _migrate_203_issue_link_connection_and_environment_repository_id)
    db.session.rollback()
    with db.engine.begin() as connection:
        assert _intg03_schema(connection) == INTG03_DONE      # create_all() and the boot's migrations
        connection.execute(text('ALTER TABLE issue_link DROP CONSTRAINT fk_issue_link_connection'))
        connection.execute(text('ALTER TABLE issue_link DROP COLUMN connection_id'))
        connection.execute(text('ALTER TABLE n_environment DROP COLUMN scm_repository_id'))
        # INTG-05 part A: 206's table references this one; it goes first and 206 brings it back below.
        connection.execute(text('DROP TABLE n_issue_tracker_binding'))
        # ISSUE-AUTOBIND-01 part D: 261's approved target list references it too; 261 brings it back below.
        connection.execute(text('DROP TABLE n_issue_target_approval'))
        connection.execute(text('DROP TABLE n_integration_connection'))
        assert _intg03_schema(connection) == (False, set(), None)

    for _ in range(2):
        _migrate_202_create_integration_connection(pg_app)
        _migrate_203_issue_link_connection_and_environment_repository_id(pg_app)
        with db.engine.connect() as connection:
            assert _intg03_schema(connection) == INTG03_DONE
    from services.migration_service import _migrate_206_create_issue_tracker_binding, _migrate_261_issue_target_approval
    _migrate_206_create_issue_tracker_binding(pg_app)
    _migrate_261_issue_target_approval(pg_app)

    # The table 202 builds is the model's: its unique constraints are there.
    with db.engine.connect() as connection:
        uniques = {row[0] for row in connection.execute(text(
            "SELECT a.attname FROM pg_constraint c JOIN pg_attribute a ON a.attrelid = c.conrelid "
            "AND a.attnum = ANY (c.conkey) WHERE c.conrelid = to_regclass('n_integration_connection') "
            "AND c.contype = 'u'")).all()}
    assert uniques == {'name', 'host', 'secret_setting_key'}

    # A foreign key an interrupted run left NOT VALID is validated by the next run.
    with db.engine.begin() as connection:
        connection.execute(text('ALTER TABLE issue_link DROP CONSTRAINT fk_issue_link_connection'))
        connection.execute(text(
            'ALTER TABLE issue_link ADD CONSTRAINT fk_issue_link_connection FOREIGN KEY (connection_id) '
            'REFERENCES n_integration_connection (id) ON DELETE SET NULL NOT VALID'))
    _migrate_203_issue_link_connection_and_environment_repository_id(pg_app)
    with db.engine.connect() as connection:
        assert _intg03_schema(connection) == INTG03_DONE

    # Done: a reader holding all three tables does not hold either migration up.
    reader = db.engine.connect()
    transaction = reader.begin()
    try:
        for table in ('issue_link', 'n_environment', 'n_integration_connection'):
            reader.execute(text(f'SELECT count(*) FROM {table}'))
        done = threading.Event()

        def again():
            with pg_app.app_context():
                _migrate_202_create_integration_connection(pg_app)
                _migrate_203_issue_link_connection_and_environment_repository_id(pg_app)
            done.set()
        worker = threading.Thread(target=again)
        worker.start()
        worker.join(4)
        assert done.is_set(), 'a re-run waited for a lock'
    finally:
        transaction.rollback()
        reader.close()

    # Missing work behind that reader gives up after the lock timeout instead of queueing.
    from sqlalchemy.exc import OperationalError
    with db.engine.begin() as connection:
        connection.execute(text('ALTER TABLE n_environment DROP COLUMN scm_repository_id'))
    reader = db.engine.connect()
    transaction = reader.begin()
    try:
        reader.execute(text('SELECT count(*) FROM n_environment'))
        with pytest.raises(OperationalError, match='lock timeout'):
            _migrate_203_issue_link_connection_and_environment_repository_id(pg_app)
    finally:
        transaction.rollback()
        reader.close()
    _migrate_203_issue_link_connection_and_environment_repository_id(pg_app)
    with db.engine.connect() as connection:
        assert _intg03_schema(connection) == INTG03_DONE


INTG04_COLUMNS = {('n_integration_connection', 'app_id', 'character varying', 100),
                  ('n_integration_connection', 'installation_id', 'bigint', None),
                  ('n_environment', 'scm_repository_private', 'boolean', None)}


def _intg04_columns(connection):
    """What migration 205 leaves: the three columns, nullable, with their types."""
    return {(row[0], row[1], row[2], row[3]) for row in connection.execute(text(
        "SELECT table_name, column_name, data_type, character_maximum_length FROM information_schema.columns "
        "WHERE table_schema = current_schema() AND is_nullable = 'YES' AND (table_name, column_name) IN "
        "(('n_integration_connection', 'app_id'), ('n_integration_connection', 'installation_id'), "
        "('n_environment', 'scm_repository_private'))")).all()}


def test_pg_intg04_migration_205_twice_and_without_locks(pg_app):
    """INTG-04 part A: 205 adds `n_integration_connection.app_id` (VARCHAR(100)), `.installation_id` (BIGINT) and
    `n_environment.scm_repository_private` (BOOLEAN), all nullable. It runs twice; a run that finds them reads the
    catalog only, so it takes no lock behind a reader of the tables; a missing column behind a reader gives up after
    the lock timeout instead of queueing; one column already there is skipped while the others are added."""
    import threading
    from models import db
    from services.migration_service import _migrate_205_github_app_columns_and_repository_visibility as migrate
    db.session.rollback()
    with db.engine.begin() as connection:
        assert _intg04_columns(connection) == INTG04_COLUMNS      # create_all() and the boot's migrations
        connection.execute(text('ALTER TABLE n_integration_connection DROP COLUMN app_id'))
        connection.execute(text('ALTER TABLE n_integration_connection DROP COLUMN installation_id'))
        connection.execute(text('ALTER TABLE n_environment DROP COLUMN scm_repository_private'))
        assert _intg04_columns(connection) == set()

    for _ in range(2):
        migrate(pg_app)
        with db.engine.connect() as connection:
            assert _intg04_columns(connection) == INTG04_COLUMNS

    # Partly done (an earlier run added one column): the others are added, the present one is left alone.
    with db.engine.begin() as connection:
        connection.execute(text('ALTER TABLE n_environment DROP COLUMN scm_repository_private'))
    migrate(pg_app)
    with db.engine.connect() as connection:
        assert _intg04_columns(connection) == INTG04_COLUMNS

    # Done: a reader holding both tables does not hold the migration up.
    reader = db.engine.connect()
    transaction = reader.begin()
    try:
        for table in ('n_environment', 'n_integration_connection'):
            reader.execute(text(f'SELECT count(*) FROM {table}'))
        done = threading.Event()

        def again():
            with pg_app.app_context():
                migrate(pg_app)
            done.set()
        worker = threading.Thread(target=again)
        worker.start()
        worker.join(4)
        assert done.is_set(), 'a re-run waited for a lock'
    finally:
        transaction.rollback()
        reader.close()

    # Missing work behind that reader gives up after the lock timeout instead of queueing.
    from sqlalchemy.exc import OperationalError
    with db.engine.begin() as connection:
        connection.execute(text('ALTER TABLE n_integration_connection DROP COLUMN installation_id'))
    reader = db.engine.connect()
    transaction = reader.begin()
    try:
        reader.execute(text('SELECT count(*) FROM n_integration_connection'))
        with pytest.raises(OperationalError, match='lock timeout'):
            migrate(pg_app)
    finally:
        transaction.rollback()
        reader.close()
    migrate(pg_app)
    with db.engine.connect() as connection:
        assert _intg04_columns(connection) == INTG04_COLUMNS


def _intg05_schema(connection):
    """What migration 206 leaves: the table, its unique `project_id`, and its two foreign keys with their delete rules."""
    table = connection.execute(text("SELECT to_regclass('n_issue_tracker_binding') IS NOT NULL")).scalar()
    if not table:
        return False, set(), set()
    uniques = {row[0] for row in connection.execute(text(
        "SELECT a.attname FROM pg_constraint c JOIN pg_attribute a ON a.attrelid = c.conrelid "
        "AND a.attnum = ANY (c.conkey) WHERE c.conrelid = to_regclass('n_issue_tracker_binding') "
        "AND c.contype = 'u'")).all()}
    fks = {(row[0], row[1]) for row in connection.execute(text(
        "SELECT confrelid::regclass::text, confdeltype FROM pg_constraint "
        "WHERE conrelid = to_regclass('n_issue_tracker_binding') AND contype = 'f'")).all()}
    return True, uniques, fks


# ISSUE-AUTOBIND-01 part C (migration 260) adds `product_type_id`, a Product default's foreign key (ON DELETE CASCADE).
INTG05_DONE = (True, {'project_id'}, {('n_product', 'c'), ('n_product_type', 'c'), ('n_integration_connection', 'r')})


def test_pg_intg05_migration_206_twice_and_without_locks(pg_app):
    """INTG-05 part A: 206 creates `n_issue_tracker_binding` from the model (unique `project_id`, foreign keys to
    `n_product` ON DELETE CASCADE and to `n_integration_connection` ON DELETE RESTRICT, since 260 also to `n_product_type`
    ON DELETE CASCADE). It runs twice; a run that
    finds the table reads the catalog only, so it takes no lock behind a reader of the tables it references; a
    missing table behind a reader of a referenced table gives up after the lock timeout instead of queueing."""
    import threading
    from models import db
    from services.migration_service import _migrate_206_create_issue_tracker_binding as migrate
    db.session.rollback()
    with db.engine.begin() as connection:
        assert _intg05_schema(connection) == INTG05_DONE      # create_all() and the boot's migrations
        connection.execute(text('DROP TABLE n_issue_tracker_binding'))
        assert _intg05_schema(connection) == (False, set(), set())

    for _ in range(2):
        migrate(pg_app)
        with db.engine.connect() as connection:
            assert _intg05_schema(connection) == INTG05_DONE

    # Done: a reader holding the table and both referenced tables does not hold the migration up.
    reader = db.engine.connect()
    transaction = reader.begin()
    try:
        for table in ('n_issue_tracker_binding', 'n_product', 'n_integration_connection'):
            reader.execute(text(f'LOCK TABLE {table} IN ACCESS SHARE MODE'))
            reader.execute(text(f'SELECT count(*) FROM {table}'))
        done = threading.Event()

        def again():
            with pg_app.app_context():
                migrate(pg_app)
            done.set()
        worker = threading.Thread(target=again)
        worker.start()
        worker.join(4)
        assert done.is_set(), 'a re-run waited for a lock'
    finally:
        transaction.rollback()
        reader.close()

    # Missing table, and a writer holding a referenced table: the foreign key's lock gives up after the timeout.
    from sqlalchemy.exc import OperationalError
    with db.engine.begin() as connection:
        connection.execute(text('DROP TABLE n_issue_tracker_binding'))
    writer = db.engine.connect()
    transaction = writer.begin()
    try:
        writer.execute(text('LOCK TABLE n_integration_connection IN ROW EXCLUSIVE MODE'))
        with pytest.raises(OperationalError, match='lock timeout'):
            migrate(pg_app)
    finally:
        transaction.rollback()
        writer.close()
    migrate(pg_app)
    with db.engine.connect() as connection:
        assert _intg05_schema(connection) == INTG05_DONE


INTG07_COLUMNS = {('n_integration_connection', 'tenant_id', 'character varying', 100),
                  ('n_integration_connection', 'api_version', 'character varying', 20)}


def _intg07_columns(connection):
    """What migration 208 leaves: the two columns, nullable, with their types."""
    return {(row[0], row[1], row[2], row[3]) for row in connection.execute(text(
        "SELECT table_name, column_name, data_type, character_maximum_length FROM information_schema.columns "
        "WHERE table_schema = current_schema() AND is_nullable = 'YES' AND (table_name, column_name) IN "
        "(('n_integration_connection', 'tenant_id'), ('n_integration_connection', 'api_version'))")).all()}


def test_pg_intg07_migration_208_twice_and_without_locks(pg_app):
    """INTG-07 part A: 208 adds `n_integration_connection.tenant_id` (VARCHAR(100)) and `.api_version` (VARCHAR(20)),
    both nullable. It runs twice; a run that finds them reads the catalog only, so it takes no lock behind a reader of
    the table; a missing column behind a reader gives up after the lock timeout instead of queueing; one column
    already there is skipped while the other is added."""
    import threading
    from models import db
    from services.migration_service import _migrate_208_azure_devops_tenant_and_api_version as migrate
    db.session.rollback()
    with db.engine.begin() as connection:
        assert _intg07_columns(connection) == INTG07_COLUMNS      # create_all() and the boot's migrations
        connection.execute(text('ALTER TABLE n_integration_connection DROP COLUMN tenant_id'))
        connection.execute(text('ALTER TABLE n_integration_connection DROP COLUMN api_version'))
        assert _intg07_columns(connection) == set()

    for _ in range(2):
        migrate(pg_app)
        with db.engine.connect() as connection:
            assert _intg07_columns(connection) == INTG07_COLUMNS

    # Partly done (an earlier run added one column): the other is added, the present one is left alone.
    with db.engine.begin() as connection:
        connection.execute(text('ALTER TABLE n_integration_connection DROP COLUMN api_version'))
    migrate(pg_app)
    with db.engine.connect() as connection:
        assert _intg07_columns(connection) == INTG07_COLUMNS

    # Done: a reader holding the table does not hold the migration up.
    reader = db.engine.connect()
    transaction = reader.begin()
    try:
        reader.execute(text('SELECT count(*) FROM n_integration_connection'))
        done = threading.Event()

        def again():
            with pg_app.app_context():
                migrate(pg_app)
            done.set()
        worker = threading.Thread(target=again)
        worker.start()
        worker.join(4)
        assert done.is_set(), 'a re-run waited for a lock'
    finally:
        transaction.rollback()
        reader.close()

    # Missing work behind that reader gives up after the lock timeout instead of queueing.
    from sqlalchemy.exc import OperationalError
    with db.engine.begin() as connection:
        connection.execute(text('ALTER TABLE n_integration_connection DROP COLUMN tenant_id'))
    reader = db.engine.connect()
    transaction = reader.begin()
    try:
        reader.execute(text('SELECT count(*) FROM n_integration_connection'))
        with pytest.raises(OperationalError, match='lock timeout'):
            migrate(pg_app)
    finally:
        transaction.rollback()
        reader.close()
    migrate(pg_app)
    with db.engine.connect() as connection:
        assert _intg07_columns(connection) == INTG07_COLUMNS


def _dast04_schema(connection):
    """What migration 209 leaves: the two tables, the dismissal's unique (product_id, host, path_prefix), and each
    table's foreign keys with their delete rules."""
    tables = {}
    for table in ('n_dast_route_source', 'n_dast_route_suggestion_dismissal'):
        if connection.execute(text(f"SELECT to_regclass('{table}') IS NOT NULL")).scalar():
            uniques = {row[0] for row in connection.execute(text(
                "SELECT a.attname FROM pg_constraint c JOIN pg_attribute a ON a.attrelid = c.conrelid "
                f"AND a.attnum = ANY (c.conkey) WHERE c.conrelid = to_regclass('{table}') AND c.contype = 'u'")).all()}
            fks = {(row[0], row[1]) for row in connection.execute(text(
                "SELECT confrelid::regclass::text, confdeltype FROM pg_constraint "
                f"WHERE conrelid = to_regclass('{table}') AND contype = 'f'")).all()}
            tables[table] = (uniques, fks)
    return tables


DAST04_DONE = {
    'n_dast_route_source': (set(), {('n_product_type', 'c'), ('n_product', 'n')}),
    'n_dast_route_suggestion_dismissal': ({'product_id', 'host', 'path_prefix'}, {('n_product_type', 'c')}),
}


def test_pg_dast04_migration_209_twice_and_without_locks(pg_app):
    """DAST-04 part 1: 209 creates `n_dast_route_source` (foreign keys to `n_product_type` ON DELETE CASCADE and
    `n_product` ON DELETE SET NULL) and `n_dast_route_suggestion_dismissal` (unique per product, host and prefix)
    from their models. It runs twice, and with one of the two tables already there; a run that finds both reads the
    catalog only, so it takes no lock behind a reader of the tables it references; a missing table behind a writer
    of a referenced table gives up after the lock timeout instead of queueing."""
    import threading
    from models import db
    from services.migration_service import _migrate_209_create_dast_route_suggestion_tables as migrate
    db.session.rollback()
    with db.engine.begin() as connection:
        assert _dast04_schema(connection) == DAST04_DONE      # create_all() and the boot's migrations
        connection.execute(text('DROP TABLE n_dast_route_source'))
        connection.execute(text('DROP TABLE n_dast_route_suggestion_dismissal'))
        assert _dast04_schema(connection) == {}

    for _ in range(2):
        migrate(pg_app)
        with db.engine.connect() as connection:
            assert _dast04_schema(connection) == DAST04_DONE

    # Partly done (an earlier run created one table): the other is created, the present one is left alone.
    with db.engine.begin() as connection:
        connection.execute(text('DROP TABLE n_dast_route_source'))
    migrate(pg_app)
    with db.engine.connect() as connection:
        assert _dast04_schema(connection) == DAST04_DONE

    # Done: a reader holding both tables and the referenced ones does not hold the migration up.
    reader = db.engine.connect()
    transaction = reader.begin()
    try:
        for table in ('n_dast_route_source', 'n_dast_route_suggestion_dismissal', 'n_product_type', 'n_product'):
            reader.execute(text(f'LOCK TABLE {table} IN ACCESS SHARE MODE'))
            reader.execute(text(f'SELECT count(*) FROM {table}'))
        done = threading.Event()

        def again():
            with pg_app.app_context():
                migrate(pg_app)
            done.set()
        worker = threading.Thread(target=again)
        worker.start()
        worker.join(4)
        assert done.is_set(), 'a re-run waited for a lock'
    finally:
        transaction.rollback()
        reader.close()

    # Missing table, and a writer holding a referenced table: the foreign key's lock gives up after the timeout.
    from sqlalchemy.exc import OperationalError
    with db.engine.begin() as connection:
        connection.execute(text('DROP TABLE n_dast_route_source'))
    writer = db.engine.connect()
    transaction = writer.begin()
    try:
        writer.execute(text('LOCK TABLE n_product IN ROW EXCLUSIVE MODE'))
        with pytest.raises(OperationalError, match='lock timeout'):
            migrate(pg_app)
    finally:
        transaction.rollback()
        writer.close()
    migrate(pg_app)
    with db.engine.connect() as connection:
        assert _dast04_schema(connection) == DAST04_DONE


# -- INTG-09 part A1: migration 211 --------------------------------------------------------------------------------

INTG09_COLUMNS = {
    ('n_integration_connection', 'poll_enabled', 'boolean', None, 'NO', 'true'),
    ('n_integration_connection', 'poll_cursor_at', 'timestamp without time zone', None, 'YES', None),
    ('n_integration_connection', 'poll_last_at', 'timestamp without time zone', None, 'YES', None),
    ('n_integration_connection', 'poll_last_status', 'character varying', 20, 'YES', None),
    ('n_integration_connection', 'poll_last_error_class', 'character varying', 30, 'YES', None),
    ('n_integration_connection', 'poll_last_error', 'character varying', 500, 'YES', None),
    ('n_integration_connection', 'poll_last_links', 'integer', None, 'YES', None),
    ('n_integration_connection', 'poll_last_requests', 'integer', None, 'YES', None),
    ('n_integration_connection', 'poll_paused_until', 'timestamp without time zone', None, 'YES', None),
    ('n_integration_connection', 'poll_hour_started_at', 'timestamp without time zone', None, 'YES', None),
    ('n_integration_connection', 'poll_hour_requests', 'integer', None, 'NO', '0'),
    ('issue_link', 'tracker_state_detail', 'character varying', 100, 'YES', None),
    ('issue_link', 'tracker_state_changed_at', 'timestamp without time zone', None, 'YES', None),
    ('issue_link', 'tracker_state_source', 'character varying', 20, 'YES', None),
}
INTG09_INDEX = 'idx_issue_link_connection_state'


def _intg09_columns(connection):
    """What migration 211 leaves on the two tables: each column with its type, length, nullability and default."""
    names = {name for _table, name, *_rest in INTG09_COLUMNS}
    return {(row[0], row[1], row[2], row[3], row[4], row[5]) for row in connection.execute(text(
        "SELECT table_name, column_name, data_type, character_maximum_length, is_nullable, column_default "
        "FROM information_schema.columns WHERE table_schema = current_schema() "
        "AND table_name IN ('n_integration_connection', 'issue_link') AND column_name = ANY(:names)"),
        {'names': sorted(names)}).all()}


def _intg09_index(connection):
    """(valid, definition) of the (connection_id, link_state) index, or None when it is missing."""
    row = connection.execute(text(
        "SELECT i.indisvalid, pg_get_indexdef(i.indexrelid) FROM pg_index i "
        "WHERE i.indexrelid = to_regclass(:name)"), {'name': INTG09_INDEX}).first()
    return None if row is None else (bool(row[0]), row[1])


def test_pg_intg09_migration_211_twice_and_without_locks(pg_app):
    """INTG-09 part A1: 211 adds the polling columns to `n_integration_connection` (`poll_enabled` NOT NULL DEFAULT
    true, `poll_hour_requests` NOT NULL DEFAULT 0, the rest nullable), three read-back detail columns to `issue_link`,
    and the index `idx_issue_link_connection_state (connection_id, link_state)` built CONCURRENTLY. It runs twice; a
    run that finds everything reads the catalogs only, so it takes no lock behind a reader of either table; a column
    missing behind a reader gives up after the lock timeout instead of queueing; a column already there is skipped
    while the others are added; an INVALID leftover of an interrupted index build is rebuilt."""
    import threading
    from models import db
    from services.migration_service import _migrate_211_tracker_poll_columns_and_index as migrate
    db.session.rollback()
    # The module's schema is shared by its tests: the 206 test drops and re-adds `issue_link.connection_id`, which
    # takes this index with it when it runs first in the same worker. One idempotent run sets the starting state.
    migrate(pg_app)
    with db.engine.begin() as connection:
        assert _intg09_columns(connection) == INTG09_COLUMNS       # create_all(), the boot's migrations, the run above
        assert _intg09_index(connection) is not None
        for table, name, *_rest in sorted(INTG09_COLUMNS):
            connection.execute(text(f'ALTER TABLE {table} DROP COLUMN {name}'))
        connection.execute(text(f'DROP INDEX {INTG09_INDEX}'))
        assert _intg09_columns(connection) == set()
        assert _intg09_index(connection) is None

    for _ in range(2):
        migrate(pg_app)
        with db.engine.connect() as connection:
            assert _intg09_columns(connection) == INTG09_COLUMNS
            valid, definition = _intg09_index(connection)
            assert valid is True
            assert '(connection_id, link_state)' in definition

    # Partly done: one column of each table is missing, the rest is left alone.
    with db.engine.begin() as connection:
        connection.execute(text('ALTER TABLE n_integration_connection DROP COLUMN poll_cursor_at'))
        connection.execute(text('ALTER TABLE issue_link DROP COLUMN tracker_state_source'))
    migrate(pg_app)
    with db.engine.connect() as connection:
        assert _intg09_columns(connection) == INTG09_COLUMNS

    # An interrupted concurrent build leaves an INVALID index: it is rebuilt, not taken for done.
    with db.engine.connect().execution_options(isolation_level='AUTOCOMMIT') as connection:
        connection.execute(text(f'DROP INDEX {INTG09_INDEX}'))
        connection.execute(text(f'CREATE INDEX {INTG09_INDEX} ON issue_link (connection_id, link_state)'))
        connection.execute(text(
            "UPDATE pg_index SET indisvalid = false WHERE indexrelid = to_regclass(:name)"), {'name': INTG09_INDEX})
        assert _intg09_index(connection)[0] is False
    migrate(pg_app)
    with db.engine.connect() as connection:
        assert _intg09_index(connection)[0] is True

    # Done: a reader holding both tables does not hold a re-run up.
    reader = db.engine.connect()
    transaction = reader.begin()
    try:
        reader.execute(text('SELECT count(*) FROM n_integration_connection'))
        reader.execute(text('SELECT count(*) FROM issue_link'))
        done = threading.Event()

        def again():
            with pg_app.app_context():
                migrate(pg_app)
            done.set()
        worker = threading.Thread(target=again)
        worker.start()
        worker.join(4)
        assert done.is_set(), 'a re-run waited for a lock'
    finally:
        transaction.rollback()
        reader.close()

    # Missing work behind that reader gives up after the lock timeout instead of queueing.
    from sqlalchemy.exc import OperationalError
    with db.engine.begin() as connection:
        connection.execute(text('ALTER TABLE issue_link DROP COLUMN tracker_state_detail'))
    reader = db.engine.connect()
    transaction = reader.begin()
    try:
        reader.execute(text('SELECT count(*) FROM issue_link'))
        with pytest.raises(OperationalError, match='lock timeout'):
            migrate(pg_app)
    finally:
        transaction.rollback()
        reader.close()
    migrate(pg_app)
    with db.engine.connect() as connection:
        assert _intg09_columns(connection) == INTG09_COLUMNS


# -- INTG-09 part D: migration 212 ---------------------------------------------------------------------------------

INTG09D_COLUMNS = {
    ('webhook_enabled', 'boolean', None, 'NO', 'false'),
    ('webhook_public_id', 'character varying', 32, 'YES', None),
    ('webhook_secret_setting_key', 'character varying', 160, 'YES', None),
    ('webhook_secret_rotated_at', 'timestamp without time zone', None, 'YES', None),
    ('webhook_scan_trigger', 'boolean', None, 'NO', 'false'),
    ('webhook_last_at', 'timestamp without time zone', None, 'YES', None),
    ('webhook_last_event', 'character varying', 60, 'YES', None),
    ('webhook_last_outcome', 'character varying', 20, 'YES', None),
    ('webhook_last_detail', 'character varying', 300, 'YES', None),
    ('webhook_rejected_at', 'timestamp without time zone', None, 'YES', None),
    ('webhook_rejected_reason', 'character varying', 100, 'YES', None),
    ('webhook_day_started_at', 'timestamp without time zone', None, 'YES', None),
    ('webhook_day_processed', 'integer', None, 'NO', '0'),
    ('webhook_day_ignored', 'integer', None, 'NO', '0'),
    ('webhook_day_rejected', 'integer', None, 'NO', '0'),
    ('webhook_hour_started_at', 'timestamp without time zone', None, 'YES', None),
    ('webhook_hour_scans', 'integer', None, 'NO', '0'),
}
INTG09D_INDEXES = {'uq_n_integration_connection_webhook_public_id': 'webhook_public_id',
                   'uq_n_integration_connection_webhook_secret_key': 'webhook_secret_setting_key'}


def _intg09d_columns(connection):
    """What migration 212 leaves on `n_integration_connection`: each column with its type, length, nullability and
    default."""
    names = {name for name, *_rest in INTG09D_COLUMNS}
    return {(row[0], row[1], row[2], row[3], row[4]) for row in connection.execute(text(
        "SELECT column_name, data_type, character_maximum_length, is_nullable, column_default "
        "FROM information_schema.columns WHERE table_schema = current_schema() "
        "AND table_name = 'n_integration_connection' AND column_name = ANY(:names)"), {'names': sorted(names)}).all()}


def _intg09d_indexes(connection):
    """{name: (valid, unique, definition)} of the two unique indexes that exist."""
    found = {}
    for name in INTG09D_INDEXES:
        row = connection.execute(text(
            "SELECT i.indisvalid, i.indisunique, pg_get_indexdef(i.indexrelid) FROM pg_index i "
            "WHERE i.indexrelid = to_regclass(:name)"), {'name': name}).first()
        if row is not None:
            found[name] = (bool(row[0]), bool(row[1]), row[2])
    return found


def test_pg_intg09_migration_212_twice_and_without_locks(pg_app):
    """INTG-09 part D: 212 adds the webhook columns to `n_integration_connection` (`webhook_enabled` and
    `webhook_scan_trigger` NOT NULL DEFAULT false, the day and hour counters NOT NULL DEFAULT 0, the rest nullable) and
    the two unique indexes on `webhook_public_id` and `webhook_secret_setting_key`, built CONCURRENTLY. It runs twice; a
    run that finds everything reads the catalogs only, so it takes no lock behind a reader of the table; a column
    already there is skipped while the others are added; an INVALID leftover of an interrupted index build is rebuilt;
    the indexes are unique."""
    import threading
    from models import db
    from services.migration_service import _migrate_212_webhook_columns as migrate
    db.session.rollback()
    with db.engine.begin() as connection:
        assert _intg09d_columns(connection) == INTG09D_COLUMNS       # create_all() and the boot's migrations
        assert set(_intg09d_indexes(connection)) == set(INTG09D_INDEXES)
        for name in INTG09D_INDEXES:
            connection.execute(text(f'DROP INDEX {name}'))
        for name, *_rest in sorted(INTG09D_COLUMNS):
            connection.execute(text(f'ALTER TABLE n_integration_connection DROP COLUMN {name}'))
        assert _intg09d_columns(connection) == set()
        assert _intg09d_indexes(connection) == {}

    for _ in range(2):
        migrate(pg_app)
        with db.engine.connect() as connection:
            assert _intg09d_columns(connection) == INTG09D_COLUMNS
            indexes = _intg09d_indexes(connection)
            assert set(indexes) == set(INTG09D_INDEXES)
            for name, column in INTG09D_INDEXES.items():
                valid, unique, definition = indexes[name]
                assert (valid, unique) == (True, True)
                assert f'({column})' in definition

    # Partly done: one column is missing, the rest is left alone.
    with db.engine.begin() as connection:
        connection.execute(text('ALTER TABLE n_integration_connection DROP COLUMN webhook_last_detail'))
    migrate(pg_app)
    with db.engine.connect() as connection:
        assert _intg09d_columns(connection) == INTG09D_COLUMNS

    # Two rows may not share a public id; NULLs (no hook yet) may repeat.
    from sqlalchemy.exc import IntegrityError
    with db.engine.begin() as connection:
        connection.execute(text(
            "INSERT INTO n_integration_connection (provider, edition, name, web_url, host, auth_kind, "
            "webhook_public_id, created_at, updated_at) VALUES ('gitlab', 'self_hosted', 'm212-a', "
            "'https://a.example', 'a.example', 'private_token', repeat('a', 32), now(), now()), "
            "('gitlab', 'self_hosted', 'm212-b', 'https://b.example', 'b.example', 'private_token', NULL, now(), "
            "now()), ('gitlab', 'self_hosted', 'm212-c', 'https://c.example', 'c.example', 'private_token', NULL, "
            "now(), now())"))
    with pytest.raises(IntegrityError):
        with db.engine.begin() as connection:
            connection.execute(text(
                "INSERT INTO n_integration_connection (provider, edition, name, web_url, host, auth_kind, "
                "webhook_public_id, created_at, updated_at) VALUES ('gitlab', 'self_hosted', 'm212-d', "
                "'https://d.example', 'd.example', 'private_token', repeat('a', 32), now(), now())"))
    with db.engine.begin() as connection:
        connection.execute(text("DELETE FROM n_integration_connection WHERE name LIKE 'm212-%'"))

    # An interrupted concurrent build leaves an INVALID index: it is rebuilt, not taken for done.
    name = 'uq_n_integration_connection_webhook_public_id'
    with db.engine.connect().execution_options(isolation_level='AUTOCOMMIT') as connection:
        connection.execute(text(f'DROP INDEX {name}'))
        connection.execute(text(f'CREATE UNIQUE INDEX {name} ON n_integration_connection (webhook_public_id)'))
        connection.execute(text(
            "UPDATE pg_index SET indisvalid = false WHERE indexrelid = to_regclass(:name)"), {'name': name})
        assert _intg09d_indexes(connection)[name][0] is False
    migrate(pg_app)
    with db.engine.connect() as connection:
        assert _intg09d_indexes(connection)[name][0] is True

    # Done: a reader holding the table does not hold a re-run up.
    reader = db.engine.connect()
    transaction = reader.begin()
    try:
        reader.execute(text('SELECT count(*) FROM n_integration_connection'))
        done = threading.Event()

        def again():
            with pg_app.app_context():
                migrate(pg_app)
            done.set()
        worker = threading.Thread(target=again)
        worker.start()
        worker.join(4)
        assert done.is_set(), 'a re-run waited for a lock'
    finally:
        transaction.rollback()
        reader.close()
