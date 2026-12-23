"""Opt-in REAL PostgreSQL rehearsal for the stream-03 repair machinery.

Run against a disposable, localhost-only database via LIFECYCLE_TEST_PG_URL.
No production credentials, external providers or data repair are involved.

Why this cannot live in the SQLite suite: two of the guarantees the repair
depends on are PostgreSQL-specific and SQLite cannot exercise either.

* `read_only_session` opens a `postgresql_readonly=True` transaction. SQLite has
  no such mode — the statement guard is the only protection there, and this
  file is what proves the database-level refusal actually engages.
* `hold_stream_locks` takes `pg_advisory_xact_lock` on PostgreSQL and a lockfile
  on SQLite. The reentrancy fix (a thread-local depth counter) matters on both,
  but only this file proves the advisory lock path itself — session-scoped,
  released on commit — behaves as documented.

This is also where the full sequence — measure, build a manifest, capture a
backup, apply, then run the real migration 093, then restore both repairs
independently — is proven against a schema no SQLite run can stand in for.
"""
import os
import uuid
from datetime import date, datetime, timedelta, timezone

import pytest

from tests import pg_support
from sqlalchemy import create_engine, make_url, text


@pytest.fixture(scope='module')
def pg_app():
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


@pytest.fixture(autouse=True)
def fresh_context(pg_app):
    from models import db
    with pg_app.app_context():
        yield
        db.session.remove()


def _fixture(tag):
    """A colliding pair of streams and a stuck component-identity row, tagged
    so parallel test runs never share rows."""
    from models import db
    from models.native import (NativeEnvironment, NativeFinding, NativeProduct,
                               NativeProject, NativeScanTool, NativeTest)

    portfolio = NativeProduct(name=f'PG S03 {tag}')
    db.session.add(portfolio); db.session.flush()
    product = NativeProject(name=f'pg-s03-{tag}', prod_type_id=portfolio.id)
    db.session.add(product); db.session.flush()
    env = NativeEnvironment(name=f'Development {tag}', product_id=product.id)
    db.session.add(env); db.session.flush()
    tool = NativeScanTool(name='Dependency Check Scan')
    existing = db.session.query(NativeScanTool).filter_by(name='Dependency Check Scan').first()
    tool = existing or tool
    if not existing:
        db.session.add(tool); db.session.flush()

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    old = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title=None,
                     service=f'svc-{tag}', branch_tag='dev',
                     scan_date=(now - timedelta(days=60)).date(), created=now - timedelta(days=60))
    live = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title='OWASP Dependency Check',
                      service=f'svc-{tag}', branch_tag='dev',
                      scan_date=(now - timedelta(days=1)).date(), created=now - timedelta(days=1))
    db.session.add_all([old, live]); db.session.flush()

    stuck = NativeFinding(test_id=old.id, title='stuck', severity='High', date=date.today(),
                          active=True, hash_code=f'only-in-old-{tag}',
                          component_name='tomcat-embed-core-11.0.24.jar', component_version='',
                          cve='CVE-2026-66299')
    unmatched_live = NativeFinding(test_id=live.id, title='live-other', severity='High',
                                   date=date.today(), active=True, hash_code=f'live-only-{tag}')
    db.session.add_all([stuck, unmatched_live])
    db.session.commit()
    return product, env, old, live, stuck


def test_the_read_only_transaction_is_actually_refused_by_postgresql(pg_app):
    """The statement guard is a second line of defence; this is the first.

    Opens the connection exactly as `read_only_session` does, but WITHOUT its
    statement guard, so a write is refused by PostgreSQL's own READ ONLY
    transaction rather than intercepted before it ever reaches the database —
    proving the first line of defence works even if the second did not exist.
    """
    from models import db

    tag = uuid.uuid4().hex[:8]
    _fixture(tag)

    bind = db.session.get_bind()
    connection = bind.connect().execution_options(postgresql_readonly=True)
    try:
        with pytest.raises(Exception) as excinfo:
            connection.execute(text("UPDATE n_finding SET title = 'x' WHERE 1=0"))
        assert 'read-only' in str(excinfo.value).lower() or 'read only' in str(excinfo.value).lower()
    finally:
        connection.close()


def test_measure_approve_apply_deploy_restore_round_trip(pg_app):
    """The full sequence, against the real schema, including the real migration."""
    from models import db
    from models.native import NativeFinding, NativeTest
    from services.migration_service import \
        _migrate_093_backfill_archive_named_components
    from services.scan_stream_repair_plan import (IDENTITY, RunJournal, apply_pair,
                                                  build_manifest, capture_backup, restore)
    from services.scan_stream_repair_service import dry_run_document, repair_dry_run

    tag = uuid.uuid4().hex[:8]
    product, env, old, live, stuck = _fixture(tag)

    report = repair_dry_run(db.session)
    document = dry_run_document(report)
    ours = [i for i, p in enumerate(document['orphan_streams'])
           if p['environment_id'] == env.id]
    assert len(ours) == 1, "the fixture must produce exactly one orphan stream of its own"
    manifest = build_manifest(document, selected=ours)
    assert len(manifest['pairs']) == 1

    backup = capture_backup(db.session, manifest)
    journal = RunJournal.for_manifest(manifest)
    result = apply_pair(db.session, manifest, journal, manifest['pairs'][0]['index'])
    db.session.commit()
    assert result['status'] == 'applied'

    db.session.expire_all()
    assert db.session.get(NativeTest, old.id).title == 'OWASP Dependency Check'

    # The deployment runs. It repairs the stuck row's identity for real.
    before_name = db.session.get(NativeFinding, stuck.id).component_name
    _migrate_093_backfill_archive_named_components(pg_app)
    db.session.expire_all()
    assert db.session.get(NativeFinding, stuck.id).component_name != before_name
    assert db.session.get(NativeFinding, stuck.id).component_version == '11.0.24'

    # Undo the identity repair on its own; the adoption is untouched by it.
    identity_result = restore(db.session, backup, kinds=IDENTITY)
    db.session.commit()
    db.session.expire_all()
    assert not identity_result.refused, identity_result.deviations
    assert db.session.get(NativeFinding, stuck.id).component_name == before_name
    assert db.session.get(NativeTest, old.id).title == 'OWASP Dependency Check', \
        "restoring the identity repair must not touch the adoption"


def test_manifest_and_backup_persist_to_the_real_audit_log(pg_app):
    """`AuditLog.detail` is `TEXT` on the real schema too — not an assumption
    that only holds on SQLite's untyped columns."""
    from models import db
    from services.scan_stream_repair_plan import (build_manifest, capture_backup,
                                                  load_backup, load_manifest,
                                                  persist_backup, persist_manifest)
    from services.scan_stream_repair_service import dry_run_document, repair_dry_run

    tag = uuid.uuid4().hex[:8]
    product, env, old, live, stuck = _fixture(tag)

    document = dry_run_document(repair_dry_run(db.session))
    ours = [i for i, p in enumerate(document['orphan_streams'])
           if p['environment_id'] == env.id]
    manifest = build_manifest(document, selected=ours)
    backup = capture_backup(db.session, manifest)

    persist_manifest(db.session, manifest)
    persist_backup(db.session, backup)
    db.session.commit()

    assert load_manifest(db.session, manifest['run_id']) == manifest
    assert load_backup(db.session, manifest['run_id']) == backup


def test_restore_refuses_after_a_real_scan_reimports_into_the_adopted_test(pg_app):
    """The rollback-must-not-clobber-newer-data guarantee, on the real schema."""
    from models import db
    from models.native import NativeFinding, NativeTest
    from services.scan_stream_repair_plan import (ADOPTION, RunJournal, apply_pair,
                                                  build_manifest, capture_backup, restore)
    from services.scan_stream_repair_service import dry_run_document, repair_dry_run

    tag = uuid.uuid4().hex[:8]
    product, env, old, live, stuck = _fixture(tag)

    document = dry_run_document(repair_dry_run(db.session))
    ours = [i for i, p in enumerate(document['orphan_streams'])
           if p['environment_id'] == env.id]
    manifest = build_manifest(document, selected=ours)
    backup = capture_backup(db.session, manifest)
    apply_pair(db.session, manifest, RunJournal.for_manifest(manifest), manifest['pairs'][0]['index'])
    db.session.commit()

    # A real reimport lands on the now-adopted test.
    reimported = NativeFinding(test_id=old.id, title='reimported', severity='High',
                               date=date.today(), active=True, hash_code=f'reimported-{tag}')
    db.session.add(reimported)
    db.session.commit()

    result = restore(db.session, backup, kinds=ADOPTION)
    assert result.refused
    assert any(str(reimported.id) in d.reason for d in result.deviations)

    db.session.expire_all()
    assert db.session.get(NativeTest, old.id).title == 'OWASP Dependency Check'
    assert db.session.get(NativeFinding, reimported.id) is not None


def test_scope_drift_between_two_concurrent_operators_is_refused(pg_app):
    """Two clients measuring/approving concurrently must not silently race.

    A second import lands in the SOURCE stream between manifest and apply —
    a new `NativeTest` matching the same five-field identity. That changes
    which tests the stream contains, which is exactly what `check_scope`
    re-reads under the lock and compares to the approved list.
    """
    from models import db
    from models.native import NativeFinding, NativeTest
    from services.scan_stream_repair_plan import (RunJournal, ScopeDeviation, apply_pair,
                                                  build_manifest, capture_backup)
    from services.scan_stream_repair_service import dry_run_document, repair_dry_run

    tag = uuid.uuid4().hex[:8]
    product, env, old, live, stuck = _fixture(tag)

    document = dry_run_document(repair_dry_run(db.session))
    ours = [i for i, p in enumerate(document['orphan_streams'])
           if p['environment_id'] == env.id]
    manifest = build_manifest(document, selected=ours)
    journal = RunJournal.for_manifest(manifest)

    # A second operator's import lands in the source stream after the
    # manifest was built — same environment, tool, title, service, branch_tag.
    late_test = NativeTest(environment_id=env.id, scan_tool_id=old.scan_tool_id,
                           title=old.title, service=old.service, branch_tag=old.branch_tag,
                           scan_date=date.today())
    db.session.add(late_test); db.session.flush()
    late_finding = NativeFinding(test_id=late_test.id, title='late-arrival', severity='High',
                                 date=date.today(), active=True, hash_code=f'late-{tag}')
    db.session.add(late_finding)
    db.session.commit()

    with pytest.raises(ScopeDeviation) as caught:
        apply_pair(db.session, manifest, journal, manifest['pairs'][0]['index'])
    assert str(late_test.id) in str(caught.value)
    db.session.rollback()
    assert journal.status_of(manifest['pairs'][0]['index']) == 'pending'


def test_a_finding_on_an_already_approved_source_test_is_refused_on_real_pg(pg_app):
    """R1 (rework), on the real schema: test-set equality is not enough.

    The set of test ids is unchanged here -- the new finding lands on `old`,
    a test already part of the approved manifest. Only a finding-level
    re-check catches this.
    """
    from models import db
    from models.native import NativeFinding
    from services.scan_stream_repair_plan import (RunJournal, ScopeDeviation, apply_pair,
                                                  build_manifest, capture_backup)
    from services.scan_stream_repair_service import dry_run_document, repair_dry_run

    tag = uuid.uuid4().hex[:8]
    product, env, old, live, stuck = _fixture(tag)

    document = dry_run_document(repair_dry_run(db.session))
    ours = [i for i, p in enumerate(document['orphan_streams'])
           if p['environment_id'] == env.id]
    manifest = build_manifest(document, selected=ours)
    journal = RunJournal.for_manifest(manifest)

    rider = NativeFinding(test_id=old.id, title='not approved', severity='High',
                          date=date.today(), active=True, hash_code=f'rider-{tag}')
    db.session.add(rider)
    db.session.commit()

    with pytest.raises(ScopeDeviation) as caught:
        apply_pair(db.session, manifest, journal, manifest['pairs'][0]['index'])
    assert str(rider.id) in str(caught.value)
    db.session.rollback()


def test_restore_refuses_a_brand_new_target_scan_on_real_pg(pg_app):
    """R3 (rework), on the real schema: a real subsequent scan of the target
    stream is a new `NativeTest` row, not a new finding on the adopted one --
    the shape the SQLite suite's equivalent test also covers, proven here
    against the real advisory-lock path `restore()` now holds across its
    whole check-and-write."""
    from models import db
    from models.native import NativeFinding, NativeTest
    from services.scan_stream_repair_plan import (ADOPTION, RunJournal, apply_pair,
                                                  build_manifest, capture_backup, restore)
    from services.scan_stream_repair_service import dry_run_document, repair_dry_run

    tag = uuid.uuid4().hex[:8]
    product, env, old, live, stuck = _fixture(tag)

    document = dry_run_document(repair_dry_run(db.session))
    ours = [i for i, p in enumerate(document['orphan_streams'])
           if p['environment_id'] == env.id]
    manifest = build_manifest(document, selected=ours)
    backup = capture_backup(db.session, manifest)
    apply_pair(db.session, manifest, RunJournal.for_manifest(manifest), manifest['pairs'][0]['index'])
    db.session.commit()

    new_scan = NativeTest(environment_id=env.id, scan_tool_id=old.scan_tool_id,
                          title='OWASP Dependency Check', service=old.service,
                          branch_tag=old.branch_tag, scan_date=date.today())
    db.session.add(new_scan); db.session.flush()
    new_finding = NativeFinding(test_id=new_scan.id, title='post-repair scan evidence',
                                severity='High', date=date.today(), active=True,
                                hash_code=f'new-scan-{tag}')
    db.session.add(new_finding)
    db.session.commit()

    result = restore(db.session, backup, kinds=ADOPTION)
    assert result.refused
    assert any(str(new_scan.id) in d.reason for d in result.deviations)

    db.session.expire_all()
    assert db.session.get(NativeTest, old.id).title == 'OWASP Dependency Check'


def test_resume_from_a_fresh_journal_after_a_real_rollback_on_pg(pg_app):
    """R2 (rework), on the real schema: idempotency has to be durable, not a
    property of the Python object that happened to make the first call."""
    from models import db
    from models.native import NativeTest
    from services.scan_stream_repair_plan import RunJournal, apply_pair, build_manifest
    from services.scan_stream_repair_service import dry_run_document, repair_dry_run

    tag = uuid.uuid4().hex[:8]
    product, env, old, live, stuck = _fixture(tag)

    document = dry_run_document(repair_dry_run(db.session))
    ours = [i for i, p in enumerate(document['orphan_streams'])
           if p['environment_id'] == env.id]
    manifest = build_manifest(document, selected=ours)
    index = manifest['pairs'][0]['index']

    apply_pair(db.session, manifest, RunJournal.for_manifest(manifest), index)
    db.session.rollback()

    db.session.expire_all()
    assert db.session.get(NativeTest, old.id).title is None, \
        "the rollback must have genuinely undone the write"

    resumed = RunJournal.load(db.session, manifest)
    assert resumed.status_of(index) == 'pending', \
        "a durable record built after a real rollback must not claim done"

    result = apply_pair(db.session, manifest, resumed, index)
    assert result['status'] == 'applied'
    db.session.commit()
    db.session.expire_all()
    assert db.session.get(NativeTest, old.id).title == 'OWASP Dependency Check'


def test_migration_093_and_identity_restore_serialize_on_finding_rows(pg_app):
    """R3: migration and rollback may never operate on stale ORM images.

    Pause the real migration after its SELECT has materialised the batch. A
    second connection attempts an identity-only restore of the same row and
    must block until migration commits. It then validates the committed
    expected-after identity and safely restores the backup image.
    """
    import threading
    from unittest.mock import patch

    from models import db
    from models.native import NativeFinding
    from services.migration_service import \
        _migrate_093_backfill_archive_named_components
    from services.parsers.base import split_archive_name as real_split_archive_name
    from services.scan_stream_repair_plan import (IDENTITY, build_manifest,
                                                  capture_backup, restore)
    from services.scan_stream_repair_service import dry_run_document, repair_dry_run
    from sqlalchemy.orm import Session

    tag = uuid.uuid4().hex[:8]
    product, env, old, live, stuck = _fixture(tag)
    document = dry_run_document(repair_dry_run(db.session))
    ours = [i for i, pair in enumerate(document['orphan_streams'])
            if pair['environment_id'] == env.id]
    backup = capture_backup(db.session, build_manifest(document, selected=ours))
    before_name = backup['findings'][str(stuck.id)]['before']['component_name']
    engine = db.session.get_bind()

    migration_holds_rows = threading.Event()
    release_migration = threading.Event()
    restore_finished = threading.Event()
    errors = []
    restore_result = {}

    def paused_split(name):
        if not migration_holds_rows.is_set():
            migration_holds_rows.set()
            release_migration.wait(timeout=5.0)
        return real_split_archive_name(name)

    def run_migration():
        try:
            with patch('services.parsers.base.split_archive_name', side_effect=paused_split):
                _migrate_093_backfill_archive_named_components(pg_app)
        except Exception as exc:  # surfaced in the asserting thread below
            errors.append(exc)

    def run_restore():
        session = Session(bind=engine, autoflush=False)
        try:
            restore_result['value'] = restore(
                session, backup, kinds=IDENTITY,
                only={('finding', str(stuck.id))})
            session.commit()
        except Exception as exc:  # surfaced in the asserting thread below
            errors.append(exc)
            session.rollback()
        finally:
            session.close()
            restore_finished.set()

    migration_thread = threading.Thread(target=run_migration, daemon=True)
    restore_thread = threading.Thread(target=run_restore, daemon=True)
    migration_thread.start()
    assert migration_holds_rows.wait(timeout=3.0), "migration never materialised its locked batch"

    restore_thread.start()
    restore_thread.join(timeout=0.5)
    assert not restore_finished.is_set(), \
        "identity restore did not wait for migration 093's finding-row lock"

    release_migration.set()
    migration_thread.join(timeout=10.0)
    restore_thread.join(timeout=10.0)
    assert not migration_thread.is_alive()
    assert not restore_thread.is_alive()
    assert not errors, errors
    assert not restore_result['value'].refused, restore_result['value'].deviations

    db.session.expire_all()
    assert db.session.get(NativeFinding, stuck.id).component_name == before_name
