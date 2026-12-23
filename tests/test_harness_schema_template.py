"""HARNESS-TPL: the boot replayed from the worker template builds the schema the real boot builds, and the real code
runs whenever the template cannot vouch for the result (tests/schema_template.py, tests/conftest.py)."""
import os
import time
from unittest import mock

import pytest
from sqlalchemy import create_engine, text

from tests import pg_support, schema_template


@pytest.fixture
def template(boot_schema_comes_from_the_worker_template):
    if boot_schema_comes_from_the_worker_template is None:
        pytest.fail('the schema template is off (TEST_SCHEMA_TEMPLATE=0); these tests need it on')
    return boot_schema_comes_from_the_worker_template


@pytest.fixture
def engine():
    engine = create_engine(pg_support.base_url(), isolation_level='AUTOCOMMIT')
    yield engine
    engine.dispose()


def _boot():
    """What most test files do: an empty schema, then the application."""
    pg_support.reset_schema()
    from app import create_app
    started = time.monotonic()
    app = create_app()
    return app, time.monotonic() - started


def _real_boot(template):
    """The same boot with the template out of the way: create_all() and every migration run."""
    template.disabled = 'test: real boot'
    try:
        return _boot()
    finally:
        template.disabled = None


def _replayed_boot(template):
    """A boot that the template replays; boots for real first while the worker has not learned it yet."""
    for _ in range(6):  # learning takes two real runs that agree, and an audit may take one
        replayed = template.stats['migrations: replayed']
        app, seconds = _boot()
        if template.stats['migrations: replayed'] > replayed:
            return app, seconds
    pytest.fail(f'the template never replayed a boot: {dict(template.stats)} {template.disabled}')


def _history(connection, schema):
    """migration_history in scan order, without its time column: what a differing digest is made of."""
    connection.execute(text(f'SET search_path TO "{schema}"'))
    try:
        return [tuple(row) for row in connection.execute(text('SELECT ctid::text, id, name FROM migration_history'))]
    finally:
        connection.execute(text('RESET search_path'))


def _first_differences(left, right, limit=8):
    """Rows only one side has (the scan order may differ between two real boots, see schema_template._table_data)."""
    a, b = {row[1:] for row in left}, {row[1:] for row in right}
    return ([f'only real: {row}' for row in sorted(a - b)[:limit]]
            + [f'only replayed: {row}' for row in sorted(b - a)[:limit]] + [f'rows {len(left)} | {len(right)}'])


def test_the_replayed_boot_builds_the_schema_the_real_boot_builds(template, engine, record_property):
    schema = pg_support.worker_schema()
    _, real_seconds = _real_boot(template)
    with engine.connect() as connection:
        real, real_detail = schema_template.fingerprint(connection, schema, ignore_times=True)
        real_history = _history(connection, schema)
    _, replay_seconds = _replayed_boot(template)
    with engine.connect() as connection:
        replayed, replayed_detail = schema_template.fingerprint(connection, schema, ignore_times=True)
        replayed_history = _history(connection, schema)
    record_property('harness_tpl_boot_seconds', f'real {real_seconds:.3f} replayed {replay_seconds:.3f}')
    assert replayed == real, (schema_template.differences(real_detail, replayed_detail)
                              + _first_differences(real_history, replayed_history))
    assert sum(row[1] for row in real_detail['data']) > 0, 'the migrations seed rows; the comparison must see them'


def test_an_audited_boot_runs_the_real_migrations_and_finds_the_template_equal(template):
    _replayed_boot(template)
    audited, every, since = template.stats['migrations: audited, same'], template.audit_every, template._since_audit
    template.audit_every, template._since_audit = 1, 0
    try:
        _boot()
    finally:
        template.audit_every, template._since_audit = every, since
    assert template.stats['migrations: audited, same'] == audited + 1, (template.findings, template.disabled)
    assert template.disabled is None


def test_with_the_impact_tracer_a_replayed_boot_still_records_what_the_real_boot_reaches(template):
    """IMPACT_MAP=1 only: after a replay the tracer still records this file, with the migration code, and its map
    still turns into the partial file it writes at the end of the worker's run."""
    import json
    from tests import impact_tracer
    here = 'tests/test_harness_schema_template.py'
    own = template.tracer is None  # without IMPACT_MAP=1, a tracer of this test's own
    tracer = impact_tracer.Tracer() if own else template.tracer
    if own:
        tracer.start()
        tracer.enter(here)
        template.tracer = tracer
    try:
        _replayed_boot(template)
        assert tracer.current == here
        assert {'services/migration_service.py', 'app.py'} <= tracer.map[here], sorted(tracer.map[here])[:20]
        assert template._PROBE not in tracer.map
        json.dumps(tracer.inverted())
    finally:
        if own:
            template.tracer = None
            tracer.stop()


def test_a_copy_of_the_migrated_schema_has_its_fingerprint(template, engine):
    schema = pg_support.worker_schema()
    copy = f'{schema}_tpltest'
    _real_boot(template)
    with engine.connect() as connection:
        connection.execute(text(f'DROP SCHEMA IF EXISTS "{copy}" CASCADE'))
        try:
            schema_template.clone_schema(connection, schema, copy, namespace_of=schema)
            source, source_detail = schema_template.fingerprint(connection, schema)
            copied, copied_detail = schema_template.fingerprint(connection, copy, namespace_of=schema)
        finally:
            connection.execute(text(f'DROP SCHEMA IF EXISTS "{copy}" CASCADE'))
    assert copied == source, schema_template.differences(source_detail, copied_detail)


def test_the_fingerprint_sees_a_changed_row_a_changed_index_and_a_changed_sequence(template, engine):
    schema = pg_support.worker_schema()
    _replayed_boot(template)
    fingerprints, signatures = [], []

    def look():
        fingerprints.append(schema_template.fingerprint(connection, schema)[0])
        signatures.append(schema_template.catalog_signature(connection, schema))

    with engine.connect() as connection:
        look()
        look()  # nothing changed in between
        connection.execute(text(f'SET search_path TO "{schema}"'))
        connection.execute(text(
            "UPDATE system_setting SET value = coalesce(value, '') || 'x' WHERE key = (SELECT min(key) FROM system_setting)"))
        look()
        connection.execute(text(f'SET search_path TO "{schema}"'))
        connection.execute(text('CREATE INDEX ix_tpl_probe ON system_setting (key)'))
        look()
        connection.execute(text(f'SET search_path TO "{schema}"'))
        connection.execute(text("SELECT nextval('audit_log_id_seq')"))
        look()
        connection.execute(text(f'SET search_path TO "{schema}"'))
        connection.execute(text('ALTER TABLE system_setting ALTER COLUMN description TYPE varchar(300)'))
        look()
    assert fingerprints[0] == fingerprints[1] and signatures[0] == signatures[1]
    assert len(set(fingerprints[1:])) == 5, fingerprints
    assert len(set(signatures[1:])) == 5, signatures


def test_a_patched_migration_runs_for_real(template):
    _replayed_boot(template)
    from services import migration_service
    real = migration_service._migrate_005_seed_settings_from_env
    with mock.patch.object(migration_service, '_migrate_005_seed_settings_from_env', side_effect=real) as seeded:
        patched = template.stats['migrations: patched']
        _boot()
    assert seeded.called
    assert template.stats['migrations: patched'] == patched + 1


def test_another_environment_runs_the_migrations_for_real(template, engine):
    _replayed_boot(template)
    differs = template.stats['migrations: environment differs']
    with mock.patch.dict(os.environ, {'GITLAB_URL': 'https://gitlab.tpl-probe.example'}):
        _boot()
    assert template.stats['migrations: environment differs'] == differs + 1
    with engine.connect() as connection:
        connection.execute(text(f'SET search_path TO "{pg_support.worker_schema()}"'))
        value = connection.execute(text("SELECT value FROM system_setting WHERE key = 'GITLAB_URL'")).scalar()
    assert value == 'https://gitlab.tpl-probe.example', 'migration 005 seeds the setting from the environment'


def test_rows_written_before_create_all_make_it_run_for_real(template, engine):
    _replayed_boot(template)
    pg_support.reset_schema()
    with engine.connect() as connection:
        connection.execute(text(f'SET search_path TO "{pg_support.worker_schema()}"'))
        connection.execute(text("INSERT INTO system_setting (key, value) VALUES ('TPL_PROBE', 'x')"))
    other = template.stats['create_all: reset schema with other contents']
    from app import create_app
    create_app()
    assert template.stats['create_all: reset schema with other contents'] == other + 1


def test_patched_name_finds_a_mock_and_a_test_function_but_not_a_proxy():
    from services import migration_service
    name = 'services.migration_service.known_migration_names'
    assert name not in set(schema_template._patched_names())
    with mock.patch.object(migration_service, 'known_migration_names'):
        assert name in set(schema_template._patched_names())
    with mock.patch.object(migration_service, 'known_migration_names', new=lambda: []):
        assert name in set(schema_template._patched_names())
    with mock.patch.object(migration_service.SchemaGate, 'passed', new=mock.PropertyMock(return_value=True)):
        assert 'services.migration_service.SchemaGate.passed' in set(schema_template._patched_names())
    from flask import current_app
    assert not schema_template._is_test_double(current_app)


def test_each_xdist_worker_has_a_database_of_its_own():
    engine = create_engine(pg_support.base_url())
    try:
        with engine.connect() as connection:
            database = connection.execute(text('SELECT current_database()')).scalar()
            may_create = connection.execute(text(
                'SELECT rolcreatedb OR rolsuper FROM pg_roles WHERE rolname = current_user')).scalar()
    finally:
        engine.dispose()
    if os.environ.get('PYTEST_XDIST_WORKER') and may_create:
        assert pg_support.WORKER_DATABASE_RE.match(database), database
        assert database.endswith('_' + os.environ['PYTEST_XDIST_WORKER'].lower())
    else:
        assert database == pg_support.ALLOWED_DATABASE


@pytest.mark.parametrize('database, accepted', [
    ('lifecycle_release_test', True),
    ('lifecycle_release_test_0a1b2c3d_gw0', True),
    ('lifecycle_release_test_x', False),
    ('lifecycle_release_testx', False),
    ('lifecycle_release_test_0a1b2c3d_gw0_extra-', False),
    ('secops_0a1b2c3d_gw0', False),
])
def test_the_guard_accepts_a_worker_database_and_nothing_else(database, accepted):
    url = f'postgresql://lifecycle_test:x@localhost:5432/{database}'
    if accepted:
        assert pg_support._assert_disposable(url) == url
    else:
        with pytest.raises(pg_support.UnsafeTestDatabase):
            pg_support._assert_disposable(url)


def test_canonical_arrays_reads_both_spellings_of_a_varchar_in_list_as_one():
    stored = "CHECK (((state)::text = ANY ((ARRAY['open'::character varying, 'it''s'::character varying])::text[])))"
    reparsed = ("CHECK (((state)::text = ANY (ARRAY[('open'::character varying)::text, "
                "('it''s'::character varying)::text])))")
    assert schema_template._canonical_arrays(stored) == reparsed
    assert schema_template._canonical_arrays(reparsed) == reparsed
