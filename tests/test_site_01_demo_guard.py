"""SITE-01 part F: the guard that keeps the demo's reset away from every database but a demo's (deploy/demo/guard.py).

The reset replaces everything, so each condition is tried on its own: the switch, the database's name, what the
database holds, the marker of an earlier seed, an integration connection. A refused command changes nothing, and the
check runs again inside the transaction that would replace the data.
"""
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest import mock

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.pool import NullPool

from deploy.demo import guard, seed
from tests import pg_support

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = 'dbtest_demo_guard'


def database_name():
    return make_url(pg_support.schema_url(SCHEMA)).database


@pytest.fixture
def engine():
    pg_support.reset_schema(SCHEMA)
    engine = create_engine(pg_support.schema_url(SCHEMA), poolclass=NullPool)
    yield engine
    engine.dispose()
    pg_support.drop_schema(SCHEMA)


def run_sql(engine, *statements):
    with engine.begin() as connection:
        for statement in statements:
            connection.execute(text(statement))


def check(engine, expected=None):
    with engine.connect() as connection:
        return guard.check_database(connection, SCHEMA, expected or database_name())


def application_tables(engine, *, products=0, connections=0):
    """The tables the guard reads, as empty stand-ins: the guard asks only whether they hold a row."""
    run_sql(engine, *[f'CREATE TABLE IF NOT EXISTS {SCHEMA}.{table} (id integer)' for table in guard.WORK_TABLES])
    for _ in range(products):
        run_sql(engine, f'INSERT INTO {SCHEMA}.n_product_type (id) VALUES (1)')
    for _ in range(connections):
        run_sql(engine, f'INSERT INTO {SCHEMA}.n_integration_connection (id) VALUES (1)')


def mark(engine, value):
    run_sql(engine, f'CREATE TABLE IF NOT EXISTS {SCHEMA}.system_setting (key varchar primary key, value text)')
    with engine.begin() as connection:
        connection.execute(text(f'INSERT INTO {SCHEMA}.system_setting (key, value) VALUES (:key, :value)'),
                           {'key': guard.MARKER_KEY, 'value': value})


# -- the environment ------------------------------------------------------------------------------------------------

GOOD = {'DEMO_SEED_ENABLED': 'true', 'DEMO_SEED_DATABASE': 'dashboard', 'DATABASE_URL': 'postgresql://x/dashboard'}


def test_the_environment_must_switch_the_seed_on_and_name_the_database():
    assert guard.check_environment(GOOD) == 'dashboard'
    for flag in (None, '', '1', 'TRUE', 'yes', ' true'):
        environ = {k: v for k, v in GOOD.items() if k != 'DEMO_SEED_ENABLED'}
        if flag is not None:
            environ['DEMO_SEED_ENABLED'] = flag
        with pytest.raises(guard.Refused, match='DEMO_SEED_ENABLED'):
            guard.check_environment(environ)
    for missing in ('DEMO_SEED_DATABASE', 'DATABASE_URL'):
        with pytest.raises(guard.Refused, match=missing):
            guard.check_environment({k: v for k, v in GOOD.items() if k != missing})


# -- what the database holds ----------------------------------------------------------------------------------------

def test_a_schema_without_the_applications_tables_is_empty(engine):
    assert check(engine) == 'empty'


def test_a_schema_with_tables_of_something_else_is_refused(engine):
    run_sql(engine, f'CREATE TABLE {SCHEMA}.invoices (id integer)')
    with pytest.raises(guard.Refused, match='something else'):
        check(engine)


def test_another_database_than_the_named_one_is_refused(engine):
    with pytest.raises(guard.Refused, match='allows'):
        check(engine, expected='secops')


def test_an_installation_nobody_used_is_empty(engine):
    application_tables(engine)
    assert check(engine) == 'empty'


@pytest.mark.parametrize('table', [t for t in guard.WORK_TABLES if t != 'n_integration_connection'])
def test_data_that_no_seed_made_is_refused(engine, table):
    application_tables(engine)
    run_sql(engine, f'INSERT INTO {SCHEMA}.{table} (id) VALUES (1)')
    with pytest.raises(guard.Refused, match='no demo seed made'):
        check(engine)


def test_the_marker_of_this_database_allows_it(engine):
    application_tables(engine, products=2)
    mark(engine, json.dumps({'database': database_name()}))
    assert check(engine) == 'seeded'


@pytest.mark.parametrize('value, why', [
    (json.dumps({'database': 'dashboard_restored'}), 'seeded for the database'),
    ('yes', 'cannot be read'),
    (json.dumps(['dashboard']), 'cannot be read'),
])
def test_another_marker_is_refused(engine, value, why):
    application_tables(engine, products=1)
    mark(engine, value)
    with pytest.raises(guard.Refused, match=why):
        check(engine)


def test_an_integration_connection_is_refused_even_with_the_marker(engine):
    application_tables(engine, products=1, connections=1)
    mark(engine, json.dumps({'database': database_name()}))
    with pytest.raises(guard.Refused, match='integration connection'):
        check(engine)


# -- the command ----------------------------------------------------------------------------------------------------

def command(**environ):
    env = {k: v for k, v in os.environ.items() if not k.startswith('DEMO_')}
    env.update({'DATABASE_URL': pg_support.schema_url(SCHEMA)}, **environ)
    return subprocess.run([sys.executable, str(ROOT / 'deploy' / 'demo' / 'seed.py')], env=env, cwd=ROOT,
                          capture_output=True, text=True, timeout=240)


def snapshot(engine):
    with engine.connect() as connection:
        schemas = sorted(r[0] for r in connection.execute(text(
            "SELECT nspname FROM pg_namespace WHERE nspname LIKE 'dbtest_demo_guard%'")))
        tables = sorted(guard.tables(connection, SCHEMA))
        rows = connection.execute(text(f'SELECT count(*) FROM {SCHEMA}.n_product_type')).scalar()
    return schemas, tables, rows


@pytest.mark.parametrize('environ', [
    {},
    {'DEMO_SEED_ENABLED': '1', 'DEMO_SEED_DATABASE': 'NAME'},
    {'DEMO_SEED_ENABLED': 'true'},
    {'DEMO_SEED_ENABLED': 'true', 'DEMO_SEED_DATABASE': 'secops'},
    {'DEMO_SEED_ENABLED': 'true', 'DEMO_SEED_DATABASE': 'NAME'},          # the data in it is not a demo's
])
def test_a_refused_command_changes_nothing(engine, environ):
    application_tables(engine, products=3)
    before = snapshot(engine)
    environ = {k: (database_name() if v == 'NAME' else v) for k, v in environ.items()}
    result = command(**environ)
    assert result.returncode == 2, result.stdout + result.stderr
    assert 'demo seed refused' in result.stderr
    assert snapshot(engine) == before == ([SCHEMA], before[1], 3)


def test_the_swap_checks_the_live_data_again(engine):
    application_tables(engine, products=1)
    fresh = f'{SCHEMA}_demo_next'
    run_sql(engine, f'CREATE SCHEMA {fresh}')
    try:
        with pytest.raises(guard.Refused):
            seed.swap(engine, SCHEMA, fresh, database_name())
        assert snapshot(engine)[0] == [SCHEMA, fresh]
    finally:
        run_sql(engine, f'DROP SCHEMA {fresh} CASCADE')


def test_the_reset_forgets_the_cache_and_every_session():
    keys = {'secops_session:abc', 'other-application:1'}

    class Fake:
        def scan_iter(self, match, count):
            return [key for key in sorted(keys) if key.startswith(match.rstrip('*'))]

        def delete(self, key):
            keys.discard(key)
            return 1

    url = pg_support.schema_url(SCHEMA)
    from services.cache_scope_service import cache_key_prefix
    keys.add(cache_key_prefix(url) + 'numbers')
    with mock.patch('redis.Redis.from_url', return_value=Fake()):
        assert seed.clear_cache({'VALKEY_URL': 'redis://valkey:6379/0'}, url) == 2
    assert keys == {'other-application:1'}
    assert seed.clear_cache({}, url) == 0
    # The prefix the application gives its sessions: the same string, or visitors would stay signed in to dropped data.
    assert "app.config['SESSION_KEY_PREFIX'] = 'secops_session:'" in (ROOT / 'app.py').read_text(encoding='utf-8')


def test_a_schema_name_is_never_taken_as_sql():
    for name in ('public; DROP SCHEMA x', 'A', '', None, 'a"b'):
        with pytest.raises(guard.Refused):
            guard.quote(name)


def test_the_search_path_of_the_build_is_the_new_schema_and_the_rest_stays():
    url = 'postgresql://u:p%40ss@db:5432/dashboard'
    assert make_url(seed.pinned(url, 'public_demo_next')).query['options'] == '-csearch_path=public_demo_next'
    pinned = make_url(seed.pinned(url + '?options=-csearch_path%3Dlive%2Cpg_catalog+-clock_timeout%3D5&sslmode=require',
                                  'fresh'))
    assert pinned.query['options'] == '-csearch_path=fresh,pg_catalog -clock_timeout=5'
    assert pinned.query['sslmode'] == 'require' and pinned.password == 'p@ss'
