"""Reset the public demo: build a fresh copy of its data beside the live one, then swap the two.

    DEMO_SEED_ENABLED=true DEMO_SEED_DATABASE=<the demo's database> python deploy/demo/seed.py

The application's own environment (DATABASE_URL, SETTINGS_ENCRYPTION_KEY, FLASK_SECRET_KEY, VALKEY_URL) is used.

1. The guard (guard.py) must allow the database, or nothing happens at all.
2. A second schema is made, the application migrates it and load.py fills it. The running dashboard keeps serving the
   old data, so a failure here costs nothing: the demo stays as it was.
3. One transaction renames the live schema away and the new one into its place; then the old one is dropped. This needs
   no more rights than the application already has (it owns its database), and no pod is stopped.
4. The cache and the server-side sessions are cleared: visitors sign in again (one click, their Keycloak session lives).
"""
import logging
import os
import re
import sys
import tempfile
import time
from datetime import date
from pathlib import Path

if __package__ in (None, ''):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from sqlalchemy import create_engine, text  # noqa: E402
from sqlalchemy.engine import make_url  # noqa: E402
from sqlalchemy.pool import NullPool  # noqa: E402

from deploy.demo import generate, guard  # noqa: E402

logger = logging.getLogger('demo-seed')

_SEARCH_PATH = re.compile(r'(-c\s*search_path=)([^\s,]+)')


def pinned(url, schema):
    """`url` with `schema` first on the connection's search path."""
    parsed = make_url(url)
    options = parsed.query.get('options', '')
    if isinstance(options, (tuple, list)):
        options = ' '.join(options)
    if _SEARCH_PATH.search(options):
        options = _SEARCH_PATH.sub(lambda m: m.group(1) + schema, options)
    else:
        options = f'{options} -csearch_path={schema}'.strip()
    query = dict(parsed.query)
    query['options'] = options
    return parsed.set(query=query).render_as_string(hide_password=False)


def read_carried(connection, schema, environ):
    """The accounts to keep (every one that is not an invented person or the shared demo account), their trial
    memberships, and which Keycloak account the shared one is (`shared`), so that work.py can give it Projects."""
    present = guard.tables(connection, schema)
    if 'dashboard_user' not in present:
        return {}
    prefix = guard.quote(schema)
    shared = (environ.get('DEMO_SHARED_ACCOUNT') or '').strip().lower()
    users = [dict(row._mapping) for row in connection.execute(
        text(f"SELECT * FROM {prefix}.dashboard_user WHERE left(id, 5) <> 'demo-'"))]
    known = next((u for u in users if shared and (u.get('email') or '').lower() == shared), None)
    users = [u for u in users if u is not known]
    memberships = []
    if 'n_product_member' in present:
        memberships = [tuple(row) for row in connection.execute(text(
            f'SELECT m.user_id, p.name, m.access_level FROM {prefix}.n_product_member m '
            f'JOIN {prefix}.n_product p ON p.id = m.product_id WHERE left(m.user_id, 5) <> \'demo-\''))]
    return {'users': users, 'memberships': memberships, 'shared': known}


def swap(engine, live, fresh, expected):
    """Put `fresh` in the place of `live` in one transaction, after the guard has allowed `live` once more."""
    old = f'{live}_demo_old'
    with engine.begin() as connection:
        connection.execute(text("SET LOCAL lock_timeout = '15s'"))
        guard.check_database(connection, live, expected)
        connection.execute(text(f'ALTER SCHEMA {guard.quote(live)} RENAME TO {guard.quote(old)}'))
        connection.execute(text(f'ALTER SCHEMA {guard.quote(fresh)} RENAME TO {guard.quote(live)}'))
    return old


def drop_schema(engine, schema, attempts=5):
    """Drop a schema this command made or renamed. A request still reading the old data makes it wait."""
    for attempt in range(attempts):
        try:
            with engine.begin() as connection:
                connection.execute(text("SET LOCAL lock_timeout = '10s'"))
                connection.execute(text(f'DROP SCHEMA IF EXISTS {guard.quote(schema)} CASCADE'))
            return True
        except Exception as exc:
            logger.warning('dropping %s: attempt %s failed (%s)', schema, attempt + 1, type(exc).__name__)
            time.sleep(3)
    return False


def clear_cache(environ, database_url):
    """Forget what the running application cached about the old data, and its server-side sessions."""
    address = environ.get('VALKEY_URL') or environ.get('CACHE_REDIS_URL') or environ.get('REDIS_URL')
    if not address:
        return 0
    import redis

    from services.cache_scope_service import cache_key_prefix
    client = redis.Redis.from_url(address, socket_connect_timeout=5, socket_timeout=10)
    removed = 0
    for pattern in (f'{cache_key_prefix(database_url)}*', 'secops_session:*'):
        for key in client.scan_iter(match=pattern, count=500):
            removed += client.delete(key)
    return removed


def run(environ=None, plan_dir=None):
    """The whole reset. Returns the counts of the new data. `os.environ` is changed: this is a process of its own."""
    environ = dict(os.environ if environ is None else environ)
    expected = guard.check_environment(environ)
    database_url = environ['DATABASE_URL']
    started = time.monotonic()
    engine = create_engine(database_url, poolclass=NullPool)
    try:
        with engine.connect() as lock:
            if not lock.execute(text("SELECT pg_try_advisory_lock(hashtext('secops-demo-seed'))")).scalar():
                raise guard.Refused('another reset is running')
            lock.commit()
            live = lock.execute(text('SELECT current_schema()')).scalar()
            guard.quote(live)
            state = guard.check_database(lock, live, expected)
            if not lock.execute(text("SELECT pg_has_role(current_user, nspowner, 'USAGE') FROM pg_namespace "
                                     'WHERE nspname = :name'), {'name': live}).scalar():
                raise guard.Refused(f'the database role does not own the schema {live!r} and could not replace it')
            carried = read_carried(lock, live, environ)
            lock.commit()
            fresh = f'{live}_demo_next'
            for leftover in (fresh, f'{live}_demo_old'):
                drop_schema(engine, leftover)
            with engine.begin() as connection:
                connection.execute(text(f'CREATE SCHEMA {guard.quote(fresh)}'))
            logger.info('the database is %s; building the new data beside it', state)

            # From here the application in this process sees only the new schema, and no cache of the running one.
            fresh_url = pinned(database_url, fresh)
            os.environ.update({'DATABASE_URL': fresh_url, 'NATIVE_DATABASE_URL': fresh_url, 'DISABLE_SCHEDULER': '1',
                               'SECOPS_SKIP_DOTENV': '1', 'VALKEY_URL': '', 'CACHE_REDIS_URL': '', 'REDIS_URL': '',
                               'CACHE_TYPE': 'SimpleCache'})
            from app import app
            from deploy.demo import load
            from models import db
            with tempfile.TemporaryDirectory(prefix='demo-') as scratch:
                directory = plan_dir or scratch
                if plan_dir is None:
                    generate.write(directory, date.today(),
                                   int(environ.get('DEMO_TRIAL_PROJECTS') or 2))
                counts = load.load(app, directory, database=expected, environ=environ, carried=carried)
            with app.app_context():
                db.session.remove()
                db.engine.dispose()
            built = time.monotonic() - started
            old = swap(engine, live, fresh, expected)
            counts['swap_after_seconds'] = round(built, 1)
            if not drop_schema(engine, old):
                logger.warning('%s could not be dropped; the next reset removes it', old)
        try:
            counts['cache_keys_removed'] = clear_cache(environ, database_url)
        except Exception as exc:
            logger.warning('the cache was not cleared (%s); its entries expire by themselves', type(exc).__name__)
    finally:
        engine.dispose()
    counts['seconds'] = round(time.monotonic() - started, 1)
    return counts


def main():
    logging.basicConfig(level=logging.WARNING, format='%(levelname)s %(name)s: %(message)s')
    logger.setLevel(logging.INFO)
    try:
        counts = run()
    except guard.Refused as refusal:
        print(f'demo seed refused: {refusal}', file=sys.stderr)
        return 2
    print('demo reset done: ' + ', '.join(f'{key}={value}' for key, value in counts.items()))
    return 0


if __name__ == '__main__':
    sys.exit(main())
