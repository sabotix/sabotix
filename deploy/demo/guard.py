"""What keeps the demo seed away from every database but a demo's.

The seed REPLACES everything in the database it runs on. It therefore runs only when all of this holds, and says which
one does not:

1. `DEMO_SEED_ENABLED` is exactly `true`. Nothing else switches it on: not a setting in the database, not a flag on the
   command line.
2. `DEMO_SEED_DATABASE` names the database the connection really is on (`current_database()`), so a changed
   `DATABASE_URL` alone never redirects the seed to another database.
3. The database is empty (no tables yet, or the application's tables without a Product, a finding, a team, a token or a
   decision), or it carries the marker an earlier seed wrote for this same database (`DEMO_SEED_MARKER`). A database
   somebody works in has neither: production holds data and no marker. A dump of the demo restored under another name
   has a marker for another database and is refused too.
4. It has no integration connection. A demo connects to nothing; a real installation that was once seeded and then
   taken into use is recognised by this even though the marker is still there.

The checks read with plain SQL, before the application is started, so that no migration has touched a database that is
about to be refused. They run a second time inside the transaction that replaces the data (seed.swap).
"""
import json
import re

from sqlalchemy import text

FLAG = 'DEMO_SEED_ENABLED'
DATABASE_NAME = 'DEMO_SEED_DATABASE'
MARKER_KEY = 'DEMO_SEED_MARKER'

#: Tables that are empty in an installation nobody has used. Users are not among them: an administrator signs in before
#: the first seed.
WORK_TABLES = ('n_product_type', 'n_product', 'n_environment', 'n_test', 'n_finding', 'n_team', 'api_token',
               'n_risk_acceptance', 'n_false_positive', 'n_integration_connection')
#: What a schema may already hold before the application's tables exist.
BOOTSTRAP_TABLES = frozenset({'system_setting', 'migration_history'})

_IDENTIFIER = re.compile(r'^[a-z_][a-z0-9_]{0,62}$')


class Refused(RuntimeError):
    """The seed will not run. The message says why, in words for the operator."""


def quote(schema):
    """The schema name, quoted; only plain lower-case identifiers are accepted."""
    if not isinstance(schema, str) or not _IDENTIFIER.match(schema):
        raise Refused(f'unexpected schema name {schema!r}')
    return f'"{schema}"'


def check_environment(environ):
    """The database name the operator allows to be wiped."""
    if environ.get(FLAG) != 'true':
        raise Refused(f'{FLAG} is not "true": this command wipes the database and runs only on a demo installation')
    expected = (environ.get(DATABASE_NAME) or '').strip()
    if not expected:
        raise Refused(f'{DATABASE_NAME} is not set: name the database that may be wiped')
    if not environ.get('DATABASE_URL'):
        raise Refused('DATABASE_URL is not set')
    return expected


def tables(connection, schema):
    return {row[0] for row in connection.execute(
        text("SELECT table_name FROM information_schema.tables WHERE table_schema = :schema "
             "AND table_type = 'BASE TABLE'"), {'schema': schema})}


def check_database(connection, schema, expected):
    """'empty' or 'seeded'; raises Refused for any other database."""
    database = connection.execute(text('SELECT current_database()')).scalar()
    if database != expected:
        raise Refused(f'connected to the database {database!r}, but {DATABASE_NAME} allows {expected!r}')
    present = tables(connection, schema)
    if 'n_product_type' not in present:
        other = sorted(present - BOOTSTRAP_TABLES)
        if other:
            raise Refused(f'the schema holds tables of something else ({", ".join(other[:5])})')
        return 'empty'
    prefix = quote(schema)
    used = [table for table in WORK_TABLES if table in present
            and connection.execute(text(f'SELECT EXISTS (SELECT 1 FROM {prefix}."{table}")')).scalar()]
    if 'n_integration_connection' in used:
        raise Refused('the database has an integration connection: a demo connects to nothing, so this is taken to be '
                      'an installation in use. Remove the connection first if it really is the demo')
    marker = None
    if 'system_setting' in present:
        marker = connection.execute(text(f'SELECT value FROM {prefix}.system_setting WHERE key = :key'),
                                    {'key': MARKER_KEY}).scalar()
    if marker is not None:
        try:
            seeded_database = json.loads(marker)['database']
        except (ValueError, TypeError, KeyError):
            raise Refused(f'the setting {MARKER_KEY} cannot be read') from None
        if seeded_database != database:
            raise Refused(f'the data was seeded for the database {seeded_database!r}, not for {database!r}')
        return 'seeded'
    if used:
        raise Refused(f'the database holds data that no demo seed made ({", ".join(used)})')
    return 'empty'
