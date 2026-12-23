"""Opt-in REAL PostgreSQL check that the delete's foreign keys are lookupable.

Run against a disposable, localhost-only database via LIFECYCLE_TEST_PG_URL. No
production credentials or data repair are involved.

The SQLite sibling asserts the same invariant through SQLAlchemy's inspector,
which is enough to catch a model gaining an unindexed reference. This one asks
PostgreSQL's own catalogs the question PostgreSQL answers at delete time — the
same query run against the dev cluster on 2026-09-11, which is how the six
missing indexes were found — and additionally requires each index to be
`indisvalid`. A `CREATE INDEX CONCURRENTLY` that fails midway leaves an invalid
index behind: present in `pg_class`, named correctly, and ignored by the
planner. Three of these indexes were created that way on the live database, so
"it exists" is not the property worth asserting.
"""
import os

import pytest

from tests import pg_support
from sqlalchemy import create_engine, make_url, text

_QUERY = text("""
select c.conrelid::regclass::text as child, a.attname as col
from pg_constraint c
join unnest(c.conkey) with ordinality k(attnum, ord) on k.ord = 1
join pg_attribute a on a.attrelid = c.conrelid and a.attnum = k.attnum
where c.contype = 'f'
  and c.confrelid::regclass::text = any(:parents)
  and not exists (
    select 1 from pg_index i
    where i.indrelid = c.conrelid
      and i.indkey[0] = c.conkey[1]
      and i.indisvalid
  )
order by 1, 2
""")

_PARENTS = ['n_finding', 'n_test', 'n_test_import', 'n_environment',
            'n_project', 'n_product']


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


def test_postgresql_can_look_up_every_foreign_key_a_delete_has_to_check(pg_app):
    """Every constraint here is ON DELETE NO ACTION, so each deleted parent row
    costs one child-table lookup. Unindexed, that lookup is a sequential scan —
    which is what made a 17.376-finding product delete run for over eight
    minutes without finishing."""
    from models import db

    uncovered = db.session.execute(_QUERY, {'parents': _PARENTS}).all()
    assert uncovered == [], (
        'foreign keys into the deletable hierarchy with no valid leading index: '
        + ', '.join(f'{child}.{col}' for child, col in uncovered))
