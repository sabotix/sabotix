"""Set-based writes: one statement for a batch of rows, not one per row.

An import that touches thousands of findings in one request (a scanner suppressing a whole rule, a rule coming back)
cannot afford a round trip per finding: the request is synchronous and has a 120 s ceiling. These helpers are the
two shapes that replace the per-row ORM flush, for Core tables, inside the caller's transaction (they never commit).

A statement holds at most `CHUNK` rows, so the statement count grows by one per `CHUNK` rows, never by one per row.
The ORM instances the caller holds are not touched here: a caller that writes rows an object in its session also
represents tells that object with `sqlalchemy.orm.attributes.set_committed_value`.
"""
from sqlalchemy import cast, column, insert, update, values

#: Rows (or ids) per statement. SQLAlchemy's own multi-row INSERT page is this size too.
CHUNK = 1000


def chunked(items, size=None):
    """`items` in lists of at most `size` (default `CHUNK`, read when called), in order."""
    items = list(items)
    size = size or CHUNK
    for start in range(0, len(items), size):
        yield items[start:start + size]


def insert_many(session, model, rows, *, returning=()):
    """INSERT `rows` (dicts with the same keys) into `model`'s table as multi-row statements.

    Returns, for `returning=('id',)`, one tuple of the returned columns per row, in the order of `rows`
    (`sort_by_parameter_order`): a caller pairs the generated ids with its own rows by position.
    """
    table = model.__table__
    rows = list(rows)
    out = []
    for part in chunked(rows):
        if returning:
            statement = insert(table).returning(*[table.c[name] for name in returning], sort_by_parameter_order=True)
            out.extend(tuple(row) for row in session.execute(statement, part).all())
        else:
            session.execute(insert(table), part)
    return out


def update_each(session, model, rows, *, key='id'):
    """UPDATE the row of `model` whose `key` column equals `row[key]`, to the other values in `row`.

    `rows` are dicts; rows with the same set of columns go into the same statement (`UPDATE ... FROM (VALUES ...)`),
    so a batch is one statement per `CHUNK` rows whatever the rows hold. A row that matches nothing is not an error
    here; the caller that needs every row to match checks the returned count.
    """
    table = model.__table__
    by_columns = {}
    for row in rows:
        by_columns.setdefault(tuple(sorted(name for name in row if name != key)), []).append(row)
    matched = 0
    for names, group in by_columns.items():
        if not names:
            continue
        for part in chunked(group):
            data = values(column(key, table.c[key].type), *[column(name, table.c[name].type) for name in names],
                          name='v').data([(row[key],) + tuple(row[name] for name in names) for row in part])
            # Every value is cast to its column's type: a bare VALUES column is text, and a JSON or timestamp
            # column will not take text (an all-NULL column is text too).
            statement = (update(table).where(table.c[key] == data.c[key])
                         .values({name: cast(data.c[name], table.c[name].type) for name in names}))
            matched += session.execute(statement).rowcount
    return matched
