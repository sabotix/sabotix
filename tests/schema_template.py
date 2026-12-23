"""Catalog fingerprint and copy of a test schema (HARNESS-TPL, 2026-10-24).

The harness used to build every test schema by running the application's boot on an empty schema: `db.create_all()`
and then every migration. A full suite did that several thousand times (about 8,800 test cases spent 2-5 s each,
mostly in that boot). This module gives the harness two tools to do it once per worker instead:

*   `fingerprint(connection, schema)` describes everything in a schema that a test can observe through SQL: every
    relation, column (type, default, nullability, identity, generation, collation), constraint, index (definition and
    validity), sequence (parameters, ownership and current value), function, trigger, policy, type, extended
    statistic and comment, and the rows of every table in scan order. Two schemas with the same fingerprint are the
    same to a test, whatever their names and OIDs.
*   `clone_schema(connection, source, target)` builds `target` as a copy of `source` from the catalog alone (the test
    image has no `pg_dump`). It handles what the application's schema contains: tables, sequences, constraints,
    indexes, comments and the harness's own advisory-lock functions. Anything else (a view, an enum type, a trigger)
    is not copied, so the copy's fingerprint differs from the source's and the caller does not use it.

The caller always compares fingerprints before it relies on a copy; nothing here decides that a copy is good.
"""
import collections
import contextlib
import functools
import hashlib
import json
import logging
import os
import re
import sys
import time
import types
from unittest import mock

from sqlalchemy import create_engine, make_url, text

from tests import pg_support


def _q(name):
    return '"' + name.replace('"', '""') + '"'


def _lit(value):
    return "'" + str(value).replace("'", "''") + "'"


def _schema_oid(connection, schema):
    return connection.execute(text('SELECT oid FROM pg_namespace WHERE nspname = :s'), {'s': schema}).scalar()


#: Each query reads one kind of catalog object of the schema whose oid is `:ns`. The connection's `search_path` is the
#: schema itself while they run, so `format_type`, `pg_get_expr` and `pg_get_constraintdef` print its objects without a
#: schema prefix; `_normalise` removes the prefix the other deparse functions always print.
_CATALOG_QUERIES = {
    'relations': """
        SELECT c.relname, c.relkind, c.relpersistence, coalesce(array_to_string(c.reloptions, ','), ''),
               c.relreplident, c.relrowsecurity, c.relforcerowsecurity, c.relispartition
        FROM pg_class c WHERE c.relnamespace = :ns ORDER BY 1""",
    'columns': """
        SELECT c.relname, row_number() OVER (PARTITION BY c.oid ORDER BY a.attnum), a.attname,
               format_type(a.atttypid, a.atttypmod), a.attnotnull, coalesce(pg_get_expr(d.adbin, d.adrelid), ''),
               a.attidentity, a.attgenerated, coalesce(co.collname, '')
        FROM pg_attribute a
        JOIN pg_class c ON c.oid = a.attrelid
        JOIN pg_type ty ON ty.oid = a.atttypid
        LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
        LEFT JOIN pg_collation co ON co.oid = a.attcollation AND a.attcollation <> ty.typcollation
        WHERE c.relnamespace = :ns AND a.attnum > 0 AND NOT a.attisdropped AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
        ORDER BY 1, 2""",
    'constraints': """
        SELECT coalesce(c.relname, ''), con.conname, con.contype, pg_get_constraintdef(con.oid), con.condeferrable,
               con.condeferred, con.convalidated, con.conislocal, con.connoinherit
        FROM pg_constraint con LEFT JOIN pg_class c ON c.oid = con.conrelid
        WHERE con.connamespace = :ns ORDER BY 1, 2, 3""",
    'indexes': """
        SELECT ic.relname, t.relname, pg_get_indexdef(i.indexrelid), i.indisunique, i.indisprimary,
               i.indisexclusion, i.indimmediate, i.indisvalid, i.indisready, i.indislive, i.indisclustered,
               i.indisreplident
        FROM pg_index i JOIN pg_class ic ON ic.oid = i.indexrelid JOIN pg_class t ON t.oid = i.indrelid
        WHERE ic.relnamespace = :ns ORDER BY 1""",
    'sequences': """
        SELECT c.relname, format_type(s.seqtypid, NULL), s.seqstart, s.seqincrement, s.seqmax, s.seqmin, s.seqcache,
               s.seqcycle
        FROM pg_sequence s JOIN pg_class c ON c.oid = s.seqrelid WHERE c.relnamespace = :ns ORDER BY 1""",
    'sequence_owners': """
        SELECT s.relname, t.relname, a.attname, d.deptype
        FROM pg_depend d
        JOIN pg_class s ON s.oid = d.objid AND d.classid = 'pg_class'::regclass
        JOIN pg_class t ON t.oid = d.refobjid AND d.refclassid = 'pg_class'::regclass
        JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = d.refobjsubid
        WHERE s.relkind = 'S' AND s.relnamespace = :ns AND d.deptype IN ('a', 'i') ORDER BY 1, 2, 3""",
    'functions': """
        SELECT p.proname, pg_get_function_identity_arguments(p.oid), pg_get_function_result(p.oid), p.prokind,
               p.prosrc, l.lanname
        FROM pg_proc p JOIN pg_language l ON l.oid = p.prolang WHERE p.pronamespace = :ns ORDER BY 1, 2""",
    'triggers': """
        SELECT c.relname, t.tgname, pg_get_triggerdef(t.oid), t.tgenabled
        FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
        WHERE c.relnamespace = :ns AND NOT t.tgisinternal ORDER BY 1, 2""",
    'policies': """
        SELECT c.relname, p.polname, p.polcmd, p.polpermissive, coalesce(pg_get_expr(p.polqual, p.polrelid), ''),
               coalesce(pg_get_expr(p.polwithcheck, p.polrelid), '')
        FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid WHERE c.relnamespace = :ns ORDER BY 1, 2""",
    'types': """
        SELECT t.typname, t.typtype FROM pg_type t
        WHERE t.typnamespace = :ns AND t.typrelid = 0
          AND NOT EXISTS (SELECT 1 FROM pg_type e WHERE e.typarray = t.oid)
        ORDER BY 1""",
    'rules': """
        SELECT c.relname, r.rulename, pg_get_ruledef(r.oid)
        FROM pg_rewrite r JOIN pg_class c ON c.oid = r.ev_class WHERE c.relnamespace = :ns ORDER BY 1, 2""",
    'statistics': """
        SELECT s.stxname, pg_get_statisticsobjdef(s.oid) FROM pg_statistic_ext s WHERE s.stxnamespace = :ns
        ORDER BY 1""",
    'comments': """
        SELECT d.classoid::regclass::text, coalesce(c.relname, con.conname, p.proname, ''),
               coalesce(a.attname, ''), d.description
        FROM pg_description d
        LEFT JOIN pg_class c ON d.classoid = 'pg_class'::regclass AND c.oid = d.objoid
        LEFT JOIN pg_attribute a ON c.oid IS NOT NULL AND a.attrelid = c.oid AND a.attnum = d.objsubid
                                 AND d.objsubid > 0
        LEFT JOIN pg_constraint con ON d.classoid = 'pg_constraint'::regclass AND con.oid = d.objoid
        LEFT JOIN pg_proc p ON d.classoid = 'pg_proc'::regclass AND p.oid = d.objoid
        WHERE c.relnamespace = :ns OR con.connamespace = :ns OR p.pronamespace = :ns
        ORDER BY 1, 2, 3""",
}


#: A string literal cast to varchar, as PostgreSQL deparses it.
_VARCHAR_LITERAL = r"'(?:[^']|'')*'::character varying"
#: `varchar_column IN ('a', 'b')` is stored as `= ANY ((ARRAY['a'::character varying, ...])::text[])`, and that text,
#: parsed again (by `clone_schema`), is stored as `= ANY (ARRAY[('a'::character varying)::text, ...])`. The two accept
#: exactly the same values; `_canonical_arrays` writes the first form as the second so that a copy compares equal.
_ARRAY_OF_VARCHAR_AS_TEXT = re.compile(
    r"\(\(ARRAY\[(" + _VARCHAR_LITERAL + r"(?:, " + _VARCHAR_LITERAL + r")*)\]\)::text\[\]\)")


def _canonical_arrays(value):
    def rewrite(match):
        items = re.findall(_VARCHAR_LITERAL, match.group(1))
        return '(ARRAY[' + ', '.join(f'({item})::text' for item in items) + '])'
    return _ARRAY_OF_VARCHAR_AS_TEXT.sub(rewrite, value)


def _normalise(value, schema, namespace=None):
    """Remove what differs between two equal schemas: the schema's own name in deparsed text, the two spellings of a
    varchar `IN` list (`_canonical_arrays`), and, for functions (`namespace`), the advisory-lock namespace number they
    fold in (`pg_support.lock_namespace`)."""
    if isinstance(value, str):
        value = re.sub(r'(?<![\w"])("?)' + re.escape(schema) + r'\1\.', '', value)
        if 'ARRAY[' in value:
            value = _canonical_arrays(value)
        if namespace is not None:
            value = value.replace(str(namespace), '<ns>')
        return value
    if isinstance(value, (list, tuple)):
        return [_normalise(item, schema, namespace) for item in value]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value)


def _set_search_path(connection, schema):
    """Session-level, not `SET LOCAL`: the harness's connections are in autocommit, where `SET LOCAL` does nothing.
    Every caller puts it back with `_reset_search_path` in a `finally`."""
    connection.execute(text(f'SET search_path TO {_q(schema)}, pg_catalog'))


def _reset_search_path(connection):
    try:
        connection.execute(text('RESET search_path'))
    except Exception:
        pass


def _tables(connection, ns):
    return [row[0] for row in connection.execute(text(
        "SELECT relname FROM pg_class WHERE relnamespace = :ns AND relkind IN ('r', 'p') ORDER BY oid"),
        {'ns': ns})]


def _sequence_states(connection, ns):
    names = [row[0] for row in connection.execute(text(
        "SELECT relname FROM pg_class WHERE relnamespace = :ns AND relkind = 'S' ORDER BY relname"), {'ns': ns})]
    if not names:
        return []
    union = ' UNION ALL '.join(
        f'SELECT {_lit(name)}, last_value, is_called FROM {_q(name)}' for name in names)
    return [list(row) for row in connection.execute(text(union))]


_TIME_TYPES = ('timestamp', 'date', 'time')


def _table_data(connection, tables, columns=None):
    """[table, row count, md5 of the rows as text in scan order] for every table, in one statement.

    With `columns` ({table: [(name, type)]}), for comparing two real boots: the rows are read without their date and
    time columns, and in any order. Two real boots write `migration_history` through several pooled connections, and
    each backend fills its own heap page, so the scan order of the same rows differs from boot to boot."""
    if not tables:
        return []
    parts = []
    for name in tables:
        if columns is None:
            row, order = 'x::text', ''
        else:
            kept = [_q(column) for column, kind in columns.get(name, []) if not kind.startswith(_TIME_TYPES)]
            row = f"ROW({', '.join(kept)})::text" if kept else "''"
            order = ' ORDER BY 1' if not kept else f" ORDER BY ROW({', '.join(kept)})::text"
        parts.append(f"SELECT {_lit(name)} AS t, count(*) AS n, "
                     f"coalesce(md5(string_agg({row}, E'\\n'{order})), '') AS h FROM {_q(name)} x")
    rows = connection.execute(text(' UNION ALL '.join(parts))).all()
    return sorted([list(row) for row in rows])


def fingerprint(connection, schema, namespace_of=None, ignore_times=False):
    """(sha256, detail) of everything a test can observe in `schema`; see the module docstring.

    `connection` is a SQLAlchemy connection in autocommit (the harness's own engine, never the application's).
    `namespace_of` names the schema whose advisory-lock namespace the functions use, when it is not `schema` (a copy
    built under a spare name). `ignore_times` compares as two real boots can be compared: without the date and time
    columns (`migration_history.applied_at` and the other "created now" columns) and with the rows in any order (see
    `_table_data`). A copy is compared with its source without it: `clone_schema` keeps the scan order. Returns
    (None, None) when the schema does not exist.
    """
    namespace = pg_support.lock_namespace(namespace_of or schema)
    ns = _schema_oid(connection, schema)
    if ns is None:
        return None, None
    try:
        _set_search_path(connection, schema)
        detail = {}
        for kind, query in _CATALOG_QUERIES.items():
            detail[kind] = [_normalise(list(row), schema, namespace if kind == 'functions' else None)
                            for row in connection.execute(text(query), {'ns': ns})]
        detail['sequence_values'] = _sequence_states(connection, ns)
        columns = None
        if ignore_times:
            columns = {}
            for row in detail['columns']:
                columns.setdefault(row[0], []).append((row[2], row[3]))
        detail['data'] = _table_data(connection, _tables(connection, ns), columns)
    finally:
        _reset_search_path(connection)
    digest = hashlib.sha256(json.dumps(detail, sort_keys=True, default=str).encode('utf-8')).hexdigest()
    return digest, detail


#: Every catalog row that describes an object of the schema `:ns`, as `kind id:xmin`. PostgreSQL writes a new row
#: version (a new `xmin`) for every change of an object's definition, so the set changes with any DDL in the schema.
_CATALOG_ROWS = """
    WITH c AS (SELECT oid FROM pg_class WHERE relnamespace = :ns)
    SELECT md5(coalesce(string_agg(x, ',' ORDER BY x), '')) FROM (
        SELECT 'c' || oid || ':' || xmin FROM pg_class WHERE relnamespace = :ns
        UNION ALL SELECT 'a' || attrelid || '.' || attnum || ':' || xmin FROM pg_attribute WHERE attrelid IN (SELECT oid FROM c)
        UNION ALL SELECT 'd' || oid || ':' || xmin FROM pg_attrdef WHERE adrelid IN (SELECT oid FROM c)
        UNION ALL SELECT 'k' || oid || ':' || xmin FROM pg_constraint WHERE connamespace = :ns
        UNION ALL SELECT 'i' || indexrelid || ':' || xmin FROM pg_index WHERE indrelid IN (SELECT oid FROM c)
        UNION ALL SELECT 's' || seqrelid || ':' || xmin FROM pg_sequence WHERE seqrelid IN (SELECT oid FROM c)
        UNION ALL SELECT 'e' || objid || '.' || refobjid || '.' || refobjsubid || deptype::text || ':' || xmin
                  FROM pg_depend WHERE classid = 'pg_class'::regclass AND objid IN (SELECT oid FROM c)
        UNION ALL SELECT 'p' || oid || ':' || xmin FROM pg_proc WHERE pronamespace = :ns
        UNION ALL SELECT 't' || oid || ':' || xmin FROM pg_trigger WHERE tgrelid IN (SELECT oid FROM c)
        UNION ALL SELECT 'y' || oid || ':' || xmin FROM pg_type WHERE typnamespace = :ns
        UNION ALL SELECT 'o' || oid || ':' || xmin FROM pg_policy WHERE polrelid IN (SELECT oid FROM c)
        UNION ALL SELECT 'r' || oid || ':' || xmin FROM pg_rewrite WHERE ev_class IN (SELECT oid FROM c)
        UNION ALL SELECT 'x' || oid || ':' || xmin FROM pg_statistic_ext WHERE stxnamespace = :ns
        UNION ALL SELECT 'm' || objoid || '.' || objsubid || ':' || xmin FROM pg_description
                  WHERE classoid = 'pg_class'::regclass AND objoid IN (SELECT oid FROM c)
    ) s(x)"""


def catalog_signature(connection, schema):
    """A cheap digest of `schema` that changes whenever anything a fingerprint sees changes, or None.

    Not a comparison between two schemas: the catalog rows of a copy have other ids. It says whether one schema is
    still exactly as it was when the signature was taken (its catalog row versions, its rows, its sequence values),
    without deparsing anything, so it costs a fraction of `fingerprint`.
    """
    ns = _schema_oid(connection, schema)
    if ns is None:
        return None
    try:
        _set_search_path(connection, schema)
        catalog = connection.execute(text(_CATALOG_ROWS), {'ns': ns}).scalar()
        state = [catalog, _sequence_states(connection, ns), _table_data(connection, _tables(connection, ns))]
    finally:
        _reset_search_path(connection)
    return hashlib.sha256(json.dumps(state, default=str).encode('utf-8')).hexdigest()


def data_differences(connection, schema_a, detail_a, schema_b, detail_b, limit=5):
    """The rows (without date and time columns) that only one side has, for the tables whose data differ between two
    `ignore_times` fingerprint details, as text: what a differing digest is made of."""
    left = {row[0]: row[1:] for row in detail_a.get('data', [])}
    right = {row[0]: row[1:] for row in detail_b.get('data', [])}
    columns = {}
    for row in detail_a.get('columns', []):
        columns.setdefault(row[0], []).append((row[2], row[3]))
    out = []
    for table in sorted(t for t in left if t in right and left[t] != right[t])[:3]:
        kept = [_q(c) for c, kind in columns.get(table, []) if not kind.startswith(_TIME_TYPES)] or ['1']
        query = f"SELECT ROW({', '.join(kept)})::text FROM {{}}.{_q(table)}"
        rows_a = [r[0] for r in connection.execute(text(query.format(_q(schema_a))))]
        rows_b = [r[0] for r in connection.execute(text(query.format(_q(schema_b))))]
        only_a = collections.Counter(rows_a) - collections.Counter(rows_b)
        only_b = collections.Counter(rows_b) - collections.Counter(rows_a)
        out.extend(f'{table} only in first: {row}' for row in sorted(only_a)[:limit])
        out.extend(f'{table} only in second: {row}' for row in sorted(only_b)[:limit])
        if len(rows_a) != len(rows_b):
            out.append(f'{table}: {len(rows_a)} rows | {len(rows_b)} rows')
    return out


def differences(a, b, limit=10):
    """The first `limit` differences between two fingerprint details, as text, for a log or an assertion message."""
    out = []
    for kind in sorted(set(a or {}) | set(b or {})):
        left = {json.dumps(row, default=str) for row in (a or {}).get(kind, [])}
        right = {json.dumps(row, default=str) for row in (b or {}).get(kind, [])}
        for row in sorted(left - right)[:limit]:
            out.append(f'{kind} only in first: {row}')
        for row in sorted(right - left)[:limit]:
            out.append(f'{kind} only in second: {row}')
    return out[:limit * 2]


def _column_definition(row, not_null_names, identity_options):
    """One column of CREATE TABLE from its `pg_attribute` row."""
    (_, _, name, type_name, not_null, default, identity, generated, collation) = row
    parts = [_q(name), type_name]
    if collation:
        parts.append(f'COLLATE {_q(collation)}')
    if generated == 's':
        parts.append(f'GENERATED ALWAYS AS ({default}) STORED')
    elif generated == 'v':
        parts.append(f'GENERATED ALWAYS AS ({default}) VIRTUAL')
    elif default:
        parts.append(f'DEFAULT {default}')
    if identity in ('a', 'd'):
        kind = 'ALWAYS' if identity == 'a' else 'BY DEFAULT'
        parts.append(f'GENERATED {kind} AS IDENTITY ({identity_options.get(name, "")})')
    if not_null:
        constraint = not_null_names.get(name)
        parts.append(f'CONSTRAINT {_q(constraint)} NOT NULL' if constraint else 'NOT NULL')
    return ' '.join(parts)


def _sequence_options(row):
    (_, type_name, start, increment, maximum, minimum, cache, cycle) = row
    return (f'AS {type_name} INCREMENT BY {increment} MINVALUE {minimum} MAXVALUE {maximum} START WITH {start} '
            f'CACHE {cache} {"CYCLE" if cycle else "NO CYCLE"}')


def clone_statements(connection, source):
    """The statements that rebuild `source` (structure, rows, sequence values) inside the current `search_path`.

    Read from the catalog: sequences, tables (columns with their defaults, identity, generation and named NOT NULL
    constraints, and their primary key, unique, check and exclusion constraints), rows (in the source's scan order;
    only tables that have any), the other indexes, foreign keys, sequence ownership and values, and comments. Views,
    types, triggers, policies, rules, functions and extended statistics are not copied: a source that has any gets a
    copy whose fingerprint differs, and the caller compares fingerprints before it uses a copy. The statements depend
    only on `source`, so a caller that copies one source many times builds them once (`clone_schema(statements=)`).
    """
    pg_support._guard_schema(source)
    ns = _schema_oid(connection, source)
    if ns is None:
        raise LookupError(f'schema {source!r} does not exist')
    try:
        _set_search_path(connection, source)
        params = {'ns': ns}
        sequences = {row[0]: list(row) for row in connection.execute(text(_CATALOG_QUERIES['sequences']), params)}
        owners = [list(row) for row in connection.execute(text(_CATALOG_QUERIES['sequence_owners']), params)]
        columns = {}
        for row in connection.execute(text(_CATALOG_QUERIES['columns']), params):
            columns.setdefault(row[0], []).append(list(row))
        constraints = [list(row) for row in connection.execute(text(_CATALOG_QUERIES['constraints']), params)]
        constraint_indexes = {row[0] for row in connection.execute(text(
            "SELECT ic.relname FROM pg_constraint con JOIN pg_class ic ON ic.oid = con.conindid "
            "WHERE con.connamespace = :ns AND con.contype IN ('p', 'u', 'x')"), params)}
        indexes = [list(row) for row in connection.execute(text(_CATALOG_QUERIES['indexes']), params)]
        relations = {row[0]: list(row) for row in connection.execute(text(_CATALOG_QUERIES['relations']), params)}
        tables = _tables(connection, ns)
        with_rows = {row[0] for row in _table_data(connection, tables) if row[1]}
        states = {row[0]: row for row in _sequence_states(connection, ns)}
        comments = [list(row) for row in connection.execute(text(_CATALOG_QUERIES['comments']), params)]
    finally:
        _reset_search_path(connection)

    identity_sequences = {row[0] for row in owners if row[3] == 'i'}
    identity_options = {}
    for seq, table, column, deptype in owners:
        if deptype == 'i':
            identity_options.setdefault(table, {})[column] = (
                f'SEQUENCE NAME {_q(seq)} ' + _sequence_options(sequences[seq]))
    not_null, inline, later = {}, {}, []
    for table, name, contype, definition, _, _, validated, *_ in constraints:
        if not table:
            continue
        if contype == 'n':
            match = re.match(r'NOT NULL (.+)$', definition)
            if match:
                column = match.group(1).strip()
                column = column[1:-1].replace('""', '"') if column.startswith('"') else column
                not_null.setdefault(table, {})[column] = name
        elif contype in ('p', 'u', 'x') or (contype == 'c' and validated):
            # Inside CREATE TABLE: one statement per table instead of one ALTER TABLE per constraint.
            inline.setdefault(table, []).append(f'CONSTRAINT {_q(name)} {definition}')
        elif contype == 'c':
            later.append(f'ALTER TABLE {_q(table)} ADD CONSTRAINT {_q(name)} {definition}')  # NOT VALID

    statements = []
    qs = _q(source)
    for name, row in sequences.items():
        if name not in identity_sequences:
            statements.append(f'CREATE SEQUENCE {_q(name)} {_sequence_options(row)}')
    for table in tables:
        relation = relations[table]
        body = [_column_definition(row, not_null.get(table, {}), identity_options.get(table, {}))
                for row in columns.get(table, [])]
        unlogged = 'UNLOGGED ' if relation[2] == 'u' else ''
        options = f' WITH ({relation[3]})' if relation[3] else ''
        statements.append(f"CREATE {unlogged}TABLE {_q(table)} ({', '.join(body + inline.get(table, []))}){options}")
    statements.extend(later)
    for table in tables:
        names = [row[2] for row in columns.get(table, []) if not row[7]]
        if names and table in with_rows:
            listed = ', '.join(_q(name) for name in names)
            statements.append(f'INSERT INTO {_q(table)} ({listed}) OVERRIDING SYSTEM VALUE '
                              f'SELECT {listed} FROM {qs}.{_q(table)}')
    prefix = re.compile(r'(?<![\w"])("?)' + re.escape(source) + r'\1\.')
    for name, _, definition, *_ in indexes:
        if name not in constraint_indexes:
            statements.append(prefix.sub('', definition))
    for table, name, contype, definition, *_ in constraints:
        if contype == 'f' and table:
            statements.append(f'ALTER TABLE {_q(table)} ADD CONSTRAINT {_q(name)} {definition}')
    for seq, table, column, deptype in owners:
        if deptype == 'a':
            statements.append(f'ALTER SEQUENCE {_q(seq)} OWNED BY {_q(table)}.{_q(column)}')
    for name, (_, last_value, is_called) in states.items():
        statements.append(f"SELECT setval({_lit(_q(name))}, {last_value}, {'true' if is_called else 'false'})")
    for catalog, name, column, description in comments:
        if catalog != 'pg_class' or name not in relations:
            continue  # not copied: the fingerprints will differ and the copy is not used
        kind = {'r': 'TABLE', 'i': 'INDEX', 'S': 'SEQUENCE'}.get(relations[name][1])
        if kind is None:
            continue
        if column:
            statements.append(f'COMMENT ON COLUMN {_q(name)}.{_q(column)} IS {_lit(description)}')
        else:
            statements.append(f'COMMENT ON {kind} {_q(name)} IS {_lit(description)}')
    return statements


def clone_schema(connection, source, target, namespace_of=None, statements=None):
    """Create schema `target` as a copy of `source` in one transaction (`clone_statements`), with the advisory-lock
    functions for `namespace_of` (default `target`). `statements` are `clone_statements(connection, source)` when the
    caller already has them. Returns the number of statements run."""
    pg_support._guard_schema(target)
    if statements is None:
        statements = clone_statements(connection, source)
    # One script, so one implicit transaction on the autocommit connection: the copy exists whole or not at all.
    script = [f'CREATE SCHEMA {_q(target)}', f'SET search_path TO {_q(target)}, pg_catalog'] + list(statements)
    script += pg_support.advisory_lock_namespace_statements(target, namespace_of=namespace_of or target)
    try:
        # `no_parameters`: the script goes to the driver as it is, so a `%` in a CHECK or a default is not a placeholder.
        connection.exec_driver_sql(';\n'.join(script), execution_options={'no_parameters': True})
    finally:
        _reset_search_path(connection)
    return len(script)


# ---------------------------------------------------------------------------------------------------------------------
# The per-worker template: the boot's create_all and migrations, replayed from copies (HARNESS-TPL)
# ---------------------------------------------------------------------------------------------------------------------

#: Packages whose module globals and class attributes `_patched_name` searches for test doubles.
_APP_PACKAGES = ('app', 'config', 'models', 'services', 'utils', 'routes')

#: Environment variables pytest changes from test to test; they are not an input of the boot.
_VOLATILE_ENVIRONMENT = frozenset({'PYTEST_CURRENT_TEST'})


def _environment_key():
    return tuple(sorted((k, v) for k, v in os.environ.items() if k not in _VOLATILE_ENVIRONMENT))


#: Where the tests live. A function or class whose source is here, put into an application module, is a test double;
#: the harness's own session-long patches (`tests/conftest.py`, e.g. `LockTimeoutRetry.start`) are not, since every
#: boot of the run, the learning one included, runs with them.
_TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
_HARNESS_FILES = frozenset({os.path.join(_TESTS_DIR, 'conftest.py')})


def _source_file(value):
    if issubclass(type(value), type):
        module = sys.modules.get(getattr(value, '__module__', None) or '')
        return getattr(module, '__file__', None)
    if issubclass(type(value), types.MethodType):
        value = value.__func__
    code = getattr(value, '__code__', None)
    return getattr(code, 'co_filename', None)


def _is_test_double(value):
    """A mock, or a function or class written in `tests/`: what `patch()` and `monkeypatch.setattr()` put in place.

    Looked at through `type()` first: a module global can be a proxy (`flask.current_app`) whose attribute access
    raises outside an app context, and such a value is never a test double."""
    kind = type(value)
    if issubclass(kind, mock.NonCallableMock):
        return True
    if kind in (staticmethod, classmethod):
        value = value.__func__
    elif kind is property:
        value = value.fget
    kind = type(value)
    if not issubclass(kind, (types.FunctionType, types.MethodType, type, functools.partial)):
        return False
    if issubclass(kind, functools.partial):
        return _is_test_double(value.func)
    path = _source_file(value)
    # `co_filename` and `__file__` are absolute for modules imported from a path, as the tests are.
    return isinstance(path, str) and path.startswith(_TESTS_DIR + os.sep) and path not in _HARNESS_FILES


def _patched_names():
    """Every application module global and class attribute that is a test double, as `module.name[.member]`.

    A patched function can change what a migration writes, and the template does not run the migrations, so the
    boot runs for real whenever anything in the application is patched. Classes are searched only in the module that
    defines them.
    """
    for name, module in list(sys.modules.items()):
        if module is None or name.split('.', 1)[0] not in _APP_PACKAGES:
            continue
        try:
            items = list(vars(module).items())
        except TypeError:
            continue
        for attribute, value in items:
            if _is_test_double(value):
                yield f'{name}.{attribute}'
            elif issubclass(type(value), type) and getattr(value, '__module__', None) == name:
                for member, inner in list(vars(value).items()):
                    if _is_test_double(inner):
                        yield f'{name}.{attribute}.{member}'


def _patched_name():
    """The first of `_patched_names()`, or None."""
    return next(_patched_names(), None)


def _metadata_key():
    """The identity of every table, column, constraint and index in the models' metadata: what `create_all()` builds.
    A model a test declares, or a column it adds to a table, changes it."""
    from models import db
    return tuple(sorted(
        (name, id(table), tuple(id(c) for c in table.columns), tuple(sorted(id(c) for c in table.constraints)),
         tuple(sorted(id(i) for i in table.indexes)))
        for name, table in db.metadata.tables.items()))


def _config_key(app):
    """The plain values of `app.config` (text, whole numbers, flags), the configuration a migration can read."""
    return tuple(sorted((k, v) for k, v in app.config.items()
                        if v is None or isinstance(v, (str, int, bool))))


class WorkerTemplate:
    """Replays this worker's boot from copies of the schema the real boot built (HARNESS-TPL).

    Two calls are replaced, each only when its input is provably one that a real call on this worker already turned
    into a known result:

    *   `db.create_all()` on a schema in the state `reset_schema()` leaves, with the models' tables unchanged, becomes a
        copy of the schema the first real `create_all()` built (template `<schema>_tplc`).
    *   `run_migrations(app)` on a schema in exactly that `create_all()` state becomes a copy of the schema real
        migration runs built from it (template `<schema>_tplq`), when the environment is the one the worker started
        with, `app.config` is the one of the learning run, and nothing in the application is patched.

    The first eligible `create_all()` runs for real and is copied; the migrations are learned once two real runs agreed
    (date and time columns aside, rows in any order). A template is kept only when the copy's fingerprint matches the
    schema it was copied from, and every `audit_every`-th replayable migration run runs for real and is compared with
    it. Every other call runs the real code. A copy is swapped in by renaming schemas, so the application's
    connections, whose `search_path` names the schema, see it at once. `TEST_SCHEMA_TEMPLATE=0` turns the replay off.
    """

    def __init__(self, schema, database_url, worker_url):
        self.schema = pg_support._guard_schema(schema)
        self.worker_url = worker_url
        self.engine = create_engine(database_url, isolation_level='AUTOCOMMIT')
        self.template_c = f'{schema}_tplc'
        self.template_q = f'{schema}_tplq'
        self.spare_c = f'{schema}_sparec'
        self.spare_q = f'{schema}_spareq'
        self.environment = _environment_key()
        self.reset_state = None      # (relation count, digest) of the schema reset_schema() leaves
        self.created_state = None    # (relation count, digest) after the first real create_all()
        self.migrated = False        # template_q exists and matched its source
        self.config = None
        self.disabled = None         # why the replay is off for the rest of the run
        self.pending_drops = []
        self._serial = 0
        self.stats = collections.Counter()
        self.seconds = collections.Counter()
        self._statements = {}        # template name -> clone_statements(template), built once
        self.metadata = None         # _metadata_key() of the learning create_all()
        self.migrated_digest = None  # fingerprint(ignore_times=True) of the learned migrated state
        self.findings = []           # what a learning comparison or an audit found different
        #: Every n-th replayable migration run runs for real instead and is compared with the template; a difference
        #: turns the replay off for the rest of the worker's run. 0 never audits.
        self.audit_every = int(os.environ.get('TEST_SCHEMA_TEMPLATE_AUDIT_EVERY', '100') or 0)
        self._since_audit = 0
        self._signature = None       # catalog_signature of the schema the last create_all() replay swapped in
        #: The impact tracer (`tests/impact_tracer.py`, IMPACT_MAP=1) when it runs. A replayed call executes none of
        #: the application code the real one runs, so the source files the learning call reached are added to every
        #: test file that gets the replay; the impact map then reads as if every boot had run for real.
        self.tracer = None
        self.reached = {'create_all': set(), 'migrations': set()}

    _PROBE = '__harness_tpl_learning__'

    def _learning_call(self, kind, call):
        """Run the real call; with the impact tracer on, record every source file it reaches (`self.reached`)."""
        tracer = self.tracer
        if tracer is None:
            return call()
        current = tracer.current
        tracer.enter(self._PROBE)  # a key of its own, re-armed: every file the call reaches is recorded under it
        try:
            return call()
        finally:
            reached = tracer.map.pop(self._PROBE, set())
            self.reached[kind] = set(reached)
            tracer.current = None
            if current is not None:
                tracer.map.setdefault(current, set()).update(reached)
                tracer.enter(current)

    def _replayed(self, kind):
        tracer = self.tracer
        if tracer is not None and tracer.current is not None:
            tracer.map.setdefault(tracer.current, set()).update(self.reached[kind])

    @contextlib.contextmanager
    def _timed(self, phase):
        started = time.monotonic()
        try:
            yield
        finally:
            self.seconds[phase] += time.monotonic() - started

    # -- helpers ------------------------------------------------------------------------------------------------------

    def _relation_count(self, connection):
        return connection.execute(text(
            'SELECT count(*) FROM pg_class WHERE relnamespace = (SELECT oid FROM pg_namespace WHERE nspname = :s)'),
            {'s': self.schema}).scalar()

    def _fresh_name(self, stem):
        self._serial += 1
        return f'{self.schema}_{stem}{self._serial}'

    def _drop(self, connection, schema):
        """Drop `schema`, or remember it for `drop_pending` when another session still holds a lock in it."""
        try:
            connection.exec_driver_sql(
                f"SET LOCAL lock_timeout = '2s'; DROP SCHEMA IF EXISTS {_q(pg_support._guard_schema(schema))} CASCADE",
                execution_options={'no_parameters': True})
        except Exception:
            self.pending_drops.append(schema)

    def drop_pending(self):
        """Drop the schemas a swap could not drop at once. Runs before every reset (`pg_support.before_reset`)."""
        if not self.pending_drops:
            return
        pending, self.pending_drops = self.pending_drops, []
        with self.engine.connect() as connection:
            for schema in pending:
                self._drop(connection, schema)

    @staticmethod
    def _exists(connection, schema):
        return connection.execute(text('SELECT 1 FROM pg_namespace WHERE nspname = :s'), {'s': schema}).scalar() == 1

    def _copy(self, connection, source, target):
        """A copy of `source` named `target`, for use under the worker schema's name. A template never changes once
        learned, so its statements are built once."""
        self._drop(connection, target)
        statements = None
        if source in (self.template_c, self.template_q):
            statements = self._statements.get(source)
            if statements is None:
                statements = self._statements[source] = clone_statements(connection, source)
        clone_schema(connection, source, target, namespace_of=self.schema, statements=statements)

    def _learn(self, connection, template):
        """Copy the worker schema to `template`; True when the copy's fingerprint matches the schema's."""
        self._copy(connection, self.schema, template)
        digest, detail = fingerprint(connection, self.schema)
        copy_digest, copy_detail = fingerprint(connection, template, namespace_of=self.schema)
        if digest == copy_digest:
            return True
        logging.getLogger(__name__).warning(
            'HARNESS-TPL: the copy %s differs from %s, so the boot runs for real on this worker: %s',
            template, self.schema, differences(detail, copy_detail))
        self._drop(connection, template)
        return False

    def _swap(self, connection, replacement, park_as):
        """Rename the worker schema to `park_as` and `replacement` to the worker schema, in one transaction."""
        connection.exec_driver_sql(
            f"SET LOCAL lock_timeout = '5s'; "
            f'ALTER SCHEMA {_q(self.schema)} RENAME TO {_q(pg_support._guard_schema(park_as))}; '
            f'ALTER SCHEMA {_q(pg_support._guard_schema(replacement))} RENAME TO {_q(self.schema)}',
            execution_options={'no_parameters': True})

    def _on_worker_database(self, engine):
        """True when `engine` is the worker's own URL: its database, role and `search_path` (the worker schema)."""
        try:
            return engine.url == make_url(self.worker_url)
        except Exception:
            return False

    def start(self):
        """Reset the worker schema and record what a reset leaves: the state a replayed `create_all()` starts from."""
        pg_support.reset_schema(self.schema)
        with self.engine.connect() as connection:
            self.reset_state = (self._relation_count(connection), fingerprint(connection, self.schema)[0])
        return self

    # -- db.create_all() ----------------------------------------------------------------------------------------------

    def create_all(self, original, *args, **kwargs):
        """`db.create_all()`: replayed, learned or real (see the class docstring). A failure of the harness's own
        machinery never fails the call: it runs the real code instead."""
        if args or kwargs or self.disabled or self.reset_state is None:
            return original(*args, **kwargs)
        try:
            decision = self._create_all_decision()
        except Exception as exc:
            self.stats[f'create_all: harness error ({type(exc).__name__})'] += 1
            decision = None
        if decision is None:
            return original()
        if decision == 'learn':
            result = self._learning_call('create_all', original)
            try:
                with self.engine.connect() as connection:
                    if self._learn(connection, self.template_c):
                        self.created_state = (self._relation_count(connection),
                                              fingerprint(connection, self.schema)[0])
                        self.stats['create_all: learned'] += 1
                        return result
            except Exception as exc:
                self.stats[f'create_all: harness error ({type(exc).__name__})'] += 1
            self.disabled = 'the create_all state could not be learned'
            return result
        try:
            swapped = self._create_all_replay()
        except Exception as exc:
            self.stats[f'create_all: swap failed ({type(exc).__name__})'] += 1
            swapped = False
        if not swapped:
            return original()
        self._replayed('create_all')
        self.stats['create_all: replayed'] += 1
        return None

    def _create_all_decision(self):
        """'replay', 'learn', or None for the real call (with the reason counted)."""
        from models import db
        try:
            engine = db.engine
        except Exception:
            return None
        if not self._on_worker_database(engine):
            self.stats['create_all: other database'] += 1
            return None
        with self.engine.connect() as connection:
            if self._relation_count(connection) != self.reset_state[0]:
                self.stats['create_all: not a reset schema'] += 1
                return None
            with self._timed('fingerprint reset'):
                same = fingerprint(connection, self.schema)[0] == self.reset_state[1]
        if not same:
            self.stats['create_all: reset schema with other contents'] += 1
            return None
        # What create_all() builds depends on the models' tables and nothing else in the application.
        if self.created_state is None:
            self.metadata = _metadata_key()
            return 'learn'
        if _metadata_key() != self.metadata:
            self.stats['create_all: other tables in the metadata'] += 1
            return None
        return 'replay'

    def _create_all_replay(self):
        """Swap a copy of the create_all state in; True when it is in place."""
        with self.engine.connect() as connection:
            if not self._exists(connection, self.spare_c):
                with self._timed('copy create_all'):
                    self._copy(connection, self.template_c, self.spare_c)
                self.stats['create_all: copied'] += 1
            old = self._fresh_name('old')
            with self._timed('swap'):
                self._swap(connection, self.spare_c, old)
            # From here on the copy is in place, whatever happens below.
            try:
                with self._timed('drop'):
                    self._drop(connection, old)
                # A verified copy of the create_all state: run_migrations() checks against this signature that
                # nothing changed it since, instead of fingerprinting it again.
                with self._timed('signature'):
                    self._signature = catalog_signature(connection, self.schema)
            except Exception:
                self._signature = None
        return True

    # -- run_migrations(app) ------------------------------------------------------------------------------------------

    def run_migrations(self, original, app, *args, **kwargs):
        """`run_migrations(app)`: replayed, learned or real (see the class docstring). A failure of the harness's own
        machinery never fails the call: it runs the real migrations instead."""
        if args or kwargs or self.disabled or self.created_state is None:
            return original(app, *args, **kwargs)
        from services import migration_service
        try:
            decision, config = self._migrations_decision(app)
        except Exception as exc:
            self.stats[f'migrations: harness error ({type(exc).__name__})'] += 1
            decision, config = None, None
        if decision is None:
            return original(app)
        if decision == 'learn':
            result = self._learning_call('migrations', lambda: original(app))
            if result == migration_service.RUN_FINISHED:
                try:
                    with self.engine.connect() as connection:
                        self._learn_migrated(connection, config)
                except Exception as exc:
                    self.stats[f'migrations: harness error ({type(exc).__name__})'] += 1
                    self.disabled = 'the migrated state could not be learned'
            return result
        if self.audit_every:
            self._since_audit += 1
            if self._since_audit >= self.audit_every:
                self._since_audit = 0
                return self._audit(original, app)
        try:
            swapped = self._migrations_replay()
        except Exception as exc:
            self.stats[f'migrations: swap failed ({type(exc).__name__})'] += 1
            swapped = False
        if not swapped:
            return original(app)
        # What the real run does besides the schema: it clears the lock-timeout state (MIG-01) in an app context.
        with app.app_context():
            migration_service._clear_lock_timeout(app)
        self._replayed('migrations')
        self.stats['migrations: replayed'] += 1
        return migration_service.RUN_FINISHED

    def _learn_migrated(self, connection, config):
        """Called after a real migration run from the create_all state. The template is learned only once two such
        runs on this worker built the same schema (date and time columns aside): the first run is kept as a candidate,
        the second is compared with it. Runs that disagree are recorded in `findings`; after three the replay is off."""
        candidate = f'{self.schema}_tplcand'
        if self._exists(connection, candidate):
            first, first_detail = fingerprint(connection, candidate, namespace_of=self.schema, ignore_times=True)
            this, this_detail = fingerprint(connection, self.schema, ignore_times=True)
            if first == this:
                self._drop(connection, candidate)
                if self._learn(connection, self.template_q):
                    self.migrated, self.config, self.migrated_digest = True, config, this
                    self.stats['migrations: learned'] += 1
                else:
                    self.disabled = 'the migrated copy did not match'
                return
            self.findings.append(('learning', differences(first_detail, this_detail)
                                  + data_differences(connection, candidate, first_detail, self.schema, this_detail)))
            self.stats['migrations: learning runs differ'] += 1
            if sum(1 for kind, _ in self.findings if kind == 'learning') >= 3:
                self.disabled = 'three pairs of real migration runs disagreed'
                return
        self._copy(connection, self.schema, candidate)
        self.stats['migrations: learning (first run kept)'] += 1

    def _audit(self, original, app):
        """Run the real migrations for this boot and compare what they built with the template."""
        result = original(app)
        from services import migration_service
        if result != migration_service.RUN_FINISHED:
            self.stats['migrations: audit run did not finish'] += 1
            return result
        try:
            with self.engine.connect() as connection:
                this, this_detail = fingerprint(connection, self.schema, ignore_times=True)
                if this == self.migrated_digest:
                    self.stats['migrations: audited, same'] += 1
                    return result
                learned, learned_detail = fingerprint(connection, self.template_q, namespace_of=self.schema,
                                                      ignore_times=True)
                self.findings.append(('audit', differences(learned_detail, this_detail)
                                      + data_differences(connection, self.template_q, learned_detail,
                                                         self.schema, this_detail)))
        except Exception as exc:
            self.findings.append(('audit', [f'{type(exc).__name__}: {exc}'[:300]]))
        self.stats['migrations: AUDIT DIFFERS'] += 1
        self.disabled = 'an audit found the real migrations building something else'
        logging.getLogger(__name__).warning('HARNESS-TPL: %s; %s', self.disabled, self.findings[-1])
        return result

    def _migrations_decision(self, app):
        """('replay' | 'learn' | None, the app's config key)."""
        from models import db
        signature, self._signature = self._signature, None
        try:
            with app.app_context():
                engine = db.engine
        except Exception:
            return None, None
        if not self._on_worker_database(engine):
            self.stats['migrations: other database'] += 1
            return None, None
        with self.engine.connect() as connection:
            if self._relation_count(connection) != self.created_state[0]:
                self.stats['migrations: not a create_all schema'] += 1
                return None, None
            if _environment_key() != self.environment:
                self.stats['migrations: environment differs'] += 1
                return None, None
            config = _config_key(app)
            if self.migrated and config != self.config:
                changed = sorted({k for k, _ in set(config) ^ set(self.config)})
                self.stats[f"migrations: config differs ({', '.join(changed[:5])})"] += 1
                return None, None
            with self._timed('signature'):
                same = signature is not None and catalog_signature(connection, self.schema) == signature
            if not same:
                with self._timed('fingerprint create_all'):
                    same = fingerprint(connection, self.schema)[0] == self.created_state[1]
        if not same:
            self.stats['migrations: create_all schema with other contents'] += 1
            return None, None
        with self._timed('patched scan'):
            patched = _patched_name()
        if patched:
            self.stats['migrations: patched'] += 1
            return None, None
        return ('replay' if self.migrated else 'learn'), config

    def _migrations_replay(self):
        """Swap a copy of the migrated state in, parking the create_all state it replaces; True when it is in place."""
        with self.engine.connect() as connection:
            if not self._exists(connection, self.spare_q):
                with self._timed('copy migrated'):
                    self._copy(connection, self.template_q, self.spare_q)
            # The schema being replaced is in the create_all state, verified just now: the next create_all() uses it.
            parked = self._fresh_name('old') if self._exists(connection, self.spare_c) else self.spare_c
            with self._timed('swap'):
                self._swap(connection, self.spare_q, parked)
            if parked != self.spare_c:
                with self._timed('drop'):
                    self._drop(connection, parked)
        return True

    def close(self, drop=True):
        """Drop the templates, the spares and whatever is pending (unless `drop` is False: the worker's own database
        goes as a whole at the end of the run), and the engine."""
        if not drop:
            self.engine.dispose()
            return
        try:
            with self.engine.connect() as connection:
                for schema in [self.template_c, self.template_q, self.spare_c, self.spare_q,
                               f'{self.schema}_tplcand'] + self.pending_drops:
                    self._drop(connection, schema)
        finally:
            self.engine.dispose()
