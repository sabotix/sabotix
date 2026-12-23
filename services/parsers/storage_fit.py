"""IMPORT-FINDING-FIT: make a parsed finding's values fit the database before the import stores them.

A parser reads what the report says. The tables are narrower than that: PostgreSQL refuses NUL in text and JSONB
(`"\\u0000"` is valid JSON), `n_finding.line` is INT4, and `title`, `component_name`, `component_version`, `cve`,
`cwe` and `unique_id_from_tool` have widths. One such value used to fail the whole import (v3 answered 400
"Import failed (reference)", v2 500). `ImportService._parse_report` runs `fit_findings` once on every parsed report,
which is the single choke point for v2, v3 and the UI upload.

What it changes, and nothing else:
- A lone UTF-16 surrogate (JSON `"\\ud800"`; psycopg2 cannot encode it) is replaced by U+FFFD, in the same places.
- NUL is removed from every string, recursively (text fields, tags, `dast_evidence`, `scanner_evidence`,
  `cve_record`, `suppression`; dict keys too).
- A number that is not finite is dropped (None), also inside those structures: PostgreSQL's JSON types refuse NaN.
- `line` outside 0..2147483647 becomes None.
- A text field is cut to its column's width (read from the model, never written here as a number).
- A `unique_id_from_tool` longer than its column becomes `id[:480] + '#' + sha256(id)[:19]`. An id that fits is never
  touched, so no existing finding's identity moves; a long one stays unique and stable between imports.

It never changes `scan_complete` or what the report may close: every finding is still read.
"""
import hashlib
import math
import re
from dataclasses import fields
from functools import lru_cache

MAX_LINE = 2147483647

#: A lone UTF-16 surrogate (JSON `"\\ud800"` decodes to one): psycopg2 cannot encode it as UTF-8.
_SURROGATE = re.compile(r'[\ud800-\udfff]')

#: ParsedFinding text attributes that are stored in a bounded `n_finding` column of the same name. `unique_id_from_tool`
#: is separate (it is shortened with a hash, not cut).
_BOUNDED_TEXT = ('title', 'component_name', 'component_version', 'cve', 'cwe', 'advisory_id',
                 'license_category', 'license_name', 'os_family', 'os_release', 'vendor_fix_status')
_ID = 'unique_id_from_tool'
_ID_HASH_CHARS = 19

#: Containers deeper than this are not a parser's structure; the value is dropped rather than recursed into.
_MAX_DEPTH = 32

# What `fit_for_storage` reports.
NUL = 'nul'
NON_FINITE = 'non_finite'
LINE = 'line'
CUT = 'cut'
ID = 'id'
DEEP = 'deep'
SURROGATE = 'surrogate'

_LABELS = (
    (NUL, 'NUL characters removed'),
    (SURROGATE, 'unencodable characters replaced'),
    (NON_FINITE, 'non-finite numbers dropped'),
    (LINE, 'line numbers outside the column range dropped'),
    (CUT, 'text cut to its column width'),
    (ID, 'over-long ids shortened'),
    (DEEP, 'over-deep structures dropped'),
)


@lru_cache(maxsize=1)
def _widths() -> dict:
    """The width of each bounded column, read from the model (None for a column without a length)."""
    from models.native import NativeFinding
    columns = NativeFinding.__table__.c
    return {name: getattr(columns[name].type, 'length', None) for name in (*_BOUNDED_TEXT, _ID)}


@lru_cache(maxsize=1)
def _field_names() -> tuple:
    from services.parsers.base import ParsedFinding
    return tuple(f.name for f in fields(ParsedFinding))


def _clean(value, found: set, depth: int = 0):
    """`value` without NUL and without non-finite numbers; the same object when nothing needed changing."""
    if isinstance(value, str):
        if '\x00' in value:
            found.add(NUL)
            value = value.replace('\x00', '')
        if _SURROGATE.search(value):
            found.add(SURROGATE)
            value = _SURROGATE.sub('\ufffd', value)
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            found.add(NON_FINITE)
            return None
        return value
    if isinstance(value, (dict, list, tuple)):
        if depth >= _MAX_DEPTH:
            found.add(DEEP)
            return None
        if isinstance(value, dict):
            items = [(_clean(k, found, depth + 1) if isinstance(k, str) else k, _clean(v, found, depth + 1))
                     for k, v in value.items()]
            if all(nk is k and nv is v for (nk, nv), (k, v) in zip(items, value.items())):
                return value
            return dict(items)
        cleaned = [_clean(v, found, depth + 1) for v in value]
        if all(n is v for n, v in zip(cleaned, value)):
            return value
        return cleaned if isinstance(value, list) else tuple(cleaned)
    return value


def fit_for_storage(finding) -> set:
    """Change `finding` in place so every value fits its column. Returns the kinds of change made (empty: none)."""
    found: set = set()
    for name in _field_names():
        current = getattr(finding, name, None)
        cleaned = _clean(current, found)
        if cleaned is not current:
            setattr(finding, name, cleaned)

    widths = _widths()
    for name in _BOUNDED_TEXT:
        value = getattr(finding, name, None)
        width = widths.get(name)
        if isinstance(value, str) and width and len(value) > width:
            setattr(finding, name, value[:width])
            found.add(CUT)

    uid = getattr(finding, _ID, None)
    width = widths.get(_ID)
    if isinstance(uid, str) and width and len(uid) > width:
        keep = width - 1 - _ID_HASH_CHARS
        digest = hashlib.sha256(uid.encode('utf-8')).hexdigest()[:_ID_HASH_CHARS]
        setattr(finding, _ID, f'{uid[:keep]}#{digest}')
        found.add(ID)

    line = getattr(finding, 'line', None)
    if isinstance(line, int) and not isinstance(line, bool) and not 0 <= line <= MAX_LINE:
        finding.line = None
        found.add(LINE)
    return found


def fit_findings(findings) -> str | None:
    """`fit_for_storage` for each finding. Returns one count-only diagnostic line when anything changed, else None."""
    changed = 0
    tally = {kind: 0 for kind, _label in _LABELS}
    for finding in findings:
        kinds = fit_for_storage(finding)
        if kinds:
            changed += 1
            for kind in kinds:
                tally[kind] += 1
    if not changed:
        return None
    parts = '; '.join(f'{label}: {tally[kind]}' for kind, label in _LABELS if tally[kind])
    return (f'{changed} finding{"s" if changed != 1 else ""} had values changed to fit storage ({parts}); '
            f'every finding was imported')
