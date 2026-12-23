"""FEED-ENRICH-01 parts 3 and 5: advisory enrichment rows -- the one way they get in, and the only places they are read.

**Writing (part 3).** `apply_rows` is the one writer of `n_advisory_enrichment` (`NativeAdvisoryEnrichment`). Two paths
call it with the same JSON lines (the enrichment steps of the feed producer, not part of this repository, write them):

- the intel feed's `advisory-enrichment` section (`intel_feed_service._apply_advisory_enrichment`), origin
  `feed:<sequence>`; a `full` section then drops the feed rows the apply did not write;
- an import of the same files on an installation that does not take the feed (`import_files`, and the command
  `scripts/import_advisory_enrichment.py`), origin `import:<label>`; upsert only, unless `replace` drops the rows of
  that label the import did not write.

Every row is upserted by `row_key` (the fact's identity), so applying the same file twice changes nothing but
`updated_at`. A row is skipped, and counted by reason, when its kind or `derived_by` is unknown, its fields are not the
expected types, it names neither an advisory, a CVE nor (an `alias`) a package, or a model derived it
(`derived_by='llm'`) and no person reviewed it (`reviewed` is neither true nor a review record with `by`).

**Reading (part 5).** FEED-ENRICH-01 rule 4 and the advisory board's binding decision: derived data makes automation
only more cautious. The reader functions below are the only queries of the table (`READER_FUNCTIONS`;
`tests/test_feed_enrich_01_safety.py` pins them and their callers), and each one can only add a hold:

- `identity_names`: more package names the advisory means (`cpe_package`, `alias`). The verdict judge adds them to the
  comparison, and keeps the result only when it moves a `mismatch` towards `undecided` or `match`.
- `widened_ranges`: a `<= last affected` range of a record with no fixed version, widened to `< derived fix`
  (`fixed_version_derived`). It is read only beside the record's own range, as "affected if either says so": it can
  mark more versions affected, never fewer, and never makes a version patched by itself.
- `confirms_package`: an enrichment row names the finding's own package for its CVE: one more package-level
  confirmation (`cpe_package_confirmation`), which blocks ADV-13's dismissal and the AI automatic false positive.
- `brought_in_by`: the starters and bundles that bring an advisory package in (`depends_on`, `starter_of`). ADV-09
  reads an advisory package no finding of the test names as there, at a version nobody reported, when the test holds
  one of them: the state can only become `unknown`, which holds the finding. The class-G dry run takes the row's kind
  as its relation label instead of the name patterns.
- `file_name_packages`: the advisory package a scanned file's name is (`artifact_file_name`). Such a file in the
  advisory's range holds the finding (the ADV-13 blocker `file_is_advisory_package`), and the content check never
  calls the finding `absent`; nothing is compared with that coordinate.

Only rows a rule or curator wrote, or that people reviewed, are read (`_readable`), also if one got in some other way.
"""
import gzip
import hashlib
import io
import json
import logging
import re
import uuid
import zlib
from datetime import datetime, timezone
from services.advisory_intel_sources import feed_rows

logger = logging.getLogger(__name__)

#: The fact kinds (the plan's table). Stored whatever their reader; a kind no reader reads changes nothing.
KINDS = ('cpe_product', 'cpe_package', 'alias', 'artifact_file_name', 'fixed_version_derived', 'vendor_component',
         'affected_classes', 'depends_on', 'starter_of', 'range_completion')
#: Who derived a row. `llm` rows need a review.
DERIVED_BY = ('rule', 'curated', 'llm')
REVIEW_REQUIRED = ('llm',)
#: The kinds the readers read.
IDENTITY_KINDS = ('cpe_package', 'alias')
RANGE_KINDS = ('fixed_version_derived',)
DEPENDANT_KINDS = ('depends_on', 'starter_of')
FILE_NAME_KINDS = ('artifact_file_name',)

#: Why a line was not written (`apply_rows` counts them).
SKIP_MALFORMED = 'malformed'
SKIP_UNKNOWN_KIND = 'unknown_kind'
SKIP_UNKNOWN_DERIVED_BY = 'unknown_derived_by'
SKIP_UNREVIEWED = 'unreviewed'
SKIP_NO_IDENTITY = 'no_identity'

#: Bounds (code constants: nobody tunes them).
MAX_LINES = 2_000_000
MAX_LINE_BYTES = 256 * 1024
MAX_VALUE_BYTES = 16 * 1024
MAX_EXPANDED_CVES = 20
BATCH_SIZE = 500
MAX_KEYS_REPORTED = 50_000
MAX_VIA = 5

FEED_ORIGIN_PREFIX = 'feed:'
IMPORT_ORIGIN_PREFIX = 'import:'
_LABEL = re.compile(r'^[A-Za-z0-9._-]{1,60}$')
_CVE = re.compile(r'^CVE-[0-9]{4}-[0-9]{4,}$')
_OSV_CVE_RECORD = re.compile(r'^https://api\.osv\.dev/v1/vulns/(CVE-[0-9]{4}-[0-9]{4,})$', re.IGNORECASE)
_CLAUSE = re.compile(r'^\s*(<=|>=|==|<|>|=)\s*(\S+)\s*$')
_PROVENANCE_KEYS = ('custom_id', 'batch_id', 'source_sha256', 'cpe', 'original_custom_id')


class EnrichmentFileError(ValueError):
    """A file that cannot be read as enrichment lines (not gzip or text, over the bounds). The message is fixed text
    written here, never a library's."""


class _Skip(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


# -- reading the lines ----------------------------------------------------------------------------------------------

def iter_lines(stream):
    """The JSON objects of one JSONL file, plain or gzipped (by its magic bytes). A line that is not a JSON object,
    or is longer than `MAX_LINE_BYTES`, yields None (counted as malformed). Raises EnrichmentFileError when the file
    cannot be unpacked or has more than `MAX_LINES` lines."""
    head = stream.read(2)
    stream.seek(0)
    source = gzip.GzipFile(fileobj=stream, mode='rb') if head == b'\x1f\x8b' else stream
    count = 0
    try:
        while True:
            line = source.readline(MAX_LINE_BYTES + 1)
            if not line:
                break
            if len(line) > MAX_LINE_BYTES and not line.endswith(b'\n'):
                # Skip the rest of an over-long line.
                while True:
                    rest = source.readline(MAX_LINE_BYTES + 1)
                    if not rest or rest.endswith(b'\n'):
                        break
                count += 1
                yield None
                continue
            line = line.strip()
            if not line:
                continue
            count += 1
            if count > MAX_LINES:
                raise EnrichmentFileError(f'more than {MAX_LINES} lines')
            try:
                value = json.loads(line)
            except ValueError:
                value = None
            yield value if isinstance(value, dict) else None
    except (OSError, EOFError, zlib.error):
        raise EnrichmentFileError('the file is not readable gzip or text') from None


# -- one line to rows -----------------------------------------------------------------------------------------------

def _text(raw, key, limit, *, required=False):
    value = raw.get(key)
    if value is None or (isinstance(value, str) and not value.strip()):
        if required:
            raise _Skip(SKIP_MALFORMED)
        return None
    if not isinstance(value, str) or len(value.strip()) > limit:
        raise _Skip(SKIP_MALFORMED)
    return value.strip()


def _timestamp(value):
    """A naive UTC datetime from an RFC 3339 time or a `YYYY-MM-DD` date, else None."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    try:
        if len(text) == 10:
            return datetime.strptime(text, '%Y-%m-%d')
        parsed = datetime.fromisoformat(text.replace('Z', '+00:00'))
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def _review(raw, derived_by):
    """(reviewed, by, at, record) of the row's `reviewed` field. A review is `true` or an object with a non-empty
    `by` (what `enrich_llm/review.py` writes). A row that needs one and has none raises `_Skip(unreviewed)`."""
    reviewed = raw.get('reviewed')
    if isinstance(reviewed, dict):
        by = reviewed.get('by')
        if isinstance(by, str) and by.strip():
            return True, by.strip()[:255], _timestamp(reviewed.get('at')), reviewed
    elif reviewed is True:
        return True, None, None, None
    if derived_by in REVIEW_REQUIRED:
        raise _Skip(SKIP_UNREVIEWED)
    return False, None, None, None


def row_key(record):
    """The upsert key: SHA-256 of the fact's identity."""
    identity = [record['advisory_id'] or '', record['cve'] or '', record['ecosystem'] or '',
                record['package_name'] or '', record['kind'], record['value'], record['source'], record['derived_by']]
    return hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(',', ':'),
                                     ensure_ascii=True).encode('ascii')).hexdigest()


def records_of(raw):
    """The table rows (dicts of column values, without `origin`/`run_id`) one line gives, or raises `_Skip`.

    One line is one row, except a model's answer about a CPE product (no advisory and no CVE of its own, the CVEs NVD
    files under it in `evidence.cves`): one row per CVE, at most `MAX_EXPANDED_CVES`, so the readers find it by CVE.
    A `cpe_package` range in such a line stays only on the CVE it was quoted for (`_quoted_cve`); the other CVEs get
    the bridge with `range: null`, which holds for every version (the CVEs of one product have different ranges).
    """
    from services.advisory_ecosystems import canonical_ecosystem
    if not isinstance(raw, dict):
        raise _Skip(SKIP_MALFORMED)
    kind = raw.get('kind')
    if kind not in KINDS:
        raise _Skip(SKIP_UNKNOWN_KIND)
    derived_by = raw.get('derived_by')
    if derived_by not in DERIVED_BY:
        raise _Skip(SKIP_UNKNOWN_DERIVED_BY)
    reviewed, reviewed_by, reviewed_at, review = _review(raw, derived_by)
    value = raw.get('value')
    if not isinstance(value, dict) or not value:
        raise _Skip(SKIP_MALFORMED)
    if len(json.dumps(value, sort_keys=True, ensure_ascii=True)) > MAX_VALUE_BYTES:
        raise _Skip(SKIP_MALFORMED)
    evidence = raw.get('evidence')
    if evidence is not None and not isinstance(evidence, dict):
        raise _Skip(SKIP_MALFORMED)
    if evidence is not None and len(json.dumps(evidence, sort_keys=True, ensure_ascii=True)) > MAX_VALUE_BYTES:
        raise _Skip(SKIP_MALFORMED)
    advisory_id = _text(raw, 'advisory_id', 50)
    cve = _text(raw, 'cve', 50)
    if cve is not None:
        cve = cve.upper()
        if not _CVE.match(cve):
            raise _Skip(SKIP_MALFORMED)
    ecosystem = _text(raw, 'ecosystem', 50)
    package = _text(raw, 'package', 255) or _text(raw, 'package_name', 255)
    source_url = _text(raw, 'source_url', 1000)
    if source_url is not None and not source_url.lower().startswith(('https://', 'http://')):
        source_url = None
    provenance = {key: raw[key] for key in _PROVENANCE_KEYS if raw.get(key) is not None}
    if review is not None:
        provenance['review'] = review
    base = {
        'advisory_id': advisory_id.upper() if advisory_id else None,
        'cve': cve,
        'ecosystem': canonical_ecosystem(ecosystem) if ecosystem else None,
        'package_name': package,
        'kind': kind,
        'value': value,
        'source': _text(raw, 'source', 40, required=True),
        'source_url': source_url,
        'evidence': evidence,
        'derived_by': derived_by,
        'model': _text(raw, 'model', 100),
        'derived_at': _timestamp(raw.get('derived_at')),
        'confidence': _text(raw, 'confidence', 20),
        'reviewed': reviewed,
        'reviewed_by': reviewed_by,
        'reviewed_at': reviewed_at,
        'provenance': provenance or None,
    }
    if len(json.dumps(provenance, default=str)) > MAX_VALUE_BYTES:
        raise _Skip(SKIP_MALFORMED)
    if base['advisory_id'] or base['cve']:
        rows = [base]
    else:
        cves = (evidence or {}).get('cves')
        if isinstance(cves, list) and cves:
            wanted = []
            for item in cves:
                if isinstance(item, str) and _CVE.match(item.strip().upper()) and item.strip().upper() not in wanted:
                    wanted.append(item.strip().upper())
            if not wanted:
                raise _Skip(SKIP_NO_IDENTITY)
            rows = [dict(base, cve=item) for item in wanted[:MAX_EXPANDED_CVES]]
            if kind == 'cpe_package' and value.get('range') is not None:
                quoted = _quoted_cve(evidence, raw.get('source_url'), wanted)
                rows = [row if row['cve'] == quoted else dict(row, value=dict(value, range=None)) for row in rows]
        elif kind == 'alias' and base['ecosystem'] and base['package_name']:
            rows = [base]                                   # a package-level alias (a curated pair)
        else:
            raise _Skip(SKIP_NO_IDENTITY)
    for row in rows:
        row['row_key'] = row_key(row)
    return rows


def _quoted_cve(evidence, source_url, cves):
    """The CVE of `cves` (a CPE product line's, upper case) that the line's range was quoted for, or None: the
    producer's `evidence.range_cve` when it is one of them (since 2026-10-17 the producer writes the quoted CVE's rows
    under that CVE, so a product line it writes has no range left); for an older line the CVE whose OSV record
    `source_url` is (the pages of Part 2a's candidates are those records); else the one CVE when the line lists exactly
    one. None keeps the range off every CVE."""
    stated = evidence.get('range_cve') if isinstance(evidence, dict) else None
    if isinstance(stated, str) and stated.strip().upper() in cves:
        return stated.strip().upper()
    match = _OSV_CVE_RECORD.match(source_url.strip()) if isinstance(source_url, str) else None
    if match and match.group(1).upper() in cves:
        return match.group(1).upper()
    return cves[0] if len(cves) == 1 else None


# -- the one writer -------------------------------------------------------------------------------------------------

def import_origin(label):
    """`import:<label>` for an import's label, or ValueError."""
    if not isinstance(label, str) or not _LABEL.match(label):
        raise ValueError('the label is 1 to 60 characters of letters, digits, dot, dash and underscore')
    return f'{IMPORT_ORIGIN_PREFIX}{label}'


def _flush(session, pending, origin, run_id, now):
    from sqlalchemy.dialects.postgresql import insert as pg_insert
    from models.native import NativeAdvisoryEnrichment
    if not pending:
        return 0
    values = [dict(row, origin=origin, run_id=run_id, created_at=now, updated_at=now) for row in pending.values()]
    stmt = pg_insert(NativeAdvisoryEnrichment).values(values)
    updated = {column: getattr(stmt.excluded, column)
               for column in ('source_url', 'evidence', 'model', 'derived_at', 'confidence', 'reviewed',
                              'reviewed_by', 'reviewed_at', 'provenance', 'origin', 'run_id', 'updated_at')}
    session.execute(stmt.on_conflict_do_update(index_elements=['row_key'], set_=updated))
    written = len(pending)
    pending.clear()
    return written


def apply_rows(session, lines, *, origin, replace=None):
    """Write the enrichment lines (dicts, or None for an unreadable line) as `origin`. Returns the counts.

    `replace`: None (upsert only), `'feed'` (a full feed section: afterwards every feed row this apply did not write
    is deleted) or `'origin'` (an import that replaces its own label: every row of `origin` this apply did not write
    is deleted). Nothing is committed: the caller commits, or rolls back for a dry run.
    """
    from models.native import NativeAdvisoryEnrichment
    if replace not in (None, 'feed', 'origin'):
        raise ValueError(replace)
    if replace == 'feed' and not origin.startswith(FEED_ORIGIN_PREFIX):
        raise ValueError('only a feed apply replaces the feed rows')
    run_id = uuid.uuid4().hex
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    counts = {'lines': 0, 'written': 0, 'skipped': {}, 'dropped': 0, 'kinds': {}}
    keys = set()
    pending = {}
    for raw in lines:
        counts['lines'] += 1
        try:
            rows = records_of(raw)
        except _Skip as skip:
            counts['skipped'][skip.reason] = counts['skipped'].get(skip.reason, 0) + 1
            continue
        for row in rows:
            pending[row['row_key']] = row
            counts['kinds'][row['kind']] = counts['kinds'].get(row['kind'], 0) + 1
            if len(keys) < MAX_KEYS_REPORTED:
                keys.update(key for key in (row['cve'], row['advisory_id']) if key)
        if len(pending) >= BATCH_SIZE:
            counts['written'] += _flush(session, pending, origin, run_id, now)
    counts['written'] += _flush(session, pending, origin, run_id, now)
    if replace == 'feed':
        query = session.query(NativeAdvisoryEnrichment).filter(
            NativeAdvisoryEnrichment.origin.like(f'{FEED_ORIGIN_PREFIX}%'), NativeAdvisoryEnrichment.run_id != run_id)
        counts['dropped'] = query.delete(synchronize_session=False)
    elif replace == 'origin':
        query = session.query(NativeAdvisoryEnrichment).filter(
            NativeAdvisoryEnrichment.origin == origin, NativeAdvisoryEnrichment.run_id != run_id)
        counts['dropped'] = query.delete(synchronize_session=False)
    counts['keys'] = sorted(keys)
    counts['run_id'] = run_id
    return counts


def apply_streams(session, streams, *, origin, replace=None):
    """`apply_rows` over the lines of several files, in order (each plain or gzipped JSONL). A file that cannot be
    read raises EnrichmentFileError; rows already written in this call are then the caller's to roll back."""
    def lines():
        for stream in streams:
            yield from iter_lines(stream)
    return apply_rows(session, lines(), origin=origin, replace=replace)


def import_files(session, paths, *, label, replace=False, dry_run=False):
    """The path for an installation without the feed: the same lines, through the same writer, as `import:<label>`.
    Commits unless `dry_run` (then everything is rolled back and the counts say what would have been written)."""
    origin = import_origin(label)
    streams = []
    try:
        for path in paths:
            with open(path, 'rb') as handle:
                streams.append(io.BytesIO(handle.read()))
        counts = apply_streams(session, streams, origin=origin, replace='origin' if replace else None)
    except Exception:
        session.rollback()
        raise
    if dry_run:
        session.rollback()
    else:
        session.commit()
    counts['origin'] = origin
    counts['dry_run'] = bool(dry_run)
    return counts


# -- the readers (part 5): each one can only add a hold -------------------------------------------------------------

#: The functions of this module that query the table for a reader. `tests/test_feed_enrich_01_safety.py` pins this
#: list and every caller of these functions outside this module.
READER_FUNCTIONS = ('identity_names', 'widened_ranges', 'confirms_package', 'brought_in_by', 'file_name_packages')


def _readable(model):
    """Rows a rule or a curator wrote, or that people reviewed. `apply_rows` writes no other `llm` row, but a reader
    never trusts that alone."""
    from sqlalchemy import or_
    return or_(model.derived_by.in_(tuple(name for name in DERIVED_BY if name not in REVIEW_REQUIRED)),
               model.reviewed.is_(True))


def _keys(values):
    return tuple(sorted({value.strip().upper() for value in values if isinstance(value, str) and value.strip()}))


def _any_rows(session, cache):
    """Whether the table holds a readable row at all: one query per cache (a sweep's batch), so an installation
    without enrichment pays nothing more."""
    from models.native import NativeAdvisoryEnrichment
    key = ('advisory_enrichment', 'any')
    if cache is not None and key in cache:
        return cache[key]
    found = session.query(NativeAdvisoryEnrichment.id).filter(_readable(NativeAdvisoryEnrichment)).first() is not None
    if cache is not None:
        cache[key] = found
    return found


def _rows_for(session, keys, kinds, cache):
    """Readable rows of `kinds` tied to any of `keys` (CVE or advisory ids), oldest first."""
    from sqlalchemy import or_
    from models.native import NativeAdvisoryEnrichment as Row
    keys = _keys(keys)
    if not keys or not _any_rows(session, cache):
        return []
    key = ('advisory_enrichment', 'rows', keys, tuple(kinds))
    if cache is not None and key in cache:
        return cache[key]
    rows = (session.query(Row)
            .filter(Row.kind.in_(tuple(kinds)), _readable(Row), or_(Row.cve.in_(keys), Row.advisory_id.in_(keys)))
            .order_by(Row.id).all())
    if cache is not None:
        cache[key] = rows
    return rows


def _package_aliases(session, ecosystem, cache):
    """Readable package-level `alias` rows (no advisory, no CVE) of one ecosystem."""
    from models.native import NativeAdvisoryEnrichment as Row
    if not ecosystem or not _any_rows(session, cache):
        return []
    key = ('advisory_enrichment', 'aliases', ecosystem)
    if cache is not None and key in cache:
        return cache[key]
    rows = (session.query(Row)
            .filter(Row.kind == 'alias', _readable(Row), Row.advisory_id.is_(None), Row.cve.is_(None),
                    Row.ecosystem == ecosystem)
            .order_by(Row.id).all())
    if cache is not None:
        cache[key] = rows
    return rows


def _value_package(row):
    """(canonical ecosystem, package) a row's value names, or (None, None)."""
    from services.advisory_ecosystems import canonical_ecosystem
    value = row.value if isinstance(row.value, dict) else {}
    ecosystem, package = value.get('ecosystem'), value.get('package')
    if not isinstance(package, str) or not package.strip():
        return None, None
    ecosystem = ecosystem if isinstance(ecosystem, str) and ecosystem.strip() else row.ecosystem
    return (canonical_ecosystem(ecosystem) if ecosystem else None), package.strip()


def _alias_sides(row):
    """The two (ecosystem, package) sides of an `alias` row: the row's own package and the value's."""
    from services.advisory_ecosystems import canonical_ecosystem
    own = (canonical_ecosystem(row.ecosystem) if row.ecosystem else None, (row.package_name or '').strip() or None)
    return own, _value_package(row)


def identity_names(session, *, keys, ecosystem, advisory_names, version=None, cache=None, via=None):
    """Package names of `ecosystem` that the enrichment says the advisory means besides `advisory_names` (the
    advisory records' own packages there): a `cpe_package` bridge for the CVE, or the other side of an `alias` one of
    whose sides is an advisory package. Sorted, without the names already in `advisory_names`.

    A `cpe_package` bridge states the versions it covers: it counts only when the finding's `version` is inside its
    range, or cannot be compared with it (no version, a range or version that does not parse: unknown is not
    permission), or the bridge states no range (`*` or none). A version clearly outside is the bridge saying "not
    this release", and the name is not added (the same rule as `confirms_package`).

    Conservative reader (verdict): more names can only make a name verdict `match` or `undecided` where it was
    `mismatch`; the caller keeps the answer only in that direction.

    `via`: a list the caller passes to learn which kind of row named each returned name; it receives
    `{'name', 'kind'}` (`cpe_package` or `alias`), in the order of the returned names. Display only."""
    from services.advisory_ecosystems import canonical_ecosystem
    from services.advisory_evidence_service import _normalise_package
    ecosystem = canonical_ecosystem(ecosystem) if ecosystem else None
    if not ecosystem:
        return []
    named = {_normalise_package(ecosystem, name) for name in advisory_names if name}
    named.discard('')
    found = {}
    for row in _rows_for(session, keys, IDENTITY_KINDS, cache) + _package_aliases(session, ecosystem, cache):
        if row.kind == 'cpe_package':
            row_ecosystem, package = _value_package(row)
            if row_ecosystem == ecosystem and package and _bridge_holds(ecosystem, row, version) is not False:
                found.setdefault(_normalise_package(ecosystem, package), (package, 'cpe_package'))
            continue
        own, other = _alias_sides(row)
        for this, that in ((own, other), (other, own)):
            if (this[0] == ecosystem and that[0] == ecosystem and this[1] and that[1]
                    and _normalise_package(ecosystem, this[1]) in named):
                found.setdefault(_normalise_package(ecosystem, that[1]), (that[1], 'alias'))
    names = sorted((name, kind) for normal, (name, kind) in found.items() if normal and normal not in named)
    if via is not None:
        via.extend({'name': name, 'kind': kind} for name, kind in names)
    return [name for name, _kind in names]


#: One bound of a `cpe_package` range: an optional operator and a version with a digit, no space, `;` or `|` in it.
_BRIDGE_BOUND = re.compile(r'^(>=|<=|==|=|>|<)?\s*[^\s,;|]*[0-9][^\s,;|]*$')


def _one_interval(version_range):
    """Whether a `cpe_package` range text is one interval the readers read as written: one to two bounds of
    `_BRIDGE_BOUND`, at most one lower and one upper, or one exact version alone."""
    bounds = [bound.strip() for bound in version_range.split(',') if bound.strip()]
    matches = [_BRIDGE_BOUND.match(bound) for bound in bounds]
    if not bounds or not all(matches):
        return False
    operators = [match.group(1) or '==' for match in matches]
    lowers = sum(operator in ('>=', '>') for operator in operators)
    uppers = sum(operator in ('<=', '<') for operator in operators)
    exact = len(operators) - lowers - uppers
    return lowers <= 1 and uppers <= 1 and (exact == 0 or len(operators) == 1)


def _bridge_holds(ecosystem, row, version):
    """Whether a `cpe_package` row's range holds `version`: True, False, or None (no range stated, or not comparable).

    A row's range is one interval: comma-separated bounds, all of which must hold (`>= 1.0.0, < 1.4.2`). Several
    intervals of one CVE and package are several rows, and a reader takes a name when any row holds
    (`identity_names`, `confirms_package`). A text outside that grammar (`< 3.5.12; >= 4.0.0`, `a || b`, two upper
    bounds such as `< 3.30.14, >= 4.0.0, < 4.0.16`, a list, a bound with a space in it) is not comparable: None, never
    a "not this release" (FEED-ENRICH-01, 2026-10-17; the producer's grammar is `enrich_llm.validate.range_constraints`)."""
    from services.advisory_content_service import version_in_ranges
    version_range = (row.value or {}).get('range') if isinstance(row.value, dict) else None
    if not isinstance(version_range, str) or version_range.strip() in ('', '*'):
        return None
    if not _one_interval(version_range):
        return None
    return version_in_ranges(ecosystem, version, [version_range.strip()])


def compare_versions(ecosystem, a, b):
    """-1, 0 or 1, or None when the two cannot be compared (Maven's order for Maven, PEP 440 otherwise)."""
    from services.cpe_package_confirmation import _compare
    return _compare(ecosystem, a, b)


def widen_range(ecosystem, version_range, fixed_versions):
    """`version_range` with its `<= X` upper bound widened to `< F`, F the newest of `fixed_versions` above X; None
    when nothing widens it: the range has no single `<= X` bound (a `<`, an `==`, two upper bounds, a clause that
    does not parse), or no derived version is comparable and above X. Every version the range held stays in the
    result (v <= X < F); lower bounds are kept as they are."""
    clauses = [clause.strip() for clause in (version_range or '').split(',') if clause.strip()]
    if not clauses:
        return None
    parsed = []
    for clause in clauses:
        match = _CLAUSE.match(clause)
        if not match:
            return None
        parsed.append(match.groups())
    if any(op in ('==', '=') for op, _bound in parsed):
        return None
    uppers = [(op, bound) for op, bound in parsed if op in ('<', '<=')]
    if len(uppers) != 1 or uppers[0][0] != '<=':
        return None
    last_affected = uppers[0][1]
    newest = None
    for version in fixed_versions:
        if not isinstance(version, str) or not version.strip():
            continue
        version = version.strip()
        if compare_versions(ecosystem, version, last_affected) != 1:
            continue
        if newest is None or compare_versions(ecosystem, version, newest) == 1:
            newest = version
    if newest is None:
        return None
    lowers = [f'{op} {bound}' for op, bound in parsed if op in ('>', '>=')]
    return ', '.join(lowers + [f'< {newest}'])


def widened_ranges(session, *, keys, ecosystem, packages, cache=None):
    """{advisory package: {its range: the widened range}} for the advisory rows of `packages` ({name: [(range, first
    patched)]}) that give no fixed version and whose `<= X` range a `fixed_version_derived` row widens
    (`widen_range`).

    Conservative reader (ranges): the caller reads a widened range only beside the row's own range, as "affected when
    either says so", never instead of it; a derived version never becomes a first patched version."""
    from services.advisory_ecosystems import canonical_ecosystem
    from services.advisory_evidence_service import _normalise_package
    ecosystem = canonical_ecosystem(ecosystem) if ecosystem else None
    if not ecosystem or not packages:
        return {}
    derived = {}
    for row in _rows_for(session, keys, RANGE_KINDS, cache):
        row_ecosystem, package = _value_package(row)
        version = (row.value or {}).get('version') if isinstance(row.value, dict) else None
        if row_ecosystem == ecosystem and package and isinstance(version, str) and version.strip():
            derived.setdefault(_normalise_package(ecosystem, package), []).append(version.strip())
    if not derived:
        return {}
    result = {}
    for name, rows in packages.items():
        versions = derived.get(_normalise_package(ecosystem, name))
        if not versions:
            continue
        for version_range, first_patched in rows:
            if isinstance(first_patched, dict):
                first_patched = first_patched.get('identifier')
            if isinstance(first_patched, str) and first_patched.strip():
                continue
            widened = widen_range(ecosystem, version_range, versions)
            if widened and widened != version_range:
                result.setdefault(name, {})[version_range] = widened
    return result


def more_affected(*answers):
    """Several "is this version affected" answers (True, False, None) read together, never less cautious than any of
    them: True when one says True, else None when one cannot tell, else False."""
    if True in answers:
        return True
    if None in answers:
        return None
    return False


def confirms_package(session, *, keys, ecosystem, names, version, cache=None):
    """Whether the enrichment names one of the finding's package `names` for its CVE (`keys`): a `cpe_package` bridge
    whose range holds `version` (or cannot be compared with it, or states none: unknown is not permission), or an
    `alias` whose other side is a package the CVE's advisories name.

    Conservative reader (confirmation): a True only adds the `advisory_enrichment_names_package` confirmation, which
    blocks closures; a False changes nothing."""
    from sqlalchemy import or_
    from services.advisory_content_service import _names_package
    from services.advisory_ecosystems import canonical_ecosystem
    from services.advisory_evidence_service import _normalise_package
    ecosystem = canonical_ecosystem(ecosystem) if ecosystem else None
    names = [name for name in names if isinstance(name, str) and name.strip()]
    if not ecosystem or not names:
        return False
    rows = _rows_for(session, keys, IDENTITY_KINDS, cache)
    aliases = [row for row in rows if row.kind == 'alias'] + _package_aliases(session, ecosystem, cache)
    for row in rows:
        if row.kind != 'cpe_package':
            continue
        row_ecosystem, package = _value_package(row)
        if row_ecosystem != ecosystem or not _names_package(ecosystem, package, names):
            continue
        if _bridge_holds(ecosystem, row, version) is not False:
            return True
    if not aliases:
        return False
    from models.native import NativeAdvisoryIntel
    advisory_keys = _keys(keys)
    advisory_names = {_normalise_package(ecosystem, name) for eco, name in session.query(
        NativeAdvisoryIntel.ecosystem, NativeAdvisoryIntel.package_name).filter(
        or_(NativeAdvisoryIntel.cve.in_(advisory_keys), NativeAdvisoryIntel.advisory_id.in_(advisory_keys)),
        feed_rows())
        if canonical_ecosystem(eco) == ecosystem and name}
    for row in aliases:
        own, other = _alias_sides(row)
        for this, that in ((own, other), (other, own)):
            if (this[0] == ecosystem and that[0] == ecosystem and this[1] and that[1]
                    and _names_package(ecosystem, this[1], names)
                    and _normalise_package(ecosystem, that[1]) in advisory_names):
                return True
    return False


def brought_in_by(session, *, keys, ecosystem, packages, cache=None):
    """{advisory package: [{'package', 'relation', 'via'}]}: for each of `packages` (the advisory's own packages of
    `ecosystem`, spelled as the caller gives them), the packages a `depends_on` / `starter_of` row for the CVE
    (`keys`) says bring it in. `package` is the starter or bundle, `relation` the row's kind, `via` the starters in
    between (they bring it in too). A row of another ecosystem, about a package the advisory does not name, or naming
    the module as its own starter is left out.

    Conservative reader (presence): a caller reads an answer only as "the advisory package is there too, at a version
    nobody reported", which can make a finding its CVE's only record (ADV-09 `unknown`), never less; or as a label."""
    from services.advisory_ecosystems import canonical_ecosystem
    from services.advisory_evidence_service import _normalise_package
    ecosystem = canonical_ecosystem(ecosystem) if ecosystem else None
    if not ecosystem:
        return {}
    wanted = {}
    for name in packages or ():
        if isinstance(name, str) and name.strip():
            wanted.setdefault(_normalise_package(ecosystem, name), name)
    if not wanted:
        return {}
    result = {}
    for row in _rows_for(session, keys, DEPENDANT_KINDS, cache):
        own_ecosystem = canonical_ecosystem(row.ecosystem) if row.ecosystem else None
        module = (row.package_name or '').strip()
        bringer_ecosystem, bringer = _value_package(row)
        if own_ecosystem != ecosystem or bringer_ecosystem != ecosystem or not module or not bringer:
            continue
        name = wanted.get(_normalise_package(ecosystem, module))
        if name is None or _normalise_package(ecosystem, bringer) == _normalise_package(ecosystem, module):
            continue
        via = row.value.get('via') if isinstance(row.value, dict) else None
        via = ([item.strip() for item in via if isinstance(item, str) and item.strip()][:MAX_VIA]
               if isinstance(via, list) else [])
        entry = {'package': bringer, 'relation': row.kind, 'via': via}
        entries = result.setdefault(name, [])
        if entry not in entries:
            entries.append(entry)
    return result


def file_name_packages(session, *, keys, file_name, cache=None):
    """[{'package', 'version', 'file_name'}]: the Maven coordinates an `artifact_file_name` row for the CVE (`keys`)
    says the scanned file `file_name` is (`<artifactId>-<version>.jar`), matched on the whole file name, case
    ignored. The producer writes these rows only for packages an advisory names, so a hit names an advisory package.

    Conservative reader (identity): a caller reads an answer only as "the scanned file is this advisory package",
    which holds the finding (`file_is_advisory_package`) or keeps its content result off `absent`. The coordinate is
    never compared, so it cannot produce an answer that closes anything."""
    name = file_name.strip().lower() if isinstance(file_name, str) else ''
    if not name:
        return []
    found = []
    for row in _rows_for(session, keys, FILE_NAME_KINDS, cache):
        value = row.value if isinstance(row.value, dict) else {}
        row_ecosystem, package = _value_package(row)
        version = value.get('version')
        if row_ecosystem != 'maven' or not package or not isinstance(version, str) or not version.strip():
            continue
        stated = value.get('file_name')
        if not isinstance(stated, str) or not stated.strip():
            stem = value.get('file_stem')
            stated = f'{stem.strip()}-{version.strip()}.jar' if isinstance(stem, str) and stem.strip() else ''
        if stated.strip().lower() != name:
            continue
        entry = {'package': package, 'version': version.strip(), 'file_name': stated.strip()}
        if entry not in found:
            found.append(entry)
    return found
