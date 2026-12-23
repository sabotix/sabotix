"""
CVP-03 — per-source CVE records: write them, and merge them into one view.

`n_cve_source_record` holds one row per (cve, source). A source writes only its
own row; the page merges on read, so a change to the priority rule below is a
change to this file, never a rewrite of stored data (CVP-00 decision 5).

Who may write
-------------
The page shows these rows without viewer scope. That is safe only because
every value in them comes from a scanner report or a feed, never from a user:

* scanner parsers on the import path (CVP-04: Trivy, Dependency-Check);
* feed ingests (CVP-05: OSV / GitHub Advisory, CISA KEV);
* NVD's own record (CVP-11 C and D: `nvd_content_service`, the NVD API), under
  the source `nvd`, written only by `upsert_nvd_records`;
* migration 136's backfill, which reads `n_advisory_intel` (a feed table).

A finding's `description`, `severity` and `refs` are user-editable
(`edit_finding`, manual findings, the universal parser's JSON), so nothing
here is ever derived from a finding row. `upsert_source_records` refuses a
source name outside `WRITABLE_SOURCES` to keep that list the only door.

Priority (CVP-00 decision 6, "NVD first"; FREV-01 D1)
-----------------------------------------------------
Across authorities the order is NVD > GHSA > other advisory > scanner text, and it is unchanged. *Inside* the NVD
authority (NVD's own `nvd` row, and a scanner row carrying NVD text, `extra.description_provider == 'nvd'`, or
NVD's CVSS and dates as the report has them) the row NVD touched last wins, not the row that wrote first: a
scanner's NVD copy can be as old as its local database (Dependency-Check's NVD cache, Trivy's DB), while the `nvd`
row is replaced whole with NVD's `lastModified`. The newer `modified_at` wins; a row without one loses to a row
with one; a tie (both missing included) goes to the `nvd` row.

* description: NVD authority (freshest row) > GHSA > other advisory text > other scanner text.
  A scanner row says whose text it carries in `extra.description_provider`
  (CVP-04 reads it from the report); without it the text ranks as scanner text.
* title: KEV `vulnerabilityName` > advisory summary (GHSA first).
* CVSS: every entry is kept with its provider; NVD's entries are primary, the entry published by the row with the
  newer `modified_at` first (an entry both rows publish takes the fresher of the two), then the highest version
  and score. An entry NVD's own record lists as `Primary` (a CNA's score before NVD has scored the CVE, CVP-11) is
  primary when no entry is NVD's own score.
* dates: NVD authority (a scanner report's, NVD's own `nvd` row; freshest row first) > advisory `published` /
  `modified`.
* CWE and references: union; references de-duplicated by URL, each keeping
  every source that named it.

Writing (FREV-01 D2): `upsert_source_records` replaces a field the record sent (its key is present, an empty list
or string included) and keeps one it did not send (key absent). The parsers pass only the keys their report has.

Ties inside one rank go to the most recently updated row, then the source
name, so the result never depends on row order.
"""
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

SCANNER_SOURCES = frozenset({'trivy', 'dependency_check'})
#: CVP-11: NVD's own record of a CVE (the NVD API), replaced whole by `upsert_nvd_records`.
NVD_SOURCE = 'nvd'
FEED_SOURCES = frozenset({'kev', NVD_SOURCE})
#: A GHSA/PYSEC/... advisory from a feed (OSV or GitHub Advisory sync): platform data.
ADVISORY_PREFIX = 'advisory:'
#: The same kind of advisory as embedded in an OSV-Scanner report: uploaded with
#: a scan, so tenant content. Kept apart from the feed row on purpose: under
#: multi-tenancy a report's text must never land in the row every tenant reads.
SCANNER_ADVISORY_PREFIX = 'osv_scanner:'
_ADVISORY_PREFIXES = (ADVISORY_PREFIX, SCANNER_ADVISORY_PREFIX)

#: Columns an upsert may set. `seen_at` / `updated_at` are managed here.
_FIELDS = ('title', 'description', 'published_at', 'modified_at', 'cvss', 'cwe_ids', 'reference_links', 'extra')
_URL_RE = re.compile(r'^https?://', re.IGNORECASE)
_BATCH = 500


def is_writable_source(source):
    """True for a scanner, feed or advisory source; False for anything user-written."""
    if not source:
        return False
    if source in SCANNER_SOURCES or source in FEED_SOURCES:
        return True
    return any(source.startswith(p) and len(source) > len(p) for p in _ADVISORY_PREFIXES)


def is_feed_source(source):
    """True for platform data (KEV, advisory feeds); False for anything a scan report brought."""
    return source in FEED_SOURCES or (source or '').startswith(ADVISORY_PREFIX)


def _empty(value):
    return value is None or value == '' or value == [] or value == {}


def _combine(records):
    """Fold duplicate (cve, source) records of one batch into one row per key.

    PostgreSQL rejects an INSERT ... ON CONFLICT DO UPDATE that touches the same
    row twice, so a batch must carry each key once.

    A field is *sent* when the record has its key with a value other than None (FREV-01 D2): an empty string, list
    or dict is a value the source sent. Inside one batch a non-empty value beats an empty one whatever the order (two
    findings of one CVE in one report may disagree about what they carry), and among non-empty values the later wins.
    A field no record of the batch sent is not in the folded row at all.
    """
    out = {}
    for rec in records:
        key = (rec['cve'], rec['source'])
        merged = out.setdefault(key, {'cve': rec['cve'], 'source': rec['source']})
        for name in _FIELDS:
            value = rec.get(name)
            if value is None:
                continue
            if not _empty(value) or name not in merged:
                merged[name] = value
    return list(out.values())


def _sent_fields(row):
    """The `_FIELDS` a folded row carries, in `_FIELDS` order."""
    return tuple(name for name in _FIELDS if name in row)


def upsert_source_records(session, records):
    """Insert or update `records` (dicts with cve, source and any of _FIELDS). Returns rows written.

    * A key the record does not have keeps the stored value; a key it has (FREV-01 D2) replaces it, an empty list,
      dict or string included, and is stored as NULL (`none_as_null`: one "nothing" in the column). `None` counts as
      "not sent". A report that corrects a CWE or drops a reference is believed; a report that never mentions a
      field does not erase what an earlier one said. Writers pass only the keys their report really has.
    * Rows are written in (cve, source) order, in runs of one key set (one statement per run, at most `_BATCH`
      rows), so the lock order stays global and overlapping writers cannot deadlock.
    * Concurrent writers of the same (cve, source) do not raise: the unique constraint serialises them through
      ON CONFLICT.
    * Runs in the caller's transaction; the caller commits.
    """
    from sqlalchemy.dialects.postgresql import insert
    from models.native import NativeCveSourceRecord as Record

    rows = []
    for rec in records:
        if not rec.get('cve') or not is_writable_source(rec.get('source')):
            raise ValueError(f"not a writable CVE source: {rec.get('source')!r}")
        if rec.get('source') == NVD_SOURCE:
            # NVD's record is replaced whole by its own date, never merged field by field.
            raise ValueError('the nvd source is written by upsert_nvd_records')
        rows.append(rec)
    # One global lock order. ON CONFLICT DO UPDATE takes a row lock per key; two
    # writers taking overlapping keys in opposite orders would deadlock.
    rows = sorted(_combine(rows), key=lambda r: (r['cve'], r['source']))
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    table = Record.__table__
    written = 0
    start = 0
    while start < len(rows):
        sent = _sent_fields(rows[start])
        end = start + 1
        while end < len(rows) and end - start < _BATCH and _sent_fields(rows[end]) == sent:
            end += 1
        values = [{'cve': r['cve'], 'source': r['source'], 'seen_at': now, 'updated_at': now,
                   **{name: (None if _empty(r[name]) else r[name]) for name in sent}}
                  for r in rows[start:end]]
        stmt = insert(table).values(values)
        stmt = stmt.on_conflict_do_update(
            constraint='uq_cve_source_record',
            set_={**{name: stmt.excluded[name] for name in sent},
                  'seen_at': stmt.excluded.seen_at,
                  'updated_at': stmt.excluded.updated_at})
        session.execute(stmt)
        written += end - start
        start = end
    return written


def upsert_nvd_records(session, records):
    """CVP-11: NVD's record of each CVE as its `nvd` row. Returns rows inserted or replaced.

    The one writer of the `nvd` source, for the nightly sync and the CVE page's Fetch from NVD alike. Unlike
    `upsert_source_records` the row is replaced whole: NVD's record as of its `lastModified` is the whole truth, so a
    reference or a score NVD dropped goes too. A stored row is replaced only by a record at least as new
    (`modified_at`, NVD's `lastModified`), so a slow nightly page cannot undo a fresher single fetch. Rows are written
    in CVE order (one lock order with the other writers). Runs in the caller's transaction; the caller commits.
    """
    from sqlalchemy import or_
    from sqlalchemy.dialects.postgresql import insert
    from models.native import NativeCveSourceRecord as Record

    by_cve = {}
    for rec in records:
        if not rec.get('cve') or rec.get('source') != NVD_SOURCE:
            raise ValueError(f"not an nvd record: {rec.get('source')!r}")
        held = by_cve.get(rec['cve'])
        if held is None or (rec.get('modified_at') or datetime.min) >= (held.get('modified_at') or datetime.min):
            by_cve[rec['cve']] = rec
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    table = Record.__table__
    written = 0
    ordered = [by_cve[cve] for cve in sorted(by_cve)]
    for start in range(0, len(ordered), _BATCH):
        chunk = ordered[start:start + _BATCH]
        values = [{'cve': r['cve'], 'source': NVD_SOURCE, 'seen_at': now, 'updated_at': now,
                   **{name: (None if _empty(r.get(name)) else r.get(name)) for name in _FIELDS}}
                  for r in chunk]
        stmt = insert(table).values(values)
        stmt = stmt.on_conflict_do_update(
            constraint='uq_cve_source_record',
            set_={**{name: stmt.excluded[name] for name in _FIELDS},
                  'seen_at': stmt.excluded.seen_at, 'updated_at': stmt.excluded.updated_at},
            where=or_(table.c.modified_at.is_(None), stmt.excluded.modified_at >= table.c.modified_at))
        written += session.execute(stmt).rowcount or 0
    return written


# ---------------------------------------------------------------------------
# Merge
# ---------------------------------------------------------------------------

@dataclass
class Sourced:
    """One merged value and where it came from."""
    value: object
    source: str
    as_of: object = None
    provider: str = ''      # whose text a scanner row carries ('nvd'), from extra.description_provider


@dataclass
class CvssEntry:
    version: str
    score: float | None
    severity: str
    vector: str
    provider: str
    source: str                      # the first of `sources`
    primary: bool = False
    #: Every source that published this (version, vector), in merge order (CVP-08).
    sources: list = field(default_factory=list)
    #: True when `score` was computed from `vector` because the source gave none (CVP-08).
    score_computed: bool = False
    #: Scanners whose finding carries this same score (set by the CVE page, CVP-08).
    also_reported_by: list = field(default_factory=list)
    #: The sources as the card names them (set by the CVE page, CVP-08).
    source_line: str = ''
    #: NVD's own record lists this entry as its `Primary` metric (CVP-11).
    nvd_primary: bool = False


@dataclass
class ReferenceEntry:
    url: str
    type: str
    tags: list
    sources: list


@dataclass
class CveRecord:
    cve: str
    title: Sourced | None = None
    description: Sourced | None = None
    published_at: Sourced | None = None
    modified_at: Sourced | None = None
    cvss: list = field(default_factory=list)            # [CvssEntry], primary first
    cwe_ids: list = field(default_factory=list)         # [(cwe_id, [sources])]
    references: list = field(default_factory=list)      # [ReferenceEntry]
    texts: list = field(default_factory=list)           # [Sourced], every distinct description, priority order
    sources: list = field(default_factory=list)         # source names, as stored
    affected: dict = field(default_factory=dict)        # (ecosystem, package) lower-cased -> range text (feeds only)
    kev: dict = field(default_factory=dict)             # the KEV row's extra (required_action, notes, ...)
    source_times: dict = field(default_factory=dict)    # source -> when its row was last written (CVP-11)

    @property
    def empty(self):
        return not self.sources


def _get(row, name):
    return row.get(name) if isinstance(row, dict) else getattr(row, name, None)


def _extra(row):
    return _get(row, 'extra') or {}


def _advisory_id(source):
    for prefix in _ADVISORY_PREFIXES:
        if (source or '').startswith(prefix):
            return source[len(prefix):]
    return ''


def _is_advisory(source):
    return bool(_advisory_id(source))


def _is_ghsa(source):
    return _advisory_id(source).upper().startswith('GHSA-')


def _description_rank(row):
    provider = str(_extra(row).get('description_provider') or '').lower()
    source = _get(row, 'source')
    if source == NVD_SOURCE or (provider == 'nvd' and source in SCANNER_SOURCES):
        # NVD authority (FREV-01 D1): NVD's own row and a scanner row carrying NVD's text share rank 0; which of
        # them wins is `_nvd_freshness`, not who wrote it.
        return 0
    if provider == 'nvd':
        return 1
    if provider == 'ghsa' or _is_ghsa(source):
        return 2
    if _is_advisory(source):
        return 3
    return 4


def _title_rank(row):
    source = _get(row, 'source')
    if source == 'kev':
        return 0
    if _is_ghsa(source):
        return 1
    if _is_advisory(source):
        return 2
    return 3


def _date_rank(row):
    source = _get(row, 'source')
    if source in SCANNER_SOURCES or source == NVD_SOURCE:
        # NVD authority (FREV-01 D1): a scanner report's dates are NVD's as the scanner's database holds them.
        return 0
    if _is_advisory(source):
        return 2
    return 3


def _recency(row):
    """Newer first; a row without a date sorts last."""
    at = _get(row, 'updated_at') or _get(row, 'seen_at')
    return -(at.timestamp() if isinstance(at, datetime) else 0.0)


def _modified_ts(row):
    """The row's `modified_at` as a UTC timestamp, or None (a naive value is UTC, as stored)."""
    at = _get(row, 'modified_at')
    if not isinstance(at, datetime):
        return None
    return (at.replace(tzinfo=timezone.utc) if at.tzinfo is None else at).timestamp()


def _nvd_freshness(row):
    """Order among NVD-authority rows (FREV-01 D1): newer `modified_at` first, a missing one last, a tie to `nvd`."""
    ts = _modified_ts(row)
    return (ts is None, -(ts or 0.0), _get(row, 'source') != NVD_SOURCE)


_NO_FRESHNESS = (True, 0.0, True)


def _authority_key(rank):
    """Sort key for a field whose rank 0 is NVD authority: rank, then freshness inside rank 0, then recency."""
    def key(row):
        position = rank(row)
        return (position, _nvd_freshness(row) if position == 0 else (), _recency(row), _get(row, 'source') or '')
    return key


def _pick(rows, name, rank, nvd_authority=False):
    ordered = sorted((r for r in rows if not _empty(_get(r, name))),
                     key=_authority_key(rank) if nvd_authority
                     else (lambda r: (rank(r), _recency(r), _get(r, 'source') or '')))
    if not ordered:
        return None
    best = ordered[0]
    return Sourced(value=_get(best, name), source=_get(best, 'source'),
                   as_of=_get(best, 'updated_at') or _get(best, 'seen_at'))


def _version_key(version):
    try:
        return float(str(version or '').lstrip('vV') or 0)
    except ValueError:
        return 0.0


def _merge_cvss(rows):
    """Every distinct CVSS entry of a CVE, most authoritative first (CVP-03, CVP-08).

    One (version, vector) is one entry whoever published it, and it keeps every
    source that did. A source's own score wins; a vector without one gets its
    base score computed (`services/cvss_score.py`). Only NVD's entry may be
    primary: without one, no entry is, because a feed's vector is not the CVE's
    score just for being the newest CVSS version.
    """
    from services.cvss_score import base_score, rating
    entries, by_key = [], {}
    # Per entry, how fresh the NVD-authority row that published it is (FREV-01 D1; `_nvd_freshness`).
    freshness = {}
    # Visit scored NVD entries first, so that when two sources carry the same
    # vector (NVD via a scanner, GHSA via a feed) the kept entry has the score.
    candidates = []
    for row in rows:
        for item in _get(row, 'cvss') or []:
            if isinstance(item, dict):
                candidates.append((row, item))
    candidates.sort(key=lambda ri: (ri[1].get('score') is None,
                                    str(ri[1].get('provider') or '').lower() != 'nvd',
                                    _get(ri[0], 'source') or ''))
    for row, item in candidates:
        score = item.get('score')
        try:
            score = float(score) if score is not None else None
        except (TypeError, ValueError):
            score = None
        source = _get(row, 'source')
        entry = CvssEntry(version=str(item.get('version') or ''), score=score,
                          severity=str(item.get('severity') or ''), vector=str(item.get('vector') or ''),
                          provider=str(item.get('provider') or ''), source=source)
        # One vector is one score whoever republished it (GHSA and PYSEC
        # carry the same one); without a vector, providers stay apart.
        key = (entry.version, entry.vector) if entry.vector else (entry.version, entry.score, entry.provider.lower())
        nvd_primary = source == NVD_SOURCE and item.get('nvd_type') == 'Primary'
        if source == NVD_SOURCE or source in SCANNER_SOURCES:
            freshness[key] = min(freshness.get(key, _NO_FRESHNESS), _nvd_freshness(row))
        kept = by_key.get(key)
        if kept is not None:
            if source not in kept.sources:
                kept.sources.append(source)
            kept.nvd_primary = kept.nvd_primary or nvd_primary
            continue
        entry.nvd_primary = nvd_primary
        entry.sources = [source]
        if entry.score is None and entry.vector:
            entry.score = base_score(entry.vector)
            entry.score_computed = entry.score is not None
        if entry.score is not None and not entry.severity:
            entry.severity = rating(entry.score)
        by_key[key] = entry
        entries.append(entry)
    if not entries:
        return []

    def authority(e):
        # NVD's own score first; then the entry NVD's record calls Primary (a CNA's, before NVD scores, CVP-11).
        return 0 if e.provider.lower() == 'nvd' else 1 if e.nvd_primary else 2

    def entry_key(e):
        return (e.version, e.vector) if e.vector else (e.version, e.score, e.provider.lower())

    def rank(e):
        # NVD's own entries: the one from the row NVD touched last first, a row without a date last, a tie to the
        # `nvd` row (FREV-01 D1); only then the highest version and score.
        fresh = freshness.get(entry_key(e), _NO_FRESHNESS) if authority(e) == 0 else ()
        return (authority(e), fresh, -_version_key(e.version),
                -(e.score if e.score is not None else -1.0), e.provider, e.source or '')

    entries.sort(key=rank)
    if authority(entries[0]) < 2:
        entries[0].primary = True
    return entries


def _merge_cwes(rows):
    found = {}
    for row in sorted(rows, key=lambda r: _get(r, 'source') or ''):
        for raw in _get(row, 'cwe_ids') or []:
            match = re.search(r'(\d+)', str(raw))
            if not match:
                continue
            cwe = f"CWE-{int(match.group(1))}"
            sources = found.setdefault(cwe, [])
            if _get(row, 'source') not in sources:
                sources.append(_get(row, 'source'))
    return sorted(found.items(), key=lambda kv: int(kv[0].split('-')[1]))


def _merge_references(rows):
    by_url = {}
    for row in sorted(rows, key=lambda r: (_description_rank(r), _get(r, 'source') or '')):
        for item in _get(row, 'reference_links') or []:
            url = (item.get('url') if isinstance(item, dict) else str(item or '')).strip()
            if not url or not _URL_RE.match(url):
                continue
            entry = by_url.get(url)
            if entry is None:
                entry = by_url[url] = ReferenceEntry(url=url, type=str(item.get('type') or '') if isinstance(item, dict) else '',
                                                     tags=list(item.get('tags') or []) if isinstance(item, dict) else [],
                                                     sources=[])
            elif isinstance(item, dict):
                if not entry.type and item.get('type'):
                    entry.type = str(item['type'])
                for tag in item.get('tags') or []:
                    if tag not in entry.tags:
                        entry.tags.append(tag)
            if _get(row, 'source') not in entry.sources:
                entry.sources.append(_get(row, 'source'))
    return list(by_url.values())


def _distinct_texts(rows):
    ordered = sorted((r for r in rows if not _empty(_get(r, 'description'))),
                     key=_authority_key(_description_rank))
    texts, seen = [], set()
    for row in ordered:
        text = str(_get(row, 'description')).strip()
        if text in seen:
            continue
        seen.add(text)
        texts.append(Sourced(value=text, source=_get(row, 'source'),
                             as_of=_get(row, 'updated_at') or _get(row, 'seen_at')))
    return texts


def merge(cve, rows):
    """One CveRecord from `rows` (model instances or dicts) of one CVE. Pure: no query, no I/O."""
    rows = [r for r in rows if _get(r, 'cve') == cve]
    record = CveRecord(cve=cve, sources=sorted({_get(r, 'source') for r in rows}))
    if not rows:
        return record
    record.title = _pick(rows, 'title', _title_rank)
    record.description = _pick(rows, 'description', _description_rank, nvd_authority=True)
    if record.description:
        chosen = next(r for r in rows if _get(r, 'source') == record.description.source)
        record.description.provider = str(_extra(chosen).get('description_provider') or '').lower()
    record.published_at = _pick(rows, 'published_at', _date_rank, nvd_authority=True)
    record.modified_at = _pick(rows, 'modified_at', _date_rank, nvd_authority=True)
    record.cvss = _merge_cvss(rows)
    record.cwe_ids = _merge_cwes(rows)
    record.references = _merge_references(rows)
    record.texts = _distinct_texts(rows)
    for row in sorted(rows, key=lambda r: _get(r, 'source') or ''):
        source = _get(row, 'source')
        record.source_times[source] = _get(row, 'updated_at') or _get(row, 'seen_at')
        if source == 'kev':
            record.kev = dict(_extra(row))
        if is_feed_source(source):
            for item in _extra(row).get('affected') or []:
                if isinstance(item, dict) and item.get('range'):
                    key = (str(item.get('ecosystem', '')).lower(), str(item.get('package', '')).lower())
                    record.affected.setdefault(key, str(item['range']))
    return record


def load_record(session, cve):
    """The merged record for `cve`: one SELECT on uq_cve_source_record."""
    from models.native import NativeCveSourceRecord as Record
    rows = session.query(Record).filter(Record.cve == cve).all()
    return merge(cve, rows)


@dataclass(frozen=True)
class Authority:
    """FREV-01 part 4: the score NVD itself stands behind for a CVE (the merged record's primary CVSS).

    `score` is 0-10 (> 0), `severity` its qualitative rating (Critical/High/Medium/Low), `label` how a reader names
    it: 'NVD' for NVD's own score, 'NVD, <CNA>' for a CNA score NVD's record lists as Primary.
    """
    score: float
    severity: str
    version: str
    provider: str
    label: str


def authoritative_primary(entries):
    """The `Authority` of a merged CVSS list (`CveRecord.cvss`, primary first), or None.

    Only the primary entry counts, and only when NVD's own row published it (`nvd` in its sources): a primary entry a
    scanner alone carries (a Trivy or OSS Index copy that names NVD as provider) is a relay that may be stale, and an
    advisory-only value is never primary. A score of 0 or one that cannot be rated gives None.
    """
    from services.cvss_score import rating
    for entry in entries or ():
        if not entry.primary:
            continue
        if NVD_SOURCE not in (entry.sources or ()) or entry.score is None:
            return None
        severity = rating(entry.score)
        if severity not in ('Critical', 'High', 'Medium', 'Low'):
            return None
        provider = entry.provider or ''
        label = 'NVD' if provider.lower() in ('', 'nvd') else f'NVD, {provider}'
        return Authority(score=float(entry.score), severity=severity, version=entry.version,
                         provider=provider, label=label)
    return None


def load_authoritative_primaries(session, cves):
    """{CVE (upper case, stripped): Authority} for those of `cves` that have one: ONE SELECT per 500 CVEs.

    Reads only the columns the CVSS merge needs (`cve`, `source`, `cvss`) and runs the same `_merge_cvss` as
    `load_record`, so it names exactly the entry the CVE page marks primary. A pure read path.
    """
    from models.native import NativeCveSourceRecord as Record
    wanted = sorted({str(c).strip().upper() for c in cves if c and str(c).strip()})
    result = {}
    for start in range(0, len(wanted), _BATCH):
        rows = (session.query(Record.cve, Record.source, Record.cvss)
                .filter(Record.cve.in_(wanted[start:start + _BATCH]), Record.cvss.isnot(None))
                .all())
        by_cve = {}
        for cve, source, cvss in rows:
            by_cve.setdefault(cve, []).append({'cve': cve, 'source': source, 'cvss': cvss})
        for cve, cve_rows in by_cve.items():
            found = authoritative_primary(_merge_cvss(cve_rows))
            if found is not None:
                result[cve] = found
    return result


def source_label(source):
    """A reader-facing label for a stored source name."""
    if not source:
        return ''
    if source == 'trivy':
        return 'Trivy'
    if source == 'dependency_check':
        return 'Dependency-Check'
    if source == 'kev':
        return 'CISA KEV'
    if source == NVD_SOURCE:
        return 'NVD'
    if _is_advisory(source):
        advisory = _advisory_id(source)
        return advisory if source.startswith(ADVISORY_PREFIX) else f"{advisory} (scan report)"
    return source
