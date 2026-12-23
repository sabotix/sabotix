"""
EPSS (FIRST.org) / CISA KEV enrichment — pluggable, dual-mode ingestion.

Both EPSS and KEV are published as periodic bulk flat files, not per-CVE
APIs, so the exact same parsing/upsert code serves two different acquisition
paths:
  - connected deployments: a scheduled job downloads the file daily
    (see fetch_and_ingest_epss / fetch_and_ingest_kev, called from app.py)
  - air-gapped deployments: an admin downloads the same file externally and
    uploads it through /config/vuln-intel (routes/config.py)

If neither path is ever used, services/priority_service.py's live lookup
against NativeVulnIntel simply finds nothing and the exploitability score
component stays at its current 0 contribution — no behavior change for
anyone who doesn't use this feature.
"""
import csv
import gzip
import io
import json
import logging
import re
import tempfile
import threading
import zipfile
import zlib
from contextlib import ExitStack
from datetime import datetime, date, timezone

from flask_babel import gettext
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

logger = logging.getLogger(__name__)

# SET-02: defaults, validation and page in services/setting_registry.py.
from services.setting_registry import default_of  # noqa: E402
from services import product_identity  # noqa: E402
from services.advisory_ecosystems import osv_ecosystem_name  # noqa: E402
from utils.errors import AdminInputError, N_  # noqa: E402

DEFAULT_EPSS_URL = default_of('VULN_INTEL_EPSS_URL')
DEFAULT_KEV_URL = default_of('VULN_INTEL_KEV_URL')
DEFAULT_OSV_BASE_URL = default_of('VULN_INTEL_OSV_BASE_URL')
DEFAULT_ADVISORY_ECOSYSTEMS = default_of('VULN_INTEL_ADVISORY_ECOSYSTEMS').split(',')

VULN_INTEL_JOB_NAME = 'vuln_intel_fetch_job'
ADVISORY_INTEL_JOB_NAME = 'advisory_intel_fetch_job'


def _claim_vuln_intel_daily_slot(session, today, job_name=VULN_INTEL_JOB_NAME):
    """Atomically claims the right to run today's auto-fetch. Returns True if
    this call won the claim (go ahead and fetch), False if another worker
    already claimed it today.

    Confirmed live: gunicorn's --workers each start their own APScheduler,
    and app.py's Valkey/Redis distributed lock only decides which worker's
    scheduler gets *registered* at pod boot -- a one-time check, not a
    per-execution one. A startup race between workers let two of them both
    believe they held the lock, so vuln_intel_fetch_job (added after the
    similar stale-notification/SLA-digest jobs were already given this same
    atomic-claim protection) fired twice at 05:30 UTC: EPSS re-processed all
    357k rows a second time for nothing, and only survived undamaged because
    KEV's separate catalogVersion check (also added this session) happened
    to no-op the duplicate KEV half on its own.

    Same UPDATE...WHERE / INSERT-and-catch pattern as
    services/analytics.py's _claim_sla_digest_slot -- a plain
    read-then-write check can't close this race no matter how it's ordered,
    since both sides read before either writes.
    """
    from models import db, ScheduledJobClaim

    result = session.execute(
        db.update(ScheduledJobClaim)
        .where(
            ScheduledJobClaim.job_name == job_name,
            db.or_(ScheduledJobClaim.last_run_date == None, ScheduledJobClaim.last_run_date != today),
        )
        .values(last_run_date=today)
    )
    if result.rowcount > 0:
        session.commit()
        return True
    session.rollback()

    if ScheduledJobClaim.query.filter_by(job_name=job_name).first():
        return False  # already claimed today

    try:
        session.add(ScheduledJobClaim(job_name=job_name, last_run_date=today))
        session.commit()
        return True
    except IntegrityError:
        session.rollback()
        return False


def _read_all_bytes(stream_or_bytes):
    if isinstance(stream_or_bytes, (bytes, bytearray)):
        return bytes(stream_or_bytes)
    return stream_or_bytes.read()


def _maybe_gunzip(raw: bytes) -> bytes:
    """Transparently decompress if gzip-magic is present; pass through otherwise
    — lets the same function accept a raw .csv upload, a .csv.gz upload, or
    a gzip response body from FIRST.org without the caller needing to know."""
    if raw[:2] == b'\x1f\x8b':
        try:
            return gzip.decompress(raw)
        except Exception:
            logger.warning("vuln_intel: gzip magic present but decompression failed; treating as raw.")
    return raw



#: INT-02-F5: an advisory input larger than this goes to a temporary file instead of staying in memory.
ADVISORY_SPOOL_BYTES = 8 * 1024 * 1024
_COPY_CHUNK = 1024 * 1024

#: INT-02-F5 review (F-06): the most bytes an advisory input may unpack to or spool (a gzip body, a download, an
#: upload), and the most one JSON member of a zip (or a plain JSON input) may hold. Code constants: nobody tunes them.
#: The manual upload route refuses a declared body over the first before reading it.
ADVISORY_INPUT_MAX_BYTES = 4 * 1024 ** 3
ADVISORY_MEMBER_MAX_BYTES = 64 * 1024 ** 2


class UnreadableAdvisoryInput(ValueError):
    """INT-02-F5 review (F-03): the advisory input is not something that can be read as OSV data.

    Raised for an input that is not a readable zip, gzip or JSON, for a member that does not decompress (a corrupt or
    truncated download), and for an input over the size bounds. `reason` is a fixed word (`not_a_zip`, `not_json`,
    `gzip_unreadable`, `member_unreadable`, `too_large`, `member_too_large`, `no_records`); the text of the exception
    behind it is only ever logged. A member whose JSON is merely malformed is not this: it is skipped and counted.
    """

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _copy_stream(source, target, limit=None):
    """Copy `source` into `target` in chunks; more than `limit` bytes is `UnreadableAdvisoryInput('too_large')`."""
    copied = 0
    while True:
        chunk = source.read(_COPY_CHUNK)
        if not chunk:
            return
        copied += len(chunk)
        if limit is not None and copied > limit:
            raise UnreadableAdvisoryInput('too_large')
        target.write(chunk)


def _seekable_advisory_input(stream_or_bytes, stack):
    """A seekable binary file positioned at the data's start, from bytes or any readable file object.

    A zip needs to seek, so an unseekable stream (a response, a pipe) or one that is not at its start is copied
    to a spooled temporary file in chunks, never read whole. A gzip body is unpacked the same way. The temporary
    file is closed with `stack`. Both copies stop at `ADVISORY_INPUT_MAX_BYTES`, and a gzip body that does not
    unpack (corrupt, truncated) is `UnreadableAdvisoryInput`, not "treated as raw".
    """
    if isinstance(stream_or_bytes, (bytes, bytearray)):
        source = io.BytesIO(bytes(stream_or_bytes))
    else:
        source = stream_or_bytes
        try:
            at_start = source.seekable() and source.tell() == 0
        except Exception:
            at_start = False
        if not at_start:
            spool = stack.enter_context(tempfile.SpooledTemporaryFile(max_size=ADVISORY_SPOOL_BYTES))
            _copy_stream(source, spool, ADVISORY_INPUT_MAX_BYTES)
            spool.seek(0)
            source = spool
    if source.read(2) == b'\x1f\x8b':
        source.seek(0)
        spool = stack.enter_context(tempfile.SpooledTemporaryFile(max_size=ADVISORY_SPOOL_BYTES))
        try:
            with gzip.GzipFile(fileobj=source, mode='rb') as unpacked:
                _copy_stream(unpacked, spool, ADVISORY_INPUT_MAX_BYTES)
            spool.seek(0)
            return spool
        except UnreadableAdvisoryInput:
            raise
        except (OSError, EOFError, zlib.error) as exc:
            logger.warning("vuln_intel: gzip magic present but decompression failed: %s", exc)
            raise UnreadableAdvisoryInput('gzip_unreadable') from exc
    source.seek(0)
    return source


def _read_zip_member(zf, info):
    """One member of an advisory zip as bytes, read through `zf.open` with a running count (`ADVISORY_MEMBER_MAX_BYTES`).

    A member that does not decompress (CRC or zlib error, truncated stream) is `UnreadableAdvisoryInput`: the download
    is damaged, which is not the same as a member whose JSON is malformed.
    """
    if info.file_size > ADVISORY_MEMBER_MAX_BYTES:
        raise UnreadableAdvisoryInput('member_too_large')
    chunks = []
    total = 0
    try:
        with zf.open(info) as member:
            while True:
                chunk = member.read(_COPY_CHUNK)
                if not chunk:
                    break
                total += len(chunk)
                if total > ADVISORY_MEMBER_MAX_BYTES:         # a header that understates what the stream holds
                    raise UnreadableAdvisoryInput('member_too_large')
                chunks.append(chunk)
    except UnreadableAdvisoryInput:
        raise
    except (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError, RuntimeError) as exc:
        logger.warning("vuln_intel: advisory zip member %r does not decompress: %s", info.filename, exc)
        raise UnreadableAdvisoryInput('member_unreadable') from exc
    return b''.join(chunks)


#: Cache key for the last successful EPSS/KEV ingest (FDI-09). The finding page
#: shows feed freshness from here and never queries n_vuln_intel_ingest_log
#: for it: the board forbids new SELECTs on that page. `n_vuln_intel.updated_at`
#: is not a substitute — it moves only when a value changes, not on a refresh.
FEED_REFRESH_CACHE_KEY = 'threat_intel:last_ingest'


def _feed_cache():
    try:
        from flask import current_app, has_app_context
        if has_app_context():
            return current_app.config.get('CACHE')
    except Exception:
        pass
    return None


def _record_feed_refresh(source):
    """Best-effort: remember when `source` ('epss' | 'kev') last ingested.

    Never raises. A cache outage must not fail an ingest that already committed;
    the page then simply shows no freshness line.
    """
    cache = _feed_cache()
    if not cache:
        return
    try:
        stamps = dict(cache.get(FEED_REFRESH_CACHE_KEY) or {})
        stamps[source] = datetime.now(timezone.utc).isoformat()
        cache.set(FEED_REFRESH_CACHE_KEY, stamps, timeout=0)
    except Exception:
        logger.warning("vuln_intel: could not record %s feed refresh in cache", source, exc_info=True)


def intel_data_loaded(session) -> bool:
    """Whether this installation holds any EPSS or KEV data: only the two ingests write `n_vuln_intel`. One EXISTS.
    True when it cannot be read, so that a failed read claims nothing about the installation."""
    from models.native import NativeVulnIntel
    try:
        with session.begin_nested():
            return bool(session.query(session.query(NativeVulnIntel).exists()).scalar())
    except Exception:
        logger.warning('vuln_intel: could not tell whether any intel data is loaded', exc_info=True)
        return True


def feed_refreshed_at():
    """The older of the last EPSS and KEV refresh (aware UTC), or None when
    either has not been recorded.

    The older one, because "feeds refreshed at T" must be true of both. Read
    from cache only; None when the cache is absent, empty or unreadable.
    """
    cache = _feed_cache()
    if not cache:
        return None
    try:
        stamps = cache.get(FEED_REFRESH_CACHE_KEY) or {}
        values = [datetime.fromisoformat(stamps[k]) for k in ('epss', 'kev') if stamps.get(k)]
    except Exception:
        logger.warning("vuln_intel: could not read feed refresh stamps from cache", exc_info=True)
        return None
    # Both feeds, or nothing: "feeds refreshed at T" with one feed missing
    # would claim a freshness the other feed does not have.
    return min(values) if len(values) == 2 else None


#: INTEL-ON-01: how many CVEs the EPSS and KEV ingests read and write at a time, as plain rows. One ORM object per CVE
#: (the EPSS file has over 400 000) took about 1.4 GiB in the process that ran the ingest.
INTEL_ROW_CHUNK = 5000


def _upsert_intel(session, rows, columns):
    """Insert or update n_vuln_intel rows by CVE; of an existing row only `columns` and `updated_at` are set. The caller
    passes changed rows only, each CVE once. No ORM object is made and nothing is committed."""
    from sqlalchemy.dialects.postgresql import insert
    from models.native import NativeVulnIntel
    if not rows:
        return
    statement = insert(NativeVulnIntel.__table__)
    session.execute(statement.on_conflict_do_update(
        index_elements=['cve'],
        set_={name: statement.excluded[name] for name in (*columns, 'updated_at')}), rows)


def _write_epss_chunk(session, scores, written_at):
    """Apply `scores`, the next [(cve, score)] of an EPSS file in file order. Returns (changes, reverted): how many of
    them changed the value as it was by then (a CVE twice in a file counts each time), and the CVEs that changed and
    ended at the stored value again, which are not written but whose findings are still scored again."""
    from sqlalchemy import select
    from models.native import NativeVulnIntel
    stored = dict(session.execute(select(NativeVulnIntel.cve, NativeVulnIntel.epss_score)
                                  .where(NativeVulnIntel.cve.in_([cve for cve, _score in scores]))).all())
    current = dict(stored)
    changed = {}                                        # a CVE once, in the order it first changed
    updated = 0
    for cve, score in scores:
        if cve not in current or current[cve] != score:
            current[cve] = score
            updated += 1
            changed[cve] = True
    reverted = {cve for cve in changed if cve in stored and stored[cve] == current[cve]}
    _upsert_intel(session, [{'cve': cve, 'epss_score': current[cve], 'updated_at': written_at}
                            for cve in changed if cve not in reverted], ('epss_score',))
    return updated, reverted


def ingest_epss_file(stream_or_bytes, session, mode='manual', uploaded_by_id=None):
    """
    Parses a FIRST.org EPSS bulk file (CSV, optionally gzip'd): a
    '#model_version:...' comment line, then a header row 'cve,epss,percentile',
    then one row per CVE. Upserts NativeVulnIntel.epss_score for every row.
    Never raises — malformed rows are skipped, not fatal.

    Retroactively recomputes priority/risk_level for any NativeFinding whose
    CVE's EPSS score actually changed in this ingest -- see
    _recompute_findings_for_cves() for why this matters.
    """
    from models.native import NativeVulnIntelIngestLog

    raw = _maybe_gunzip(_read_all_bytes(stream_or_bytes))
    text = raw.decode('utf-8', errors='replace')
    lines = [l for l in text.splitlines() if l.strip() and not l.startswith('#')]

    processed = 0
    updated = 0
    reverted = set()
    written_at = datetime.now(timezone.utc)             # one `updated_at` for the rows this file changes
    if lines:
        reader = csv.DictReader(lines)
        chunk = []
        for row in reader:
            cve = (row.get('cve') or '').strip()
            if not cve:
                continue
            try:
                score = float(row.get('epss', 0) or 0)
            except (TypeError, ValueError):
                continue
            processed += 1
            chunk.append((cve, score))
            if len(chunk) >= INTEL_ROW_CHUNK:
                changes, back = _write_epss_chunk(session, chunk, written_at)
                updated += changes
                reverted |= back
                chunk = []
        if chunk:
            changes, back = _write_epss_chunk(session, chunk, written_at)
            updated += changes
            reverted |= back

    session.add(NativeVulnIntelIngestLog(source='epss', mode=mode, uploaded_by_id=uploaded_by_id, record_count=processed))
    session.commit()
    _record_feed_refresh('epss')

    _recompute_findings_for_cves(reverted, session, written_at=written_at if updated else None)

    logger.info(f"vuln_intel: EPSS ingest ({mode}) processed={processed} updated={updated}")
    return {'processed': processed, 'updated': updated}


def _parse_kev_date(value):
    if not value:
        return None
    try:
        return datetime.strptime(value, '%Y-%m-%d').date()
    except ValueError:
        return None


class KevCatalogRejected(ValueError):
    """A KEV file that would be unsafe to apply; nothing was changed."""


#: A release may drop at most this many listed CVEs at once, or this share of
#: them, whichever is larger. CISA removes a handful of entries a year; a file
#: that drops more is a truncated download, an error body, or the wrong file.
KEV_MAX_UNLIST_ABSOLUTE = 25
KEV_MAX_UNLIST_SHARE = 0.10


def ingest_kev_file(stream_or_bytes, session, mode='manual', uploaded_by_id=None):
    """
    Parses CISA's KEV catalog JSON ({"vulnerabilities": [{"cveID": ..., "dateAdded": ...,
    "dueDate": ..., "knownRansomwareCampaignUse": ...}]}). KEV publishes the complete
    current set on every release, so this both marks new/still-listed CVEs
    kev_listed=True (with their dueDate/ransomware-use fields) AND clears kev_listed
    (and those two fields) for any CVE that WAS listed but is no longer in the new file.

    Retroactively recomputes priority/risk_level for any NativeFinding whose CVE's
    KEV status actually changed in this ingest -- without this, a finding scored
    before its CVE entered (or after it left) the KEV catalog would keep the stale
    classification forever, since nothing else in the app re-triggers scoring just
    because vuln intel data changed underneath it.

    Fails closed. Clearing is the dangerous half: a KEV listing forces
    risk_level='urgent', and that is what keeps auto risk acceptance away from
    a finding. So a file that is not a catalog (no `vulnerabilities` list), a
    catalog with no entries, or one that would unlist more than
    KEV_MAX_UNLIST_ABSOLUTE / KEV_MAX_UNLIST_SHARE of the listed CVEs at once
    changes nothing and returns `rejected` with the reason. The old code read
    any such file as "every CVE left the catalog" and cleared every flag.
    """
    from sqlalchemy import select
    from models.native import NativeVulnIntel, NativeVulnIntelIngestLog

    raw = _maybe_gunzip(_read_all_bytes(stream_or_bytes))
    try:
        data = json.loads(raw.decode('utf-8', errors='replace'))
    except Exception as e:
        logger.error(f"vuln_intel: failed to parse KEV JSON: {e}")
        return {'processed': 0, 'updated': 0, 'rejected': 'the file is not valid JSON'}

    vulns = data.get('vulnerabilities') if isinstance(data, dict) else None
    if not isinstance(vulns, list):
        reason = "the file has no 'vulnerabilities' list, so it is not a KEV catalog"
        logger.error("vuln_intel: KEV ingest (%s) rejected: %s; no KEV flag changed", mode, reason)
        return {'processed': 0, 'updated': 0, 'rejected': reason}
    if not any(isinstance(v, dict) and (v.get('cveID') or '').strip() for v in vulns):
        reason = "the catalog has no entries"
        logger.error("vuln_intel: KEV ingest (%s) rejected: %s; no KEV flag changed", mode, reason)
        return {'processed': 0, 'updated': 0, 'rejected': reason}
    current_cves = set()
    processed = 0
    updated = 0
    changed_cves = set()

    # The rows this catalog can change, as plain tuples: the listed ones and those it names, not the whole table.
    incoming = {(v.get('cveID') or '').strip() for v in vulns if isinstance(v, dict)} - {''}
    columns = select(NativeVulnIntel.cve, NativeVulnIntel.kev_listed, NativeVulnIntel.kev_date_added,
                     NativeVulnIntel.kev_due_date, NativeVulnIntel.kev_ransomware_use)
    stored = {row[0]: tuple(row[1:]) for row in session.execute(columns.where(NativeVulnIntel.kev_listed.is_(True)))}
    listed = list(stored)
    named = sorted(incoming - stored.keys())
    for start in range(0, len(named), INTEL_ROW_CHUNK):
        for row in session.execute(columns.where(NativeVulnIntel.cve.in_(named[start:start + INTEL_ROW_CHUNK]))):
            stored[row[0]] = tuple(row[1:])
    unlisted = [cve for cve in listed if cve not in incoming]
    limit = max(KEV_MAX_UNLIST_ABSOLUTE, int(len(listed) * KEV_MAX_UNLIST_SHARE))
    if len(unlisted) > limit:
        reason = (f"it would unlist {len(unlisted)} of {len(listed)} listed CVEs at once "
                  f"(at most {limit} allowed); the file looks truncated or is not the full catalog")
        logger.error("vuln_intel: KEV ingest (%s) rejected: %s; no KEV flag changed", mode, reason)
        return {'processed': 0, 'updated': 0, 'rejected': reason}

    current = dict(stored)                              # cve -> (listed, date added, due date, ransomware use)
    for v in vulns:
        if not isinstance(v, dict):
            continue
        cve = (v.get('cveID') or '').strip()
        if not cve:
            continue
        current_cves.add(cve)
        processed += 1
        entry = (True, _parse_kev_date(v.get('dateAdded')), _parse_kev_date(v.get('dueDate')),
                 (v.get('knownRansomwareCampaignUse') or '').strip() or None)
        if current.get(cve) != entry:
            current[cve] = entry
            updated += 1
            changed_cves.add(cve)

    # Clear kev_listed (and its associated fields) for anything previously
    # listed but absent from this release.
    for cve in unlisted:
        current[cve] = (False, None, None, None)
        updated += 1
        changed_cves.add(cve)

    written_at = datetime.now(timezone.utc)
    rows = [dict(zip(('cve', 'kev_listed', 'kev_date_added', 'kev_due_date', 'kev_ransomware_use', 'updated_at'),
                     (cve, *current[cve], written_at)))
            for cve in sorted(changed_cves) if stored.get(cve) != current[cve]]
    _upsert_intel(session, rows, ('kev_listed', 'kev_date_added', 'kev_due_date', 'kev_ransomware_use'))

    session.add(NativeVulnIntelIngestLog(source='kev', mode=mode, uploaded_by_id=uploaded_by_id, record_count=processed))
    session.commit()
    _record_feed_refresh('kev')

    _write_kev_source_records(session, vulns, current_cves)

    _recompute_findings_for_cves(changed_cves, session)

    logger.info(f"vuln_intel: KEV ingest ({mode}) processed={processed} updated={updated}")
    return {'processed': processed, 'updated': updated}


def _write_kev_source_records(session, vulns, current_cves):
    """CVP-05: CISA's own words for each listed CVE, as its `kev` n_cve_source_record row.

    Name, short description, required action, notes, CWEs, vendor and product
    used to be parsed and dropped. A CVE that left the catalog loses its row,
    as it loses `kev_listed` above. A catalog with no entries deletes nothing:
    an empty or truncated download must not wipe every KEV row. Best effort,
    after the flags are committed; a failure is logged.
    """
    from services.cve_record_service import upsert_source_records
    from services.parsers.cve_payload import cwe_ids, cwe_list_stated, keep_present
    from models.native import NativeCveSourceRecord as Record
    records = []
    for v in vulns:
        cve = (v.get('cveID') or '').strip().upper()
        if not cve.startswith('CVE-'):
            continue
        extra = {k: (v.get(src) or '').strip() for k, src in (
            ('required_action', 'requiredAction'), ('notes', 'notes'),
            ('vendor_project', 'vendorProject'), ('product', 'product'))}
        # FREV-01 D2: the catalog is the whole record, so the fields it carries replace the stored ones, empty
        # included (a CWE list CISA emptied is emptied here); a catalog that has no `cwes` key keeps the stored list,
        # and so does one whose list has only unreadable entries (`cwe_list_stated`).
        present = {'extra'} | {name for name, key in (('title', 'vulnerabilityName'), ('description', 'shortDescription'))
                               if isinstance(v.get(key), (str, list))}
        if cwe_list_stated(v.get('cwes')):
            present.add('cwe_ids')
        row = keep_present({
            'cve': cve, 'source': 'kev',
            'title': (v.get('vulnerabilityName') or '').strip(),
            'description': (v.get('shortDescription') or '').strip(),
            'cwe_ids': cwe_ids(v.get('cwes')),
            'extra': {k: val for k, val in extra.items() if val},
        }, present)
        if row:
            records.append(row)
    try:
        if records:
            upsert_source_records(session, records)
        if current_cves:
            listed = {c.upper() for c in current_cves}
            stale = [cve for (cve,) in session.query(Record.cve).filter(Record.source == 'kev').all()
                     if cve not in listed]
            for start in range(0, len(stale), 500):
                session.query(Record).filter(Record.source == 'kev',
                                             Record.cve.in_(stale[start:start + 500])).delete(synchronize_session=False)
        session.commit()
    except Exception:
        session.rollback()
        logger.warning("vuln_intel: KEV CVE records not written", exc_info=True)


#: The post-ingest rescore's internal bounds (SET-02 B, user principle "no idle settings"): nobody tunes them, so they
#: are constants, not settings. The former VULN_INTEL_RECOMPUTE_BATCH_SIZE / _MAX_FINDINGS keys are no longer read;
#: the rows migration 071 seeded for them stay in system_setting unused. What the cap skips is rescored by the next
#: ingest or by a maintainer's one-off repair script (not part of this repository).
RECOMPUTE_BATCH_SIZE = 500
RECOMPUTE_MAX_FINDINGS = 50000


def _recompute_limits(session=None):
    """(batch_size, max_findings) for the post-ingest rescore."""
    return RECOMPUTE_BATCH_SIZE, RECOMPUTE_MAX_FINDINGS


def _finding_cves_written_at(session, written_at):
    """(the CVEs a finding carries among the intel rows written at `written_at`, how many rows were written then). An
    EPSS file changes hundreds of thousands of rows; only the CVEs of findings are worth holding and asking about."""
    from sqlalchemy import DateTime, cast, func, select
    from models.native import NativeFinding, NativeVulnIntel
    # Cast as the insert cast it into the column, so both sides are in the database session's own time zone.
    written = NativeVulnIntel.updated_at == cast(written_at, DateTime)
    carried = select(NativeFinding.cve.label('cve')).union(select(NativeFinding.resolved_cve)).subquery()
    cves = set(session.execute(select(NativeVulnIntel.cve).join(carried, carried.c.cve == NativeVulnIntel.cve)
                               .where(written)).scalars())
    return cves, session.execute(select(func.count()).select_from(NativeVulnIntel).where(written)).scalar()


def _recompute_findings_for_cves(changed_cves, session, finding_ids=None, written_at=None):
    """Retroactively rescore every NativeFinding carrying one of `changed_cves`
    -- called after an EPSS or KEV ingest actually changes data, so findings
    that were scored before their CVE had vuln-intel data (or before it
    changed) get corrected instead of staying stale forever.

    Bounded, not best-effort-unbounded: a full EPSS refresh can move tens of
    thousands of CVEs, and the previous `.all()` loaded every matching finding
    into one session and committed once at the end. Now the work is paged by
    finding id, committed per batch, and capped by
    RECOMPUTE_MAX_FINDINGS — whatever exceeds the cap is left for the
    next ingest or for a maintainer's one-off repair script, and is logged loudly
    rather than silently skipped.

    A finding is about a CVE when it is its effective CVE (ADV-12): the scanner's `cve`, or for a GHSA-only finding
    the `resolved_cve` from our advisory table. `finding_ids`, when given, rescores exactly those findings instead
    (the advisory sync, after it changed their resolved CVE); `changed_cves` is then only for the log line.

    `written_at` (the EPSS ingest) adds the CVEs of findings whose intel row was written with that `updated_at`, so the
    caller need not hold every CVE its file changed.

    Findings that become KEV/urgent here also have their acceptances reconciled
    immediately (see threat_intel_service.revoke_or_escalate_acceptances): an
    automatic acceptance is retired on the spot instead of waiting for the daily
    registry sweep, while a human decision is escalated, never revoked.

    Never raises -- a failure here must not roll back the ingest that already
    committed. Returns a summary dict.
    """
    summary = {'recomputed': 0, 'failed': 0, 'revoked_ras': [], 'escalated_ras': [], 'capped': False}
    if not changed_cves and not finding_ids and written_at is None:
        return summary
    try:
        from models.native import NativeFinding, NativeTest, NativeEnvironment, NativeProject
        from services.priority_service import recompute_finding_priority, bulk_lookup_vuln_intel
        from services.threat_intel_service import resolve_intel, revoke_or_escalate_acceptances
        from services.advisory_identity import effective_cve, effective_cve_in

        batch_size, max_findings = _recompute_limits(session)
        changed = set(changed_cves or ())
        changed_total = len(changed)
        if written_at is not None:
            carried, written = _finding_cves_written_at(session, written_at)
            changed |= carried
            changed_total += written
        if finding_ids is None and not changed:
            return summary
        changed = list(changed)
        which = (NativeFinding.id.in_(sorted(finding_ids)) if finding_ids is not None
                 else effective_cve_in(changed))
        last_id = 0
        processed = 0

        while True:
            if max_findings and processed >= max_findings:
                summary['capped'] = True
                logger.warning(
                    "vuln_intel: stopped recompute at the configured cap of %s finding(s); "
                    "the remainder keeps its previous score and stays blocked from automatic "
                    "closure until a later EPSS or KEV ingest that changes the data of its CVE rescores it.", max_findings)
                break

            limit = batch_size
            if max_findings:
                limit = min(batch_size, max_findings - processed)

            # Paged by id (not OFFSET): rows change under us as we commit, and
            # a keyset walk cannot skip or repeat because of that.
            rows = (
                session.query(NativeFinding, NativeProject)
                .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                .join(NativeProject, NativeEnvironment.product_id == NativeProject.id)
                .filter(which, NativeFinding.id > last_id)
                .order_by(NativeFinding.id.asc())
                .limit(limit)
                .all()
            )
            if not rows:
                break

            intel_map = bulk_lookup_vuln_intel(effective_cve(f) for f, _p in rows)
            for finding, product in rows:
                last_id = finding.id
                processed += 1
                was_accepted = bool(finding.risk_accepted)
                if recompute_finding_priority(finding, product, session, vuln_intel_map=intel_map):
                    summary['recomputed'] += 1
                else:
                    summary['failed'] += 1
                    continue

                intel = resolve_intel(finding, vuln_intel_map=intel_map, session=session)
                if was_accepted and (intel.kev or finding.risk_level == 'urgent'):
                    reason = ("Threat intel changed: "
                              + ("CVE is now listed in the CISA KEV catalog" if intel.kev
                                 else "finding is now scored 'urgent'")
                              + ". An accepted, known-exploited finding may not stay silently closed.")
                    revoked, escalated = revoke_or_escalate_acceptances(session, finding, reason)
                    summary['revoked_ras'].extend(revoked)
                    summary['escalated_ras'].extend(escalated)

            session.commit()

        if summary['recomputed'] or summary['failed']:
            logger.info(
                "vuln_intel: recomputed %s finding(s) across %s changed CVE(s) "
                "(%s failed, %s automatic RA(s) retired, %s human RA(s) escalated).",
                summary['recomputed'], changed_total, summary['failed'],
                len(summary['revoked_ras']), len(summary['escalated_ras']))
    except Exception:
        logger.exception("vuln_intel: retroactive recompute pass failed")
        session.rollback()
    return summary


def refuse_in_feed_mode(settings_service=None):
    """INT-09 review F1, F2: the one place the direct EPSS, KEV and OSV downloads ask whether they may go out.

    An install with the intel feed on contacts no data source other than the feed (user, 2026-10-09), so the Fetch now
    buttons, the nightly chain and the background thread all stop here, in the three ``fetch_and_ingest_*`` functions.
    A settings backend that cannot be read refuses as well (a failed read must not look like "feed off"). Raises
    ``AdminInputError``, whose text is written for the person who pressed the button and which the routes flash.
    Uploads are not downloads and stay open.
    """
    from services.intel_feed_client import feed_enabled
    from services.settings_service import SettingUnreadable
    try:
        on = feed_enabled(settings_service, strict=True)
    except SettingUnreadable:
        raise AdminInputError(N_('The intel feed setting could not be read, so nothing was downloaded. '
                                 'Try again in a moment.')) from None
    if on:
        raise AdminInputError(N_('The intel feed is on, so this installation downloads no threat intelligence from '
                                 'other sources. Use Check now on the Intel feed card to fetch the feed, or upload '
                                 'a file.'))


def fetch_and_ingest_epss(session, settings_service=None):
    """Connected-deployment path: download the EPSS bulk file and ingest it. Refused while the intel feed is on."""
    import requests
    refuse_in_feed_mode(settings_service)
    url = (settings_service.get('VULN_INTEL_EPSS_URL') if settings_service else None) or DEFAULT_EPSS_URL
    resp = requests.get(url, timeout=60)
    resp.raise_for_status()
    return ingest_epss_file(resp.content, session, mode='auto')


def fetch_and_ingest_kev(session, settings_service=None):
    """Connected-deployment path: download the CISA KEV catalog and ingest it.

    Unlike EPSS (a plain daily snapshot with no version marker), CISA's KEV
    JSON carries its own catalogVersion -- CISA adds new entries reactively
    as exploitation is confirmed, sometimes several times a day, sometimes
    not for weeks, so re-parsing and re-diffing the full ~1300+ entry catalog
    every single day when nothing changed is pure waste. Skipped entirely
    when the auto-fetch path sees the same catalogVersion as last time; the
    manual upload path (ingest_kev_file() called directly from
    /config/vuln-intel) is untouched by this and always processes what's
    uploaded, regardless of catalogVersion.

    Refused while the intel feed is on (``refuse_in_feed_mode``).
    """
    import requests
    refuse_in_feed_mode(settings_service)
    url = (settings_service.get('VULN_INTEL_KEV_URL') if settings_service else None) or DEFAULT_KEV_URL
    resp = requests.get(url, timeout=60)
    resp.raise_for_status()

    if settings_service:
        try:
            catalog_version = json.loads(resp.content.decode('utf-8', errors='replace')).get('catalogVersion')
        except Exception:
            catalog_version = None
        if catalog_version:
            last_seen = settings_service.get('VULN_INTEL_KEV_LAST_CATALOG_VERSION')
            if last_seen == catalog_version:
                logger.info(f"vuln_intel: KEV catalogVersion {catalog_version} unchanged since last fetch, skipping ingest.")
                return {'processed': 0, 'updated': 0, 'skipped': True}

    result = ingest_kev_file(resp.content, session, mode='auto')
    if result.get('rejected'):
        # Raised, not returned: the scheduled job counts it as a failure in Job
        # Health, and the catalogVersion is not recorded, so tomorrow retries.
        raise KevCatalogRejected(result['rejected'])

    if settings_service:
        try:
            catalog_version = json.loads(resp.content.decode('utf-8', errors='replace')).get('catalogVersion')
            if catalog_version:
                settings_service.set('VULN_INTEL_KEV_LAST_CATALOG_VERSION', catalog_version)
        except Exception:
            pass

    return result


def _is_withdrawn(data):
    """OSV `withdrawn` is an RFC 3339 timestamp; set (non-empty) means the advisory was retracted."""
    return isinstance(data, dict) and bool(str(data.get('withdrawn') or '').strip())


def _parse_osv_record(data):
    """Extract (advisory_id, cve, ecosystem, package_name, ...) tuples from an OSV JSON object."""
    if not isinstance(data, dict):
        return []
    advisory_id = (data.get('id') or '').strip()
    if not advisory_id:
        return []
    # K14: a withdrawn advisory is one its publisher no longer stands behind; it gives no package evidence.
    if _is_withdrawn(data):
        return []

    # A CVE that spans several independently-vulnerable projects (e.g.
    # CVE-2023-44487 / HTTP-2 Rapid Reset) gets one GHSA per project. OSV's
    # schema puts an "identical vulnerability" cross-reference in `aliases`,
    # but reserves `related` for exactly this "associated, not identical"
    # case -- GHSA-xpw8-rcwv-8f8p (netty) names CVE-2023-44487 only under
    # `related`, with an empty `aliases`. Reading `aliases` alone silently
    # ingested that advisory under cve='', so a lookup for the CVE never
    # found the one GHSA that actually covered the scanned package.
    id_refs = list(data.get('aliases') or []) + list(data.get('related') or [])
    cves = sorted({a.strip().upper() for a in id_refs
                   if isinstance(a, str) and a.strip().upper().startswith('CVE-')})
    if not cves and advisory_id.upper().startswith('CVE-'):
        cves = [advisory_id.upper()]
    if not cves:
        cves = ['']

    summary = (data.get('summary') or '')[:1000] or None
    # SBOM-01 phase 2 (migration 245): the advisory's own publication time, the first-known time Inventory Watch reads.
    from services.parsers.cve_payload import parse_datetime
    published_at = parse_datetime(data.get('published'))

    advisory_url = None
    if advisory_id.startswith('GHSA-'):
        advisory_url = f"https://github.com/advisories/{advisory_id}"
    else:
        for ref in data.get('references') or []:
            if isinstance(ref, dict) and ref.get('type') in ('ADVISORY', 'WEB', 'REPORT') and ref.get('url'):
                advisory_url = ref['url'][:500]
                break

    exact_versions = _osv_versions_only_entries(data, advisory_id, cves)

    rows = []
    for index, aff in enumerate(data.get('affected') or []):
        if not isinstance(aff, dict):
            continue
        package = aff.get('package') or {}
        if not isinstance(package, dict):
            continue
        pkg_name = (package.get('name') or '').strip()
        ecosystem = (package.get('ecosystem') or '').strip().lower()
        if not pkg_name or not ecosystem:
            continue

        # One row per vulnerable interval, the way GitHub's own API lists them.
        # A package is often vulnerable on several release lines at once
        # (Tomcat: 9.0.116, 10.1.53 and 11.0.20, fixed in 9.0.117, 10.1.54 and
        # 11.0.21). The parser used to keep the first `fixed` event and no
        # range at all, so every other line was lost: a 10.1.53 install was
        # compared with 9.0.117 alone and read as patched.
        intervals = _osv_intervals(aff.get('ranges'))
        listed = None
        if not intervals:
            first_patched = None
            db_spec = aff.get('database_specific') or {}
            if isinstance(db_spec, dict) and db_spec.get('first_patched_version'):
                first_patched = str(db_spec['first_patched_version']).strip()[:100]
            intervals = [(None, first_patched)]
            if index in exact_versions:
                # A listed-versions-only entry (a MAL record): exactly those versions, one `== x` row each.
                intervals = [(f"== {version}", first_patched) for version in exact_versions[index]]
            else:
                # SBOM-01-F2: the range-less row keeps the entry's explicit list beside it (`affected_versions`),
                # read only by the component-inventory matchers; every other reader sees the row it always saw.
                listed = _osv_affected_versions(aff.get('versions'), advisory_id)

        for cve in cves:
            for vuln_range, first_patched in intervals:
                rows.append({
                    'advisory_id': advisory_id,
                    'cve': cve,
                    'ecosystem': ecosystem,
                    'package_name': pkg_name,
                    'vulnerable_version_range': vuln_range,
                    'first_patched_version': first_patched,
                    'summary': summary,
                    'advisory_url': advisory_url,
                    'source': 'osv' if not advisory_id.startswith('GHSA-') else 'github_advisory',
                    'published_at': published_at,
                    'affected_versions': list(listed) if listed and vuln_range is None else None,
                })
    return rows


#: SBOM-01-F2: the most versions one OSV entry's `affected_versions` list keeps. Over it the row keeps no list (a
#: range-less row without a list, which Inventory Watch never opens). A code constant: nobody tunes it.
OSV_AFFECTED_VERSIONS_MAX = 1000


def _osv_affected_versions(listed, advisory_id):
    """An OSV entry's `versions` as the list `n_advisory_intel.affected_versions` keeps, or None.

    All or nothing per entry: a version that is not a non-empty string of at most 100 characters, or more than
    `OSV_AFFECTED_VERSIONS_MAX` versions, keeps no list at all, so the row reads as it did before the column existed.
    Repeats are dropped, the order kept."""
    if not isinstance(listed, list) or not listed:
        return None
    versions = []
    for version in listed:
        version = version.strip() if isinstance(version, str) else ''
        if not version or len(version) > 100:
            _osv_log_exact_skip(advisory_id, 'a listed version is not readable')
            return None
        if version not in versions:
            versions.append(version)
    if len(versions) > OSV_AFFECTED_VERSIONS_MAX:
        _osv_log_exact_skip(advisory_id, 'over the list bound', len(versions))
        return None
    return versions


#: FEED-ENRICH-01 part 2c: the most versions one OSV record may have written as `== x` rows (all its entries together).
#: A malicious-package record lists the versions it covers and carries no range; a hostile or broken one could list
#: tens of thousands. Over the bound the record keeps the row it always had (no range). A code constant: nobody tunes it.
OSV_EXACT_VERSIONS_PER_RECORD_MAX = 200
_OSV_EXACT_LOG_LIMIT = 20
_osv_exact_skipped = 0


def _osv_log_exact_skip(advisory_id, reason, count=None):
    """One warning per skipped record, the first `_OSV_EXACT_LOG_LIMIT` of a process; later ones at debug."""
    global _osv_exact_skipped
    _osv_exact_skipped += 1
    level = logging.WARNING if _osv_exact_skipped <= _OSV_EXACT_LOG_LIMIT else logging.DEBUG
    logger.log(level, "vuln_intel: OSV record %s keeps its range-less row, its listed versions are not written "
                      "as exact ranges (%s%s).", advisory_id[:80], reason, f", {count} versions" if count else '')


def _osv_versions_only_entries(data, advisory_id, cves):
    """{index in data['affected']: [versions]} of the entries whose `versions` are written as `== x` rows.

    An entry qualifies when it has no usable range (`_osv_intervals` finds none: no `ranges`, or only GIT ones) and
    lists `versions`. That is how OSV writes a malicious-package (MAL-*) record. Today such an entry becomes one
    range-less row, which `version_in_ranges` reads as every version and `_version_affected` as unknown.

    Only a record no verdict can look up: no CVE, and not a GHSA id. The verdict, the AI evidence and ADV-13 read
    `n_advisory_intel` by a CVE or a GHSA id and by nothing else, so a MAL-*, PYSEC-* or GO-* record without a CVE
    is read by no gate. For a record they can read, narrowing "every version / unknown" to a list could turn a
    blocked closure into an allowed one, so it keeps today's row.

    All or nothing per record: one version a range cannot carry (blank, a comma, whitespace, over 100 characters) or
    more than `OSV_EXACT_VERSIONS_PER_RECORD_MAX` versions in all leaves the whole record as it is today.
    """
    if cves != [''] or advisory_id.upper().startswith('GHSA-'):
        return {}
    found, total = {}, 0
    for index, aff in enumerate(data.get('affected') or []):
        if not isinstance(aff, dict) or _osv_intervals(aff.get('ranges')):
            continue
        package = aff.get('package')
        if not isinstance(package, dict) or not (package.get('name') or '').strip() \
                or not (package.get('ecosystem') or '').strip():
            continue
        listed = aff.get('versions')
        if not isinstance(listed, list) or not listed:
            continue
        versions = []
        for version in listed:
            version = version.strip() if isinstance(version, str) else ''
            if not version or len(version) > 100 or re.search(r'[\s,]', version):
                _osv_log_exact_skip(advisory_id, 'a version cannot be written as a range')
                return {}
            if version not in versions:
                versions.append(version)
        total += len(versions)
        if total > OSV_EXACT_VERSIONS_PER_RECORD_MAX:
            _osv_log_exact_skip(advisory_id, 'over the bound', total)
            return {}
        found[index] = versions
    return found


def _osv_intervals(ranges):
    """OSV `ranges[].events` as GitHub-style single intervals: [(range, first_patched), ...].

    Each interval is written the way GitHub's advisory API writes
    `vulnerable_version_range` (``>= 10.1.53, < 10.1.54``, ``< 2.0``,
    ``>= 1.0, <= 1.4``, ``>= 3.0``), because that is the only form the ADV
    verdict and the No-Fix Auto-RA outcome read. `first_patched` is the
    interval's `fixed` version; `last_affected` and `limit` close an interval
    without naming a fix. GIT ranges (commit hashes) are skipped.
    """
    intervals = []
    for r in ranges or []:
        if not isinstance(r, dict) or str(r.get('type', '')).upper() == 'GIT':
            continue
        lower = None
        for ev in r.get('events') or []:
            if not isinstance(ev, dict):
                continue
            if 'introduced' in ev:
                lower = str(ev['introduced']).strip()
                continue
            for key, op in (('fixed', '<'), ('last_affected', '<='), ('limit', '<')):
                if key in ev:
                    bound = str(ev[key]).strip()
                    parts = [f">= {lower}"] if lower and lower != '0' else []
                    parts.append(f"{op} {bound}")
                    intervals.append((', '.join(parts)[:255], bound[:100] if key == 'fixed' else None))
                    lower = None
                    break
        if lower is not None:
            # Introduced and never closed: every version from `lower` on. With
            # introduced '0' that is all versions, which no range text says, so
            # the row keeps an empty range and the readers treat it as unknown.
            intervals.append((f">= {lower}"[:255] if lower != '0' else None, None))
    seen, unique = set(), []
    for interval in intervals:
        if interval not in seen:
            seen.add(interval)
            unique.append(interval)
    return unique


def _osv_range_text(ranges):
    """OSV `ranges[].events` as a reader's range, e.g. '>= 1.2.0, < 1.4.1' or '< 1.84.0'. Display only.

    Several intervals are joined with ' || '. GIT ranges (commit hashes) are
    skipped. This text is never written to n_advisory_intel.vulnerable_version_range:
    the ADV verdict and the No-Fix Auto-RA outcome read that column in GitHub's
    single-interval form, and a value they cannot parse changes their decisions.
    """
    intervals = []
    for r in ranges or []:
        if not isinstance(r, dict) or str(r.get('type', '')).upper() == 'GIT':
            continue
        lower = None
        for ev in r.get('events') or []:
            if not isinstance(ev, dict):
                continue
            if 'introduced' in ev:
                lower = str(ev['introduced']).strip()
            else:
                for key, op in (('fixed', '<'), ('last_affected', '<='), ('limit', '<')):
                    if key in ev:
                        parts = [f">= {lower}"] if lower and lower != '0' else []
                        parts.append(f"{op} {str(ev[key]).strip()}")
                        intervals.append(', '.join(parts))
                        lower = None
                        break
        if lower is not None:
            intervals.append(f">= {lower}" if lower != '0' else 'all versions')
    return ' || '.join(intervals)


def _osv_source_records(data, feed):
    """CVP-05: one `advisory:<id>` n_cve_source_record row per CVE the advisory names.

    Feed data only (OSV / GitHub Advisory sync), so these rows are platform
    data (see cve_record_service). An advisory whose id is itself a CVE names no
    advisory and writes no row.
    """
    from services.parsers.cve_payload import (cvss_entry, cwe_ids, cwe_list_stated, keep_present, parse_datetime,
                                              reference, version_from_vector)
    if not isinstance(data, dict):
        return []
    advisory_id = (data.get('id') or '').strip()
    if not advisory_id or advisory_id.upper().startswith('CVE-'):
        return []
    id_refs = list(data.get('aliases') or []) + list(data.get('related') or [])
    cves = sorted({a.strip().upper() for a in id_refs if isinstance(a, str) and a.strip().upper().startswith('CVE-')})
    if not cves:
        return []
    cvss = []
    for item in data.get('severity') or []:
        if isinstance(item, dict) and str(item.get('type', '')).upper().startswith('CVSS'):
            vector = str(item.get('score') or '')
            entry = cvss_entry(version=version_from_vector(vector, default=str(item.get('type'))[-1:] + '.0'),
                               score=None, vector=vector if vector.startswith('CVSS:') else '',
                               provider='ghsa' if advisory_id.startswith('GHSA-') else 'osv')
            if entry:
                cvss.append(entry)
    refs = []
    for item in data.get('references') or []:
        ref = reference(item.get('url') if isinstance(item, dict) else item,
                        type_=item.get('type', '') if isinstance(item, dict) else '')
        if ref and ref['url'] not in {r['url'] for r in refs}:
            refs.append(ref)
    db_spec = data.get('database_specific') or {}
    affected = []
    for aff in data.get('affected') or []:
        if not isinstance(aff, dict) or not isinstance(aff.get('package'), dict):
            continue
        name = (aff['package'].get('name') or '').strip()
        eco = (aff['package'].get('ecosystem') or '').strip()
        rng = _osv_range_text(aff.get('ranges'))
        if name and eco and rng:
            affected.append({'ecosystem': eco, 'package': name, 'range': rng[:500]})
    extra = {'feed': feed}
    if affected:
        extra['affected'] = affected[:50]
    record = {
        'title': (data.get('summary') or '').strip(),
        'description': (data.get('details') or '').strip(),
        'published_at': parse_datetime(data.get('published')),
        'modified_at': parse_datetime(data.get('modified')),
        'cvss': cvss,
        'cwe_ids': cwe_ids(db_spec.get('cwe_ids') if isinstance(db_spec, dict) else []),
        'reference_links': refs,
        'extra': extra,
    }
    # FREV-01 D2: a field the advisory has (its key exists) replaces the stored one, empty included (an advisory that
    # dropped a reference or a CWE drops it here); a key it lacks keeps the stored value. A date is sent only when it
    # parsed.
    present = {'extra'}
    present.update(name for name, key in (('title', 'summary'), ('description', 'details'), ('cvss', 'severity'),
                                          ('reference_links', 'references')) if isinstance(data.get(key), (str, list)))
    # An unreadable-only CWE list is no statement either (`cwe_list_stated`): the stored CWEs stay.
    if isinstance(db_spec, dict) and cwe_list_stated(db_spec.get('cwe_ids')):
        present.add('cwe_ids')
    out = []
    for cve in cves:
        row = keep_present({'cve': cve, 'source': f'advisory:{advisory_id}', **record}, present)
        if row:
            out.append(row)
    return out


#: CVP-12-F1: the bounds on what an OSV record's `details` and `aliases` may store. A malicious-package record can carry
#: several screens of source reports; a hostile or broken one, megabytes. Code constants: nobody tunes them.
OSV_DETAILS_MAX_CHARS = 32768
OSV_ALIASES_MAX = 50
OSV_ALIAS_MAX_CHARS = 100


def _bounded_details(text):
    """`text` (an OSV `details`, Markdown) cleaned and cut to `OSV_DETAILS_MAX_CHARS` at a boundary, or ''.

    NUL is dropped (PostgreSQL text cannot hold it). A longer text is cut at its last blank line, else its last line
    break, else its last space within the bound (a boundary in the first half of the bound is not taken, so a text
    with none is cut hard), and ends with an ellipsis line, so a reader sees it was cut.
    """
    if not isinstance(text, str):
        return ''
    text = text.replace('\x00', '').strip()
    if len(text) <= OSV_DETAILS_MAX_CHARS:
        return text
    head = text[:OSV_DETAILS_MAX_CHARS]
    floor = OSV_DETAILS_MAX_CHARS // 2
    for separator in ('\n\n', '\n', ' '):
        at = head.rfind(separator)
        if at >= floor:
            head = head[:at]
            break
    return head.rstrip() + '\n\n…'


def _bounded_aliases(data, advisory_id):
    """The record's own `aliases` (not `related`: those are not the same vulnerability): strings, trimmed, without the
    advisory's own id and duplicates, in the record's order, at most `OSV_ALIASES_MAX`, each at most
    `OSV_ALIAS_MAX_CHARS` (a longer one is not an id and is dropped)."""
    out = []
    aliases = data.get('aliases')
    for alias in aliases if isinstance(aliases, list) else []:
        if not isinstance(alias, str):
            continue
        alias = alias.replace('\x00', '').strip()
        if not alias or len(alias) > OSV_ALIAS_MAX_CHARS or alias == advisory_id or alias in out:
            continue
        out.append(alias)
        if len(out) >= OSV_ALIASES_MAX:
            break
    return out


def _osv_detail_row(data):
    """CVP-12-F1: `{'advisory_id', 'details', 'aliases'}` for the advisory page, or None when the record is no advisory
    (a CVE id has its own page, a withdrawn record none). A record with nothing to keep gives a row with both empty:
    the writer deletes the row an earlier version of it left.

    `details` is kept only for an advisory that names no CVE: one that does has its details in `n_cve_source_record`
    (`_osv_source_records`), and storing them twice would double the table for no reader. `aliases` are kept for
    every advisory (an advisory with one CVE and a GHSA alias shows both).
    """
    if not isinstance(data, dict) or not isinstance(data.get('id'), str):
        return None
    advisory_id = data['id'].strip()
    if not advisory_id or advisory_id.upper().startswith('CVE-') or _is_withdrawn(data):
        return None
    id_refs = list(data.get('aliases') or []) + list(data.get('related') or [])
    names_cve = any(isinstance(a, str) and a.strip().upper().startswith('CVE-') for a in id_refs)
    details = '' if names_cve else _bounded_details(data.get('details'))
    aliases = _bounded_aliases(data, advisory_id)
    return {'advisory_id': advisory_id[:50], 'details': details or None, 'aliases': aliases or None}


def _write_advisory_details(session, rows):
    """Upsert `rows` (`_osv_detail_row` results) into `n_advisory_detail`; a record that now has nothing to keep
    deletes its earlier row. By primary key, in key order (two ingests cannot deadlock)."""
    if not rows:
        return
    from models.native import NativeAdvisoryDetail
    from sqlalchemy.dialects.postgresql import insert as pg_insert
    latest = {row['advisory_id']: row for row in rows}
    keep = [latest[k] for k in sorted(latest) if latest[k]['details'] or latest[k]['aliases']]
    empty = sorted(k for k, row in latest.items() if not (row['details'] or row['aliases']))
    if keep:
        stmt = pg_insert(NativeAdvisoryDetail).values(keep)
        session.execute(stmt.on_conflict_do_update(
            index_elements=['advisory_id'],
            set_={'details': stmt.excluded.details, 'aliases': stmt.excluded.aliases,
                  'updated_at': datetime.now(timezone.utc)}))
    if empty:
        session.query(NativeAdvisoryDetail).filter(NativeAdvisoryDetail.advisory_id.in_(empty)).delete(
            synchronize_session=False)


def _upsert_advisory_batch(session, batch):
    """Upsert a chunk of advisory records with ON CONFLICT DO UPDATE.

    Returns the CVEs of this chunk that had no row in `n_advisory_intel` before it (FREV-01 K3: the findings of such a
    CVE may have been reviewed without any advisory). An empty set for an empty chunk.
    """
    if not batch:
        return set()
    from models.native import NativeAdvisoryIntel

    from services.advisory_ecosystems import canonical_ecosystem
    from services.advisory_identity import advisory_cve

    # Deduplicate within batch by unique key. Ecosystems are written canonical
    # (OSV's name): a record may name `pip`/`composer`/`rust`, and a row stored
    # under an alias is invisible to a reader asking for the canonical name --
    # fixing only the read side would bring the bug back on the next sync
    # (ADV-01).
    #
    # The key includes the vulnerable range: one package can have several
    # (one per release line), each with its own first patched version.
    deduped = {}
    for row in batch:
        # The CVE is written upper case, whatever the parser gave: readers compare the column as it is (no `upper()`).
        # Every row carries `published_at` (None when the source gave none), so one multi-row INSERT has one shape.
        row = dict(row, ecosystem=canonical_ecosystem(row['ecosystem']), cve=advisory_cve(row.get('cve')),
                   published_at=row.get('published_at'), affected_versions=row.get('affected_versions') or None)
        key = _advisory_row_key(row)
        if key in deduped:
            # SBOM-01-F2: two entries of one record for the same package and no range. Their lists add up; when one
            # of them has none, the row has none (its entry said nothing about versions).
            earlier = deduped[key].get('affected_versions')
            later = row['affected_versions']
            row['affected_versions'] = (earlier + [v for v in later if v not in earlier]
                                        if earlier and later else None)
        deduped[key] = row
    # Key order, so two writers of the same advisories (two archive ingests at
    # once) take row locks in the same order and cannot deadlock.
    items = [deduped[k] for k in sorted(deduped, key=lambda k: tuple('' if v is None else v for v in k))]

    # Read before the insert: after it, every CVE of the chunk has a row. One query on `ix_advisory_cve_eco_pkg`.
    chunk_cves = {row['cve'] for row in items if row['cve']}
    already_known = ({cve for (cve,) in session.query(NativeAdvisoryIntel.cve).filter(
        NativeAdvisoryIntel.cve.in_(sorted(chunk_cves))).distinct()} if chunk_cves else set())
    first_cves = chunk_cves - already_known

    now = datetime.now(timezone.utc)
    from sqlalchemy import func
    from sqlalchemy.dialects.postgresql import insert as pg_insert
    stmt = pg_insert(NativeAdvisoryIntel).values(items)
    stmt = stmt.on_conflict_do_update(
        constraint='uq_advisory_cve_package_range',
        set_={
            'first_patched_version': stmt.excluded.first_patched_version,
            'summary': stmt.excluded.summary,
            'advisory_url': stmt.excluded.advisory_url,
            'source': stmt.excluded.source,
            'updated_at': now,
            # SBOM-01 phase 2: the next full sync fills the rows stored before migration 245; a source that gives no
            # date never clears one already stored.
            'published_at': func.coalesce(stmt.excluded.published_at, NativeAdvisoryIntel.published_at),
            # SBOM-01-F2: the record's list as it is today (none is none: a list the source dropped is gone).
            'affected_versions': stmt.excluded.affected_versions,
        }
    )
    session.execute(stmt)

    # A batch carries every row of each (advisory, CVE) in it: the feeds add
    # whole records. Any other row of those pairs is one the source no longer
    # lists -- for example the single range-less row the parser wrote before it
    # kept every interval. The pair, not the advisory alone: a record's rows for
    # one CVE must not delete the rows of the advisory's other CVEs.
    #
    # FEED-ENRICH-01 part 2c: and the one rule beyond the pair. An advisory that gained a CVE since an earlier sync
    # left its `cve=''` row behind (a different pair, so the rule above never saw it). When the batch writes CVE rows
    # for an advisory's package, that advisory's `cve=''` rows of the same ecosystem and package are stale too.
    # Nothing else: another package's `cve=''` row, and a `cve=''` row of an advisory the batch gives no CVE, stay.
    keep = set(deduped)
    pairs = {(row['advisory_id'], row['cve']) for row in items}
    with_cve = {(row['advisory_id'], row['ecosystem'], row['package_name']) for row in items if row['cve']}
    advisory_ids = sorted({advisory_id for advisory_id, _ in pairs})
    stale = [
        r.id for r in session.query(
            NativeAdvisoryIntel.id, NativeAdvisoryIntel.advisory_id, NativeAdvisoryIntel.cve,
            NativeAdvisoryIntel.ecosystem, NativeAdvisoryIntel.package_name,
            NativeAdvisoryIntel.vulnerable_version_range,
        ).filter(NativeAdvisoryIntel.advisory_id.in_(advisory_ids)).order_by(NativeAdvisoryIntel.id)
        if ((r.advisory_id, r.cve) in pairs
            or (not r.cve and (r.advisory_id, r.ecosystem, r.package_name) in with_cve))
        and _advisory_row_key(r._asdict()) not in keep
    ]
    if stale:
        session.query(NativeAdvisoryIntel).filter(NativeAdvisoryIntel.id.in_(stale)).delete(
            synchronize_session=False)
    return first_cves


def _advisory_row_key(row):
    """The unique key of an n_advisory_intel row (uq_advisory_cve_package_range)."""
    return (row['advisory_id'], row['cve'], row['ecosystem'], row['package_name'],
            row.get('vulnerable_version_range'))


class AdvisoryRequeue:
    """FREV-01 K3: re-queue the AI review of findings that were reviewed with no advisory, once their CVE has one.

    The ingest calls `collect` after each committed chunk and `queue` once after its last commit; both are best effort
    and never raise (the advisory rows are committed already; a review that is not re-queued is retaken by a person or
    the next import). Which findings, the nightly cap and the gate live in `ai_review_service`
    (`findings_awaiting_advisory`, `queue_reviews_for_new_advisory_cves`). It runs inside the ingest's own claim (the
    scheduled `advisory_intel_fetch`, the feed apply, or an administrator's upload): no job of its own.
    """

    def __init__(self):
        self.finding_ids = []
        self._room = None            # how many more may still be queued tonight; None until first needed

    def collect(self, session, first_cves):
        if not first_cves:
            return
        try:
            from services import ai_review_service as ars
            if self._room is None:
                self._room = ars.advisory_requeue_room(session) if ars.should_trigger_ai_review() else 0
            room = self._room - len(self.finding_ids)
            if room <= 0:
                return
            held = set(self.finding_ids)
            self.finding_ids.extend(f for f in ars.findings_awaiting_advisory(session, first_cves, limit=room)
                                    if f not in held)
            del self.finding_ids[self._room:]
        except Exception:
            session.rollback()
            logger.warning("vuln_intel: advisory re-queue candidates not read", exc_info=True)

    def queue(self, session):
        if not self.finding_ids:
            return 0
        try:
            from flask import current_app
            from services import ai_review_service as ars
            queued = ars.queue_reviews_for_new_advisory_cves(current_app._get_current_object(), self.finding_ids)
            logger.info("vuln_intel: %d review(s) re-queued for findings whose CVE got its first advisory", queued)
            return queued
        except Exception:
            session.rollback()
            logger.warning("vuln_intel: advisory re-queue not queued (%d findings)", len(self.finding_ids),
                           exc_info=True)
            return 0


def ingest_advisory_file(stream_or_bytes, session, mode='manual', uploaded_by_id=None):
    """Parse and ingest OSV / GitHub Advisory package evidence from a zip or json, given as bytes or a file object.

    A zip is streamed (INT-02-F5): see `_seekable_advisory_input`. The `advisory_withdrawn` ingest-log row is written
    only when the ingest deleted rows.

    Raises `UnreadableAdvisoryInput` for an input that is not a readable zip, gzip or JSON, for a member that does not
    decompress, and for an input over `ADVISORY_INPUT_MAX_BYTES` / `ADVISORY_MEMBER_MAX_BYTES`. A member whose JSON is
    merely malformed is skipped, logged at warning and counted in the result's `skipped_members`. A database error is
    raised with the session rolled back, wherever in the ingest it came from. Batches flushed before a failure stay
    committed: an input that fails half way is partly applied.
    """
    from models.native import NativeVulnIntelIngestLog

    processed = 0
    batch = []
    records = []
    details = []
    touched_ghsa = set()
    withdrawn_ids = set()
    batch_size = 500
    # FREV-01 K3: findings whose CVE got its first advisory row in this ingest and whose latest AI review found the
    # evidence insufficient. Collected per chunk (never the CVEs themselves) and capped, so a first full load of the
    # table keeps this small; queued after the ingest's last commit.
    requeue = AdvisoryRequeue()

    def flush():
        nonlocal batch, processed, records, details
        if batch:
            touched_ghsa.update(row['advisory_id'] for row in batch if row['advisory_id'].startswith('GHSA-'))
            try:
                first_cves = _upsert_advisory_batch(session, batch)
                processed += len(batch)
                batch = []
                session.commit()
                requeue.collect(session, first_cves)
            except SQLAlchemyError:
                # A database error is not a member's parse problem: the transaction is aborted, so roll back and let
                # the caller see it. Nothing below it (member loop, archive open) may take it for a bad member.
                session.rollback()
                raise
        if records:
            # CVP-05: the advisory itself, per CVE, in its own short transaction
            # after the package rows (the page merges it with scanner rows).
            # Best effort: a failure here must not lose the package rows above.
            from services.cve_record_service import upsert_source_records
            try:
                upsert_source_records(session, records)
                session.commit()
            except Exception:
                session.rollback()
                logger.warning("vuln_intel: advisory CVE records not written (%d)", len(records), exc_info=True)
            records = []
        if details:
            # CVP-12-F1: the details text and aliases the advisory page shows, in their own short transaction and best
            # effort like the CVE records above: the package rows are what automation reads and are committed already.
            try:
                _write_advisory_details(session, details)
                session.commit()
            except Exception:
                session.rollback()
                logger.warning("vuln_intel: advisory details not written (%d)", len(details), exc_info=True)
            details = []

    def add(rec):
        if _is_withdrawn(rec):
            advisory_id = str(rec.get('id') or '').strip()
            if advisory_id:
                withdrawn_ids.add(advisory_id)
            return
        batch.extend(_parse_osv_record(rec))
        if isinstance(rec, dict):
            # CVP-05 is best effort, as its write in `flush()` is: a record whose CVE payload cannot be read loses
            # that payload only, never the package rows of the record or of the rest of the input. No database
            # work happens here, so there is nothing to roll back.
            try:
                records.extend(_osv_source_records(
                    rec, 'github_advisory' if str(rec.get('id', '')).startswith('GHSA-') else 'osv'))
            except Exception:
                logger.warning("vuln_intel: advisory CVE record of %r not read", str(rec.get('id', ''))[:80],
                               exc_info=True)
            try:
                detail = _osv_detail_row(rec)
                if detail:
                    details.append(detail)
            except Exception:
                logger.warning("vuln_intel: advisory details of %r not read", str(rec.get('id', ''))[:80],
                               exc_info=True)
        if len(batch) >= batch_size or len(records) >= batch_size or len(details) >= batch_size:
            flush()

    # INT-02-F5: members are read one at a time from a file, parsed and flushed in batches of `batch_size`; neither
    # the archive nor its parsed records are ever held whole.
    skipped_members = 0
    with ExitStack() as stack:
        source = _seekable_advisory_input(stream_or_bytes, stack)
        # Case 1: Zip file containing OSV JSONs
        if source.read(4) == b'PK\x03\x04':
            source.seek(0)
            try:
                zf = stack.enter_context(zipfile.ZipFile(source))
                members = [info for info in zf.infolist()
                           if info.filename.endswith('.json') and not info.filename.startswith('__MACOSX')]
            except SQLAlchemyError:
                raise
            except Exception as e:
                logger.error("vuln_intel: failed to open OSV zip archive: %s", e)
                raise UnreadableAdvisoryInput('not_a_zip') from e
            for info in members:
                data = _read_zip_member(zf, info)         # a damaged or oversized member fails the whole input
                try:
                    record = json.loads(data.decode('utf-8', errors='replace'))
                    for rec in (record if isinstance(record, list) else [record]):
                        add(rec)
                except SQLAlchemyError:
                    raise
                except Exception as e:
                    skipped_members += 1
                    logger.warning("vuln_intel: skipped OSV member %r in the zip, it did not parse: %s",
                                   info.filename, e)
        else:
            # Case 2: JSON file or string
            source.seek(0)
            text = source.read(ADVISORY_MEMBER_MAX_BYTES + 1)
            if len(text) > ADVISORY_MEMBER_MAX_BYTES:
                raise UnreadableAdvisoryInput('member_too_large')
            try:
                record = json.loads(text.decode('utf-8', errors='replace'))
            except ValueError as e:                       # not JSON at all: an HTML page, a cut-off file
                logger.error("vuln_intel: failed to parse OSV JSON input: %s", e)
                raise UnreadableAdvisoryInput('not_json') from e
            try:
                for rec in (record if isinstance(record, list) else [record]):
                    add(rec)
            except SQLAlchemyError:
                raise
            except Exception as e:
                logger.error("vuln_intel: failed to read OSV JSON input: %s", e)
                raise UnreadableAdvisoryInput('not_json') from e

    flush()

    try:
        # K14: a withdrawn record deletes what an earlier version of it left. After the upserts, so a record that is
        # both in the file and withdrawn cannot be brought back by the same ingest.
        deleted, affected_findings = _delete_withdrawn_advisories(session, withdrawn_ids)

        session.add(NativeVulnIntelIngestLog(
            source='advisory', mode=mode, uploaded_by_id=uploaded_by_id, record_count=processed
        ))
        if deleted:
            # Its own row: `record_count` of the row above stays "package mappings written".
            session.add(NativeVulnIntelIngestLog(
                source='advisory_withdrawn', mode=mode, uploaded_by_id=uploaded_by_id, record_count=deleted
            ))
        session.commit()

        logger.info("vuln_intel: Advisory ingest (%s) processed %s package mappings, %s withdrawn advisory(ies) "
                    "deleted %s, %s member(s) skipped.", mode, processed, len(withdrawn_ids), deleted, skipped_members)
        resolved = _refresh_resolved_cves(session, touched_ghsa | {a for a in withdrawn_ids if a.startswith('GHSA-')})
        _recompute_withdrawn_verdicts(session, affected_findings)
        requeue.queue(session)
    except SQLAlchemyError:
        # The withdrawn delete, the closing commit or a recompute failed: the transaction is aborted. Roll back so a
        # caller that keeps the session (a route, the feed apply) finds it usable, whatever it does with the error.
        session.rollback()
        raise
    return {'processed': processed, 'updated': processed, 'resolved_findings': resolved,
            'withdrawn': len(withdrawn_ids), 'deleted': deleted, 'skipped_members': skipped_members}


def _delete_withdrawn_advisories(session, advisory_ids):
    """Delete every n_advisory_intel row, and the `advisory:<id>` n_cve_source_record rows, of `advisory_ids`. Returns (rows deleted, ids of findings to re-judge).

    The findings are those whose stored verdict names one of the advisories or is about one of its CVEs, read
    before the delete. Committed here so the rows are gone even if the recompute after it fails.
    """
    if not advisory_ids:
        return 0, set()
    from models.native import NativeAdvisoryIntel, NativeFindingAdvisoryVerdict
    from sqlalchemy import Text, cast, or_

    ids = sorted(advisory_ids)
    deleted = 0
    findings = set()
    for start in range(0, len(ids), 200):
        chunk = ids[start:start + 200]
        cves = {c for (c,) in session.query(NativeAdvisoryIntel.cve)
                .filter(NativeAdvisoryIntel.advisory_id.in_(chunk)).distinct() if c}
        conditions = [cast(NativeFindingAdvisoryVerdict.advisory_ids, Text).like(f'%"{a}"%') for a in chunk]
        if cves:
            conditions.append(NativeFindingAdvisoryVerdict.cve.in_(sorted(cves)))
        findings.update(fid for (fid,) in session.query(NativeFindingAdvisoryVerdict.finding_id)
                        .filter(or_(*conditions)))
        deleted += session.query(NativeAdvisoryIntel).filter(
            NativeAdvisoryIntel.advisory_id.in_(chunk)).delete(synchronize_session=False)
    # One statement for all ids (the table's only index is (cve, source), so each statement scans it), in the same
    # transaction as the package rows. The CVE page merges every row of a CVE, so a withdrawn advisory's old text,
    # scores and ranges would otherwise keep showing there. Scanner rows and `osv_scanner:<id>` rows are untouched.
    from models.native import NativeAdvisoryDetail, NativeCveSourceRecord
    records = session.query(NativeCveSourceRecord).filter(
        NativeCveSourceRecord.source.in_([f'advisory:{a}' for a in ids])).delete(synchronize_session=False)
    # CVP-12-F1: and the details text and aliases the advisory page shows.
    session.query(NativeAdvisoryDetail).filter(
        NativeAdvisoryDetail.advisory_id.in_(ids)).delete(synchronize_session=False)
    session.commit()
    if records:
        logger.info("vuln_intel: deleted %s CVE source record(s) of withdrawn advisories.", records)
    return deleted, findings


def _recompute_withdrawn_verdicts(session, finding_ids):
    """Re-judge the findings that leaned on a withdrawn advisory, with the daily sweep's own recompute.

    Never raises: the delete has already committed, and the next daily sweep recomputes every finding anyway.
    """
    if not finding_ids:
        return
    try:
        from services.advisory_verdict_service import recompute_advisory_verdicts
        recompute_advisory_verdicts(session=session, finding_ids=sorted(finding_ids))
    except Exception:
        session.rollback()
        logger.warning("vuln_intel: verdicts of withdrawn advisories not recomputed (%d findings)",
                       len(finding_ids), exc_info=True)


def _refresh_resolved_cves(session, ghsa_ids):
    """ADV-12: re-resolve the GHSA-only findings of the advisories this ingest touched, and rescore those that changed.

    A GHSA often gets its CVE days after it is published, so the CVE a finding resolved to at import (or none) goes
    stale with the next sync. Scoped to the ingest's own advisories; a finding is rescored only when its resolved CVE
    actually changed. Never raises: the ingest itself has already committed.
    """
    if not ghsa_ids:
        return 0
    try:
        from services.advisory_identity import refresh_resolved_cves
        changed = refresh_resolved_cves(session, ghsa_ids)
        session.commit()
    except Exception:
        session.rollback()
        logger.warning("vuln_intel: re-resolving GHSA-only findings failed", exc_info=True)
        return 0
    if changed:
        cves = sorted({c for pair in changed.values() for c in pair if c})
        _recompute_findings_for_cves(cves, session, finding_ids=set(changed))
        logger.info("vuln_intel: advisory ingest changed the resolved CVE of %s GHSA-only finding(s).", len(changed))
    return len(changed)


#: INT-02-F5: why one ecosystem's download or ingest failed, as a fixed class. The exception's own text (it can carry a
#: URL, a SQL statement with its parameters) goes to the log only; Job Health and any page show the class.
ECOSYSTEM_FAILURE_CLASSES = ('timeout', 'network', 'http_status', 'database', 'unreadable', 'other')


def _ecosystem_failure_class(exc):
    """The fixed class of the failure of one ecosystem's download and ingest."""
    import zipfile
    import requests
    from sqlalchemy.exc import SQLAlchemyError

    if isinstance(exc, requests.Timeout):
        return 'timeout'
    if isinstance(exc, requests.HTTPError):
        return 'http_status'
    if isinstance(exc, requests.RequestException):
        return 'network'
    if isinstance(exc, SQLAlchemyError):
        return 'database'
    if isinstance(exc, (zipfile.BadZipFile, ValueError)):
        return 'unreadable'
    return 'other'


def fetch_and_ingest_advisories(session, settings_service=None, ecosystems=None):
    """Connected-deployment path: download OSV bulk dumps for ecosystems and ingest. Refused while the intel feed is
    on (``refuse_in_feed_mode``).

    Returns `{'processed': n, 'ecosystems': {name: count}, 'failed': {name: failure class}}`. An ecosystem that fails
    is recorded in `failed` (a class from ECOSYSTEM_FAILURE_CLASSES, never exception text); the next ecosystems still
    run. A caller that schedules this reports the failed ones (`intel_chain_service`).

    A failed ecosystem is partly applied, not rolled back whole: the session is rolled back (the batch in flight is
    lost), but batches committed before the failure stay, and the withdrawn clean-up of that ecosystem did not run.
    Tomorrow's run repeats it. An archive that is not readable (`UnreadableAdvisoryInput`: a truncated or non-zip body,
    a member that does not decompress, an over-size body) and a download that yields no package mapping at all are
    `unreadable`. A 404 is neither: the ecosystem has no archive, and is left out of both `ecosystems` and `failed`.
    """
    import requests
    refuse_in_feed_mode(settings_service)

    if not ecosystems:
        if settings_service:
            configured = settings_service.get('VULN_INTEL_ADVISORY_ECOSYSTEMS')
            if configured:
                ecosystems = [e.strip() for e in configured.split(',') if e.strip()]
    if not ecosystems:
        ecosystems = DEFAULT_ADVISORY_ECOSYSTEMS

    base_url = (settings_service.get('VULN_INTEL_OSV_BASE_URL') if settings_service else None) or DEFAULT_OSV_BASE_URL
    total_processed = 0
    results_by_eco = {}
    failed_by_eco = {}

    for eco in ecosystems:
        canonical_name = osv_ecosystem_name(eco)

        url = f"{base_url.rstrip('/')}/{canonical_name}/all.zip"
        try:
            logger.info("vuln_intel: Fetching OSV advisory dump for %s from %s...", canonical_name, url)
            with requests.get(url, timeout=180, headers={'User-Agent': product_identity.THREAT_INTEL_USER_AGENT},
                              stream=True) as resp:
                if resp.status_code == 404:
                    logger.warning("vuln_intel: OSV ecosystem archive not found (404) at %s", url)
                    continue
                resp.raise_for_status()
                # INT-02-F5: the body goes to a spooled temporary file in chunks, never into memory whole.
                with tempfile.SpooledTemporaryFile(max_size=ADVISORY_SPOOL_BYTES) as dump:
                    downloaded = 0
                    for chunk in resp.iter_content(_COPY_CHUNK):
                        downloaded += len(chunk)
                        if downloaded > ADVISORY_INPUT_MAX_BYTES:
                            raise UnreadableAdvisoryInput('too_large')
                        dump.write(chunk)
                    dump.seek(0)
                    res = ingest_advisory_file(dump, session, mode='auto')
            count = res.get('processed', 0)
            if not count:
                # A full ecosystem dump holds thousands of records: none read means the body was not the archive.
                raise UnreadableAdvisoryInput('no_records')
            total_processed += count
            results_by_eco[canonical_name] = count
            logger.info("vuln_intel: Ingested %s mappings for %s.", count, canonical_name)
        except Exception as exc:
            logger.warning("vuln_intel: Failed to fetch/ingest OSV advisory for %s: %s", canonical_name, exc)
            # A database error leaves the session in an aborted transaction; the next ecosystem needs a clean one.
            session.rollback()
            failed_by_eco[canonical_name] = _ecosystem_failure_class(exc)

    return {'processed': total_processed, 'ecosystems': results_by_eco, 'failed': failed_by_eco}


_advisory_fetch_lock = threading.Lock()
_advisory_fetch_in_progress = False


def is_advisory_fetch_in_progress() -> bool:
    """Return True if a background OSV advisory fetch is currently running."""
    return _advisory_fetch_in_progress


def trigger_async_advisory_fetch(app, settings_service=None):
    """
    Triggers OSV advisory fetch in a background thread to prevent HTTP gateway timeouts.
    Returns (success: bool, message: str).
    """
    global _advisory_fetch_in_progress
    try:
        refuse_in_feed_mode(settings_service)
    except AdminInputError as exc:
        return False, exc.user_message()
    with _advisory_fetch_lock:
        if _advisory_fetch_in_progress:
            return False, gettext('An OSV advisory sync is already running in the background.')
        _advisory_fetch_in_progress = True

    def _worker(app_obj):
        global _advisory_fetch_in_progress
        with app_obj.app_context():
            from models import db
            try:
                logger.info("vuln_intel: Background manual advisory fetch started.")
                res = fetch_and_ingest_advisories(db.session, settings_service)
                logger.info("vuln_intel: Background manual advisory fetch finished: %s processed.", res.get('processed'))
                if res.get('failed'):
                    logger.warning("vuln_intel: Background manual advisory fetch: failed ecosystems %s.",
                                   ', '.join(f'{eco} ({why})' for eco, why in sorted(res['failed'].items())))
            except Exception as exc:
                logger.error("vuln_intel: Background manual advisory fetch failed: %s", exc, exc_info=True)
            finally:
                with _advisory_fetch_lock:
                    _advisory_fetch_in_progress = False
                db.session.remove()

    thread = threading.Thread(target=_worker, args=(app,), daemon=True, name='advisory_fetch_worker')
    thread.start()
    return True, gettext('OSV Advisory sync started in the background. Large archives (npm, etc.) may take 1-2 minutes; '
                         'refresh this page shortly to see updated counts.')
