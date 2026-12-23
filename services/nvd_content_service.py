"""CVP-11 C and D: NVD's content of a CVE (description, CVSS, CWE, dates, status, references), kept for the CVE page.

Plan: internal plan CVP-11 (options C + D, owner decision 2026-10-22). The CPE
check's NVD store (`n_nvd_cve`, `services/nvd_cve_service.py`) keeps what NVD says a CVE applies to and drops the rest;
a CVE no scanner reported and no advisory or KEV entry names therefore had an empty page (CVE-2026-91403, 2026-10-21).
This module keeps the rest, per source, in `n_cve_source_record` under the source `nvd` (`cve_record_service.
upsert_nvd_records`, the one writer), and the page merges it like any other source (`cve_record_service.merge`).
CNA-PKG-01 additionally retains original NVD applicability for approved installed package mappings; inferred
package ranges are read only by Inventory Watch, never written as advisories or CPE-check facts.

Two ways in, one writer:

- **C. The nightly sync** (`run_nvd_content_sync`, the last step of the threat intel chain), while
  NVD_CVE_CONTENT_SYNC_ENABLED is on (off by default). Its scope (organizer decision 2026-10-22, CVP-11 open question
  1 (b)) is every CVE NVD published in the last 12 months, every KEV-listed CVE, every CVE a finding names (open or
  closed: the page shows content from both) and every CVE already held:
  - The first fill reads by `published` window (`pubStartDate`/`pubEndDate`, at most 119 days a window, 2,000 records
    a page) from 12 months before the first run up to it (`n_nvd_content_state.backfill_from`/`backfill_until`,
    migration 242). Every record those windows return is published in that span and is stored.
  - After the fill, NVD's changes are read by `lastModified` window (`lastModStartDate`/`lastModEndDate`) from the
    stored cursor (`cursor_at`, which the first run sets to its own time, so nothing changed during the fill is
    missed) with an hour of overlap. A record a change window returns is stored only when its CVE is in scope
    (`_in_scope`: published within 12 months, KEV-listed, finding-linked or already held); the others are skipped and
    counted (`out_of_scope`). A change "modified in the last 12 months" alone is not in scope: in October 2026 that
    was most of NVD (383,465 records against 97,931 published, plan §7).
  - The KEV and finding-linked CVEs not held yet are asked for by id, 100 per request, with at most half of the run's
    requests. An id NVD does not return is noted in `missing` and asked again after a week, so a reserved or unknown
    id does not cost a request every night.
  - A run has a page budget (`MAX_REQUESTS_PUBLIC`/`MAX_REQUESTS_WITH_KEY`) and a time budget (`RUN_SECONDS`). A window
    left unfinished is resumed the next night from its stored `window_index`, so the first fill takes a few nights.
    NVD's paging has no snapshot: a record NVD changes again while a change window is read leaves it (a later window
    reads it), and the ones after it move up. A total that falls between two reads therefore moves the index back by
    the difference before reading on, so nothing is skipped; a total that grows restarts the window.
  - It steps aside while the intel feed carries an `nvd-cve` section, as the CPE check's sync does (an installation on
    the feed contacts no other data source, INT-09). The feed's section does not carry the content yet (CVP-11 option
    A, planned).
- **D. Fetch from NVD** (`fetch_one`, the CVE page's button for admin and sec_admin): the one CVE now, through the same
  writer, behind the same switch and the same feed rule, at most once per CVE every `FETCH_COOLDOWN_SECONDS` across
  every worker (`job_claim_service.claim_interval`), with an audit row for every request it sends.

Failures (`nvd_cve_service.NvdApiError`): a failed read is never "NVD has nothing". A failed request ends the run's
reading and stores nothing for it; what earlier pages stored stays, and the window index stays where the last stored
page left it. A run whose every request failed raises, so Job Health shows it.

Retention: an `nvd` row leaves the store when it is out of scope for good: NVD's `published` older than 12 months (or
unknown), the CVE neither KEV-listed nor named by a finding, and the row not written in the last 30 days (a CVE a
person fetched by hand stays at least that long; "already held" keeps a row current, not forever). The pass runs once
a week, only after the change walk has caught up, and deletes at most `PRUNE_BATCH` rows a run. A pruned CVE comes back
by id when a finding names it or KEV lists it.

The NVD API, as read on 2026-10-22 (the record of CVE-2026-91403 and of CVE-2021-44228, plan §7): `descriptions[]`
`{lang, value}`; `metrics.cvssMetricV40/V31/V30/V2[]` `{source, type: Primary|Secondary, cvssData: {version,
vectorString, baseScore, baseSeverity}}` (V2's `baseSeverity` sits beside `cvssData`; other metric kinds such as
`ssvcV203` carry no `cvssData` and are skipped; `type` may be missing); `weaknesses[]` `{source, type, description[]
{lang, value}}` (`NVD-CWE-noinfo` and `NVD-CWE-Other` are not CWE ids); `references[]` `{url, source, tags?}`;
`published`, `lastModified`, `vulnStatus`, `sourceIdentifier`. A CVE NVD has only received carries the CNA's metric
as `Primary`.
"""
import json
import logging
import re
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from services import nvd_cve_service as nvd
from services.cve_record_service import NVD_SOURCE
from services.job_health_service import JobHealthMessage

logger = logging.getLogger(__name__)

JOB_NAME = 'nvd_cve_content_sync'
SWITCH = 'NVD_CVE_CONTENT_SYNC_ENABLED'

# -- code constants, not settings (nobody tunes them) ----------------------------------------------------------------
SCOPE_DAYS = 365                     # "published in the last 12 months"
#: Requests a run may make: pages of 2,000 records and id batches of 100. NVD's own pace rules stay the client's
#: (`nvd_cve_service.PACE_SECONDS_*`); the time budget below usually ends a first-fill night first.
MAX_REQUESTS_PUBLIC = 40
MAX_REQUESTS_WITH_KEY = 120
#: The run's wall-clock budget. The step is the chain's last, so nothing waits for it; the chain's second pass (an hour
#: later) finds every step claimed. On 2026-10-22 a 2,000-record page of 3,636,342 bytes took 73 s; a page of the
#: large 2026 window is 14,878,573 bytes (its Content-Length). CVP-11-F1 measures the real nightly throughput.
RUN_SECONDS = 30 * 60
#: requests' read timeout (between bytes); the CPE sync's 60 s is tight for those pages.
REQUEST_TIMEOUT = 120
IDS_SHARE = 0.5                      # at most this share of a run's requests goes to the by-id fill
MAX_RETRIES = 2                      # broken page transfers a run asks again for (never a 4xx)
MIN_WINDOW = timedelta(minutes=10)   # a cursor this close to now is caught up
MISSING_RETRY_DAYS = 7
MAX_MISSING_KEPT = 20_000
PRUNE_GRACE_DAYS = 30
PRUNE_EVERY_DAYS = 7
PRUNE_BATCH = 5000
FETCH_COOLDOWN_SECONDS = 300
#: Bounds on what one record stores (NVD's own fields are longer only in pathological records).
MAX_DESCRIPTION = 16_000
MAX_CVSS = 12
MAX_REFERENCES = 60
MAX_URL = 2000
MAX_TAGS = 8

_METRIC_KEYS = (('cvssMetricV40', '4.0'), ('cvssMetricV31', '3.1'), ('cvssMetricV30', '3.0'), ('cvssMetricV2', '2.0'))
#: Text PostgreSQL refuses (NUL, in text and in JSONB) and the other control characters; newlines and tabs stay.
_CONTROL = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _clean(value, limit):
    if not isinstance(value, str):
        return ''
    return _CONTROL.sub('', value).strip()[:limit]


# -- reducing one NVD record -----------------------------------------------------------------------------------------

def _english(descriptions):
    for item in descriptions if isinstance(descriptions, list) else []:
        if isinstance(item, dict) and str(item.get('lang') or '').lower().startswith('en'):
            text = _clean(item.get('value'), MAX_DESCRIPTION)
            if text:
                return text
    return ''


def _metrics(metrics):
    """[cvss entry] (`cve_payload.cvss_entry` plus `nvd_type`), newest CVSS version first, at most MAX_CVSS."""
    from services.parsers.cve_payload import cvss_entry, provider_from_nvd_source
    out = []
    if not isinstance(metrics, dict):
        return out
    for key, version in _METRIC_KEYS:
        for metric in metrics.get(key) if isinstance(metrics.get(key), list) else []:
            if not isinstance(metric, dict) or not isinstance(metric.get('cvssData'), dict):
                continue
            data = metric['cvssData']
            severity = data.get('baseSeverity') or metric.get('baseSeverity')
            entry = cvss_entry(version=_clean(str(data.get('version') or version), 8) or version,
                               score=data.get('baseScore'), vector=_clean(data.get('vectorString'), 300),
                               provider=_clean(provider_from_nvd_source(metric.get('source')), 200),
                               severity=severity if isinstance(severity, str) else '')
            if entry is None:
                continue
            if metric.get('type') in ('Primary', 'Secondary'):
                entry['nvd_type'] = metric['type']
            out.append(entry)
            if len(out) >= MAX_CVSS:
                return out
    return out


def _weaknesses(weaknesses):
    from services.parsers.cve_payload import cwe_ids
    values = []
    for item in weaknesses if isinstance(weaknesses, list) else []:
        for desc in (item.get('description') if isinstance(item, dict) else None) or []:
            if isinstance(desc, dict) and isinstance(desc.get('value'), str):
                values.append(desc['value'])
    return cwe_ids(values)


def _references(references):
    """([reference], how many http(s) references NVD lists): de-duplicated by URL, at most MAX_REFERENCES."""
    from services.parsers.cve_payload import reference
    out, seen = [], set()
    for item in references if isinstance(references, list) else []:
        if not isinstance(item, dict):
            continue
        url = _clean(item.get('url'), MAX_URL + 1)
        if not url or len(url) > MAX_URL or url in seen:
            continue
        tags = [_clean(t, 60) for t in (item.get('tags') if isinstance(item.get('tags'), list) else [])][:MAX_TAGS]
        entry = reference(url, '', [t for t in tags if t])
        if entry is None:
            continue
        seen.add(url)
        out.append(entry)
    return out[:MAX_REFERENCES], len(out)


def content_record(cve):
    """The `nvd` source record of one NVD API 2.0 `cve` object, or None when it is not one."""
    if not isinstance(cve, dict):
        return None
    cve_id = nvd.normal_cve(cve.get('id'))
    if cve_id is None:
        return None
    description = _english(cve.get('descriptions'))
    references, total = _references(cve.get('references'))
    extra = {'vuln_status': _clean(cve.get('vulnStatus'), 40),
             'source_identifier': _clean(cve.get('sourceIdentifier'), 200)}
    if description:
        extra['description_provider'] = 'nvd'
    if total > len(references):
        extra['references_total'] = total
    return {'cve': cve_id, 'source': NVD_SOURCE, 'description': description or None,
            'published_at': nvd._parse_time(cve.get('published')),
            'modified_at': nvd._parse_time(cve.get('lastModified')),
            'cvss': _metrics(cve.get('metrics')) or None, 'cwe_ids': _weaknesses(cve.get('weaknesses')) or None,
            'reference_links': references or None, 'extra': {k: v for k, v in extra.items() if v} or None}


def _write(session, cves, mappings=None):
    """Reduce and store NVD `cve` objects. Returns (written, skipped)."""
    from services.cve_record_service import upsert_nvd_records
    rows = [row for row in map(content_record, cves) if row is not None]
    from services.cna_package_service import store_records
    store_records(session, cves, mappings)
    return upsert_nvd_records(session, rows), len(cves) - len(rows)


# -- settings and the client -----------------------------------------------------------------------------------------

def content_sync_enabled(settings):
    """NVD_CVE_CONTENT_SYNC_ENABLED: off until an admin turns it on (CVP-11)."""
    from services.setting_registry import default_of
    from services.settings_service import parse_bool
    default = default_of(SWITCH)
    return parse_bool(settings.get(SWITCH), default, key=SWITCH) if settings else default


def content_client(settings, *, max_requests=None):
    """The NVD client with this module's budgets and timeout; NVD_API_KEY when one is set (the CPE sync's key)."""
    key = (settings.get('NVD_API_KEY') if settings else None) or ''
    budget = max_requests or (MAX_REQUESTS_WITH_KEY if key.strip() else MAX_REQUESTS_PUBLIC)
    return nvd.NvdClient(api_key=key, max_requests=budget, timeout=REQUEST_TIMEOUT)


# -- scope -----------------------------------------------------------------------------------------------------------

def scope_cves(session):
    """The KEV-listed CVEs and every CVE a finding names (open or closed), canonical, sorted. The 12-month part of the
    scope is the windows' own (`sync`). `n_finding.cve` is read as stored (DISTINCT over `ix_n_finding_cve`) and
    upper-cased here."""
    from models.native import NativeFinding, NativeVulnIntel
    found = {cve for (cve,) in session.query(NativeVulnIntel.cve).filter(NativeVulnIntel.kev_listed.is_(True)).all()}
    found.update(cve for (cve,) in session.query(NativeFinding.cve)
                 .filter(NativeFinding.cve.isnot(None), NativeFinding.cve != '').distinct().all())
    return sorted({c for c in (nvd.normal_cve(cve) for cve in found) if c})


def held_cves(session, cves):
    """Which of `cves` have an `nvd` row (`uq_cve_source_record`)."""
    from models.native import NativeCveSourceRecord as Record
    held = set()
    cves = list(cves)
    for offset in range(0, len(cves), 1000):
        held.update(cve for (cve,) in session.query(Record.cve).filter(
            Record.source == NVD_SOURCE, Record.cve.in_(cves[offset:offset + 1000])).all())
    return held


# -- the sync --------------------------------------------------------------------------------------------------------

class NvdContentSyncFailed(JobHealthMessage):
    """Every NVD request of the run failed."""


def _state(session):
    """The one state row, created on the first run."""
    from sqlalchemy.dialects.postgresql import insert
    from models.native import NativeNvdContentState as State
    session.execute(insert(State.__table__).values(id=1, window_index=0, updated_at=_now())
                    .on_conflict_do_nothing(index_elements=['id']))
    return session.get(State, 1)


def _log_failure(exc):
    logger.warning('NVD content sync: request failed (%s%s)', exc.code,
                   f', NVD says: {exc.message}' if exc.message else '')


def _retryable(exc):
    """A broken transfer or NVD's own 5xx; never a 4xx (a 403 is NVD's rate limit)."""
    return exc.code == 'network_error' or (exc.status or 0) >= 500


def _failed(exc, stats):
    """Count and log a failed window read, then raise it: the run's reading ends there."""
    stats['failed_requests'] += 1
    _log_failure(exc)
    raise exc


class _Budget:
    """The run's time budget, checked before each request (the client checks the request count)."""

    def __init__(self, deadline, clock):
        self.deadline, self.clock = deadline, clock

    def check(self):
        if self.deadline is not None and self.clock() >= self.deadline:
            raise nvd.RequestBudgetSpent()


def _fill_ids(session, client, budget, ids, missing, stats, today, mappings=None):
    """Ask for `ids` by id, 100 a request, until the by-id share of the budget is used. A batch NVD refuses (400/404:
    an id it has not received) is split until the refused id stands alone; that id is noted in `missing`, as is an id
    a 200 did not return. Any other failure raises."""
    limit = max(1, int(client.max_requests * IDS_SHARE))

    def fetch(batch):
        if stats['id_requests'] >= limit:
            raise _IdShareSpent()
        budget.check()
        stats['id_requests'] += 1
        try:
            data = client.by_ids(batch)
        except nvd.NvdApiError as exc:
            stats['failed_requests'] += 1
            _log_failure(exc)
            if exc.status in (400, 404):
                if len(batch) > 1:
                    half = len(batch) // 2
                    fetch(batch[:half])
                    fetch(batch[half:])
                else:
                    stats['refused'] += 1
                    missing[batch[0]] = today
                return
            raise
        stats['ok_requests'] += 1
        wanted = set(batch)
        cves = [cve for cve in nvd._cves_of(data) if nvd.normal_cve(cve.get('id')) in wanted]
        written, skipped = _write(session, cves, mappings=mappings)
        stats['written'] += written
        stats['skipped'] += skipped
        returned = {nvd.normal_cve(cve.get('id')) for cve in cves}
        for cve in wanted:
            if cve in returned:
                missing.pop(cve, None)
            else:
                missing[cve] = today
                stats['missing'] += 1
        session.commit()

    try:
        for offset in range(0, len(ids), nvd.CVE_IDS_PER_REQUEST):
            fetch(ids[offset:offset + nvd.CVE_IDS_PER_REQUEST])
    except _IdShareSpent:
        stats['ids_left'] = True


class _IdShareSpent(Exception):
    """The by-id fill used its share of the run's requests; the windows get the rest."""


PUBLISHED, MODIFIED = 'published', 'modified'


def _next_window(state, now):
    """(kind, start, end) of the next window to read, or None when the change walk is caught up. The first call starts
    the fill: 12 months of `published` windows up to `now`, and the change cursor at `now`."""
    if state.backfill_until is None:
        state.backfill_from = now - timedelta(days=SCOPE_DAYS)
        state.backfill_until = now
        state.cursor_at = now
    if state.backfill_cursor is None or state.backfill_cursor < state.backfill_until:
        start = state.backfill_cursor or state.backfill_from
        return PUBLISHED, start, min(start + timedelta(days=nvd.WINDOW_MAX_DAYS), state.backfill_until)
    start = state.cursor_at - nvd.WINDOW_OVERLAP
    if now - start <= MIN_WINDOW + nvd.WINDOW_OVERLAP:
        return None
    return MODIFIED, start, min(start + timedelta(days=nvd.WINDOW_MAX_DAYS), now)


def _in_scope(session, rows, now, wanted):
    """The rows of a change window whose CVE is in scope: published within 12 months, KEV-listed or finding-linked
    (`wanted`), or already held (one query per page, `uq_cve_source_record`)."""
    cutoff = now - timedelta(days=SCOPE_DAYS)

    def plainly(row):
        return (row['published_at'] is not None and row['published_at'] >= cutoff) or row['cve'] in wanted

    unknown = [row['cve'] for row in rows if not plainly(row)]
    held = held_cves(session, unknown) if unknown else set()
    return [row for row in rows if plainly(row) or row['cve'] in held]


def _walk_windows(session, client, budget, state, now, stats, wanted, mappings=None):
    """The first fill's `published` windows, then the change windows from the cursor up to `now`, resuming a stored
    window at its index. A published window stores every record; a change window only the ones in scope. Commits
    after every page, with the state that page reached."""
    while True:
        if state.window_start is None:
            window = _next_window(state, now)
            if window is None:
                stats['caught_up'] = True
                state.caught_up_at = state.caught_up_at or now
                return
            state.window_kind, state.window_start, state.window_end = window
            state.window_index, state.window_total = 0, None
            session.commit()
        read = client.published_between if state.window_kind == PUBLISHED else client.modified_between
        budget.check()
        try:
            page = read(state.window_start, state.window_end, state.window_index)
        except nvd.NvdApiError as exc:
            if _retryable(exc) and stats['retries'] < MAX_RETRIES:
                # A page of several MB breaks off now and then (2026-10-22: after 588,787 of 14,878,573 bytes). The
                # same page is asked again, within the run's budgets; a 403 (NVD's rate limit) is never retried.
                stats['retries'] += 1
                stats['failed_requests'] += 1
                _log_failure(exc)
                continue
            _failed(exc, stats)
        stats['ok_requests'] += 1
        stats['pages'] += 1
        total = page['totalResults']
        if page['startIndex'] != state.window_index:
            _failed(nvd.NvdApiError('page_gap', 200), stats)
        if state.window_total is not None and total != state.window_total:
            if total < state.window_total:
                # Records left the window (NVD changed them again; a later window reads them) and the ones after
                # them moved up: step back by the difference and read again, so none is skipped.
                state.window_index = max(0, state.window_index - (state.window_total - total))
                stats['backoffs'] += 1
            else:
                state.window_index = 0
                stats['restarts'] += 1
            state.window_total = total
            session.commit()
            continue
        state.window_total = total
        cves = list(nvd._cves_of(page))
        if not cves and state.window_index < total:
            _failed(nvd.NvdApiError('page_gap', 200), stats)
        from services.cna_package_service import store_records
        store_records(session, cves, mappings)
        rows = [row for row in map(content_record, cves) if row is not None]
        stats['skipped'] += len(cves) - len(rows)
        if state.window_kind == MODIFIED:
            kept = _in_scope(session, rows, now, wanted)
            stats['out_of_scope'] += len(rows) - len(kept)
            rows = kept
        from services.cve_record_service import upsert_nvd_records
        stats['written'] += upsert_nvd_records(session, rows)
        state.window_index += len(cves)
        if state.window_index >= total:
            if state.window_kind == PUBLISHED:
                state.backfill_cursor = state.window_end
            else:
                state.cursor_at = state.window_end
            state.window_kind = state.window_start = state.window_end = state.window_total = None
            state.window_index = 0
            stats['windows_completed'] += 1
        session.commit()


def prune(session, now):
    """Delete the `nvd` rows out of scope for good (module docstring, Retention), at most PRUNE_BATCH. Returns how many.
    A CVE a finding names is matched as stored or lower-cased (`ix_n_finding_cve`)."""
    from sqlalchemy import and_, exists, func, or_
    from models.native import NativeCveSourceRecord as Record, NativeFinding, NativeVulnIntel
    cutoff = now - timedelta(days=SCOPE_DAYS)
    grace = now - timedelta(days=PRUNE_GRACE_DAYS)
    linked = exists().where(NativeFinding.cve.in_([Record.cve, func.lower(Record.cve)]))
    kev = exists().where(and_(NativeVulnIntel.cve == Record.cve, NativeVulnIntel.kev_listed.is_(True)))
    ids = [rid for (rid,) in session.query(Record.id).filter(
        Record.source == NVD_SOURCE,
        or_(Record.published_at.is_(None), Record.published_at < cutoff),
        Record.seen_at < grace, ~linked, ~kev).order_by(Record.id).limit(PRUNE_BATCH).all()]
    deleted = 0
    for offset in range(0, len(ids), 1000):
        deleted += session.query(Record).filter(Record.id.in_(ids[offset:offset + 1000]),
                                                Record.source == NVD_SOURCE).delete(synchronize_session=False)
    return deleted


def sync(session, client, *, now=None, deadline=None, clock=time.monotonic, scope=None):
    """One run: the by-id fill of the KEV and finding-linked CVEs not held, the windows (the first fill's published
    windows, then NVD's changes), the weekly retention pass. `scope` replaces `scope_cves(session)` (tests). Returns the
    counts; stores them on the state row."""
    now = now or _now()
    budget = _Budget(deadline, clock)
    from services.cna_package_service import installed_mappings
    mappings = installed_mappings(session)
    stats = {'scope': 0, 'need': 0, 'ok_requests': 0, 'failed_requests': 0, 'id_requests': 0, 'pages': 0,
             'written': 0, 'skipped': 0, 'out_of_scope': 0, 'missing': 0, 'refused': 0, 'backoffs': 0,
             'restarts': 0, 'windows_completed': 0, 'retries': 0, 'pruned': 0, 'caught_up': False,
             'backfill_done': False, 'budget_spent': False, 'ids_left': False, 'error': None,
             'cna_requests': 0, 'cna_candidates': 0}
    state = _state(session)
    wanted = scope_cves(session) if scope is None else sorted(scope)
    stats['scope'] = len(wanted)
    missing = dict(state.missing or {})
    retry_before = (now - timedelta(days=MISSING_RETRY_DAYS)).date().isoformat()
    held = held_cves(session, wanted)
    need = [cve for cve in wanted if cve not in held and (missing.get(cve) or '') < retry_before]
    stats['need'] = len(need)
    session.commit()
    today = now.date().isoformat()
    try:
        from services.cna_package_service import discover
        discover(session, client, budget, state, stats, now, mappings=mappings)
        if need:
            _fill_ids(session, client, budget, need, missing, stats, today, mappings=mappings)
        _walk_windows(session, client, budget, state, now, stats, set(wanted), mappings=mappings)
    except nvd.RequestBudgetSpent:
        session.rollback()
        stats['budget_spent'] = True
    except nvd.NvdApiError as exc:
        if stats['cna_requests'] and not stats['failed_requests']:
            stats['failed_requests'] += 1
            _log_failure(exc)
        # Counted and logged where it was raised. What earlier requests stored stays; nothing is taken as "no data".
        session.rollback()
        stats['error'] = exc.code
    state = _state(session)
    stats['backfill_done'] = state.backfill_until is not None and state.backfill_cursor == state.backfill_until
    if stats['caught_up'] or state.caught_up_at is not None:
        if state.pruned_at is None or now - state.pruned_at >= timedelta(days=PRUNE_EVERY_DAYS):
            stats['pruned'] = prune(session, now)
            state.pruned_at = now
    if len(missing) > MAX_MISSING_KEPT:
        missing = dict(sorted(missing.items(), key=lambda kv: kv[1], reverse=True)[:MAX_MISSING_KEPT])
    state.missing = missing or None
    state.last_run_at = now
    state.last_stats = {k: v for k, v in stats.items()}
    session.commit()
    return stats


def run_nvd_content_sync(app, *, client=None):
    """The chain step: while NVD_CVE_CONTENT_SYNC_ENABLED is on, today's claim, then the sync inside `job_run`."""
    from models import db
    from services.job_claim_service import claim_date, utc_today
    from services.job_health_service import job_run
    from services.settings_service import SettingUnreadable

    settings = app.config.get('SETTINGS_SERVICE')
    if not content_sync_enabled(settings):
        return None
    # As the CPE sync: the feed question before the claim, so a day it cannot be answered does not spend the claim.
    try:
        carried = nvd.feed_carries_nvd_cve(settings, strict=True)
    except SettingUnreadable:
        logger.error('NVD content sync skipped: the intel feed setting could not be read, so nothing was sent to NVD.')
        return None
    if not claim_date(db.session, JOB_NAME, utc_today()):
        logger.info("NVD content sync: another worker already claimed today's run, skipping.")
        return None
    if carried:
        with job_run(JOB_NAME) as outcome:
            logger.info('NVD content sync skipped: the intel feed is on and carries the NVD records.')
            outcome.report(skipped=1)
        return None
    with job_run(JOB_NAME) as outcome:
        stats = sync(db.session, client or content_client(settings), deadline=time.monotonic() + RUN_SECONDS)
        logger.info('NVD content sync: %s', stats)
        outcome.report(succeeded=stats['ok_requests'], failed=stats['failed_requests'],
                       processed=stats['written'] + stats['pruned'])
        if stats['failed_requests'] and not stats['ok_requests']:
            raise NvdContentSyncFailed('Every NVD request failed; nothing was read. See the log for the status codes.')
        return stats


# -- D: one CVE, now -------------------------------------------------------------------------------------------------

#: `fetch_one` outcomes. Refusals send nothing to NVD; the last three each sent one request and wrote an audit row.
SWITCHED_OFF, FEED_ON, SETTINGS_UNREADABLE, COOLDOWN = 'switched_off', 'feed_on', 'settings_unreadable', 'cooldown'
STORED, NOT_FOUND, UNREACHABLE = 'stored', 'not_found', 'unreachable'


@dataclass
class FetchOutcome:
    code: str
    written: int = 0


def fetch_one(session, cve, *, settings, actor, client=None):
    """Fetch `cve` from NVD now and store it through `upsert_nvd_records` (CVP-11 D).

    Refused, with nothing sent, while the switch is off, while the intel feed carries NVD's records (the same rule as
    the nightly sync), when the feed switch cannot be read, and within FETCH_COOLDOWN_SECONDS of the last fetch of the
    same CVE (a claim every worker shares). A request NVD answers writes its record and the audit row
    `nvd_cve_fetched` in one transaction; an id NVD does not have writes `nvd_cve_fetch_not_found`, a failed request
    `nvd_cve_fetch_failed` with a fixed code (never NVD's text). The caller commits nothing and shows the outcome."""
    from services.job_claim_service import claim_interval
    from services.settings_service import SettingUnreadable
    from utils.audit import log_action

    cve = nvd.normal_cve(cve)
    if cve is None:
        raise ValueError('not a CVE id')
    if not content_sync_enabled(settings):
        return FetchOutcome(SWITCHED_OFF)
    try:
        if nvd.feed_carries_nvd_cve(settings, strict=True):
            return FetchOutcome(FEED_ON)
    except SettingUnreadable:
        return FetchOutcome(SETTINGS_UNREADABLE)
    if not claim_interval(session, f'nvd_cve_fetch:{cve}', FETCH_COOLDOWN_SECONDS):
        return FetchOutcome(COOLDOWN)
    client = client or content_client(settings, max_requests=1)
    try:
        data = client.by_ids([cve])
    except nvd.NvdApiError as exc:
        _log_failure(exc)
        if exc.status in (400, 404):
            log_action('nvd_cve_fetch_not_found', target_type='cve', target_id=cve,
                       detail=json.dumps({'code': exc.code}), actor=actor)
            return FetchOutcome(NOT_FOUND)
        log_action('nvd_cve_fetch_failed', target_type='cve', target_id=cve,
                   detail=json.dumps({'code': exc.code}), actor=actor)
        return FetchOutcome(UNREACHABLE)
    cves = [item for item in nvd._cves_of(data) if nvd.normal_cve(item.get('id')) == cve]
    if not cves:
        log_action('nvd_cve_fetch_not_found', target_type='cve', target_id=cve,
                   detail=json.dumps({'code': 'not_returned'}), actor=actor)
        return FetchOutcome(NOT_FOUND)
    written, _skipped = _write(session, cves)
    record = content_record(cves[0]) or {}
    modified = record.get('modified_at')
    log_action('nvd_cve_fetched', target_type='cve', target_id=cve,
               detail=json.dumps({'written': written, 'vuln_status': (record.get('extra') or {}).get('vuln_status'),
                                  'last_modified': modified.isoformat() if modified else None}, sort_keys=True),
               session=session, commit=False, actor=actor)
    session.commit()
    return FetchOutcome(STORED, written)
