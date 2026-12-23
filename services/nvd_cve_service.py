"""CPE-02 part 4: what NVD says a CVE applies to, kept in `n_nvd_cve` (`models.native.NativeNvdCve`).

Plan: internal plan CPE-02, §2 (1) and Parça 4. Three writers, one store:

- **The NVD sync** (`run_cpe_nvd_sync`, a step of the nightly threat intel chain): NVD CVE API 2.0, only for the CVEs
  the CPE check looks at (`in_scope_cves`), only while `CPE_NVD_FETCH_ENABLED` is on (off by default; K5 = a), with
  `NVD_API_KEY` when one is set. It steps aside while the intel feed carries an `nvd-cve` section (part 13).
- **An upload** of an official NVD JSON 2.0 file (`nvdcve-2.0-YYYY.json.gz`, `-modified`), read as a bounded stream
  (`iter_nvd_feed`); only the CVEs in scope are written, and a file that cannot be read writes nothing.
- **The intel feed's `nvd-cve` section** (`ingest_feed_file`, part 13): NVD's records reduced by the producer
  (the NVD step of the feed producer, not part of this repository), one JSON line per CVE with the CNA's packages, replaced per CVE under the source
  `feed:<sequence>`. With the feed on, the sync above steps aside and this is the only NVD source.
- **The scanner fallback** (`record_scanner_fallback`): the NVD entries a Dependency-Check report states for each CVE
  it matched through NVD (`scanner_evidence['cve_matches']`, part 2) and the Patch-tagged references of its CVE record.
  Written by every Dependency-Check import, for every such CVE, not only those in scope (D4 counts products on it).

Source precedence (`write_rows`): `api`, `upload` and `feed:<seq>` are NVD's own records and a scanner row never
replaces one; between NVD records the newer `lastModified` wins. A scanner row replaces only a scanner row.

The NVD API, as its own documentation says (nvd.nist.gov/developers, read 2026-10-04): 5 requests in a rolling
30-second window without a key and 50 with one, and a client should still sleep between requests; the key goes in the
`apiKey` header; a 4xx answer explains itself in a `message` response header; `cveIds` takes at most 100 CVE ids
(`cveId` is deprecated) and refuses ids NVD has not received; `lastModStartDate`/`lastModEndDate` come together and
span at most 120 consecutive days; `resultsPerPage` is at most 2,000, paged by `startIndex` against `totalResults`.
Every answer that is not a 200 with that shape fails the request, and a page that leaves a gap fails the window: a
failed read is never taken as "NVD has nothing", and a run whose every request failed raises, so Job Health shows it.
"""
import codecs
import gzip
import hashlib
import json
import logging
import re
import time
from datetime import datetime, timedelta, timezone

import requests

from services.job_health_service import JobHealthMessage
from utils.errors import AdminInputError, N_

logger = logging.getLogger(__name__)

NVD_CVE_API = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
JOB_NAME = 'cpe_nvd_sync'

SOURCE_API = 'api'
SOURCE_UPLOAD = 'upload'
SOURCE_SCANNER_DC = 'scanner:dependency-check'
SCANNER_PREFIX = 'scanner:'
FEED_PREFIX = 'feed:'

#: The NVD statuses whose configurations say nothing yet (the check reads them as `blind`, never as "not affected").
UNANALYZED_STATUSES = ('Received', 'Awaiting Analysis', 'Undergoing Analysis', 'Deferred')

MAX_CNA_PACKAGES = 50
MAX_CNA_VERSIONS = 1000
_CNA_VERSION_KEYS = ('version', 'status', 'lessThan', 'lessThanOrEqual', 'versionType')
MAX_APP_MATCHES = 200
MAX_APP_PRODUCTS = 50
MAX_REPOS = 20

# -- the API client: code constants, not settings (nobody tunes them) ------------------------------------------------
CVE_IDS_PER_REQUEST = 100            # NVD: "limited to a maximum of 100 CVE IDs"
PAGE_SIZE = 2000                     # NVD's default and maximum resultsPerPage
WINDOW_MAX_DAYS = 119                # NVD allows 120 consecutive days; one day of margin
WINDOW_OVERLAP = timedelta(hours=1)
MAX_WINDOW_PAGES = 10                # a wider window is halved until it fits
MAX_WINDOW_HALVINGS = 8
PACE_SECONDS_PUBLIC = 6.5            # 5 requests per 30 s, plus margin
PACE_SECONDS_WITH_KEY = 1.0          # 50 per 30 s; NVD still asks for a pause between requests
MAX_REQUESTS_PUBLIC = 30             # about 3.5 minutes of the nightly chain at most
MAX_REQUESTS_WITH_KEY = 150
REQUEST_TIMEOUT = 60
MAX_RESPONSE_BYTES = 128 * 1024 ** 2

# -- the upload ------------------------------------------------------------------------------------------------------
UPLOAD_MAX_BYTES = 256 * 1024 ** 2          # the file as uploaded (route check, before the body is read)
UPLOAD_MAX_DECOMPRESSED = 3 * 1024 ** 3     # the whole file, unpacked
UPLOAD_MAX_RECORD = 16 * 1024 ** 2          # one CVE record
UPLOAD_MAX_RECORDS = 2_000_000              # CVE records in one file; NVD holds well under 400,000 (same bound as the feed)
_READ_CHUNK = 1024 * 1024
_HEADER_LIMIT = 64 * 1024

_CVE_ID = re.compile(r'^CVE-\d{4}-\d{4,41}$')      # 50 characters at most: the width of the `cve` columns
#: Text the tables do not take: NUL (PostgreSQL refuses it in text and JSONB) and the other control characters.
_CONTROL_CHARS = re.compile(r'[\x00-\x1f\x7f-\x9f]')
MAX_PRODUCT_LENGTH = 255                    # the width of `n_nvd_product_cve.product`
_BOUND_KEYS = ('versionStartIncluding', 'versionStartExcluding', 'versionEndIncluding', 'versionEndExcluding')
#: Path pieces of a reference URL that point at the fix itself: a commit, a pull or merge request, or the
#: repository's security advisory.
_PATCH_PATH = re.compile(r'/(?:-/)?(?:commit|commits|pull|merge_requests|security/advisories)/', re.IGNORECASE)


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def is_nvd_source(source) -> bool:
    return source in (SOURCE_API, SOURCE_UPLOAD) or str(source or '').startswith(FEED_PREFIX)


def _parse_time(value):
    """A naive UTC datetime from NVD's ISO-8601 text (`2026-03-17T02:33:02.123`, with or without an offset)."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace('Z', '+00:00')
    try:
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    except (ValueError, OverflowError):
        return None
    return parsed


def normal_cve(value):
    """`value` as a canonical CVE id (upper case), or None when it is not one."""
    text = str(value or '').strip().upper()
    return text if _CVE_ID.match(text) else None


def _has_control_char(value):
    """Whether a string, or any string nested in a list or dict, holds a control character (NUL included)."""
    if isinstance(value, str):
        return bool(_CONTROL_CHARS.search(value))
    if isinstance(value, dict):
        return any(_has_control_char(item) for item in value.values())
    if isinstance(value, (list, tuple)):
        return any(_has_control_char(item) for item in value)
    return False


def storable(cve_id, status, matches, products, *, cna_packages=None, references=None):
    """Whether one NVD record can be stored: no control character (NUL included) in its status, in the text of its
    application matches, in the CNA packages it stores (`clean_cna_packages`, the text as it would be kept) or in a
    reference URL (repository URLs are stored in JSONB), and no `vendor:product` over MAX_PRODUCT_LENGTH. A record that
    is not is skipped and counted by the ingest paths, never fatal for the file (security review F-03; train delta
    review D1 added the CNA text and the reference URLs). The id length is `normal_cve`'s."""
    if len(cve_id) > 50 or (isinstance(status, str) and _CONTROL_CHARS.search(status)):
        return False
    if any(len(product) > MAX_PRODUCT_LENGTH for product in products):
        return False
    if any(_has_control_char(match) for match in matches):
        return False
    if cna_packages and _has_control_char(clean_cna_packages(cna_packages)):
        return False
    return not any(isinstance(ref, dict) and _has_control_char(ref.get('url')) for ref in references or ())


# -- reducing a record -----------------------------------------------------------------------------------------------

def _entry_key(entry):
    return (entry.get('vendor', ''), entry.get('product', ''), entry.get('version', ''),
            tuple(entry.get(k, '') for k in _BOUND_KEYS), entry.get('config', -1), entry.get('node', -1),
            entry.get('cpe', ''))


def _repos(references, *, patch):
    """[{repo, url}] for references that name a source repository, sorted, one per repository, capped.

    `patch=True`: only the Patch-tagged references to a commit, pull/merge request or repository advisory.
    `patch=False`: every other reference that names a repository.
    """
    from services.parsers.cpe import repo_url
    found = {}
    for ref in references:
        url, tags = ref
        repo = repo_url(url)
        if not repo:
            continue
        is_patch = 'PATCH' in tags and bool(_PATCH_PATH.search(url))
        if is_patch != patch:
            continue
        if repo not in found or url < found[repo]:
            found[repo] = url
    return [{'repo': repo, 'url': found[repo]} for repo in sorted(found)][:MAX_REPOS]


def _ref_pairs(references):
    """[(url, {TAGS})] from NVD references (`{url, tags: [...]}`) or a parser's (`{url, tags}`), upper-cased tags."""
    out = []
    for ref in references or []:
        if not isinstance(ref, dict):
            continue
        url = ref.get('url')
        if not isinstance(url, str) or not url.strip():
            continue
        tags = ref.get('tags') or []
        if isinstance(tags, str):
            tags = [t for t in tags.split(',')]
        out.append((url.strip(), {str(t).strip().upper() for t in tags if str(t).strip()}))
    return out


def _finish(row):
    """Sort, cap and fingerprint the reduced part of a row (everything but its provenance and times)."""
    from services.parsers.cpe import vendor_product
    matches = sorted(row.pop('_matches'), key=_entry_key)
    products = sorted({vendor_product(m) for m in matches})
    row.update({
        'app_matches': matches[:MAX_APP_MATCHES], 'truncated': len(matches) > MAX_APP_MATCHES,
        'app_products': products[:MAX_APP_PRODUCTS], 'app_product_count': len(products),
    })
    reduced = {k: row[k] for k in ('cve', 'vuln_status', 'published_at', 'last_modified_at', 'app_matches',
                                   'truncated', 'app_products', 'app_product_count', 'has_non_app_cpe',
                                   'patch_repos', 'ref_repos', 'cna_packages')}
    row['record_sha256'] = hashlib.sha256(
        json.dumps(reduced, sort_keys=True, default=str, separators=(',', ':')).encode()).hexdigest()
    return row


def clean_cna_packages(value):
    """The CNA `affected[]` entries a feed line carries, reduced to the keys the CPE check reads and bounded: a list of
    at most MAX_CNA_PACKAGES objects of short strings, each with at most MAX_CNA_VERSIONS version objects. Anything
    else is dropped, never stored."""
    def text(item, key, limit=500):
        found = item.get(key)
        return found.strip()[:limit] if isinstance(found, str) and found.strip() else None

    packages = []
    for item in value if isinstance(value, list) else []:
        if not isinstance(item, dict) or len(packages) >= MAX_CNA_PACKAGES:
            continue
        entry = {key: text(item, key) for key in ('collectionURL', 'packageName', 'repo', 'vendor', 'product',
                                                  'defaultStatus')}
        entry = {key: found for key, found in entry.items() if found is not None}
        if not (entry.get('packageName') or entry.get('repo') or (entry.get('vendor') and entry.get('product'))):
            continue
        versions = []
        raw_versions = item.get('versions') if isinstance(item.get('versions'), list) else []
        for version in raw_versions:
            if isinstance(version, dict) and len(versions) < MAX_CNA_VERSIONS:
                kept = {key: text(version, key, 300) for key in _CNA_VERSION_KEYS}
                kept = {key: found for key, found in kept.items() if found is not None}
                if kept:
                    versions.append(kept)
        if item.get('versions_truncated') or len(raw_versions) > MAX_CNA_VERSIONS:
            entry['versions_truncated'] = True
        if item.get('version_changes') or any(isinstance(v, dict) and v.get('changes') for v in raw_versions):
            entry['version_changes'] = True
        if versions:
            entry['versions'] = versions
        packages.append(entry)
    return packages


def api_cna_packages(cve):
    """Flatten NVD's CNA envelope; feed callers may still pass the original CVE v5 list explicitly."""
    blocks = cve.get('affected')
    return [entry for block in (blocks if isinstance(blocks, list) else []) if isinstance(block, dict)
            for entry in (block.get('affectedData') if isinstance(block.get('affectedData'), list) else [])
            if isinstance(entry, dict)]


def app_matches(cve):
    """(matches, non_app) of one NVD `cve` object: every vulnerable cpeMatch of a part-`a` CPE with its configuration
    and node index, the node's operator and negate and the configuration's operator; `non_app` whether a vulnerable
    CPE of another part (operating system, hardware) was seen. The one reading `reduce_nvd_record` and the product map
    (`nvd_product_map`) share, so the products they name are the same."""
    from services.parsers.cpe import parse_cpe
    matches, non_app = [], False
    for ci, conf in enumerate(cve.get('configurations') or []):
        if not isinstance(conf, dict):
            continue
        for ni, node in enumerate(conf.get('nodes') or []):
            if not isinstance(node, dict):
                continue
            for match in node.get('cpeMatch') or []:
                if not isinstance(match, dict) or match.get('vulnerable') is not True:
                    continue
                fields = parse_cpe(match.get('criteria'))
                if fields is None:
                    continue
                if fields['part'] != 'a':
                    non_app = True
                    continue
                entry = {'cpe': match['criteria'].strip(), 'vendor': fields['vendor'],
                         'product': fields['product'], 'version': fields['version'],
                         'config': ci, 'node': ni, 'operator': node.get('operator'),
                         'negate': bool(node.get('negate')), 'config_operator': conf.get('operator')}
                for key in _BOUND_KEYS:
                    value = match.get(key)
                    if isinstance(value, str) and value.strip():
                        entry[key] = value.strip()
                matches.append(entry)
    return matches, non_app


def reduce_nvd_record(cve, cna_packages=None):
    """The `n_nvd_cve` fields of one NVD API 2.0 / JSON 2.0 feed `cve` object, or None when it is not one.
    `cna_packages` are the CNA's `affected[]` entries a feed line carries beside the record (`clean_cna_packages`).

    Every vulnerable cpeMatch of a part-`a` CPE is kept with its configuration and node index, the node's operator
    and negate and the configuration's operator, so a later reader can see an AND that this list alone flattens.
    """
    if not isinstance(cve, dict):
        return None
    cve_id = normal_cve(cve.get('id'))
    if cve_id is None:
        return None
    matches, non_app = app_matches(cve)
    refs = _ref_pairs(cve.get('references'))
    status = cve.get('vulnStatus')
    return _finish({
        'cve': cve_id,
        'vuln_status': status.strip()[:40] if isinstance(status, str) and status.strip() else None,
        'published_at': _parse_time(cve.get('published')),
        'last_modified_at': _parse_time(cve.get('lastModified')),
        '_matches': matches,
        'has_non_app_cpe': non_app,
        'patch_repos': _repos(refs, patch=True),
        'ref_repos': _repos(refs, patch=False),
        # NVD API 2.0: affected[{source, affectedData:[...]}] (verified 2026-10-30).
        'cna_packages': clean_cna_packages(cna_packages if cna_packages is not None else api_cna_packages(cve)),
    })


def scanner_row(cve_matches, reference_links):
    """The fallback row for one CVE from a Dependency-Check report: its stated NVD entries (part 2's `cve_matches`)
    and the repositories of its references by their NVD tags. No status, no dates, no AND/negate structure."""
    cve_id = normal_cve((cve_matches or {}).get('cve'))
    if cve_id is None:
        return None
    matches = []
    for entry in (cve_matches or {}).get('entries') or []:
        if isinstance(entry, dict) and entry.get('vendor') and entry.get('product'):
            matches.append({k: entry[k] for k in ('cpe', 'vendor', 'product', 'version', *_BOUND_KEYS)
                            if k in entry})
    refs = _ref_pairs(reference_links)
    row = _finish({
        'cve': cve_id, 'vuln_status': None, 'published_at': None, 'last_modified_at': None,
        '_matches': matches, 'has_non_app_cpe': None,
        'patch_repos': _repos(refs, patch=True), 'ref_repos': _repos(refs, patch=False), 'cna_packages': [],
    })
    if (cve_matches or {}).get('truncated'):
        row['truncated'] = True
    return row


# -- writing ---------------------------------------------------------------------------------------------------------

_ROW_FIELDS = ('vuln_status', 'published_at', 'last_modified_at', 'app_matches', 'truncated', 'app_products',
               'app_product_count', 'has_non_app_cpe', 'patch_repos', 'ref_repos', 'cna_packages', 'record_sha256')


def write_rows(session, rows, *, source, now=None):
    """Upsert `rows` under `source`, by the precedence above, in CVE order (one lock order for every writer).

    One statement per source kind: its WHERE clause is the precedence, so two writers racing on one CVE are
    serialised by the row lock and the second is judged against what the first wrote. Returns how many rows were
    inserted or replaced. The caller commits.
    """
    from sqlalchemy import or_
    from sqlalchemy.dialects.postgresql import insert
    from models.native import NativeNvdCve
    if not rows:
        return 0
    now = now or _now()
    table = NativeNvdCve.__table__
    by_cve = {}
    for row in rows:
        by_cve[row['cve']] = row          # the last one of a CVE wins within one write
    values = [{'cve': cve, 'source': source, 'fetched_at': now, 'checked_at': now, 'error': None,
               **{k: by_cve[cve].get(k) for k in _ROW_FIELDS}} for cve in sorted(by_cve)]
    written = 0
    for start in range(0, len(values), 500):
        stmt = insert(table).values(values[start:start + 500])
        stored_is_scanner = table.c.source.like(f'{SCANNER_PREFIX}%')
        if source.startswith(SCANNER_PREFIX):
            allowed = stored_is_scanner
        else:
            allowed = or_(stored_is_scanner, table.c.last_modified_at.is_(None),
                          stmt.excluded.last_modified_at >= table.c.last_modified_at)
        stmt = stmt.on_conflict_do_update(
            index_elements=['cve'],
            set_={**{k: stmt.excluded[k] for k in _ROW_FIELDS},
                  'source': stmt.excluded.source, 'fetched_at': stmt.excluded.fetched_at,
                  'checked_at': stmt.excluded.checked_at, 'error': None},
            where=allowed)
        written += session.execute(stmt).rowcount or 0
    return written


def mark_checked(session, cves, *, start, end):
    """A complete window answer: the NVD rows of `cves` checked since `start` are still NVD's record at `end`."""
    from models.native import NativeNvdCve
    if not cves:
        return 0
    total = 0
    cves = sorted(cves)
    for offset in range(0, len(cves), 1000):
        total += session.query(NativeNvdCve).filter(
            NativeNvdCve.cve.in_(cves[offset:offset + 1000]),
            ~NativeNvdCve.source.like(f'{SCANNER_PREFIX}%'),
            NativeNvdCve.checked_at >= start, NativeNvdCve.checked_at < end,
        ).update({'checked_at': end, 'error': None}, synchronize_session=False)
    return total


def record_scanner_fallback(session, parsed_findings):
    """The import's fallback writer: one scanner row per CVE a Dependency-Check report matched through NVD.

    For a CVE stated by several findings of the report, the statement with the most entries is kept (they come from
    the same vulnerability block and agree). Returns rows written; the caller commits.
    """
    best = {}
    for pf in parsed_findings or ():
        evidence = getattr(pf, 'scanner_evidence', None)
        if not isinstance(evidence, dict):
            continue
        matches = evidence.get('cve_matches')
        if not isinstance(matches, dict):
            continue
        record = getattr(pf, 'cve_record', None) or {}
        row = scanner_row(matches, record.get('reference_links'))
        if row is None:
            continue
        held = best.get(row['cve'])
        if held is None or len(row['app_matches']) > len(held['app_matches']):
            best[row['cve']] = row
    return write_rows(session, list(best.values()), source=SOURCE_SCANNER_DC)


# -- which CVEs ------------------------------------------------------------------------------------------------------

def in_scope_cves(session):
    """The CVEs the CPE check looks at (plan §3, step 0): the scanner CVE of every open Dependency-Check finding whose
    name verdict is `no_local_advisory`. Sorted."""
    from sqlalchemy import cast, func
    from sqlalchemy.dialects.postgresql import JSONB
    from models.native import NativeFinding, NativeFindingAdvisoryVerdict
    from services.findings_service import FindingsService
    rows = (session.query(func.upper(NativeFinding.cve))
            .join(NativeFindingAdvisoryVerdict, NativeFindingAdvisoryVerdict.finding_id == NativeFinding.id)
            .filter(NativeFindingAdvisoryVerdict.verdict == 'no_local_advisory',
                    cast(NativeFinding.tags, JSONB).contains(['dependency-check']),
                    NativeFinding.cve.isnot(None), NativeFinding.cve != '',
                    FindingsService._robust_active_filter())
            .distinct().all())
    return sorted({cve for (cve,) in rows if normal_cve(cve)})


# -- the API client --------------------------------------------------------------------------------------------------

class NvdApiError(Exception):
    """A request NVD did not answer with a usable 200. `code` is fixed text for the store and the panel."""

    def __init__(self, code, status=None, message=None):
        super().__init__(code)
        self.code, self.status, self.message = code, status, message


class RequestBudgetSpent(Exception):
    """The run's request budget is used up; what is left waits for tomorrow."""


class NvdSyncFailed(JobHealthMessage):
    """Every NVD request of the run failed."""


class NvdClient:
    """GET only, no redirects, TLS verified, paced, capped. The key, when there is one, goes in the `apiKey` header and
    in nothing else: no log line, error code or stored value carries it."""

    def __init__(self, api_key=None, *, base_url=NVD_CVE_API, sleep=time.sleep, clock=time.monotonic,
                 max_requests=None, timeout=REQUEST_TIMEOUT):
        self._key = (api_key or '').strip() or None
        self._timeout = timeout
        self._base = base_url
        self._sleep, self._clock = sleep, clock
        self._pace = PACE_SECONDS_WITH_KEY if self._key else PACE_SECONDS_PUBLIC
        self.max_requests = max_requests or (MAX_REQUESTS_WITH_KEY if self._key else MAX_REQUESTS_PUBLIC)
        self.requests_made = 0
        self._last = None
        self._session = requests.Session()

    def _get(self, params):
        if self.requests_made >= self.max_requests:
            raise RequestBudgetSpent()
        if self._last is not None:
            wait = self._pace - (self._clock() - self._last)
            if wait > 0:
                self._sleep(wait)
        self.requests_made += 1
        headers = {'Accept': 'application/json'}
        if self._key:
            headers['apiKey'] = self._key
        try:
            with self._session.get(self._base, params=params, headers=headers, timeout=self._timeout,
                                   allow_redirects=False, stream=True) as response:
                self._last = self._clock()
                if response.status_code != 200:
                    message = (response.headers.get('message') or '')[:200]
                    raise NvdApiError(f'http_{response.status_code}', response.status_code, message)
                body = bytearray()
                for chunk in response.iter_content(256 * 1024):
                    body.extend(chunk)
                    if len(body) > MAX_RESPONSE_BYTES:
                        raise NvdApiError('response_too_large', 200)
        except requests.RequestException as exc:
            self._last = self._clock()
            raise NvdApiError('network_error', None, type(exc).__name__) from None
        try:
            data = json.loads(bytes(body))
        except ValueError:
            raise NvdApiError('not_json', 200) from None
        if (not isinstance(data, dict) or not isinstance(data.get('vulnerabilities'), list)
                or not isinstance(data.get('totalResults'), int) or not isinstance(data.get('startIndex'), int)):
            raise NvdApiError('unexpected_shape', 200)
        return data

    def by_ids(self, cve_ids):
        return self._get({'cveIds': ','.join(cve_ids)})

    def for_product(self, product, start_index=0):
        """CNA-PKG-01: descriptions also name products NVD has not analysed into CPE configurations yet.

        Keywords only discover candidates; an approved mapping and the CNA's own identity and versions decide matches.
        """
        return self._get({'keywordSearch': product, 'resultsPerPage': PAGE_SIZE, 'startIndex': start_index})

    def modified_between(self, start, end, start_index=0):
        return self._get({'lastModStartDate': _iso(start), 'lastModEndDate': _iso(end),
                          'resultsPerPage': PAGE_SIZE, 'startIndex': start_index})

    def published_between(self, start, end, start_index=0):
        """CVP-11: `pubStartDate`/`pubEndDate` come together and span at most 120 days, as the lastMod pair does."""
        return self._get({'pubStartDate': _iso(start), 'pubEndDate': _iso(end),
                          'resultsPerPage': PAGE_SIZE, 'startIndex': start_index})


def _iso(moment):
    return moment.strftime('%Y-%m-%dT%H:%M:%S.000') + '+00:00'


def _cves_of(data):
    for item in data.get('vulnerabilities') or []:
        if isinstance(item, dict) and isinstance(item.get('cve'), dict):
            yield item['cve']


# -- the sync --------------------------------------------------------------------------------------------------------

def _fetch_ids(client, session, ids, stats, now):
    """Fetch `ids` in batches of 100. A batch NVD refuses (400/404: it will not take an id it has not received) is
    split in two until the refused id stands alone; that id is counted, never written as "nothing". Any other failure
    (403 rate limit, 5xx, network) ends the run's reading: it raises."""
    def fetch(batch):
        try:
            data = client.by_ids(batch)
        except NvdApiError as exc:
            stats['failed_requests'] += 1
            _log_failure(exc)
            if exc.status in (400, 404):
                if len(batch) > 1:
                    half = len(batch) // 2
                    fetch(batch[:half])
                    fetch(batch[half:])
                else:
                    stats['refused'] += 1
                return
            raise
        stats['ok_requests'] += 1
        wanted = set(batch)
        rows = [row for row in map(reduce_nvd_record, _cves_of(data)) if row and row['cve'] in wanted]
        stats['missing'] += len(wanted - {row['cve'] for row in rows})
        stats['written'] += write_rows(session, rows, source=SOURCE_API, now=now)
        session.commit()

    for offset in range(0, len(ids), CVE_IDS_PER_REQUEST):
        fetch(ids[offset:offset + CVE_IDS_PER_REQUEST])


def _log_failure(exc):
    logger.warning('NVD CVE sync: request failed (%s%s)', exc.code,
                   f', NVD says: {exc.message}' if exc.message else '')


def _sync_window(client, session, scope, start, now, stats):
    """Read every CVE NVD changed since `start`, keep those in `scope`, and on a complete answer mark the rest checked.

    A window too wide for MAX_WINDOW_PAGES is halved (the rows are then checked up to its end and the next run goes
    on from there). A page that does not continue where the last one ended, an empty page short of the total, or a
    total that moves while paging leaves the window incomplete: nothing is marked checked.
    """
    end = now
    for _ in range(MAX_WINDOW_HALVINGS):
        first = client.modified_between(start, end, 0)
        stats['ok_requests'] += 1
        total = first['totalResults']
        if total <= MAX_WINDOW_PAGES * PAGE_SIZE:
            break
        end = start + (end - start) / 2
    else:
        stats['window'] = 'too_wide'
        return
    wanted, seen, page, index = set(scope), 0, first, 0
    while True:
        if page['startIndex'] != index or page['totalResults'] != total:
            raise NvdApiError('page_gap', 200)
        cves = list(_cves_of(page))
        if not cves and index < total:
            raise NvdApiError('page_gap', 200)
        rows = [row for row in map(reduce_nvd_record, cves) if row and row['cve'] in wanted]
        stats['written'] += write_rows(session, rows, source=SOURCE_API, now=now)
        session.commit()
        index += len(cves)
        seen += len(cves)
        if index >= total:
            break
        page = client.modified_between(start, end, index)
        stats['ok_requests'] += 1
    stats['checked'] += mark_checked(session, scope, start=start, end=end)
    session.commit()
    stats['window'] = 'complete' if end == now else 'partial'
    stats['window_end'] = end.isoformat()


def sync(session, client, *, now=None):
    """One run: the window over the CVEs already held from NVD, then the CVEs not held yet (or held longer than the
    window reaches), as far as the request budget goes. Returns the counts."""
    from sqlalchemy import func
    from models.native import NativeNvdCve
    now = now or _now()
    stats = {'scope': 0, 'ok_requests': 0, 'failed_requests': 0, 'written': 0, 'checked': 0, 'missing': 0,
             'refused': 0, 'bootstrap': 0, 'window': None, 'budget_spent': False}
    scope = in_scope_cves(session)
    stats['scope'] = len(scope)
    if not scope:
        return stats
    reach = now - timedelta(days=WINDOW_MAX_DAYS)
    held = {}
    for offset in range(0, len(scope), 1000):
        part = scope[offset:offset + 1000]
        held.update(session.query(NativeNvdCve.cve, NativeNvdCve.checked_at).filter(
            NativeNvdCve.cve.in_(part), ~NativeNvdCve.source.like(f'{SCANNER_PREFIX}%')).all())
    current = sorted(cve for cve, checked in held.items() if checked and checked >= reach)
    need = [cve for cve in scope if cve not in current]
    stats['bootstrap'] = len(need)
    try:
        if current:
            # Never wider than NVD allows: the rows are all checked within WINDOW_MAX_DAYS, so the clamp only eats
            # into the overlap.
            start = max(min(held[cve] for cve in current) - WINDOW_OVERLAP, now - timedelta(days=WINDOW_MAX_DAYS))
            try:
                _sync_window(client, session, current, start, now, stats)
            except NvdApiError as exc:
                session.rollback()
                stats['failed_requests'] += 1
                stats['window'] = 'failed'
                _log_failure(exc)
                if exc.code != 'page_gap':
                    raise
        if need:
            _fetch_ids(client, session, need, stats, now)
    except RequestBudgetSpent:
        session.rollback()
        stats['budget_spent'] = True
    except NvdApiError:
        session.rollback()
    return stats


def nvd_fetch_enabled(settings):
    """CPE_NVD_FETCH_ENABLED: off until an admin turns it on (K5 = a)."""
    from services.setting_registry import default_of
    from services.settings_service import parse_bool
    default = default_of('CPE_NVD_FETCH_ENABLED')
    return (parse_bool(settings.get('CPE_NVD_FETCH_ENABLED'), default, key='CPE_NVD_FETCH_ENABLED')
            if settings else default)


def feed_carries_nvd_cve(settings, strict=False):
    """Whether the intel feed is on, and this version of the application reads its `nvd-cve` section (part 13): the
    sync then steps aside, as the direct EPSS, KEV and OSV downloads do (INT-02 K9; INT-03 K9: "the feed is on" is
    the switch, and a feed that fails does not bring the direct download back). It is also what makes `refresh_on`
    true for the CPE check, so a feed-sourced row older than NVD_MAX_AGE reads `nvd_stale`.

    ``strict=True`` (the sync, which decides whether a request goes to NVD) raises ``SettingUnreadable`` when the
    switch cannot be read (INT-09 review F2); the pages keep the lenient read."""
    from services.intel_feed_service import SECTION_ORDER
    if 'nvd-cve' not in SECTION_ORDER:
        return False
    from services.intel_feed_client import feed_enabled
    return feed_enabled(settings, strict=strict)


def client_from_settings(settings):
    key = settings.get('NVD_API_KEY') if settings else None
    return NvdClient(api_key=key)


def run_cpe_nvd_sync(app, *, client=None):
    """The chain step: while CPE_NVD_FETCH_ENABLED is on, today's claim, then the sync inside `job_run`."""
    from models import db
    from services.job_claim_service import claim_date, utc_today
    from services.job_health_service import job_run
    from services.settings_service import SettingUnreadable

    settings = app.config.get('SETTINGS_SERVICE')
    if not nvd_fetch_enabled(settings):
        return None
    # The feed question comes before the claim: a day it cannot be answered does not spend the claim, so the 06:15 pass
    # can try again (INT-09 review F2). Nothing is sent to NVD meanwhile.
    try:
        carried = feed_carries_nvd_cve(settings, strict=True)
    except SettingUnreadable:
        logger.error('NVD CVE sync skipped: the intel feed setting could not be read, so nothing was sent to NVD.')
        return None
    if not claim_date(db.session, JOB_NAME, utc_today()):
        logger.info("NVD CVE sync: another worker already claimed today's run, skipping.")
        return None
    if carried:
        with job_run(JOB_NAME) as outcome:
            logger.info('NVD CVE sync skipped: the intel feed is on and carries the NVD records.')
            outcome.report(skipped=1)
        return None
    with job_run(JOB_NAME) as outcome:
        stats = sync(db.session, client or client_from_settings(settings))
        logger.info('NVD CVE sync: %s', {k: v for k, v in stats.items()})
        outcome.report(succeeded=stats['ok_requests'], failed=stats['failed_requests'],
                       processed=stats['written'] + stats['checked'])
        if stats['failed_requests'] and not stats['ok_requests']:
            raise NvdSyncFailed('Every NVD request failed; nothing was read. See the log for the status codes.')
        return stats


# -- the upload ------------------------------------------------------------------------------------------------------

class NvdUploadError(AdminInputError):
    """An NVD file this reader refuses; the message is written for the admin who uploaded it."""


def _opened(stream):
    """`stream` unpacked when it is gzip (by its magic bytes), as a binary reader."""
    head = stream.read(2)
    rest = _Prefixed(head, stream)
    if head == b'\x1f\x8b':
        return gzip.GzipFile(fileobj=rest, mode='rb')
    return rest


class _Prefixed:
    """A reader that first returns `prefix`, then the rest of `stream`."""

    def __init__(self, prefix, stream):
        self._prefix, self._stream = prefix, stream

    def read(self, size=-1):
        if self._prefix:
            if size is None or size < 0:
                data, self._prefix = self._prefix + self._stream.read(), b''
                return data
            data, self._prefix = self._prefix[:size], self._prefix[size:]
            if len(data) < size:
                data += self._stream.read(size - len(data))
            return data
        return self._stream.read(size)


def iter_nvd_feed(stream, *, max_decompressed=UPLOAD_MAX_DECOMPRESSED, max_record=UPLOAD_MAX_RECORD):
    """Each `cve` object of an NVD JSON 2.0 file (`{..., "vulnerabilities": [{"cve": {...}}, ...]}`), gzip or not.

    A sliding buffer and `raw_decode`: one record in memory at a time, never the whole file. Refuses (NvdUploadError)
    a file that is not this format, is cut off, unpacks to more than `max_decompressed`, or has a record over
    `max_record`. The stdlib gzip reader, not vuln_intel's `_maybe_gunzip`, which unpacks without a limit.
    """
    raw = _opened(stream)
    decoder = codecs.getincrementaldecoder('utf-8')(errors='strict')
    json_decoder = json.JSONDecoder()
    buffer, pos, eof, total = '', 0, False, 0

    def more():
        nonlocal buffer, pos, eof, total
        try:
            chunk = raw.read(_READ_CHUNK)
        except (OSError, EOFError) as exc:
            raise NvdUploadError(N_('The file could not be unpacked (%(reason)s).'), reason=type(exc).__name__) \
                from None
        if not chunk:
            eof = True
            try:
                tail = decoder.decode(b'', final=True)
            except UnicodeDecodeError:
                raise NvdUploadError(N_('The file is not UTF-8 text.')) from None
            buffer = buffer[pos:] + tail
            pos = 0
            return False
        total += len(chunk)
        if total > max_decompressed:
            raise NvdUploadError(N_('The file unpacks to more than %(limit)s MB.'),
                                 limit=max_decompressed // 1024 ** 2)
        try:
            text = decoder.decode(chunk)
        except UnicodeDecodeError:
            raise NvdUploadError(N_('The file is not UTF-8 text.')) from None
        buffer = buffer[pos:] + text
        pos = 0
        return True

    # The header, up to the array of records.
    marker = re.compile(r'"vulnerabilities"\s*:\s*\[')
    while True:
        found = marker.search(buffer)
        if found:
            pos = found.end()
            break
        if len(buffer) > _HEADER_LIMIT or eof:
            raise NvdUploadError(N_('This is not an NVD JSON 2.0 file: it has no "vulnerabilities" list.'))
        more()
    while True:
        while True:
            while pos < len(buffer) and buffer[pos] in ' \t\r\n,':
                pos += 1
            if pos < len(buffer) or eof:
                break
            more()
        if pos >= len(buffer):
            raise NvdUploadError(N_('The file ends before its list of records does.'))
        if buffer[pos] == ']':
            return
        while True:
            try:
                item, end = json_decoder.raw_decode(buffer, pos)
                break
            except json.JSONDecodeError:
                if len(buffer) - pos > max_record:
                    raise NvdUploadError(N_('A record is larger than %(limit)s MB.'),
                                         limit=max_record // 1024 ** 2) from None
                if eof or not more():
                    raise NvdUploadError(N_('The file is cut off or is not valid JSON.')) from None
        if end - pos > max_record:
            raise NvdUploadError(N_('A record is larger than %(limit)s MB.'), limit=max_record // 1024 ** 2)
        pos = end
        if isinstance(item, dict) and isinstance(item.get('cve'), dict):
            yield item['cve']


def ingest_upload(session, stream, *, uploaded_by_id=None, now=None):
    """Load an NVD JSON 2.0 file: every record is read, the ones for CVEs in scope are written (`upload`, NVD's own
    record), and the whole transaction is committed only after the whole file was read, so a file that breaks off
    writes nothing. Returns the counts.

    Every record of the file also feeds the product map (`nvd_product_map`, CPE-02-F4): the products it names, whatever
    the scope, as `upload` rows with the file's newest `lastModified` as their date. The map is written in batches of
    `MAP_ENTRY_CAP` CVEs while the file is read (inside the same transaction), so the file is never held in memory; a
    file of more than UPLOAD_MAX_RECORDS records is refused. A record the tables cannot store is skipped and counted
    in `skipped`. Nothing is deleted from the map here (year files are loaded one by one)."""
    from models.native import NativeVulnIntelIngestLog
    from services import nvd_product_map
    now = now or _now()
    wanted = set(in_scope_cves(session))
    stats = {'read': 0, 'in_scope': len(wanted), 'matched': 0, 'written': 0, 'map_cves': 0, 'map_pairs': 0,
             'skipped': 0}
    rows = {}
    try:
        writer = nvd_product_map.MapWriter(session, source=SOURCE_UPLOAD)
        for cve in iter_nvd_feed(stream):
            stats['read'] += 1
            if stats['read'] > UPLOAD_MAX_RECORDS:
                raise NvdUploadError(N_('The file lists more than %(limit)s CVE records.'), limit=UPLOAD_MAX_RECORDS)
            entry = nvd_product_map.summarize_record(cve)
            if entry is None:
                stats['skipped'] += 1
                continue
            writer.add(entry)
            if entry.cve in wanted:
                row = reduce_nvd_record(cve)
                if row is not None:
                    rows[entry.cve] = row
        if stats['read'] == 0:
            raise NvdUploadError(N_('The file lists no CVE records.'))
        stats['matched'] = len(rows)
        nvd_product_map.lock_writers(session)       # the map's lock, then the n_nvd_cve rows: one order (D4)
        stats['written'] = write_rows(session, list(rows.values()), source=SOURCE_UPLOAD, now=now)
        mapped = writer.finish(default_as_of=now)
        stats['map_cves'], stats['map_pairs'] = mapped['cves'], mapped['pairs']
        session.add(NativeVulnIntelIngestLog(source='nvd_cve', mode='manual', uploaded_by_id=uploaded_by_id,
                                             record_count=stats['written']))
        session.commit()
    except Exception:
        session.rollback()
        raise
    return stats


# -- the intel feed's nvd-cve section --------------------------------------------------------------------------------

FEED_MAX_LINE = 8 * 1024 ** 2               # one line of the section: a CVE and its CNA packages
FEED_MAX_DECOMPRESSED = 4 * 1024 ** 3       # the whole section, unpacked
FEED_MAX_LINES = 2_000_000                  # NVD holds well under 400,000 CVEs
_FEED_SCOPE_BATCH = 1000


class NvdFeedError(AdminInputError):
    """The `nvd-cve` section's file cannot be read; the message is written for the card that shows it."""


def feed_scope(session):
    """The CVEs a feed apply stores: those the CPE check looks at (`in_scope_cves`), every CVE already held (so a
    held record is refreshed, a scanner row replaced by NVD's), and the CVE of every open Dependency-Check finding
    (a finding gets its name verdict, and so its place in the check, after the import). A CVE outside these has no
    row; it gets one with the next snapshot after a finding needs it.

    ADV-28 part 5: also the CVE of every finding the advisory content check closed (`dismissed_fp`), so the NVD CPE
    signal (`cpe_package_confirmation.nvd_cpe_names_package`) can be read for a closure, not only for an open finding.
    """
    from sqlalchemy import cast, func
    from sqlalchemy.dialects.postgresql import JSONB
    from models.native import NativeFinding, NativeFindingAdvisoryVerdict, NativeNvdCve
    from services.advisory_content_service import AUTO_DISMISSED
    from services.findings_service import FindingsService
    scope = set(in_scope_cves(session))
    scope.update(cve for (cve,) in session.query(NativeNvdCve.cve).all())
    rows = (session.query(func.upper(NativeFinding.cve))
            .filter(cast(NativeFinding.tags, JSONB).contains(['dependency-check']),
                    NativeFinding.cve.isnot(None), NativeFinding.cve != '',
                    FindingsService._robust_active_filter())
            .distinct().all())
    scope.update(cve for (cve,) in rows if normal_cve(cve))
    closed = (session.query(func.upper(NativeFinding.cve))
              .join(NativeFindingAdvisoryVerdict, NativeFindingAdvisoryVerdict.finding_id == NativeFinding.id)
              .filter(NativeFindingAdvisoryVerdict.auto_action == AUTO_DISMISSED,
                      NativeFinding.cve.isnot(None), NativeFinding.cve != '')
              .distinct().all())
    scope.update(cve for (cve,) in closed if normal_cve(cve))
    return scope


def iter_feed_lines(stream, stats, *, max_line=None, max_decompressed=None):
    """Each `(cve object, cna_packages)` of the section's JSON lines (gzip by its magic bytes). A line that is not
    JSON, not the shape `{"cve": {...}, "cna_packages": [...]}`, over `max_line` or without a CVE id is counted in
    `stats['skipped_lines']` and left out; a file that cannot be unpacked, or is larger than the limits, raises
    NvdFeedError (nothing is written for it)."""
    import zlib
    max_line = FEED_MAX_LINE if max_line is None else max_line
    max_decompressed = FEED_MAX_DECOMPRESSED if max_decompressed is None else max_decompressed
    head = stream.read(2)
    stream.seek(0)
    raw = gzip.GzipFile(fileobj=stream, mode='rb') if head == b'\x1f\x8b' else stream
    total = 0
    try:
        while True:
            line = raw.readline(max_line + 1)
            if not line:
                return
            total += len(line)
            if total > max_decompressed or stats['lines'] >= FEED_MAX_LINES:
                raise NvdFeedError(N_('The NVD section is larger than the application reads.'))
            if len(line) > max_line and not line.endswith(b'\n'):
                while True:                         # the rest of an oversized line is read and dropped
                    rest = raw.readline(max_line)
                    total += len(rest)
                    if not rest or rest.endswith(b'\n'):
                        break
                stats['lines'] += 1
                stats['skipped_lines'] += 1
                continue
            if not line.strip():
                continue
            stats['lines'] += 1
            try:
                item = json.loads(line.decode('utf-8'))
            except (ValueError, OverflowError, RecursionError):
                item = None
            cve = item.get('cve') if isinstance(item, dict) else None
            if not isinstance(cve, dict) or normal_cve(cve.get('id')) is None:
                stats['skipped_lines'] += 1
                continue
            yield cve, item.get('cna_packages')
    except (OSError, EOFError, zlib.error):
        raise NvdFeedError(N_('The NVD section could not be unpacked.')) from None


def ingest_feed_file(stream, session, *, source, mode='feed', uploaded_by_id=None, now=None, as_of=None):
    """Apply one file of the feed's `nvd-cve` section: each line is a CVE's reduced NVD record and the CNA's packages
    for it, written under `source` (`feed:<sequence>`) for the CVEs in `feed_scope`, replacing the held record by the
    precedence of `write_rows`. Nothing is committed before the whole file was read, so a file that breaks off writes
    nothing. Commits, as the other feed ingests do; returns the counts.

    Every line, in scope or not, also feeds the product map (`nvd_product_map`, CPE-02-F4): the products it names and
    the CNA's ecosystems, replaced per CVE under `source`, dated `as_of` (the section's date; default `now`). The full
    record is still stored only for `feed_scope`. The map is written in batches of `MAP_ENTRY_CAP` CVEs while the file is
    read (one transaction, so the file is never held in memory); a line the tables cannot store counts in
    `skipped_lines` and is left out of both. Dropping the CVEs a snapshot no longer carries is the caller's
    (`nvd_product_map.finish_snapshot`), once every file of the snapshot is in."""
    from models.native import NativeVulnIntelIngestLog
    from services import nvd_product_map
    if not str(source).startswith(FEED_PREFIX):
        raise ValueError('a feed ingest writes under a feed: source')
    now = now or _now()
    wanted = feed_scope(session)
    from services.cna_package_service import installed_mappings, relevant
    mappings = installed_mappings(session)
    stats = {'lines': 0, 'skipped_lines': 0, 'in_scope': len(wanted), 'matched': 0, 'written': 0,
             'map_cves': 0, 'map_pairs': 0}
    rows = {}
    try:
        writer = nvd_product_map.MapWriter(session, source=source, as_of=as_of or now)
        for cve, packages in iter_feed_lines(stream, stats):
            entry = nvd_product_map.summarize_record(cve, packages)
            if entry is None:                       # text the tables cannot store: this line only
                stats['skipped_lines'] += 1
                continue
            writer.add(entry)
            if entry.cve not in wanted and not relevant(
                    clean_cna_packages(packages if packages is not None else api_cna_packages(cve)), mappings):
                continue
            row = reduce_nvd_record(cve, packages)
            if row is None:
                stats['skipped_lines'] += 1
                continue
            held = rows.get(entry.cve)
            if held is None or (row['last_modified_at'] or datetime.min) >= (held['last_modified_at'] or datetime.min):
                rows[entry.cve] = row
        stats['matched'] = len(rows)
        nvd_product_map.lock_writers(session)       # the map's lock, then the n_nvd_cve rows: one order (D4)
        stats['written'] = write_rows(session, list(rows.values()), source=source, now=now)
        mapped = writer.finish()
        stats['map_cves'], stats['map_pairs'] = mapped['cves'], mapped['pairs']
        session.add(NativeVulnIntelIngestLog(source='nvd_cve', mode=mode, uploaded_by_id=uploaded_by_id,
                                             record_count=stats['written']))
        session.commit()
    except Exception:
        session.rollback()
        raise
    return stats


def mark_feed_checked(session, *, now=None):
    """A feed package that carried the section is NVD's data as of its `as_of`: every row the feed wrote is current,
    changed or not, so its `checked_at` moves (the CPE check reads a feed row older than NVD_MAX_AGE as stale). The
    caller commits. Returns how many rows."""
    from models.native import NativeNvdCve
    now = now or _now()
    return (session.query(NativeNvdCve).filter(NativeNvdCve.source.like(f'{FEED_PREFIX}%'))
            .update({'checked_at': now, 'error': None}, synchronize_session=False))


# -- the import for an installation that does not take the feed (CPE-02-F4-F3) -----------------------------------------

IMPORT_SOURCE_PREFIX = f'{FEED_PREFIX}import:'
_IMPORT_LABEL = re.compile(r'^[A-Za-z0-9._-]{1,48}$')      # `feed:import:` plus the label fits the 60-character `source`


def import_source(label):
    """`feed:import:<label>` for an import's label, or ValueError. It keeps the `feed:` prefix, so the rows follow the
    feed's rules (`write_rows` precedence, `mark_feed_checked`, a later `nvd-cve` snapshot's `finish_snapshot`)."""
    if not isinstance(label, str) or not _IMPORT_LABEL.match(label):
        raise ValueError('the label is 1 to 48 characters of letters, digits, dot, dash and underscore')
    return f'{IMPORT_SOURCE_PREFIX}{label}'


def import_feed_files(bind, paths, *, label, as_of, full=False, dry_run=False, actor=None):
    """Load `nvd-cve` section files (JSON lines `{"cve": {...}, "cna_packages": [...]}`, plain or gzip) into
    `n_nvd_cve` and the product map `n_nvd_product_cve`, for an installation that does not take the intel feed.

    It is `ingest_feed_file`, the feed's own writer, called once per file under the source `feed:import:<label>` with
    `as_of` as the data's date, so an import and a feed apply write the same rows by the same rules. What is added:
    - one transaction for all the files (a savepoint session on one connection: `ingest_feed_file` commits and rolls
      back to its savepoint, this function commits or rolls back the whole), so a bad second file writes nothing;
    - `dry_run`: the whole transaction is rolled back, the counts say what an apply would write;
    - a file with no readable line is refused (`NvdFeedError`), so a wrong file can never empty the map with `full`;
    - `full`: after every file is in, the `feed:` rows of other sources are dropped from the map
      (`nvd_product_map.finish_snapshot`, as a snapshot's apply does); without it the import only adds and updates.
      The guarantees are only these: a file with no readable line writes nothing, and a snapshot older than the
      map's newest `as_of` is refused (the writer keeps a CVE whose stored row is newer, and the drop would then
      delete exactly those rows). It does NOT check that the files are complete: a one-CVE file with `full` drops
      every other `feed:` row. A dry run shows the count (`map_dropped`) before an apply;
    - an audit row `nvd_cve_imported` (apply only), written in the same transaction.
    Do not run it during the nightly chain's window: it holds the map's writer lock for the whole run.
    Does not run the CPE check sweep: the nightly chain does, or run it by hand. `mark_feed_checked` is not called
    either: it would move the `checked_at` of rows a real feed wrote, and the rows written here are stamped now.
    Returns the counts."""
    from sqlalchemy.orm import Session
    from services import nvd_product_map
    source = import_source(label)
    paths = list(paths)
    if not paths:
        raise NvdFeedError(N_('No file was given.'))
    as_of = as_of.astimezone(timezone.utc).replace(tzinfo=None) if as_of.tzinfo else as_of
    summary = {'source': source, 'dry_run': bool(dry_run), 'as_of': as_of.isoformat(), 'full': bool(full),
               'files': len(paths), 'lines': 0, 'skipped_lines': 0, 'in_scope': 0, 'matched': 0, 'written': 0,
               'map_cves': 0, 'map_pairs': 0, 'map_dropped': 0}
    from sqlalchemy import inspect
    if not inspect(bind).has_table('n_nvd_product_cve'):
        raise NvdFeedError(N_('The table n_nvd_product_cve does not exist: this database is not migrated to 226.'))
    connection = bind.connect()
    outer = connection.begin()
    session = Session(bind=connection, join_transaction_mode='create_savepoint', expire_on_commit=False)
    try:
        held = nvd_product_map.state(session) if full else None
        if held and held['as_of'] > as_of:
            raise NvdFeedError(N_('--full: the map already holds data as of %(held)s, newer than --as-of %(given)s; '
                                  'an older snapshot would delete the newer rows. Load it without --full.'),
                               held=held['as_of'].isoformat(), given=as_of.isoformat())
        for path in paths:
            try:
                handle = open(path, 'rb')
            except OSError:
                raise NvdFeedError(N_('%(path)s cannot be read.'), path=str(path)) from None
            with handle:
                stats = ingest_feed_file(handle, session, source=source, mode='import', as_of=as_of)
            if stats['lines'] - stats['skipped_lines'] <= 0:
                raise NvdFeedError(N_('%(path)s has no readable NVD CVE line (one JSON object per line, '
                                      '{"cve": {...}, "cna_packages": [...]}).'), path=str(path))
            summary['in_scope'] = stats['in_scope']
            for key in ('lines', 'skipped_lines', 'matched', 'written', 'map_cves', 'map_pairs'):
                summary[key] += stats[key]
        if full:
            summary['map_dropped'] = nvd_product_map.finish_snapshot(session, source=source)
            session.commit()
        if not dry_run:
            from utils.audit import log_action
            log_action('nvd_cve_imported', target_type='nvd_cve', target_id=source,
                       detail=json.dumps(summary, sort_keys=True), session=session, commit=False, actor=actor)
            session.commit()
            outer.commit()
        else:
            session.rollback()
            outer.rollback()
    except BaseException:
        session.close()
        if outer.is_active:
            outer.rollback()
        connection.close()
        raise
    session.close()
    connection.close()
    return summary


def store_status(session):
    """What the Advisory tab says about the store: rows from NVD, rows from scanner reports only, the last upload."""
    from sqlalchemy import func
    from models.native import NativeNvdCve, NativeVulnIntelIngestLog
    scanner = NativeNvdCve.source.like(f'{SCANNER_PREFIX}%')
    from_scanner = session.query(func.count(NativeNvdCve.cve)).filter(scanner).scalar() or 0
    total = session.query(func.count(NativeNvdCve.cve)).scalar() or 0
    last_upload = (session.query(NativeVulnIntelIngestLog)
                   .filter(NativeVulnIntelIngestLog.source == 'nvd_cve', NativeVulnIntelIngestLog.mode != 'feed')
                   .order_by(NativeVulnIntelIngestLog.created_at.desc()).first())
    return {'from_nvd': total - from_scanner, 'from_scanner': from_scanner, 'last_upload': last_upload}
