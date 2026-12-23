"""CPE-02-F4 part 1: the NVD product map, `n_nvd_product_cve`: for an application product (`vendor:product`), the CVEs
NVD ties it to.

Plan: internal plan CPE-02, §1 (K2 = a).

The data is not new. The intel feed's `nvd-cve` lines carry every CVE of NVD, and an NVD JSON 2.0 upload holds a whole
year; both already pass through `nvd_cve_service`, which stores a full record only for the CVEs in its scope and drops
the rest. This module keeps, of every record, the one fact the history signal (`cpe_product_history`) needs: which
products it names, with the CNA's ecosystems. It is written from those two paths only. The per-CVE API sync does not
write it (it knows only the scope's CVEs, so a "history" built from them would mirror this installation's own
matches, which D4 already reads) and neither does the scanner fallback (a Dependency-Check report is not NVD's record).

Nothing here reads a registry or sends a request. Nothing here decides anything: the map feeds a display and the AI
evidence only (K1 = a).
"""
import logging
from collections import namedtuple
from datetime import datetime, timezone

from services import nvd_cve_service as nvd

logger = logging.getLogger(__name__)

SOURCE_UPLOAD = nvd.SOURCE_UPLOAD
FEED_PREFIX = nvd.FEED_PREFIX
MAX_PRODUCTS_PER_CVE = nvd.MAX_APP_PRODUCTS       # a record's product list is cut here; its count is not
MAX_CNA_ECOSYSTEMS = 5
CVE_BATCH = 1000                                  # CVEs deleted and re-inserted per statement group
#: The most entries a `MapWriter` holds in memory before it writes them (security review F-01): a file of any size is
#: mapped in batches of this many CVEs, inside the one transaction, so a file that breaks off still writes nothing.
MAP_ENTRY_CAP = CVE_BATCH
INSERT_CHUNK = 5000                               # rows per INSERT
#: Every writer of the map takes this advisory lock (per schema) for the rest of its transaction, so two writers of
#: one CVE cannot leave the union of their products (F-04).
WRITER_LOCK_NAME = 'n_nvd_product_cve:writer'
#: The `as_of` a `MapWriter` gives its rows while the file's newest `lastModified` is not known yet; replaced when
#: the writer finishes, in the same transaction, so no reader ever sees it.
DEFERRED_AS_OF = datetime(1900, 1, 1)

#: One CVE as the map sees it. `products` is the sorted `vendor:product` list, cut at MAX_PRODUCTS_PER_CVE;
#: `app_product_count` how many application products NVD names for the CVE, uncut (0: only non-vulnerable or
#: operating-system/hardware CPEs, so the CVE has no row and any it had is removed). `cna_ecosystems` is None when the
#: line carried no CNA packages, else the ecosystems their `collectionURL`s name.
MapEntry = namedtuple('MapEntry', 'cve products vuln_status last_modified_at app_product_count cna_ecosystems')


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def cna_ecosystems_of(cna_packages):
    """The ecosystems (`maven`, `pypi`, `npm`) the CNA's `collectionURL`s name, sorted, at most MAX_CNA_ECOSYSTEMS;
    None when there is no CNA package at all (a block that names none of these is `[]`, which is different)."""
    from services.cpe_check_service import _ecosystem_of_collection
    packages = nvd.clean_cna_packages(cna_packages)
    if not packages:
        return None
    found = {_ecosystem_of_collection(item.get('collectionURL')) for item in packages}
    return sorted(found - {None})[:MAX_CNA_ECOSYSTEMS]


def summarize_record(cve, cna_packages=None):
    """The `MapEntry` of one NVD `cve` object (and the CNA packages its feed line carries), or None when it is not a
    CVE record or holds text the tables cannot store (`nvd_cve_service.storable`: a product over 255 characters, a
    control character in a match, a CNA package or a reference URL; the caller counts the record as skipped). The products come from `nvd_cve_service.app_matches`, the reading `reduce_nvd_record` uses, so the
    map and `n_nvd_cve.app_products` name the same products. Cheap: no references and no repositories are read."""
    from services.parsers.cpe import vendor_product
    if not isinstance(cve, dict):
        return None
    cve_id = nvd.normal_cve(cve.get('id'))
    if cve_id is None:
        return None
    matches, _non_app = nvd.app_matches(cve)
    products = sorted({vendor_product(m) for m in matches})
    status = cve.get('vulnStatus')
    references = cve.get('references')
    if not nvd.storable(cve_id, status, matches, products, cna_packages=cna_packages,
                        references=references if isinstance(references, list) else None):
        return None
    return MapEntry(cve_id, tuple(products[:MAX_PRODUCTS_PER_CVE]),
                    status.strip()[:40] if isinstance(status, str) and status.strip() else None,
                    nvd._parse_time(cve.get('lastModified')), len(products), cna_ecosystems_of(cna_packages))


def latest(held, entry):
    """Of two entries of one CVE in one file, the one with the newer `lastModified` (the later line on a tie)."""
    if held is None:
        return entry
    return entry if (entry.last_modified_at or datetime.min) >= (held.last_modified_at or datetime.min) else held


def lock_writers(session):
    """Take the map's writer lock for the rest of the transaction (a second call in it is free). One writer of the map
    at a time: its DELETE then cannot miss the other writer's uncommitted INSERT. Every map writer takes it before it
    reads or writes a row, and `write_rows` (`n_nvd_cve`) comes after it in both paths, so the order is one: the two
    ingest functions of `nvd_cve_service` call this themselves right before `write_rows`, because a file of fewer than
    MAP_ENTRY_CAP CVEs would not have flushed (and so locked) yet (train delta review D4)."""
    from sqlalchemy import text
    session.execute(text("SELECT pg_advisory_xact_lock(hashtext(coalesce(current_schema(), '') || ':' || :name))"),
                    {'name': WRITER_LOCK_NAME})


def record(session, entries, *, source, as_of=None):
    """Replace, per CVE, the map's rows for `entries` (`MapEntry`s) with their products, under `source`
    (`feed:<sequence>` or `upload`). The CVE's old rows go first, so a product NVD no longer names for it drops out.
    A CVE whose stored rows are newer than the entry (`lastModified`) is left as it is, the order `write_rows` gives
    NVD's records (a year file uploaded after a feed does not take a newer record back). Idempotent: the same entries
    twice leave the same rows. The caller commits; the writer lock is held until it does. Returns `{'cves': n, 'pairs': n, 'kept': n}`: CVEs written
    (including those that now have no row), rows inserted, CVEs left as stored."""
    from sqlalchemy import delete, func, select
    from models.native import NativeNvdProductCve
    table = NativeNvdProductCve.__table__
    as_of = as_of or _now()
    lock_writers(session)
    by_cve = {}
    for entry in entries:
        by_cve[entry.cve] = latest(by_cve.get(entry.cve), entry)
    ordered = [by_cve[cve] for cve in sorted(by_cve)]        # one lock order for every writer
    stats = {'cves': 0, 'pairs': 0, 'kept': 0}
    for start in range(0, len(ordered), CVE_BATCH):
        batch = ordered[start:start + CVE_BATCH]
        stored = dict(session.execute(
            select(table.c.cve, func.max(table.c.last_modified_at))
            .where(table.c.cve.in_([e.cve for e in batch])).group_by(table.c.cve)).all())
        writing = []
        for entry in batch:
            held = stored.get(entry.cve)
            # A record without `lastModified` never replaces a dated row: `write_rows` compares with `>=` against NULL.
            if held is not None and (entry.last_modified_at is None or held > entry.last_modified_at):
                stats['kept'] += 1
                continue
            writing.append(entry)
        if not writing:
            continue
        session.execute(delete(table).where(table.c.cve.in_([e.cve for e in writing])))
        rows = [{'product': product, 'cve': entry.cve, 'vuln_status': entry.vuln_status,
                 'last_modified_at': entry.last_modified_at, 'app_product_count': entry.app_product_count,
                 'cna_ecosystems': entry.cna_ecosystems, 'source': source, 'as_of': as_of}
                for entry in writing if entry.app_product_count > 0 for product in entry.products]
        for chunk in range(0, len(rows), INSERT_CHUNK):
            session.execute(table.insert(), rows[chunk:chunk + INSERT_CHUNK])
        stats['cves'] += len(writing)
        stats['pairs'] += len(rows)
    return stats


class MapWriter:
    """Write the map of one file in bounded batches (security review F-01).

    `add` takes one `MapEntry` at a time and keeps at most MAP_ENTRY_CAP of them; a full batch goes to `record` at
    once. The batches are written inside the caller's transaction and nothing is committed here, so a file that
    breaks off (the caller's rollback) writes nothing, as before, while the process never holds the whole file.
    A CVE that comes again in a later batch is judged by `record` against the row the earlier batch wrote, by the
    same rule as against any stored row (the newer `lastModified` wins, the later line on a tie).

    `as_of` None: the date is the newest `lastModified` of the entries added (an upload's rule); the rows carry
    DEFERRED_AS_OF until `finish` sets it. Nothing is deleted outside the CVEs the file names."""

    def __init__(self, session, *, source, as_of=None):
        self.session, self.source, self.as_of = session, source, as_of
        self._held = {}
        self.newest = None
        self.stats = {'cves': 0, 'pairs': 0, 'kept': 0}

    def add(self, entry):
        if entry.last_modified_at is not None and (self.newest is None or entry.last_modified_at > self.newest):
            self.newest = entry.last_modified_at
        self._held[entry.cve] = latest(self._held.get(entry.cve), entry)
        if len(self._held) >= MAP_ENTRY_CAP:
            self.flush()

    def flush(self):
        if not self._held:
            return
        batch, self._held = list(self._held.values()), {}
        done = record(self.session, batch, source=self.source, as_of=self.as_of or DEFERRED_AS_OF)
        for key in self.stats:
            self.stats[key] += done[key]

    def finish(self, *, default_as_of=None):
        """Write what is held, date the rows if the date was open, and return the totals."""
        from sqlalchemy import update
        from models.native import NativeNvdProductCve
        self.flush()
        if self.as_of is None:
            table = NativeNvdProductCve.__table__
            self.session.execute(update(table).where(table.c.source == self.source,
                                                     table.c.as_of == DEFERRED_AS_OF)
                                 .values(as_of=self.newest or default_as_of or _now()))
        return dict(self.stats)


def finish_snapshot(session, *, source):
    """After a snapshot (kind `full`) was applied under `source`: remove the feed rows it did not write, the CVEs NVD no
    longer ties to any application product. Only `feed:` rows of another sequence go; an `upload` row stays (year files
    are loaded one by one, so a missing file is not "no longer there"). The caller commits. Returns how many rows."""
    from models.native import NativeNvdProductCve
    if not str(source).startswith(FEED_PREFIX):
        raise ValueError('a snapshot is applied under a feed: source')
    lock_writers(session)
    return (session.query(NativeNvdProductCve)
            .filter(NativeNvdProductCve.source.like(f'{FEED_PREFIX}%'), NativeNvdProductCve.source != source)
            .delete(synchronize_session=False))


def has_rows(session):
    """Whether the map holds anything: the cheap question the history signal asks once per run."""
    from models.native import NativeNvdProductCve
    return session.query(NativeNvdProductCve.cve).first() is not None


def state(session):
    """`{pairs, products, cves, as_of, sources: {feed: n, upload: n}}`, or None while the map is empty (readiness and
    the card's "as of" read this)."""
    from sqlalchemy import func
    from models.native import NativeNvdProductCve as M
    pairs, products, cves, as_of = session.query(func.count(), func.count(func.distinct(M.product)),
                                                 func.count(func.distinct(M.cve)), func.max(M.as_of)).one()
    if not pairs:
        return None
    upload = session.query(func.count()).filter(M.source == SOURCE_UPLOAD).scalar() or 0
    feed = session.query(func.count()).filter(M.source.like(f'{FEED_PREFIX}%')).scalar() or 0
    return {'pairs': pairs, 'products': products, 'cves': cves, 'as_of': as_of,
            'sources': {'feed': feed, 'upload': upload}}
