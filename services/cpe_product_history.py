"""CPE-02-F4 part 2: the product history signal. Display and AI evidence only (K1 = a); it never takes part in a decision.

Plan: internal plan CPE-02, §2 and §3.

The CPE check asks whether the code behind a finding was affected by this CVE. It never asked what the *product* is.
NVD ties the same `vendor:product` to other CVEs too, and the local advisories of those CVEs name packages, whose
ecosystem says what the product really is: `minio:minio`'s other CVEs name the Go module `github.com/minio/minio`, none
a PyPI package, though Dependency-Check bound a PyPI client to it.

This module only summarises. `summarize` is a pure function of the map's rows for one product and the advisory rows of
those CVEs; `HistoryIndex` reads them (a product once per run). What the history says:

- it is about the product, not about this CVE (a product can ship in several ecosystems), so a reading never changes the
  result, the basis or a signal list (`cpe_check_service.decide` does not read it, and a test pins that);
- the absence of a history is no evidence in either direction (`no_history`, `unreviewed_history`, `too_few` say nothing);
- no package name is compared with a CPE name, here or anywhere: the link is the CVE id (map `cve` = advisory `cve`)
  and the package identity is ecosystem plus normalised name, the way D4 compares them;
- no request is sent. The map is filled by the feed and an NVD upload (`nvd_product_map`), not here.

The thresholds are code constants nobody tunes.
"""
from collections import defaultdict, namedtuple

from services.advisory_ecosystems import canonical_ecosystem
from services.advisory_intel_sources import feed_rows

HISTORY_MIN_CVES = 3
#: A CVE NVD ties to more products than this is a hub; its advisories say nothing about any one of them. The same
#: number as `cpe_check_service.D4_MAX_PRODUCTS_PER_SIBLING` (a test pins that they are equal).
HISTORY_MAX_PRODUCTS_PER_CVE = 3
HISTORY_MAX_ECOSYSTEMS = 4
HISTORY_MAX_PACKAGES = 3
#: The AI evidence block's own bound (part 4 reads it).
HISTORY_AI_MAX_CHARS = 400
ADVISORY_CHUNK = 1000

HISTORY_UNAVAILABLE = 'history_unavailable'
NO_HISTORY = 'no_history'
UNREVIEWED_HISTORY = 'unreviewed_history'
TOO_FEW = 'too_few'
FOREIGN_ECOSYSTEM = 'foreign_ecosystem'
OWN_ECOSYSTEM = 'own_ecosystem'
MIXED = 'mixed'
READINGS = (HISTORY_UNAVAILABLE, NO_HISTORY, UNREVIEWED_HISTORY, TOO_FEW, FOREIGN_ECOSYSTEM, OWN_ECOSYSTEM, MIXED)

#: One row of the product map: `cna_ecosystems` is a list or None.
MapRow = namedtuple('MapRow', 'cve vuln_status app_product_count cna_ecosystems as_of source')


def _normal(ecosystem, name):
    from services.advisory_evidence_service import _normalise_package
    return _normalise_package(ecosystem, name)


def _map_source(rows):
    kinds = {'upload' if (row.source or '') == 'upload' else 'feed' for row in rows}
    if not kinds:
        return None
    return kinds.pop() if len(kinds) == 1 else 'mixed'


def summarize(product, cve, ecosystem, package, map_rows, advisory_rows):
    """The history of `product` for one finding (`cve`, `ecosystem`, `package`), as a bounded dict of codes and counts:
    no free text, nothing a request carries.

    `map_rows`: the product's rows in the map (`MapRow`s), or None when the map is empty (`history_unavailable`).
    `advisory_rows`: `(cve, ecosystem, package_name, source)` of `n_advisory_intel` for those CVEs; extra CVEs are
    ignored. This CVE's own rows are left out of both, a Rejected CVE and a hub (more than
    HISTORY_MAX_PRODUCTS_PER_CVE products, counted in `hub_excluded`) are not read. The readings, first that holds:
    history_unavailable, no_history, unreviewed_history, too_few, foreign_ecosystem, own_ecosystem, mixed.
    """
    if map_rows is None:
        return {'product': product, 'reading': HISTORY_UNAVAILABLE}
    this = (cve or '').strip().upper()
    own_eco = canonical_ecosystem(ecosystem)
    own_name = _normal(own_eco, package)
    others = [row for row in map_rows if (row.cve or '').strip().upper() != this]
    live = [row for row in others if (row.vuln_status or '').strip().lower() != 'rejected']
    used = [row for row in live if row.app_product_count is not None
            and 0 < row.app_product_count <= HISTORY_MAX_PRODUCTS_PER_CVE]
    hubs = [row for row in live if row.app_product_count is not None
            and row.app_product_count > HISTORY_MAX_PRODUCTS_PER_CVE]
    ids = {row.cve.strip().upper() for row in used}

    named = defaultdict(set)                      # cve -> {(ecosystem, normalised name, name as written)}
    for adv_cve, adv_eco, adv_package, _source in advisory_rows:
        key = (adv_cve or '').strip().upper()
        eco = canonical_ecosystem(adv_eco)
        if key in ids and eco and adv_package and adv_package.strip():
            named[key].add((eco, _normal(eco, adv_package), adv_package.strip()))

    by_eco = defaultdict(lambda: {'cves': set(), 'names': defaultdict(set), 'spelled': {}})
    for key, items in named.items():
        for eco, name, written in items:
            slot = by_eco[eco]
            slot['cves'].add(key)
            slot['names'][name].add(key)
            slot['spelled'][name] = min(slot['spelled'].get(name, written), written)
    ecosystems = []
    for eco, slot in sorted(by_eco.items(), key=lambda item: (-len(item[1]['cves']), item[0]))[
            :HISTORY_MAX_ECOSYSTEMS]:
        top = sorted(slot['names'].items(), key=lambda item: (-len(item[1]), slot['spelled'][item[0]].lower()))
        ecosystems.append({'ecosystem': eco, 'cves': len(slot['cves']),
                           'packages': [slot['spelled'][name] for name, _cves in top[:HISTORY_MAX_PACKAGES]]})

    own_ecosystem_cves = len(by_eco[own_eco]['cves']) if own_eco in by_eco else 0
    own_package_cves = len(by_eco[own_eco]['names'].get(own_name, ())) if own_eco in by_eco else 0
    cna = defaultdict(int)
    for row in used:
        for eco in sorted(set(row.cna_ecosystems or [])):
            cna[eco] += 1
    cna_ecosystems = dict(sorted(cna.items()))
    as_of_values = [row.as_of for row in others if row.as_of]
    result = {
        'product': product, 'reading': None, 'other_cves': len(used), 'hub_excluded': len(hubs),
        'with_advisory': len(named), 'ecosystems': ecosystems, 'own_ecosystem_cves': own_ecosystem_cves,
        'own_package_cves': own_package_cves, 'cna_ecosystems': cna_ecosystems,
        'as_of': max(as_of_values).date().isoformat() if as_of_values else None,
        'map_source': _map_source(others),
    }
    if not used:
        result['reading'] = NO_HISTORY
    elif not named:
        result['reading'] = UNREVIEWED_HISTORY
    elif len(named) < HISTORY_MIN_CVES:
        result['reading'] = TOO_FEW
    elif own_ecosystem_cves == 0 and own_eco not in cna_ecosystems:
        # Every advisory names another ecosystem, and the CNAs do not put the product in this one either. A CNA that
        # names this ecosystem (even with no advisory) makes the product multi-ecosystem: that is `mixed`, which says less.
        result['reading'] = FOREIGN_ECOSYSTEM
    elif own_ecosystem_cves > 0 and not ((set(by_eco) | set(cna_ecosystems)) - {own_eco}):
        result['reading'] = OWN_ECOSYSTEM
    else:
        result['reading'] = MIXED
    return result


class HistoryIndex:
    """What `summarize` reads, for the products of one run: a product's map rows and its CVEs' advisory rows are read
    once, the first time a finding asks. `available` is whether the map holds anything at all (asked once)."""

    def __init__(self, session):
        self.session = session
        self._available = None
        self._by_product = {}

    @property
    def available(self):
        if self._available is None:
            from services import nvd_product_map
            self._available = nvd_product_map.has_rows(self.session)
        return self._available

    def _load(self, product):
        from models.native import NativeAdvisoryIntel, NativeNvdProductCve as M
        rows = [MapRow(*row) for row in
                self.session.query(M.cve, M.vuln_status, M.app_product_count, M.cna_ecosystems, M.as_of, M.source)
                .filter(M.product == product).all()]
        wanted = sorted({row.cve for row in rows if row.app_product_count is not None
                         and 0 < row.app_product_count <= HISTORY_MAX_PRODUCTS_PER_CVE
                         and (row.vuln_status or '').strip().lower() != 'rejected'})
        advisories = []
        for start in range(0, len(wanted), ADVISORY_CHUNK):
            advisories.extend(self.session.query(NativeAdvisoryIntel.cve, NativeAdvisoryIntel.ecosystem,
                                                 NativeAdvisoryIntel.package_name, NativeAdvisoryIntel.source)
                              .filter(NativeAdvisoryIntel.cve.in_(wanted[start:start + ADVISORY_CHUNK]),
                                      feed_rows()).all())
        self._by_product[product] = (rows, advisories)

    def for_finding(self, product, cve, ecosystem, package):
        """`summarize` for one finding. No map: `history_unavailable`, without a query for the product."""
        if not self.available:
            return summarize(product, cve, ecosystem, package, None, ())
        if product not in self._by_product:
            self._load(product)
        rows, advisories = self._by_product[product]
        return summarize(product, cve, ecosystem, package, rows, advisories)


def history_for(session, product, cve, ecosystem, package):
    """One finding's history for one product, with a fresh index (a caller with many findings keeps a `HistoryIndex`)."""
    return HistoryIndex(session).for_finding(product, cve, ecosystem, package)
