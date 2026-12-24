"""CPE-02 part 7: the CPE check. Observe only: it writes a result and its evidence, and changes no finding.

Plan: internal plan CPE-02, §3 (the decision rule), §4 (storage) and Parça 7.

For a Dependency-Check finding whose name verdict is `no_local_advisory`, Dependency-Check matched the package to a
CVE through an NVD CPE, and no package advisory says anything. The check asks the code instead of the names: did the
package change at the releases that fixed the CVE (D2, `cpe_fix_boundary`)? Does the CNA name another package whose
code this artifact does not carry (B2)? Failing those, do its declared source repository, its version scheme and
its payload point at a different product (L)? A package-level claim (OSS Index, another package-matching scanner on
the same project, the CNA naming this package, a person disagreeing) argues for the match.

- `gather` reads local tables only: `n_nvd_cve`, the finding's `scanner_evidence`, `n_artifact_release_digest` and
  `n_package_versions` through a `ReleaseStore`, `n_advisory_intel` (the D4 index), the project's other findings and
  the verdict rows. Only the scheduled sweep's store may read a registry (`fetch=True`, behind CPE_CHECK_ENABLED, a
  registry profile or ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED, and a per-run budget); evaluation itself never does.
- `decide` is a pure function of what `gather` returns; its thresholds are code constants, not settings.
- Results go to the `cpe_*` columns of `n_finding_advisory_verdict` and nowhere else: never `n_advisory_intel`, the
  name verdict, `content_*`, `auto_action` or `human_action`, which the ADV-13 auto-dismissal, `machine_verified` and
  the AI gate read. Nothing here closes or reopens a finding (Stage 1; automation is part 12, behind its own switch).

A name is never evidence: no package name is compared with a CPE vendor or product, in either direction, anywhere in
this module. Absence is never "not affected": data that is missing gives `blind` or `unknown`, which change nothing.
"""
import hashlib
import json
import logging
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote

from services import cpe_fix_boundary as fb
from services.cpe_product_history import HISTORY_UNAVAILABLE, READINGS as HISTORY_READINGS, HistoryIndex
from services.cpe_version_scheme import classify, scheme_incomparable
from services.advisory_intel_sources import feed_rows

logger = logging.getLogger(__name__)

JOB_NAME = 'cpe_check_sweep'
CPE_COLUMN_GROUP = 'cpe_check'

REFUTED = 'refuted'
LIKELY_REFUTED = 'likely_refuted'
SUSPECT = 'suspect'
SUPPORTED = 'supported'
UNKNOWN = 'unknown'
BLIND = 'blind'
RESULTS = (REFUTED, LIKELY_REFUTED, SUSPECT, SUPPORTED, UNKNOWN, BLIND)

# -- code constants (plan §3, "Kod sabitleri") ------------------------------------------------------------------------
RULE_VERSION = 1
NVD_MAX_AGE = timedelta(days=7)
MIN_INDEPENDENT_BOUNDARIES = fb.MIN_INDEPENDENT_BOUNDARIES
D4_MIN_SIBLING_CVES = 2
D4_MAX_PRODUCTS_PER_SIBLING = 3
#: CVEs per `n_advisory_intel` read of the D4 index.
ADVISORY_CVE_CHUNK = 1000
#: Scanners that match a package by its identity, not through an NVD CPE. Grype is left out: it matches through NVD
#: CPEs too, so its finding would be the same guess twice.
PACKAGE_MATCHING_SCANNERS = ('trivy', 'osv', 'snyk', 'pip-audit', 'npm-audit')
#: Dependency-Check vulnerability sources that match at package level: such a finding is outside the CPE check.
PACKAGE_LEVEL_SOURCES = ('OSSINDEX', 'NPM', 'RETIREJS', 'BUNDLEAUDIT', 'MIXAUDIT')
D2_ECOSYSTEMS = ('maven', 'pypi')
STRUCTURAL_ECOSYSTEMS = ('maven', 'pypi', 'npm')
AUTO_DISMISS_BASES = ('fix_invariant',)       # read by part 12 only
#: Result bases that never close or reopen anything by themselves, whatever the switches say (K3): an administrator's
#: mapping is a claim about identity, not code evidence. Part 12 reads this beside AUTO_DISMISS_BASES.
NEVER_AUTOMATIC_BASES = ('reviewed_mapping_disjoint',)
AUTO_DISMISS_RUN_CAP = 100                    # read by part 12 only
MAX_CONTROL_CANDIDATES = 2
MAX_CONTROL_BOUNDARIES = 3
MAX_SHOWN = {'products': 5, 'ranges': 6, 'boundaries': 6, 'repos': 3, 'tied': 3}
AI_EVIDENCE_MAX_CHARS = 2000
BATCH = 200

_SHADED_RE = re.compile(r'\(shaded:', re.IGNORECASE)
_PURL = re.compile(r'^pkg:([A-Za-z0-9.+-]+)/([^@?#]+)(?:@[^?#]*)?(?:[?#].*)?$')
_RESULT_COLUMNS = ('cpe_result', 'cpe_basis', 'cpe_evidence', 'cpe_checked_at', 'cpe_inputs_fingerprint',
                   'cpe_nvd_as_of')


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def cpe_check_enabled(settings=None):
    """CPE_CHECK_ENABLED: off until an admin turns it on."""
    from services.setting_registry import default_of
    from services.settings_service import SettingsService, parse_bool
    settings = settings or SettingsService()
    return parse_bool(settings.get('CPE_CHECK_ENABLED'), default_of('CPE_CHECK_ENABLED'), key='CPE_CHECK_ENABLED')


def _normal(ecosystem, name):
    from services.advisory_evidence_service import _normalise_package
    return _normalise_package(ecosystem, name)


def purl_identity(purl):
    """(ecosystem, package) a purl names, or None. Maven `namespace/name` is `namespace:name`."""
    match = _PURL.match((purl or '').strip())
    if not match:
        return None
    kind, path = match.group(1).lower(), unquote(match.group(2)).strip('/')
    if kind == 'maven':
        if '/' not in path:
            return None
        namespace, name = path.rsplit('/', 1)
        return 'maven', f'{namespace}:{name}'
    if kind in ('pypi', 'npm'):
        return kind, path
    return kind, path


def _ecosystem_of_collection(url):
    """The ecosystem a CNA `collectionURL` names, or None."""
    host = (url or '').lower()
    if 'maven' in host:
        return 'maven'
    if 'pypi.org' in host or 'pythonhosted' in host:
        return 'pypi'
    if 'npmjs' in host:
        return 'npm'
    return None


# -- the D4 index: what this installation's own Dependency-Check matches tie each product to ----------------------------

_D4_SQL = """
SELECT DISTINCT upper(f.cve) AS cve, lower(m->>'vendor') || ':' || lower(m->>'product') AS product,
       CASE WHEN position('[' in f.component_name) > 0 THEN f.component_name END AS extras_name,
       CASE WHEN position('[' in f.component_name) > 0 THEN f.component_version END AS extras_version,
       CASE WHEN position('[' in f.component_name) > 0 THEN f.scanner_evidence->'dependency_cpes' END AS extras_cpes
FROM n_finding f
CROSS JOIN LATERAL jsonb_array_elements(
    CASE WHEN jsonb_typeof(f.scanner_evidence->'matched') = 'array' THEN f.scanner_evidence->'matched'
         ELSE '[]'::jsonb END) AS m
WHERE f.scanner_evidence IS NOT NULL AND f.cve IS NOT NULL
  AND f.tags::jsonb @> '["dependency-check"]'::jsonb
  AND coalesce(m->>'part', 'a') = 'a' AND coalesce(m->>'synthetic', 'false') <> 'true'
"""


def advisory_packages_by_cve(session, cves):
    """{CVE: {(ecosystem, normalised name, name)}} that `n_advisory_intel` names for `cves`, read in chunks.

    `n_advisory_intel.cve` is stored upper case (`advisory_identity.advisory_cve` at the table's one writer), so the
    column is compared with upper-cased input as it is and `ix_advisory_cve_eco_pkg` serves the read. `upper(cve)`
    here read the whole table (production, 2026-10-17: 398 ms a call).
    """
    from models.native import NativeAdvisoryIntel
    from services.advisory_ecosystems import canonical_ecosystem
    from services.advisory_identity import advisory_cve
    named = defaultdict(set)
    wanted = sorted({advisory_cve(cve) for cve in cves} - {''})
    for start in range(0, len(wanted), ADVISORY_CVE_CHUNK):
        for cve, ecosystem, package in (session.query(NativeAdvisoryIntel.cve, NativeAdvisoryIntel.ecosystem,
                                                      NativeAdvisoryIntel.package_name)
                                        .filter(NativeAdvisoryIntel.cve.in_(wanted[start:start + ADVISORY_CVE_CHUNK]),
                                                feed_rows())
                                        .all()):
            eco = canonical_ecosystem(ecosystem)
            if eco and package:
                named[cve].add((eco, _normal(eco, package), package.strip()))
    return named


class D4Index:
    """Plan §2 (5): for a CPE product, the other CVEs Dependency-Check matched to it in this installation (every
    finding, whatever its state), kept only when NVD names at most D4_MAX_PRODUCTS_PER_SIBLING products for the CVE,
    and the packages `n_advisory_intel` names for each. The (CVE, product) pairs are read once per run, in one
    query; each product's siblings and their advisories when a finding first asks for it."""

    def __init__(self, session):
        self.session = session
        self._by_product = {}
        self._cves = None

    def _load(self, product):
        from sqlalchemy import text
        from models.native import NativeNvdCve
        if self._cves is None:
            self._cves = defaultdict(set)
            for cve, name, extras_name, extras_version, extras_cpes in self.session.execute(text(_D4_SQL)).all():
                # CPE-EXTRAS-01: a match Dependency-Check built from a pip extras name ties nothing to a product.
                if extras_name and name in extras_made_products({'dependency_cpes': extras_cpes}, extras_name,
                                                                extras_version):
                    continue
                self._cves[name].add(cve)
        cves = sorted(self._cves.get(product, ()))
        counts = dict(self.session.query(NativeNvdCve.cve, NativeNvdCve.app_product_count)
                      .filter(NativeNvdCve.cve.in_(cves)).all()) if cves else {}
        siblings = [cve for cve in cves if cve in counts and 0 < (counts[cve] or 0) <= D4_MAX_PRODUCTS_PER_SIBLING]
        named = advisory_packages_by_cve(self.session, siblings) if siblings else defaultdict(set)
        self._by_product[product] = (siblings, named)

    def for_finding(self, product, cve, ecosystem, package):
        """{siblings, tied_here: [cve], elsewhere: {package: [cve]}} for one finding: the product's sibling CVEs
        (not this one), those naming this package, and those naming another package of the same ecosystem (keyed by
        the name as the advisory writes it, which a registry read needs)."""
        if product not in self._by_product:
            self._load(product)
        siblings, named = self._by_product[product]
        own = _normal(ecosystem, package)
        tied, elsewhere, spelled = [], defaultdict(list), {}
        others = [s for s in siblings if s != cve]
        for sibling in others:
            for eco, name, written in sorted(named.get(sibling, ())):
                if eco != ecosystem:
                    continue
                if name == own:
                    tied.append(sibling)
                else:
                    spelled.setdefault(name, written)
                    elsewhere[name].append(sibling)
        return {'siblings': len(others), 'tied_here': sorted(set(tied)),
                'elsewhere': {spelled[name]: sorted(set(found)) for name, found in sorted(elsewhere.items())}}


# -- gathering -----------------------------------------------------------------------------------------------------

def _scanner_digests(evidence):
    out = []
    for digests in [evidence.get('file_digests')] + list(evidence.get('file_digests_all') or []):
        if isinstance(digests, dict) and digests and digests not in out:
            out.append(digests)
    return out


def _digest_check(evidence, view):
    """Is the scanned file the registry's release of the finding's version? `match`, `differs`, `unverified` (the
    scanner gave digests, the registry's are not known) or `no_scanner_digest`."""
    scanned = _scanner_digests(evidence or {})
    if not scanned:
        return 'no_scanner_digest'
    if view is None or view.get('status') != 'ok' or not (view.get('sha1') or view.get('sha256')):
        return 'unverified'
    for digests in scanned:
        if digests.get('sha1') and view.get('sha1'):
            same = digests['sha1'] == view['sha1']
        elif digests.get('sha256') and view.get('sha256'):
            same = digests['sha256'] == view['sha256']
        else:
            return 'unverified'
        if not same:
            return 'differs'
    return 'match'


def _nvd_view(row, *, refresh_on, now):
    from services.nvd_cve_service import UNANALYZED_STATUSES, is_nvd_source
    if row is None:
        return None
    from_nvd = is_nvd_source(row.source)
    return {
        'source': row.source, 'basis': 'nvd' if from_nvd else 'scanner', 'status': row.vuln_status,
        'last_modified': row.last_modified_at.isoformat() if row.last_modified_at else None,
        'checked_at': row.checked_at, 'record_sha256': row.record_sha256,
        'matches': [m for m in row.app_matches or [] if isinstance(m, dict) and m.get('vulnerable') is not False],
        'has_non_app_cpe': row.has_non_app_cpe, 'patch_repos': list(row.patch_repos or []),
        'ref_repos': list(row.ref_repos or []), 'cna_packages': list(row.cna_packages or []),
        'unanalyzed': from_nvd and (row.vuln_status in UNANALYZED_STATUSES
                                    or (not row.app_matches and not row.has_non_app_cpe)),
        'rejected': (row.vuln_status or '').lower() == 'rejected',
        'stale': bool(from_nvd and refresh_on and row.checked_at and now - row.checked_at > NVD_MAX_AGE),
    }


def _product_of(match):
    return f"{match.get('vendor', '')}:{match.get('product', '')}".lower()


def _extras_key(text):
    """A name as CPE-EXTRAS-01 compares it: lower case, every run of `-`, `_`, `.` and white space one `-`."""
    return re.sub(r'[-_.\s]+', '-', str(text or '').strip().lower()).strip('-')


def extras_made_products(evidence, component_name, component_version):
    """CPE-EXTRAS-01: the `vendor:product` keys of the Dependency-Check CPEs that were made up from a pip extras name.

    A `requirements.txt` line `examplepkg[google-drive,elasticsearch]==0.2.24` makes Dependency-Check build the CPEs
    `google:drive:0.2.24` and `elasticsearch:elasticsearch:0.2.24`, the extras names with the requirement's own
    version; NVD then matches them to CVEs of those other products. A dependency CPE is one of them when the component
    name carries extras, the CPE's version is the component's version, and its product (or `vendor-product` /
    `vendor_product`) is one of the extras names and is not the package itself. A name without extras, a CPE of the
    package itself (`pyjwt[crypto]` -> `pyjwt`) and a CPE of another version give an empty set. Such a name is treated
    like `services.parsers.cpe.is_synthetic` ones: shown at most, it never enters a decision. Reads nothing stored
    besides the evidence it is given.
    """
    from services.advisory_ecosystems import extras_of, without_extras
    version = (component_version or '').strip()
    extras = {_extras_key(name) for name in extras_of(component_name)}
    extras.discard('')
    if not isinstance(evidence, dict) or not extras or not version:
        return frozenset()
    own = _extras_key(without_extras(component_name))
    made = set()
    for cpe in evidence.get('dependency_cpes') or []:
        if not isinstance(cpe, dict) or str(cpe.get('version') or '').strip() != version \
                or (cpe.get('part') or 'a') != 'a':
            continue
        product = _extras_key(cpe.get('product'))
        both = _extras_key(f"{cpe.get('vendor') or ''}-{cpe.get('product') or ''}")
        if not product or own in (product, both):
            continue
        if product in extras or both in extras:
            made.add(_product_of(cpe))
    return frozenset(made)


def _bounds_of(ranges):
    values = []
    for item in ranges:
        for key in ('start', 'end', 'exact'):
            if item.get(key):
                values.append(item[key])
    return values


class Gatherer:
    """Reads what `decide` needs for one finding at a time, from local tables (and, in the sweep, through a fetching
    `ReleaseStore`). One per run: it shares the D4 index and the store's cache across findings."""

    def __init__(self, session, store, *, refresh_on=False, now=None):
        self.session, self.store = session, store
        self.refresh_on = refresh_on
        self.now = now or _now()
        self.d4 = D4Index(session)
        self.history = HistoryIndex(session)
        self._history_failed = False
        self._nvd = {}
        self._mappings = None

    def _nvd_row(self, cve):
        from models.native import NativeNvdCve
        if cve not in self._nvd:
            row = self.session.get(NativeNvdCve, cve)
            self._nvd[cve] = _nvd_view(row, refresh_on=self.refresh_on, now=self.now)
        return self._nvd[cve]

    def identity(self, finding):
        from services.no_fix_auto_ra_service import resolve_ecosystem_and_package
        ecosystem, package, override = resolve_ecosystem_and_package(finding)
        return ecosystem, package, (override or finding.component_version or '').strip() or None

    def facts(self, finding, verdict):
        """The facts about one finding, or None when it is outside the check (plan §3, step 0)."""
        tags = finding.tags if isinstance(finding.tags, list) else []
        if 'dependency-check' not in tags or verdict is None or verdict.verdict != 'no_local_advisory':
            return None
        cve = (finding.cve or '').strip().upper()
        if not cve:
            return None
        ecosystem, package, version = self.identity(finding)
        if not ecosystem or not package or not version:
            return None
        evidence = finding.scanner_evidence if isinstance(finding.scanner_evidence, dict) else None
        source = (evidence or {}).get('vuln_source')
        if source in PACKAGE_LEVEL_SOURCES:
            return None
        facts = {'finding_id': finding.id, 'cve': cve, 'ecosystem': ecosystem, 'package': package,
                 'version': version, 'vuln_source': source, 'evidence_present': evidence is not None,
                 'matched_known': bool((evidence or {}).get('matched_known')),
                 'evidence_sha256': hashlib.sha256(json.dumps(evidence, sort_keys=True, default=str)
                                                   .encode()).hexdigest() if evidence else None,
                 'missing': []}
        facts['identity_conflict'] = self._identity_conflict(evidence, ecosystem, package)
        facts['repackaged'] = ('shaded' if _SHADED_RE.search(finding.component_name or '') else
                               'webjar' if ecosystem == 'maven' and package.lower().startswith('org.webjars') else None)
        extras = extras_made_products(evidence, finding.component_name, finding.component_version)
        facts['dc'] = self._dc(evidence, extras)
        dropped = sorted({_product_of(m) for m in (evidence or {}).get('matched') or []
                          if isinstance(m, dict) and _product_of(m) in extras})
        if dropped:
            facts['pip_extras'] = dropped      # only when there is one: every other fingerprint stays as it was
        facts['nvd'] = self._nvd_row(cve)
        if ecosystem not in STRUCTURAL_ECOSYSTEMS or facts['repackaged'] or _blind_reason(facts):
            # Nothing below changes the answer, and the sweep reads no release for it.
            return facts
        own = self.store.digest(ecosystem, package, version)
        facts['own'] = _view_summary(own)
        facts['digest_check'] = _digest_check(evidence, own)
        if facts['digest_check'] == 'differs':
            facts['repackaged'] = facts['repackaged'] or 'digest_differs'
        facts['payload'] = (own or {}).get('payload') if own and own.get('status') in ('ok', 'multiple_distributions') \
            else None
        facts['package_repos'] = self._package_repos(ecosystem, package, own)
        facts['versions'] = self.store.versions(ecosystem, package)
        if facts['repackaged']:
            return facts
        facts['products'] = self._products(facts, evidence)
        history = self._history(facts)
        if history:
            facts['history'] = history
        mapping = self._mapping(facts)
        if mapping:
            facts['mapping'] = mapping
        facts['supporting'] = self._supporting(finding, facts, evidence)
        facts['b2'] = self._b2(facts)
        return facts

    @staticmethod
    def _identity_conflict(evidence, ecosystem, package):
        purls = [p.get('id') for p in (evidence or {}).get('purls') or [] if isinstance(p, dict)]
        identities = [purl_identity(p) for p in purls]
        identities = [i for i in identities if i]
        if not identities:
            return False
        own = (ecosystem, _normal(ecosystem, package))
        return not any((eco, _normal(eco, name)) == own for eco, name in identities)

    @staticmethod
    def _dc(evidence, extras=frozenset()):
        """The scanner's matches and CPEs as the check reads them. A name made from a pip extras name (`extras`,
        `extras_made_products`) is shown as synthetic (`pip_extras`) and is no CPE of the dependency."""
        if not evidence:
            return None
        matched = [m for m in evidence.get('matched') or [] if isinstance(m, dict)]
        cpes = [c for c in evidence.get('dependency_cpes') or [] if isinstance(c, dict)]
        return {'matched': [{'cpe': m.get('cpe'), 'product': _product_of(m),
                             'synthetic': bool(m.get('synthetic')) or _product_of(m) in extras,
                             **({'pip_extras': True} if _product_of(m) in extras else {})}
                            for m in matched][:3],
                'cpes': [{'cpe': c.get('cpe'), 'product': _product_of(c), 'confidence': c.get('confidence')}
                         for c in cpes if not c.get('synthetic') and _product_of(c) not in extras][:5],
                'ossindex_claim': evidence.get('ossindex_claim')}

    def _mapping_rows(self):
        """The active administrator mappings (part 14), read once per run."""
        if self._mappings is None:
            from services import cpe_mapping_service
            self._mappings = cpe_mapping_service.active_mappings(self.session)
        return self._mappings

    def _mapping(self, facts):
        """{own: [{id, pattern, vendor, product, evidence_url, in_nvd}]} for the active mappings that name this
        finding's package (plan §2 (6)): `in_nvd` is whether NVD names the mapped product among this CVE's application
        products (vendor spellings through `cpe_mapping_service.VENDOR_ALIASES`). None when no mapping applies, so a
        finding that no mapping touches keeps the fingerprint it had."""
        from services import cpe_mapping_service as cms
        nvd_products = {cms.canonical_product(m.get('vendor'), m.get('product')) for m in facts['nvd']['matches']}
        own = [{'id': m['id'], 'pattern': m['pattern'], 'vendor': m['vendor'], 'product': m['product'],
                'evidence_url': m.get('evidence_url'), 'in_nvd': m['canonical'] in nvd_products}
               for m in self._mapping_rows() if cms.pattern_matches(m, facts['ecosystem'], facts['package'])]
        return {'own': own} if own else None

    def _history(self, facts):
        """CPE-02-F4: `[summary]` per examined product (`cpe_product_history`), at most MAX_SHOWN['products']. Context
        about the product for the card and the AI evidence: `decide` never reads it (K1 = a), `_evidence` copies it,
        and the fingerprint includes it so a changed map or advisory table refreshes it."""
        examined = sorted(p for p, v in (facts.get('products') or {}).items() if v.get('in_nvd'))
        return [self._history_of(p, facts) for p in examined[:MAX_SHOWN['products']]]

    def _history_of(self, product, facts):
        """One product's summary. The history cannot cost a finding its result: a failure while reading it (the map
        table missing while migration 226 is pending, a bug in the summary) reads as `history_unavailable`, is logged
        under a reference, and the result is computed as without a history. The read runs in a savepoint of its own, so
        the failed statement does not abort the finding's transaction; after the first failure the run does not ask
        again (security review F-02)."""
        if not self._history_failed:
            try:
                with self.session.begin_nested():
                    return self.history.for_finding(product, facts['cve'], facts['ecosystem'], facts['package'])
            except Exception as exc:                            # noqa: BLE001 - context only, never the result
                from utils.errors import log_internal_error
                self._history_failed = True
                reference = log_internal_error('cpe_check.history', exc)
                logger.warning('CPE check: the product history could not be read (%s, reference %s); '
                               'the run goes on without it.', type(exc).__name__, reference)
        return {'product': product, 'reading': HISTORY_UNAVAILABLE}

    def _package_repos(self, ecosystem, package, own):
        if own and own.get('repos'):
            return own['repos']
        return []

    def _products(self, facts, evidence):
        """{product: {...}} for the products the check examines (plan §3, step 2)."""
        nvd, ecosystem, version = facts['nvd'], facts['ecosystem'], facts['version']
        by_product = defaultdict(list)
        for match in nvd['matches']:
            by_product[_product_of(match)].append(match)
        if evidence is not None and facts['matched_known']:
            made = set(facts.get('pip_extras') or ())
            wanted = sorted({_product_of(m) for m in evidence.get('matched') or []
                             if isinstance(m, dict) and not m.get('synthetic') and m.get('part', 'a') == 'a'
                             and m.get('vulnerable') is not False and _product_of(m) not in made})
            facts['product_choice'] = 'scanner_matched'
        else:
            wanted = sorted(p for p, entries in by_product.items()
                            if any(fb.in_range(ecosystem, version, r) for r in fb.ranges_of(entries)))
            facts['product_choice'] = 'version_in_ranges'
        products = {}
        for product in wanted:
            entries = by_product.get(product)
            if not entries:
                products[product] = {'in_nvd': False}
                continue
            products[product] = self._product(facts, product, entries)
        return products

    def _product(self, facts, product, entries):
        ecosystem, package, version = facts['ecosystem'], facts['package'], facts['version']
        ranges = fb.ranges_of(entries)
        inside = [fb.in_range(ecosystem, version, r) for r in ranges]
        out = {'in_nvd': True, 'ranges': ranges,
               'version_in_ranges': True if True in inside else (None if None in inside else False)}
        versions = facts['versions']
        out['scheme'] = scheme_incomparable(_bounds_of(ranges), versions) if versions else None
        out['scheme_classes'] = sorted({classify(v) for v in _bounds_of(ranges)})
        d4 = self.d4.for_finding(product, facts['cve'], ecosystem, package)
        out['d4'] = d4
        if ecosystem not in D2_ECOSYSTEMS:
            out['d2'] = None
            out['d2_reason'] = 'ecosystem'
            return out
        if versions is None:
            out['d2'] = None
            out['d2_reason'] = 'versions_unknown'
            return out
        if ecosystem == 'pypi' and (facts.get('own') or {}).get('status') != 'ok':
            # Plan §3, step 0: D2 only when the finding's release, too, publishes nothing but one pure wheel.
            out['d2'] = None
            out['d2_reason'] = f"own_release_{(facts.get('own') or {}).get('status') or 'unread'}"
            return out
        items = fb.boundaries(ecosystem, ranges, versions, cna_fixes=self._cna_fixes(facts, package))
        for item in items:
            if item['boundary'] and item['predecessor']:
                before = self.store.digest(ecosystem, package, item['predecessor'])
                after = self.store.digest(ecosystem, package, item['boundary'])
                item.update(fb.compare_pair(before, after))
                item['read'] = [_view_summary(before), _view_summary(after)]
            else:
                item['state'] = fb.UNOBSERVABLE
        control = self._control(facts, items, d4, product)
        out['control'] = control
        out['items'] = items
        out['d2'] = fb.d2_outcome(ecosystem, items, version, control=control['state'] if control else None)
        return out

    def _cna_fixes(self, facts, package):
        """Fix versions the CNA states for this package (`lessThan`), for a range NVD closes with
        versionEndIncluding (`cpe_fix_boundary.boundaries`)."""
        fixes = set()
        for entry in facts['nvd']['cna_packages']:
            if not isinstance(entry, dict):
                continue
            if _ecosystem_of_collection(entry.get('collectionURL')) != facts['ecosystem']:
                continue
            if _normal(facts['ecosystem'], entry.get('packageName') or '') != _normal(facts['ecosystem'], package):
                continue
            for item in entry.get('versions') or []:
                if isinstance(item, dict) and item.get('lessThan') and item.get('status', 'affected') == 'affected':
                    fixes.add(str(item['lessThan']))
        return sorted(fixes)

    def _mapping_candidates(self, ecosystem, product, own):
        """Packages an administrator mapped to the product being examined (part 14): exact packages of this ecosystem,
        not the finding's own, whose mapped product is `product` (vendor aliases applied). A group pattern names no
        artifact a registry could be asked for, so it is no candidate."""
        from services import cpe_mapping_service as cms
        if not product:
            return []
        wanted = cms.canonical_product(*product.split(':', 1)) if ':' in product else product
        return [m['pattern'] for m in self._mapping_rows()
                if m['ecosystem'] == ecosystem and cms.is_exact(m) and m['canonical'] == wanted
                and _normal(ecosystem, m['pattern']) != own]

    def _control(self, facts, items, d4, product=None):
        """The positive control: another package of the CVE's product (the CNA's other packages, an administrator's
        mapping to that product, D4's Q) at the same invariant boundaries. {package, state, boundaries} (and `via`:
        `mapping` when the candidate that gave the answer is a mapping's) or None when there is no candidate."""
        ecosystem, own = facts['ecosystem'], _normal(facts['ecosystem'], facts['package'])
        candidates, mapped = [], set()
        for entry in facts['nvd']['cna_packages']:
            if isinstance(entry, dict) and _ecosystem_of_collection(entry.get('collectionURL')) == ecosystem:
                name = entry.get('packageName') or ''
                if name and _normal(ecosystem, name) != own and name not in candidates:
                    candidates.append(name)
        for name in self._mapping_candidates(ecosystem, product, own):
            if name not in candidates:
                candidates.append(name)
                mapped.add(name)
        for name in d4['elsewhere']:
            if name not in candidates:
                candidates.append(name)
        invariant = [i for i in items if i.get('state') == fb.INVARIANT][:MAX_CONTROL_BOUNDARIES]
        if not candidates or not invariant:
            return None
        first_ambiguous = []
        for candidate in candidates[:MAX_CONTROL_CANDIDATES]:
            versions = self.store.versions(ecosystem, candidate) or []
            states, ambiguous = [], []
            for item in invariant:
                # The same alignment rule as the package's own boundaries (`align_boundary`): the candidate may
                # publish `4.3.18.Final` where the package published `4.3.18.RELEASE`. An ambiguous match is no
                # boundary, so it can only leave the control with less to say, never block D2 on a guess.
                target, reason, alignment = fb.align_boundary(ecosystem, item['boundary'], versions)
                if target is None:
                    if reason == 'boundary_ambiguous':
                        ambiguous.append(_control_alignment(alignment))
                    continue
                previous = fb.predecessor(ecosystem, versions, item['range'], target)
                if previous is None:
                    continue
                state, _detail = fb.control_state(self.store.digest(ecosystem, candidate, previous),
                                                  self.store.digest(ecosystem, candidate, target))
                states.append({'from': previous, 'to': target, 'state': state,
                               **({'alignment': _control_alignment(alignment)} if alignment else {})})
            via = {'via': 'mapping'} if candidate in mapped else {}
            extra = {**via, **({'ambiguous': ambiguous} if ambiguous else {})}
            if candidate == candidates[0]:
                first_ambiguous = ambiguous
            if any(s['state'] == fb.INVARIANT for s in states):
                return {'package': candidate, 'state': fb.INVARIANT, 'boundaries': states, **extra}
            if any(s['state'] == fb.CHANGED for s in states):
                return {'package': candidate, 'state': fb.CHANGED, 'boundaries': states, **extra}
        return {'package': candidates[0], 'state': fb.UNAVAILABLE, 'boundaries': [],
                **({'ambiguous': first_ambiguous} if first_ambiguous else {})}

    def _supporting(self, finding, facts, evidence):
        """The package-level claims for this CVE and package (plan §3, "Eşleşmeyi destekleyen sinyaller")."""
        found = []
        if (evidence or {}).get('ossindex_claim'):
            found.append('ossindex_claim')
        for entry in facts['nvd']['cna_packages']:
            if isinstance(entry, dict) and _ecosystem_of_collection(entry.get('collectionURL')) == facts['ecosystem'] \
                    and _normal(facts['ecosystem'], entry.get('packageName') or '') == \
                    _normal(facts['ecosystem'], facts['package']):
                found.append('cna_package_named')
                break
        if self._scanner_confirms(finding, facts):
            found.append('package_scanner_confirms')
        if self._person_disagreed(facts):
            found.append('person_disagreed')
        return found

    def _scanner_confirms(self, finding, facts):
        # One rule for this signal and for part 11's refusal in the existing automation.
        from services.cpe_package_confirmation import scanner_confirms
        return scanner_confirms(self.session, finding, facts['cve'], facts['ecosystem'], facts['package'])

    def _person_disagreed(self, facts):
        from sqlalchemy import func
        from models.native import NativeFindingAdvisoryVerdict as V
        rows = (self.session.query(V.ecosystem, V.package_name)
                .filter(V.cpe_human_action == 'disagree', func.upper(V.cve) == facts['cve']).all())
        own = _normal(facts['ecosystem'], facts['package'])
        return any((eco or '').lower() == facts['ecosystem'] and _normal(facts['ecosystem'], pkg) == own
                   for eco, pkg in rows)

    def _b2(self, facts):
        """B2: the CNA names packages of this ecosystem and not this one. Each is compared with this artifact from the
        stored content index only (`ContentContext` without a catalog or the public route never downloads or writes).
        {named, outcomes, absent, bundled} or None when the CNA names none."""
        from services import advisory_content_service as acs
        ecosystem, own = facts['ecosystem'], _normal(facts['ecosystem'], facts['package'])
        named = sorted({entry.get('packageName') for entry in facts['nvd']['cna_packages']
                        if isinstance(entry, dict) and entry.get('packageName')
                        and _ecosystem_of_collection(entry.get('collectionURL')) == ecosystem
                        and _normal(ecosystem, entry['packageName']) != own})
        if not named or ecosystem not in acs.SUPPORTED_ECOSYSTEMS:
            return None
        ctx = acs.ContentContext(session=self.session)
        outcomes = {}
        for name in named:
            result = acs.check_pair(ctx, ecosystem, facts['package'], facts['version'], name, [])
            outcomes[name] = result.get('outcome')
        values = list(outcomes.values())
        return {'named': named, 'outcomes': outcomes,
                'absent': bool(values) and all(v in (acs.DISJOINT, acs.NO_CODE) for v in values),
                'bundled': any(v in (acs.BUNDLED, acs.RELOCATED_BUNDLE, acs.PARTIAL) for v in values)}


def _control_alignment(alignment):
    """`align_boundary`'s record for a control's boundary: its `nvd` key holds the version searched for, which is the
    package's own published boundary here (the control looks for the boundary the package changed at), so it is
    named `boundary`."""
    return {('boundary' if key == 'nvd' else key): value for key, value in alignment.items()}


def _view_summary(view):
    if view is None:
        return None
    return {'version': view.get('version'), 'status': view.get('status'), 'source': view.get('source'),
            'sha256': view.get('sha256'),
            'read_at': view['fetched_at'].isoformat() if view.get('fetched_at') else None}


# -- deciding (pure) ---------------------------------------------------------------------------------------------------

def _repo_relation(facts):
    """(relation, anchored, cve_repos): `differs` / `shared` / None, whether the differing product repository comes
    from this CVE's own fix evidence (a Patch-tagged reference, the scanner's PATCH tag, a CNA repo), and the
    product's repositories with their bases."""
    nvd = facts['nvd'] or {}
    package = {r['repo'] for r in facts.get('package_repos') or [] if r.get('repo')}
    cve_repos = [{'repo': r['repo'], 'basis': nvd.get('basis'), 'anchored': True}
                 for r in nvd.get('patch_repos') or [] if r.get('repo')]
    cve_repos += [{'repo': r['repo'], 'basis': nvd.get('basis'), 'anchored': False}
                  for r in nvd.get('ref_repos') or [] if r.get('repo')]
    from services.parsers.cpe import repo_url
    for entry in nvd.get('cna_packages') or []:
        repo = repo_url(entry.get('repo')) if isinstance(entry, dict) else None
        if repo:
            cve_repos.append({'repo': repo, 'basis': 'cna', 'anchored': True})
    product = {r['repo'] for r in cve_repos}
    if not package or not product:
        return None, False, cve_repos
    if package & product:
        return 'shared', False, cve_repos
    anchored = any(r['anchored'] for r in cve_repos)
    return 'differs', anchored, cve_repos


def _blind_reason(facts):
    nvd = facts.get('nvd')
    if nvd is None:
        return 'nvd_missing'
    if nvd['rejected']:
        return 'nvd_rejected'
    if nvd['unanalyzed']:
        return 'nvd_unanalyzed'
    if not nvd['matches']:
        return 'no_app_cpe'
    if nvd['stale']:
        return 'nvd_stale'
    return None


def _outcome(result, basis, facts, evidence=None):
    return {'result': result, 'basis': sorted(set(basis)), 'evidence': evidence or {}}


def decide(facts):
    """The result for one finding from its facts (plan §3, steps 1-4): {result, basis, evidence}. Pure: no reads,
    no clock, no network; the same facts in any order give the same answer."""
    if facts.get('identity_conflict'):
        return _outcome(UNKNOWN, ['identity_conflict'], facts)
    if facts['ecosystem'] not in STRUCTURAL_ECOSYSTEMS:
        return _outcome(UNKNOWN, ['ecosystem_unsupported'], facts)
    if facts.get('repackaged'):
        return _outcome(UNKNOWN, ['repackaged'], facts)
    blind = _blind_reason(facts)
    if blind:
        return _outcome(BLIND, [blind], facts)
    if facts['evidence_present'] and not facts['matched_known']:
        return _outcome(UNKNOWN, ['match_unknown'], facts)
    products = facts.get('products') or {}
    examined = {p: v for p, v in products.items() if v.get('in_nvd')}
    if not examined and not products and facts.get('pip_extras'):
        # Every product the scanner matched was made up from a pip extras name (CPE-EXTRAS-01): nothing to examine.
        dc = facts.get('dc') or {}
        return _outcome(UNKNOWN, ['pip_extras_match'], facts,
                        {'pip_extras': list(facts['pip_extras']),
                         'dc': {'matched': dc.get('matched') or [], 'cpes': dc.get('cpes') or [],
                                'source': facts.get('vuln_source'), 'ossindex_claim': dc.get('ossindex_claim')}})
    if not examined:
        return _outcome(UNKNOWN, ['product_not_in_nvd' if products else 'version_outside_ranges'], facts)
    missing = list(facts.get('missing') or [])
    if any(not v.get('in_nvd') for v in products.values()):
        missing.append('product_not_in_nvd')

    source_nvd = facts.get('vuln_source') == 'NVD'
    d2s = [v.get('d2') for v in examined.values()]
    d2_all = all(d and d['holds'] for d in d2s)
    d2_some = any(d and (d['holds'] or d['single']) for d in d2s)
    boundary_conflict = any(d and d['conflict'] for d in d2s)
    touches = any(d and d['touches'] for d in d2s)
    # A scanned file whose digests the registry's release could not confirm keeps D2 to corroboration (the scanned
    # file may be a rebuilt or patched jar under the same coordinate).
    digest_ok = facts.get('digest_check') in ('match', 'no_scanner_digest')
    if d2_all and not digest_ok:
        missing.append('digest_unverified')

    b2 = facts.get('b2') or {}
    supporting = list(facts.get('supporting') or [])
    if b2.get('bundled'):
        supporting.append('cna_package_bundled')
    # Part 14: an administrator's mapping of this package. One whose product NVD names for the CVE is a package-level
    # claim for the match; when every mapping that applies names a product NVD does not, that is B1's premise.
    mapped = (facts.get('mapping') or {}).get('own') or []
    mapping_consistent = any(m['in_nvd'] for m in mapped)
    mapping_disjoint = bool(mapped) and not mapping_consistent
    if mapping_consistent:
        supporting.append('reviewed_mapping_consistent')

    relation, anchored, _repos = _repo_relation(facts)
    schemes = [v.get('scheme') for v in examined.values()]
    scheme = True if schemes and all(s is True for s in schemes) else None if None in schemes else False
    payload = facts.get('payload') or None
    payload_clean = bool(payload and payload.get('clean'))
    tied_here = any(v['d4']['tied_here'] for v in examined.values())
    elsewhere = any(len(cves) >= D4_MIN_SIBLING_CVES for v in examined.values()
                    for cves in v['d4']['elsewhere'].values())
    low = _dc_low_confidence(facts, examined)

    refuting = []
    if d2_all and digest_ok:
        refuting.append('fix_invariant')
    if b2.get('absent'):
        refuting.append('cna_content_absent')
    structural = relation == 'differs' and anchored and scheme is True and payload_clean and not tied_here

    corroborating = []
    if relation == 'differs':
        corroborating.append('repo_differs')
    if scheme is True:
        corroborating.append('scheme_incomparable')
    if low:
        corroborating.append('dc_low_confidence')
    if elsewhere:
        corroborating.append('product_tied_elsewhere')
    if d2_some and not d2_all:
        corroborating.append('fix_invariant_single')
    elif d2_all and not digest_ok:
        corroborating.append('fix_invariant_unverified')
    # B1 (K3): the mapping refutes only with a corroborating signal, with nothing supporting the match, and only where
    # code has not refuted already (the basis of a code refutation stays the code's, so nothing here widens what the
    # automation of part 12 may close). Its result is never closed automatically: NEVER_AUTOMATIC_BASES.
    b1 = mapping_disjoint and not supporting and not refuting and bool(set(corroborating))
    if b1:
        refuting.append('reviewed_mapping_disjoint')
    if refuting and not source_nvd:
        corroborating.extend(f'{code}_unsourced' for code in refuting)

    shown = []
    if mapping_disjoint and not b1:
        shown.append('mapping_product_not_in_nvd')
    if tied_here:
        shown.append('tied_here')
    if touches:
        shown.append('fix_touches_artifact')
    if relation == 'shared':
        shown.append('repo_shared')
    if any(v.get('version_in_ranges') is False for v in examined.values()):
        shown.append('version_outside_ranges')
    if facts.get('pip_extras'):
        shown.append('pip_extras_match')

    evidence = _evidence(facts, examined, supporting=supporting, corroborating=corroborating, refuting=refuting,
                         shown=shown, relation=relation, anchored=anchored, scheme=scheme,
                         payload_clean=payload_clean if payload else None, missing=missing)
    if mapped:
        evidence['mappings'] = [dict(m) for m in mapped]
    if supporting and (refuting or structural):
        evidence['conflicts'] = sorted(set(supporting)) + sorted(set(refuting + (['likely_different_product']
                                                                                if structural else [])))
        return _outcome(UNKNOWN, ['conflict'], facts, evidence)
    if supporting:
        return _outcome(SUPPORTED, supporting, facts, evidence)
    if boundary_conflict:
        return _outcome(UNKNOWN, ['boundary_conflict'], facts, evidence)
    if refuting and source_nvd:
        return _outcome(REFUTED, refuting, facts, evidence)
    if structural:
        return _outcome(LIKELY_REFUTED, ['repo_anchored_differs', 'scheme_incomparable', 'payload_clean'], facts,
                        evidence)
    if len(set(corroborating)) >= 2:
        return _outcome(SUSPECT, corroborating, facts, evidence)
    return _outcome(UNKNOWN, _unknown_reasons(facts, examined, source_nvd, refuting), facts, evidence)


def _dc_low_confidence(facts, examined):
    """S5: Dependency-Check rated the CPE it matched for the examined product LOW, and nothing higher."""
    cpes = ((facts.get('dc') or {}).get('cpes')) or []
    for product in examined:
        ratings = {c.get('confidence') for c in cpes if c.get('product') == product}
        if ratings and ratings <= {'LOW'}:
            return True
    return False


def _unknown_reasons(facts, examined, source_nvd, refuting):
    reasons = []
    if refuting and not source_nvd:
        reasons.append('source_unknown')
    for value in examined.values():
        if value.get('d2') is None and value.get('d2_reason'):
            reasons.append(f"d2_{value['d2_reason']}")
        elif value.get('d2') and not value['d2']['observable']:
            reasons.append('no_observable_boundary')
    if facts.get('payload') is None:
        reasons.append('payload_unknown')
    if not facts.get('package_repos'):
        reasons.append('package_repo_unknown')
    return reasons or ['no_evidence']


def _control_evidence(control):
    """{package, state} and, only when the control's boundaries were aligned or ambiguous, `aligned` / `ambiguous`."""
    if not control:
        return None
    out = {'package': control['package'], 'state': control['state']}
    aligned = [s['alignment'] for s in control.get('boundaries') or [] if s.get('alignment')]
    if aligned:
        out['aligned'] = aligned[:MAX_SHOWN['boundaries']]
    if control.get('ambiguous'):
        out['ambiguous'] = control['ambiguous'][:MAX_SHOWN['boundaries']]
    return out


def _evidence(facts, examined, **signals):
    """The stored evidence (`cpe_evidence`): bounded, structured, no free text from a request."""
    nvd = facts['nvd'] or {}
    product = sorted(examined)
    boundaries, ambiguous, control = [], [], None
    for name in product:
        value = examined[name]
        for item in value.get('items') or []:
            if item.get('boundary'):
                # `alignment` only when the boundary is NVD's version with a release qualifier (`align_boundary`).
                boundaries.append({'product': name, 'from': item.get('predecessor'), 'to': item['boundary'],
                                   'state': item.get('state'), 'reason': item.get('reason'),
                                   'code_identical': item.get('code_identical'),
                                   'resources_identical': item.get('resources_identical'),
                                   'deps_identical': item.get('deps_identical'),
                                   'code_changed': item.get('code_changed'), 'read': item.get('read'),
                                   **({'alignment': item['alignment']} if item.get('alignment') else {})})
            elif item.get('reason') == 'boundary_ambiguous' and item.get('alignment'):
                ambiguous.append({'product': name, **item['alignment']})
        if value.get('control') and control is None:
            control = value['control']
    d2 = [examined[name].get('d2') or {} for name in product]
    _relation, _anchored, cve_repos = _repo_relation(facts)
    dc = facts.get('dc') or {}
    evidence = {
        'rule_version': RULE_VERSION, 'checked_product': ','.join(product), 'checked_products': product,
        'product_choice': facts.get('product_choice'), 'version': facts['version'],
        'nvd': {'basis': nvd.get('basis'), 'source': nvd.get('source'), 'status': nvd.get('status'),
                'last_modified': nvd.get('last_modified'), 'products': sorted({_product_of(m) for m in
                                                                               nvd.get('matches') or []})[:5],
                'ranges': [r for name in product for r in examined[name].get('ranges') or []][:MAX_SHOWN['ranges']]},
        'version_in_ranges': [examined[name].get('version_in_ranges') for name in product],
        'fix_boundary': {'observable': sum(d.get('observable', 0) for d in d2),
                         'independent': min((d.get('independent', 0) for d in d2), default=0),
                         'boundaries': boundaries[:MAX_SHOWN['boundaries']],
                         'control': _control_evidence(control),
                         'not_applied': sorted({examined[n].get('d2_reason') for n in product
                                                if examined[n].get('d2_reason')}),
                         **({'ambiguous': ambiguous[:MAX_SHOWN['boundaries']]} if ambiguous else {})},
        'repo': {'package': (facts.get('package_repos') or [])[:MAX_SHOWN['repos']],
                 'cve': cve_repos[:MAX_SHOWN['repos']], 'relation': signals['relation'],
                 'anchored': signals['anchored']},
        'scheme': {'boundary': sorted({c for n in product for c in examined[n].get('scheme_classes') or []}),
                   'package': _package_scheme(facts.get('versions')), 'incomparable': signals['scheme']},
        'payload': facts.get('payload'), 'payload_clean': signals['payload_clean'],
        'digest_check': facts.get('digest_check'),
        'dc': {'matched': dc.get('matched') or [], 'cpes': dc.get('cpes') or [], 'source': facts.get('vuln_source'),
               'ossindex_claim': dc.get('ossindex_claim')},
        'd4': {'tied_here': sorted({c for n in product for c in examined[n]['d4']['tied_here']})[:MAX_SHOWN['tied']],
               'elsewhere': [{'package': q, 'cves': cves[:3]} for n in product
                             for q, cves in examined[n]['d4']['elsewhere'].items()][:MAX_SHOWN['tied']]},
        'b2': facts.get('b2'),
        'supporting': sorted(set(signals['supporting'])), 'corroborating': sorted(set(signals['corroborating'])),
        'refuting': sorted(set(signals['refuting'])), 'shown': sorted(set(signals['shown'])),
        'missing': sorted(set(signals['missing'])),
    }
    if control and control.get('via') == 'mapping':
        evidence['control_via_mapping'] = control['package']
    if facts.get('history'):
        # CPE-02-F4: context about the product, stored for the card and the AI evidence. Nothing above was computed
        # from it, and no signal list reads it.
        evidence['history'] = facts['history']
    return evidence


def _package_scheme(versions):
    classes = sorted({classify(v) for v in versions or ()})
    return classes[:4] if classes else None


def fingerprint(facts):
    """sha256 of everything the result was computed from, without read times (plan §3, "Yeniden hesap"): the NVD
    record and its basis, the releases and version list used, the repositories, the scanner evidence, the D4 inputs,
    the package-level claims and RULE_VERSION. The product history's `as_of` (the date of the map's snapshot) is left
    out: it is context for the card and the AI block, nothing was computed from it, and a weekly snapshot with the same
    content would otherwise rewrite every verdict that carries a history (train delta review D3). The stored evidence
    keeps the date of the run that last wrote the row."""
    history = facts.get('history')
    if isinstance(history, (dict, list)):
        entries = [history] if isinstance(history, dict) else history      # one history per product the check examined
        trimmed = [{k: v for k, v in entry.items() if k != 'as_of'} if isinstance(entry, dict) else entry
                   for entry in entries]
        facts = {**facts, 'history': trimmed[0] if isinstance(history, dict) else trimmed}

    def strip(value):
        if isinstance(value, dict):
            return {k: strip(v) for k, v in value.items() if k not in ('read', 'read_at', 'checked_at', 'missing')}
        if isinstance(value, list):
            return [strip(v) for v in value]
        return value
    body = json.dumps({'rule': RULE_VERSION, 'facts': strip(facts)}, sort_keys=True, default=str)
    return hashlib.sha256(body.encode()).hexdigest()


# -- running -----------------------------------------------------------------------------------------------------------

def _scope(session, finding_ids=None, *, ids_only=False):
    """(finding, verdict) for every open Dependency-Check finding whose name verdict is `no_local_advisory`, and every
    finding the check itself closed (part 12; none in Stage 1). `ids_only`: the finding ids alone."""
    from sqlalchemy import cast, or_
    from sqlalchemy.dialects.postgresql import JSONB
    from sqlalchemy.orm import Load, undefer
    from models.native import NativeFinding, NativeFindingAdvisoryVerdict as V
    from services.findings_service import FindingsService
    if ids_only:
        query = session.query(NativeFinding.id).join(V, V.finding_id == NativeFinding.id)
    else:
        query = (session.query(NativeFinding, V).join(V, V.finding_id == NativeFinding.id)
                 .options(undefer(NativeFinding.scanner_evidence), Load(V).undefer_group(CPE_COLUMN_GROUP)))
    query = query.filter(V.verdict == 'no_local_advisory',
                         cast(NativeFinding.tags, JSONB).contains(['dependency-check']),
                         or_(FindingsService._robust_active_filter(), V.cpe_auto_action == 'dismissed_fp'))
    if finding_ids is not None:
        query = query.filter(NativeFinding.id.in_(list(finding_ids)))
    return query.order_by(NativeFinding.id)


def clear_moved(session, finding_ids=None):
    """Clear the result of every row whose name verdict left `no_local_advisory` (plan §4: the CPE check runs only
    there; ADV-13 decides from scratch). Only the result columns: a person's answer and automation's record stay."""
    from models.native import NativeFindingAdvisoryVerdict as V
    query = session.query(V).filter(V.cpe_result.isnot(None), V.verdict != 'no_local_advisory')
    if finding_ids is not None:
        query = query.filter(V.finding_id.in_(list(finding_ids)))
    return query.update({column: None for column in _RESULT_COLUMNS}, synchronize_session=False)


def _write(session, finding_id, outcome, digest, nvd, now):
    """Write one result into the `cpe_*` columns, only while the name verdict is still `no_local_advisory` (a
    concurrent verdict change wins). Returns whether a row changed."""
    from models.native import NativeFindingAdvisoryVerdict as V
    values = {'cpe_result': outcome['result'] if outcome else None,
              'cpe_basis': outcome['basis'] if outcome else None,
              'cpe_evidence': outcome['evidence'] if outcome else None,
              'cpe_checked_at': now if outcome else None,
              'cpe_inputs_fingerprint': digest if outcome else None,
              'cpe_nvd_as_of': (nvd or {}).get('checked_at') if outcome else None}
    return session.query(V).filter(V.finding_id == finding_id, V.verdict == 'no_local_advisory') \
        .update(values, synchronize_session=False) > 0


def run_cpe_check(session, finding_ids=None, *, settings=None, fetch=False, now=None):
    """Evaluate the findings in scope (all of them when `finding_ids` is None) and store the results.

    `fetch=False` (the import's pass): local data only. `fetch=True` (the nightly sweep): missing releases and version
    lists are read through the content check's routing, within the run's budget. Returns the counts.
    """
    from services.advisory_content_service import ContentContext
    from services.cpe_artifact_service import ReleaseStore
    from services.nvd_cve_service import feed_carries_nvd_cve, nvd_fetch_enabled
    from services.settings_service import SettingsService
    settings = settings or SettingsService()
    now = now or _now()
    ctx = ContentContext.build(session, settings) if fetch else None
    store = ReleaseStore(session, ctx, fetch=fetch, now=now)
    refresh_on = nvd_fetch_enabled(settings) or feed_carries_nvd_cve(settings)
    gatherer = Gatherer(session, store, refresh_on=refresh_on, now=now)
    stats = {'scope': 0, 'evaluated': 0, 'written': 0, 'unchanged': 0, 'out_of_scope': 0,
             'cleared': clear_moved(session, finding_ids), 'results': dict.fromkeys(RESULTS, 0), 'failed': 0}
    session.commit()
    ids = [fid for (fid,) in _scope(session, finding_ids, ids_only=True).all()]
    stats['scope'] = len(ids)
    for offset in range(0, len(ids), BATCH):
        for finding, verdict in _scope(session, ids[offset:offset + BATCH]).all():
            finding_id, stored = finding.id, (verdict.cpe_result, verdict.cpe_basis, verdict.cpe_inputs_fingerprint)
            try:
                # A savepoint per finding: one that fails (a release that cannot be read, a bad row) is undone alone,
                # and the batch's other results stay.
                with session.begin_nested():
                    facts = gatherer.facts(finding, verdict)
                    outcome = decide(facts) if facts is not None else None
                    if outcome is None:
                        stats['out_of_scope'] += 1
                        if stored[0] is not None and _write(session, finding_id, None, None, None, now):
                            stats['written'] += 1
                        continue
                    stats['evaluated'] += 1
                    stats['results'][outcome['result']] += 1
                    digest = fingerprint(facts)
                    if stored == (outcome['result'], outcome['basis'], digest):
                        stats['unchanged'] += 1
                        continue
                    if _write(session, finding_id, outcome, digest, facts.get('nvd'), now):
                        stats['written'] += 1
            except Exception as exc:   # noqa: BLE001 — one finding never stops the run
                logger.warning('CPE check: finding %s could not be evaluated: %s', finding_id, type(exc).__name__)
                stats['failed'] += 1
        session.commit()
        session.expire_all()
    stats.update({k: store.stats[k] for k in ('fetched', 'fetch_failed', 'budget_spent', 'unrouted')})
    stats['fetch_failed_kinds'] = dict(store.stats['fetch_failed_kinds'])
    stats['fetch_answered'] = dict(store.stats['fetch_answered'])
    return stats


def has_cpe_dismissals(session):
    """Whether a finding the check closed is still tracked (part 12; none in Stage 1)."""
    from models.native import NativeFindingAdvisoryVerdict as V
    return session.query(V.finding_id).filter(V.cpe_auto_action == 'dismissed_fp').first() is not None


def cpe_pass_needed(settings, session):
    """The sweep runs while CPE_CHECK_ENABLED is on, or a finding it closed needs review."""
    return cpe_check_enabled(settings) or has_cpe_dismissals(session)


def registry_read_note(stats):
    """The Job Health note on one run's registry reads: counts by fixed kind, never a name or a stored text."""
    parts = []
    failed = sorted(stats.get('fetch_failed_kinds', {}).items(), key=lambda kv: (-kv[1], kv[0]))
    if failed:
        parts.append('registry reads not ok: ' + ', '.join(f'{n} {kind}' for kind, n in failed))
    answered = sorted(stats.get('fetch_answered', {}).items(), key=lambda kv: (-kv[1], kv[0]))
    if answered:
        parts.append('releases without a usable digest: ' + ', '.join(
            f"{n} {kind.replace('_', ' ')}" for kind, n in answered))
    return '; '.join(parts)


def run_cpe_check_sweep(app):
    """The chain step `cpe_check_sweep`: today's claim, then inside `job_run` the name verdicts of the findings the
    check closed (part 12; none yet), the clearing of moved verdicts, the reading of missing releases behind the
    switches, and the evaluation. Observe only."""
    from models import db
    from models.native import NativeFindingAdvisoryVerdict as V
    from services.advisory_verdict_service import recompute_advisory_verdicts
    from services.job_claim_service import claim_date, utc_today
    from services.job_health_service import job_run

    settings = app.config.get('SETTINGS_SERVICE')
    enabled = cpe_check_enabled(settings)
    if not enabled and not has_cpe_dismissals(db.session):
        return None
    if not claim_date(db.session, JOB_NAME, utc_today()):
        logger.info("CPE check sweep: another worker already claimed today's run, skipping.")
        return None
    with job_run(JOB_NAME) as outcome:
        dismissed = [fid for (fid,) in db.session.query(V.finding_id).filter(V.cpe_auto_action == 'dismissed_fp')]
        if dismissed:
            recompute_advisory_verdicts(session=db.session, finding_ids=dismissed)
        stats = run_cpe_check(db.session, None if enabled else dismissed, settings=settings, fetch=enabled)
        logger.info('CPE check sweep: %s', stats)
        try:
            # Part 10: the dry run of tonight's results, kept for the readiness card. A measurement beside the sweep;
            # its failure is logged and does not fail the results already written.
            store_dry_run_summary(db.session, trigger=DRY_RUN_SWEEP)
        except Exception as exc:   # noqa: BLE001
            db.session.rollback()
            logger.warning('CPE check sweep: the dry run could not be stored: %s', type(exc).__name__)
        # Only a finding whose evaluation raised is a failure. A registry read that gave no usable release is a
        # skipped read (the check stays on the stored answer), counted by kind in the note; a deterministic release
        # outcome (several wheels, no wheel, not found) is an answer and is only named in the note.
        outcome.report(succeeded=stats['evaluated'], failed=stats['failed'], skipped=stats['fetch_failed'],
                       processed=stats['written'])
        note = registry_read_note(stats)
        if note:
            outcome.note(note)
        return stats


# -- what the finding page and the AI review read (parts 8 and 9) ------------------------------------------------------

def describe_for_card(verdict):
    """The stored result of one verdict row for the finding page (part 8 draws it), or None when not checked. Reads
    the row only: no query of its own beyond loading the deferred columns."""
    if verdict is None or verdict.cpe_result is None:
        return None
    evidence = verdict.cpe_evidence or {}
    return {'result': verdict.cpe_result, 'basis': list(verdict.cpe_basis or []), 'checked_at': verdict.cpe_checked_at,
            'nvd_as_of': verdict.cpe_nvd_as_of, 'evidence': evidence, 'observe_only': True,
            'human_action': verdict.cpe_human_action, 'auto_action': verdict.cpe_auto_action}


def evidence_for_ai(finding, *, machine_verified_mismatch=False):
    """The CPE block of an AI review's evidence (plan §5), from the stored row only: no computation, no request.
    None when the row has no result, or when the advisory evidence is a machine-verified mismatch (so those prompts
    stay byte for byte the same). Structured and bounded (AI_EVIDENCE_MAX_CHARS), no free text."""
    verdict = getattr(finding, 'advisory_verdict', None)
    if machine_verified_mismatch or verdict is None or verdict.cpe_result is None:
        return None
    ev = verdict.cpe_evidence or {}
    nvd, boundary, repo, scheme, dc = (ev.get('nvd') or {}, ev.get('fix_boundary') or {}, ev.get('repo') or {},
                                       ev.get('scheme') or {}, ev.get('dc') or {})
    block = {
        'result': verdict.cpe_result, 'basis': list(verdict.cpe_basis or []), 'rule_version': ev.get('rule_version'),
        'checked_at': verdict.cpe_checked_at.isoformat() if verdict.cpe_checked_at else None,
        'nvd': {'status': nvd.get('status'), 'last_modified': nvd.get('last_modified'), 'basis': nvd.get('basis'),
                'products': (nvd.get('products') or [])[:5], 'ranges': (nvd.get('ranges') or [])[:6]},
        'fix_boundary': {'observable': boundary.get('observable'), 'independent': boundary.get('independent'),
                         'boundaries': [{k: b.get(k) for k in ('from', 'to', 'code_identical', 'resources_identical',
                                                               'deps_identical', 'state')}
                                        for b in boundary.get('boundaries') or []][:6],
                         'control': boundary.get('control')},
        'repo': {'package': (repo.get('package') or [None])[0],
                 'cve': [{'repo': r.get('repo'), 'basis': r.get('basis')} for r in repo.get('cve') or []][:3],
                 'relation': repo.get('relation')},
        'scheme': {'boundary': scheme.get('boundary'), 'package': scheme.get('package')},
        'payload_clean': ev.get('payload_clean'),
        'dc': {'cpe': ((dc.get('matched') or [{}])[0] or {}).get('cpe'),
               'confidence': next((c.get('confidence') for c in dc.get('cpes') or []), None),
               'source': dc.get('source'), 'ossindex_claim': dc.get('ossindex_claim')},
        'supporting': ev.get('supporting') or [], 'conflicts': ev.get('conflicts') or [],
    }
    history = _history_for_ai(ev)
    if history:
        block['history'] = history

    def over():
        return len(json.dumps(block, default=str)) > AI_EVIDENCE_MAX_CHARS

    # The product history is context and goes first: its packages, then all but one of its ecosystems, before any of
    # this CVE's own evidence is cut; and it is dropped whole before the last resort empties the ranges and boundaries.
    if over() and 'history' in block:
        for item in block['history'].get('ecosystems') or []:
            item['packages'] = []
    if over() and 'history' in block:
        block['history']['ecosystems'] = (block['history'].get('ecosystems') or [])[:1]
    for trim in (('nvd', 'ranges'), ('fix_boundary', 'boundaries'), ('repo', 'cve'), ('nvd', 'products')):
        if not over():
            break
        block[trim[0]][trim[1]] = block[trim[0]][trim[1]][:2]
    if over():
        block.pop('history', None)
    if over():
        block['nvd']['ranges'], block['fix_boundary']['boundaries'] = [], []
    return block


def _history_for_ai(ev):
    """`cpe.history` for the AI evidence: the first examined product's stored summary, bounded to HISTORY_AI_MAX_CHARS,
    or None when the row has none (a row from before CPE-02-F4 gets no key, so its prompt stays as it was). It is
    context about the product: it names no package comparison and no new reason code, and the rules text says it never
    raises evidence_quality."""
    from services.cpe_product_history import HISTORY_AI_MAX_CHARS, HISTORY_UNAVAILABLE
    stored = ev.get('history')
    first = stored[0] if isinstance(stored, list) and stored else None
    if not isinstance(first, dict) or not first.get('reading'):
        return None
    if first['reading'] == HISTORY_UNAVAILABLE:
        return {'reading': HISTORY_UNAVAILABLE}
    history = {'reading': first['reading'], 'other_cves': first.get('other_cves'),
               'with_advisory': first.get('with_advisory'),
               'ecosystems': [{'ecosystem': e.get('ecosystem'), 'cves': e.get('cves'),
                               'packages': list(e.get('packages') or [])[:2]}
                              for e in (first.get('ecosystems') or [])[:2] if isinstance(e, dict)],
               'own_ecosystem_cves': first.get('own_ecosystem_cves'),
               'own_package_cves': first.get('own_package_cves'),
               'cna_ecosystems': first.get('cna_ecosystems') or {}, 'as_of': first.get('as_of')}

    def size():
        return len(json.dumps(history, default=str))

    if size() > HISTORY_AI_MAX_CHARS:
        for item in history['ecosystems']:
            item['packages'] = []
    if size() > HISTORY_AI_MAX_CHARS:
        history['ecosystems'] = history['ecosystems'][:1]
    if size() > HISTORY_AI_MAX_CHARS:
        history = {k: history[k] for k in ('reading', 'other_cves', 'with_advisory', 'own_ecosystem_cves',
                                           'own_package_cves')}
    return history


# -- part 8: the finding page's card, a person's feedback and the same-jar set ------------------------------------------

#: K1 = (a) (user, 2026-10-02): a code-level refutation and `likely_refuted` offer "Agree — mark false positive" on the
#: card, and a finding is closed only by that person's click. False is K1 = (c): the card shows the evidence and takes
#: "keep open" and "disagree", and offers no false positive. A code constant, not a setting: it is the user's decision,
#: not something an administrator tunes.
MANUAL_FP_SUGGESTION = True
#: The results the card offers a false positive for (K1 = a).
FP_SUGGESTED_RESULTS = (REFUTED, LIKELY_REFUTED)
#: What a person can answer on the card (`cpe_human_action`).
AGREE_FP, AGREE_KEEP_OPEN, DISAGREE = 'agree_fp', 'agree_keep_open', 'disagree'
HUMAN_ACTIONS = (AGREE_FP, AGREE_KEEP_OPEN, DISAGREE)
FEEDBACK_AUDIT_ACTION = 'cpe_check_feedback'
MAX_NOTE_CHARS = 2000
MAX_PROJECT_NOTE = 3


def _ev(evidence):
    return evidence if isinstance(evidence, dict) else {}


def suggests_fp(result, evidence) -> bool:
    """A result the card offers a false positive for: refuted or likely refuted, and nothing at package level argues
    for the match (a `supported` or `conflict` row never gets here, this is the second lock)."""
    ev = _ev(evidence)
    return result in FP_SUGGESTED_RESULTS and not ev.get('supporting') and not ev.get('conflicts')


def _open_scope_query(session, *columns):
    from sqlalchemy import cast
    from sqlalchemy.dialects.postgresql import JSONB
    from models.native import NativeFinding, NativeFindingAdvisoryVerdict as V
    from services.findings_service import FindingsService
    return (session.query(*columns).select_from(NativeFinding).join(V, V.finding_id == NativeFinding.id)
            .filter(V.verdict == 'no_local_advisory', cast(NativeFinding.tags, JSONB).contains(['dependency-check']),
                    FindingsService._robust_active_filter()))


def same_jar_set(session, finding, verdict):
    """The open findings one decision on this card applies to (plan §4, "Aynı jar"): the CPE check's open findings of
    the same test, package and version. `included` are those whose own result is refuted or likely refuted, with
    nothing at package level for the match, on the same checked product and not yet answered by a person; every other
    one is in `excluded` with its own result and why, so the confirmation lists it and it asks for its own decision.
    Read from the stored rows only; the finding itself is in one of the two lists when it is open."""
    from models.native import NativeFinding, NativeFindingAdvisoryVerdict as V
    own_product = _ev(verdict.cpe_evidence).get('checked_product') if verdict is not None else None
    query = _open_scope_query(session, NativeFinding.id, NativeFinding.cve, V.cpe_result, V.cpe_evidence,
                              V.cpe_human_action).filter(
        NativeFinding.test_id == finding.test_id,
        NativeFinding.component_name.is_(None) if finding.component_name is None
        else NativeFinding.component_name == finding.component_name,
        NativeFinding.component_version.is_(None) if finding.component_version is None
        else NativeFinding.component_version == finding.component_version,
        V.ecosystem == (verdict.ecosystem if verdict is not None else None),
        V.package_name == (verdict.package_name if verdict is not None else None))
    included, excluded = [], []
    for finding_id, cve, result, evidence, human in query.order_by(NativeFinding.cve, NativeFinding.id).all():
        ev = _ev(evidence)
        if result is None:
            reason = 'not_checked'
        elif result not in FP_SUGGESTED_RESULTS:
            reason = 'own_result'
        elif ev.get('supporting') or ev.get('conflicts'):
            reason = 'package_confirmed'
        elif ev.get('checked_product') != own_product:
            reason = 'other_product'
        elif human:
            reason = 'decided'
        else:
            reason = None
        item = {'id': finding_id, 'cve': (cve or '').strip().upper(), 'result': result, 'reason': reason,
                'this': finding_id == finding.id}
        (excluded if reason else included).append(item)
    return {'included': included, 'excluded': excluded}


def _same_result_link(session, finding, result):
    """How many other open findings of this package in this environment carry the same result, counted by the very
    query the workbench link runs, so the number and the list agree. (count, query arguments)."""
    from models.native import NativeFinding, NativeTest
    from services.findings_service import FindingsService
    environment_id = session.query(NativeTest.environment_id).filter(NativeTest.id == finding.test_id).scalar()
    if environment_id is None or not finding.component_name:
        return 0, None
    args = {'environment_id': environment_id, 'q': finding.component_name, 'cpe_result': result}
    count = (FindingsService(session)._build_findings_query(
        active_only=True, environment_id=environment_id, search_query=finding.component_name, cpe_result=result)
        .filter(NativeFinding.id != finding.id).order_by(None).count())
    return count, args


def misattribution_candidates(session, finding, verdict, evidence):
    """Packages the evidence ties to the CVE's product (D4's other packages, the CNA's named packages, the positive
    control) that are in this finding's project: the CVE may belong to one of them. Package identity against package
    identity, never a name against a CPE. At most MAX_PROJECT_NOTE, sorted."""
    from sqlalchemy import func
    from models.native import NativeEnvironment, NativeFinding, NativeFindingAdvisoryVerdict as V, NativeTest
    ev = _ev(evidence)
    ecosystem = (verdict.ecosystem or '').lower()
    own = _normal(ecosystem, verdict.package_name or '')
    candidates = {}
    for item in (ev.get('d4') or {}).get('elsewhere') or []:
        if isinstance(item, dict) and item.get('package'):
            candidates[_normal(ecosystem, item['package'])] = item['package']
    for name in (ev.get('b2') or {}).get('named') or []:
        candidates[_normal(ecosystem, name)] = name
    control = (ev.get('fix_boundary') or {}).get('control') or {}
    if control.get('package'):
        candidates[_normal(ecosystem, control['package'])] = control['package']
    candidates.pop(own, None)
    if not candidates:
        return []
    project_id = (session.query(NativeEnvironment.product_id)
                  .join(NativeTest, NativeTest.environment_id == NativeEnvironment.id)
                  .filter(NativeTest.id == finding.test_id).scalar())
    if project_id is None:
        return []
    rows = (session.query(V.package_name).distinct()
            .join(NativeFinding, NativeFinding.id == V.finding_id)
            .join(NativeTest, NativeTest.id == NativeFinding.test_id)
            .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
            .filter(NativeEnvironment.product_id == project_id, func.lower(V.ecosystem) == ecosystem,
                    func.lower(V.package_name).in_(sorted({name.lower() for name in candidates.values()})))
            .all())
    present = {_normal(ecosystem, name) for (name,) in rows if name}
    return sorted(candidates[key] for key in present if key in candidates)[:MAX_PROJECT_NOTE]


def card_view(session, finding, verdict, *, settings=None):
    """What the finding page's CPE card draws (plan §4), or None: no result, not a Dependency-Check finding whose name
    verdict is `no_local_advisory`, or CPE_CHECK_ENABLED off (a stored result is not refreshed while the check is off,
    so it is not shown either). The template runs no query: the same-jar set, the count behind the workbench link and
    the project note are read here."""
    if finding is None or verdict is None or getattr(verdict, 'verdict', None) != 'no_local_advisory':
        return None
    if 'dependency-check' not in (finding.tags if isinstance(finding.tags, list) else []):
        return None
    if not cpe_check_enabled(settings):
        return None
    card = describe_for_card(verdict)
    if card is None:
        return None
    ev = _ev(card['evidence'])
    card['evidence'] = ev
    card['ecosystem'] = getattr(verdict, 'ecosystem', None)   # the product history line names it (CPE-02-F4)
    card['fp_suggested'] = suggests_fp(card['result'], ev)
    card['jar'] = same_jar_set(session, finding, verdict) if card['fp_suggested'] else None
    count, args = _same_result_link(session, finding, card['result'])
    card['same_result'] = {'count': count, 'args': args}
    card['project_note'] = misattribution_candidates(session, finding, verdict, ev)
    return card


def record_human_label(session, finding_id, *, actor_id, notes):
    """A person marked a refuted (or likely refuted) finding false positive on another path (the status toggle, the FP
    form, an AI suggestion, a bulk action): record it as their agreement, the label part 10 measures. Only a result the
    card offers a false positive for, and only once. Automation must never call this. The caller commits it together
    with the false positive. Returns whether a label was written."""
    from models.native import NativeFindingAdvisoryVerdict as V
    from sqlalchemy.orm import undefer_group
    row = (session.query(V).options(undefer_group(CPE_COLUMN_GROUP))
           .filter(V.finding_id == finding_id, V.verdict == 'no_local_advisory').first())
    if row is None or row.cpe_human_action or not suggests_fp(row.cpe_result, row.cpe_evidence):
        return False
    _label(row, AGREE_FP, actor_id, notes)
    return True


def _label(row, action, actor_id, notes):
    row.cpe_human_action = action
    row.cpe_human_action_by_id = str(actor_id)
    row.cpe_human_action_at = _now()
    row.cpe_human_action_notes = (notes or '')[:MAX_NOTE_CHARS] or None


def apply_feedback(session, finding, action, *, user, notes, dojo_service=None):
    """A person's answer on the card, for the whole same-jar set (plan §4: one decision). Stages everything in the
    caller's transaction; the caller commits it with its audit row (`commit_audited_transaction`).

    - `agree_fp`: each included finding is marked false positive through the shared `mark_false_positive` path and
      labelled `agree_fp`. A sibling whose own result is anything else (`supported` included) is never touched.
    - `agree_keep_open` and `disagree`: each included finding is labelled; nothing changes state.

    Returns {action, applied: [id], closed: [id], excluded: [{id, cve, result, reason}], failed: [id]}. The caller
    has checked the capability; this checks again that the finding itself is in the set."""
    from models.native import NativeFindingAdvisoryVerdict as V
    from sqlalchemy.orm import undefer_group
    from services.false_positive_service import mark_false_positive
    from utils.audit import human_actor, log_action
    if action not in HUMAN_ACTIONS:
        raise ValueError(action)
    verdict = (session.query(V).options(undefer_group(CPE_COLUMN_GROUP)).filter(V.finding_id == finding.id).one())
    jar = same_jar_set(session, finding, verdict)
    ids = [item['id'] for item in jar['included']]
    result = {'action': action, 'applied': [], 'closed': [], 'excluded': jar['excluded'], 'failed': []}
    if finding.id not in ids:
        return result
    rows = {row.finding_id: row for row in session.query(V).options(undefer_group(CPE_COLUMN_GROUP))
            .filter(V.finding_id.in_(ids)).all()}
    actor = human_actor(user)
    for item in jar['included']:
        row = rows.get(item['id'])
        if row is None:
            continue
        if action == AGREE_FP:
            basis = ', '.join(row.cpe_basis or [])
            justification = f"CPE check {row.cpe_result} ({basis})" + (f': {notes}' if notes else '')
            closed = mark_false_positive(item['id'], dojo_service=dojo_service, actor=actor,
                                         actor_email=user.email, actor_name=user.name, justification=justification,
                                         fp_name=f'CPE check FP: {finding.component_name} {finding.component_version}',
                                         note_prefix='CPE check, agreed by a person', commit=False)
            if not closed:
                result['failed'].append(item['id'])
                continue
            result['closed'].append(item['id'])
            if item['id'] != finding.id:
                log_action('mark_false_positive', target_type='finding', target_id=item['id'],
                           detail=f"Marked finding #{item['id']} as FP with finding #{finding.id}'s CPE check "
                                  f"decision: {justification}", session=session, commit=False, actor=actor)
        _label(row, action, user.id, notes)
        result['applied'].append(item['id'])
    return result


def feedback_audit_detail(outcome, notes):
    """The audit row's detail: the action, the findings it applied to and closed, and every sibling left out with its
    own result. Stored raw (audit detail is not translated)."""
    excluded = ', '.join(f"#{e['id']} {e['cve']} ({e['result'] or 'not checked'}: {e['reason']})"
                         for e in outcome['excluded']) or 'none'
    return (f"CPE check {outcome['action']}: applied to {', '.join(f'#{i}' for i in outcome['applied']) or 'none'}; "
            f"closed {', '.join(f'#{i}' for i in outcome['closed']) or 'none'}; not included: {excluded}"
            + (f'; note: {notes}' if notes else ''))


# -- part 10: labels and precision per signature, the dry run, the measurement run, readiness ---------------------------

#: The Stage 2 gate (K4 = a), per basis: at least 73 clean signatures, no disagreement, at least 2 people deciding;
#: then the 95% Wilson lower bound is at least 0.950. Its second half, the offline backtest (Parça 0), is measured
#: outside the application and is not part of this answer.
GATE_MIN_SIGNATURES = 73
GATE_MAX_DISAGREEMENTS = 0
GATE_MIN_DECIDERS = 2
GATE_MIN_WILSON = 0.95
WILSON_Z = 1.96
#: Dry runs are stored in `n_advisory_content_run` beside ADV-13's, under their own triggers.
DRY_RUN_SWEEP, DRY_RUN_MANUAL, MEASURE_RUN = 'cpe_sweep', 'cpe_manual', 'cpe_measure'
DRY_RUN_TRIGGERS = (DRY_RUN_SWEEP, DRY_RUN_MANUAL)
MEASURE_DAYS = 365
#: One "compute now" per window across every worker (the dry run and the measurement each cost queries per finding).
RUN_CLAIM_NAMES = {'dry_run': 'cpe_check_dry_run', 'measure': 'cpe_check_measure'}
RUN_WINDOW = timedelta(minutes=10)
SYSTEM_EMAIL_SUFFIX = '@secops.local'
#: Why the dry run would leave an eligible-looking finding to people, in the order part 12 will ask (plan,
#: "Engelleyiciler"). Each is a stable code: the dry run counts by it.
BLOCKERS = ('not_eligible', 'already_acted', 'not_open', 'human_decided', 'human_assessment', 'verified_by_person',
            'fp_withdrawn', 'advisory_stale', 'verdict_moved', 'source_unknown', 'nvd_stale', 'boundary_requirement',
            'no_positive_control', 'package_confirmed', 'cpe_risk_untracked', 'kev_or_urgent', 'critical', 'brake')


def wilson_bounds(successes, total, z=WILSON_Z):
    """(lower, upper) of the Wilson score interval for `successes` of `total`, or (None, None) when `total` is 0."""
    import math
    if not total:
        return None, None
    p = successes / total
    denominator = 1 + z * z / total
    centre = p + z * z / (2 * total)
    margin = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total))
    return max(0.0, (centre - margin) / denominator), min(1.0, (centre + margin) / denominator)


def _is_system(email):
    return (email or '').strip().lower().endswith(SYSTEM_EMAIL_SUFFIX)


def signature_of(ecosystem, package, evidence):
    """The label unit (plan, "Kapı"): (ecosystem, package, the CPE product checked). The five CVEs of one jar on one
    product are one decision."""
    return f"{(ecosystem or '').lower()}|{package or ''}|{_ev(evidence).get('checked_product') or ''}"


def _people_fp_after(session, rows):
    """{finding id: (email, at)}: the first false positive a person (not a `@secops.local` system actor) set on each
    finding at or after its result was computed."""
    from models.native import NativeAppUser, NativeFindingLifecycleEvent as E
    ids = [row['finding_id'] for row in rows]
    if not ids:
        return {}
    events = (session.query(E.finding_id, E.created_at, E.actor_email, NativeAppUser.email)
              .outerjoin(NativeAppUser, NativeAppUser.id == E.actor_id)
              .filter(E.finding_id.in_(ids), E.new_state == 'false_positive', E.actor_id.isnot(None))
              .order_by(E.created_at, E.id).all())
    checked = {row['finding_id']: row['checked_at'] for row in rows}
    found = {}
    for finding_id, at, actor_email, user_email in events:
        email = (actor_email or user_email or '').strip().lower()
        if not email or _is_system(email) or finding_id in found:
            continue
        if checked.get(finding_id) is not None and at is not None and at < checked[finding_id]:
            continue
        found[finding_id] = (email, at)
    return found


def label_rows(session):
    """Every refuted or likely refuted row with its label (plan Q18): `disagree` (a person disagreed, or reopened a
    finding the check closed), `agree` (a person agreed on the card, or set a false positive after the result) or
    None, with who decided (by email, so one person is one decider whichever path they used). System actors are never
    a label. One row per (finding, basis)."""
    from models import User
    from models.native import NativeFindingAdvisoryVerdict as V
    raw = (session.query(V.finding_id, V.ecosystem, V.package_name, V.cpe_result, V.cpe_basis, V.cpe_evidence,
                         V.cpe_checked_at, V.cpe_human_action, V.cpe_human_action_by_id, V.cpe_auto_action)
           .filter(V.cpe_result.in_(FP_SUGGESTED_RESULTS)).order_by(V.finding_id).all())
    rows = [{'finding_id': r[0], 'signature': signature_of(r[1], r[2], r[5]), 'result': r[3], 'basis': list(r[4] or []),
             'checked_at': r[6], 'human': r[7], 'human_by': r[8], 'auto': r[9]} for r in raw]
    emails = {}
    by_ids = sorted({row['human_by'] for row in rows if row['human_by']})
    if by_ids:
        emails = {uid: (email or '').strip().lower() for uid, email in
                  session.query(User.id, User.email).filter(User.id.in_(by_ids)).all()}
    people_fp = _people_fp_after(session, [row for row in rows if not row['human']])
    out = []
    for row in rows:
        label, decider, implicit = None, None, False
        if row['human'] == DISAGREE or row['auto'] == 'human_reopened':
            label = 'disagree'
            decider = emails.get(row['human_by']) or (f"user:{row['human_by']}" if row['human_by'] else None)
        elif row['human'] in (AGREE_FP, AGREE_KEEP_OPEN):
            label = 'agree'
            decider = emails.get(row['human_by']) or f"user:{row['human_by']}"
        elif row['finding_id'] in people_fp:
            label, implicit = 'agree', True
            decider = people_fp[row['finding_id']][0]
        if decider and _is_system(decider):
            label, decider = None, None
        for basis in row['basis'] or ['-']:
            out.append({**row, 'basis': basis, 'label': label, 'decider': decider, 'implicit': implicit})
    return out


def precision_by_basis(session, rows=None):
    """Per basis (plan Q18): signatures with an agreement and none with a disagreement, signatures with a
    disagreement, people deciding, the Wilson interval of the clean share and whether the label half of the gate
    (K4 = a) holds, with the reasons it does not. A signature with any disagreement counts as one disagreement."""
    rows = label_rows(session) if rows is None else rows
    by_basis = defaultdict(lambda: {'signatures': defaultdict(set), 'deciders': set(), 'implicit': 0, 'rows': 0})
    for row in rows:
        bucket = by_basis[row['basis']]
        bucket['rows'] += 1
        if row['label'] is None:
            continue
        bucket['signatures'][row['signature']].add(row['label'])
        if row['decider']:
            bucket['deciders'].add(row['decider'])
        if row['implicit']:
            bucket['implicit'] += 1
    out = []
    for basis in sorted(by_basis):
        bucket = by_basis[basis]
        disagree = sum(1 for labels in bucket['signatures'].values() if 'disagree' in labels)
        agree = len(bucket['signatures']) - disagree
        total = agree + disagree
        lower, upper = wilson_bounds(agree, total)
        reasons = []
        if agree < GATE_MIN_SIGNATURES:
            reasons.append('signatures')
        if disagree > GATE_MAX_DISAGREEMENTS:
            reasons.append('disagreements')
        if len(bucket['deciders']) < GATE_MIN_DECIDERS:
            reasons.append('deciders')
        if lower is None or lower < GATE_MIN_WILSON:
            reasons.append('wilson')
        out.append({'basis': basis, 'rows': bucket['rows'], 'agree': agree, 'disagree': disagree, 'labelled': total,
                    'implicit': bucket['implicit'], 'deciders': len(bucket['deciders']),
                    'wilson_lower': round(lower, 4) if lower is not None else None,
                    'wilson_upper': round(upper, 4) if upper is not None else None,
                    'gate_met': not reasons, 'gate_reasons': reasons})
    return out


def advisory_ingest_stale(session, now=None):
    """(stale, last): whether the last `advisory` ingest is older than ADVISORY_FRESHNESS (or never ran). Every CPE
    result rests on the name verdict `no_local_advisory`, which a stopped advisory sync keeps forever."""
    from sqlalchemy import func
    from models.native import NativeVulnIntelIngestLog
    from services.advisory_content_service import ADVISORY_FRESHNESS
    now = now or _now()
    last = (session.query(func.max(NativeVulnIntelIngestLog.created_at))
            .filter(NativeVulnIntelIngestLog.source == 'advisory').scalar())
    return (last is None or now - last > ADVISORY_FRESHNESS), last


def brake_engaged(session):
    """Whether a person reopened a finding the check closed (part 12; none can exist in Stage 1)."""
    from models.native import NativeFindingAdvisoryVerdict as V
    return session.query(V.finding_id).filter(V.cpe_auto_action == 'human_reopened').first() is not None


def _risk_untracked(session, finding, verdict, evidence):
    """Fail closed: the evidence names packages of the CVE's product (D4's other packages, the CNA's packages, the
    positive control) and one of them is in this project with no open finding of this CVE, or the evidence cannot
    say (no D4 part at all). The version range is not consulted, which blocks more, never less."""
    ev = _ev(evidence)
    if 'd4' not in ev:
        return True
    present = misattribution_candidates(session, finding, verdict, ev)
    if not present:
        return False
    from sqlalchemy import func
    from models.native import NativeEnvironment, NativeFinding, NativeFindingAdvisoryVerdict as V, NativeTest
    project_id = (session.query(NativeEnvironment.product_id)
                  .join(NativeTest, NativeTest.environment_id == NativeEnvironment.id)
                  .filter(NativeTest.id == finding.test_id).scalar())
    tracked = {_normal((verdict.ecosystem or '').lower(), name) for (name,) in (
        _open_scope_query(session, V.package_name)
        .join(NativeTest, NativeTest.id == NativeFinding.test_id)
        .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
        .filter(NativeEnvironment.product_id == project_id, func.upper(NativeFinding.cve) == (finding.cve or '').upper(),
                func.lower(V.package_name).in_([p.lower() for p in present])).all()) if name}
    return any(_normal((verdict.ecosystem or '').lower(), p) not in tracked for p in present)


def dismissal_blocker(session, finding, verdict, *, now, advisory_stale, brake):
    """Why closing this finding on its CPE result would be held back, or None (plan, "Engelleyiciler"). Read only:
    the dry run counts by it; part 12 will ask it again under a row lock before it closes anything."""
    from models.dashboard import AIReview
    from models.native import NativeFinding
    from services.advisory_content_service import fp_ever_withdrawn
    from services.findings_service import FindingsService
    from services.threat_intel_service import kev_or_urgent_blocker, verified_blocker
    ev = _ev(verdict.cpe_evidence)
    if verdict.cpe_result != REFUTED or not set(verdict.cpe_basis or []) & set(AUTO_DISMISS_BASES):
        return 'not_eligible'
    if verdict.cpe_auto_action in ('dismissed_fp', 'human_reopened') or verdict.auto_action:
        return 'already_acted'
    if session.query(NativeFinding.id).filter(NativeFinding.id == finding.id,
                                              FindingsService._robust_active_filter()).first() is None:
        return 'not_open'
    if verdict.human_action or verdict.cpe_human_action:
        return 'human_decided'
    if session.query(AIReview.id).filter(AIReview.finding_id == finding.id,
                                         AIReview.human_assessment.isnot(None)).first() is not None:
        return 'human_assessment'
    # AUTOCLOSE-VERIFIED-01: a person verified the finding.
    if verified_blocker(finding):
        return 'verified_by_person'
    if fp_ever_withdrawn(session, finding.id):
        return 'fp_withdrawn'
    if advisory_stale:
        return 'advisory_stale'
    if verdict.verdict != 'no_local_advisory':
        return 'verdict_moved'
    if (ev.get('dc') or {}).get('source') != 'NVD':
        return 'source_unknown'
    nvd = ev.get('nvd') or {}
    if nvd.get('basis') != 'nvd' or verdict.cpe_nvd_as_of is None or now - verdict.cpe_nvd_as_of > NVD_MAX_AGE:
        return 'nvd_stale'
    boundary = ev.get('fix_boundary') or {}
    if (boundary.get('independent') or 0) < MIN_INDEPENDENT_BOUNDARIES:
        return 'boundary_requirement'
    if ((boundary.get('control') or {}).get('state')) != fb.CHANGED:
        return 'no_positive_control'
    if ev.get('supporting'):
        return 'package_confirmed'
    if _risk_untracked(session, finding, verdict, ev):
        return 'cpe_risk_untracked'
    if kev_or_urgent_blocker(finding, session=session):
        return 'kev_or_urgent'
    if (finding.severity or '').strip().lower() == 'critical':
        return 'critical'
    if brake:
        return 'brake'
    return None


def dry_run_summary(session, now=None):
    """What closing on the CPE result would do now, whether or not it exists or is switched on (Stage 1: nothing
    closes): the open results by value and blind reason, `would_close`, the findings each blocker holds back, what the
    check already closed, and precision per basis. Read only."""
    from sqlalchemy.orm import Load
    from models.native import NativeFinding, NativeFindingAdvisoryVerdict as V
    now = now or _now()
    stale, last_ingest = advisory_ingest_stale(session, now)
    brake = brake_engaged(session)
    summary = {'rule_version': RULE_VERSION, 'open': 0, 'results': dict.fromkeys(RESULTS, 0), 'blind': {},
               'bases': {}, 'would_close': 0, 'held': {}, 'auto_dismissed': 0, 'advisory_stale': stale,
               'advisory_last_ingest': last_ingest.isoformat() if last_ingest else None, 'brake': brake}
    query = (_open_scope_query(session, NativeFinding, V).options(Load(V).undefer_group(CPE_COLUMN_GROUP))
             .filter(V.cpe_result.isnot(None)).order_by(NativeFinding.id))
    for finding, verdict in query.all():
        summary['open'] += 1
        summary['results'][verdict.cpe_result] = summary['results'].get(verdict.cpe_result, 0) + 1
        for basis in verdict.cpe_basis or []:
            key = f'{verdict.cpe_result}:{basis}'
            summary['bases'][key] = summary['bases'].get(key, 0) + 1
            if verdict.cpe_result == BLIND:
                summary['blind'][basis] = summary['blind'].get(basis, 0) + 1
        if verdict.cpe_result != REFUTED:
            continue
        blocker = dismissal_blocker(session, finding, verdict, now=now, advisory_stale=stale, brake=brake)
        if blocker:
            summary['held'][blocker] = summary['held'].get(blocker, 0) + 1
        else:
            summary['would_close'] += 1
    summary['auto_dismissed'] = session.query(V.finding_id).filter(V.cpe_auto_action == 'dismissed_fp').count()
    summary['precision'] = precision_by_basis(session)
    return summary


def store_run(session, trigger, summary):
    from models.native import NativeAdvisoryContentRun
    row = NativeAdvisoryContentRun(computed_at=_now(), trigger=trigger, summary=summary)
    session.add(row)
    session.commit()
    return row


def store_dry_run_summary(session, *, trigger=DRY_RUN_SWEEP):
    return store_run(session, trigger, dry_run_summary(session))


def latest_run(session, triggers):
    """The newest stored run of these triggers, or None."""
    from models.native import NativeAdvisoryContentRun as R
    return (session.query(R).filter(R.trigger.in_(list(triggers)))
            .order_by(R.computed_at.desc(), R.id.desc()).first())


def latest_dry_run_summary(session):
    return latest_run(session, DRY_RUN_TRIGGERS)


def _closed_scope(session, now, days):
    """Closed Dependency-Check findings (not robust-active) created, mitigated or moved in the last `days` days."""
    from sqlalchemy import cast, exists, not_, or_
    from sqlalchemy.dialects.postgresql import JSONB
    from models.native import NativeFinding, NativeFindingLifecycleEvent as E
    from services.findings_service import FindingsService
    since = now - timedelta(days=days)
    moved = exists().where(E.finding_id == NativeFinding.id, E.created_at >= since)
    return (session.query(NativeFinding)
            .filter(cast(NativeFinding.tags, JSONB).contains(['dependency-check']),
                    not_(FindingsService._robust_active_filter()),
                    or_(NativeFinding.created >= since, NativeFinding.mitigated >= since, moved))
            .order_by(NativeFinding.id))


def _closure_of(session, finding):
    """How a closed finding was closed: `person_fp`, `system_fp`, `false_positive` (no actor known), `mitigated`,
    `risk_accepted` or `other`."""
    from models.native import NativeAppUser, NativeFindingLifecycleEvent as E
    if finding.false_p:
        event = (session.query(E.actor_id, E.actor_email, NativeAppUser.email)
                 .outerjoin(NativeAppUser, NativeAppUser.id == E.actor_id)
                 .filter(E.finding_id == finding.id, E.new_state == 'false_positive')
                 .order_by(E.created_at.desc(), E.id.desc()).first())
        if event is None:
            return 'false_positive'
        email = event[1] or event[2]
        if _is_system(email):
            return 'system_fp'
        return 'person_fp' if event[0] is not None or email else 'false_positive'
    if finding.mitigated is not None:
        return 'mitigated'
    if finding.risk_accepted:
        return 'risk_accepted'
    return 'other'


def measure_closed(session, *, settings=None, days=MEASURE_DAYS, now=None):
    """The measurement run (Parça 10): the CPE check over the closed Dependency-Check findings of the last `days`
    days, with local data only, changing nothing. Results are counted, never written: every row this reads is
    discarded with a rollback before the summary is returned. A person's false positive on a refuted or likely
    refuted result counts as implicit agreement, apart from the labels (it was made before the check existed)."""
    from types import SimpleNamespace
    from sqlalchemy.orm import undefer
    from models.native import NativeFinding, NativeFindingAdvisoryVerdict as V
    from services.advisory_verdict_service import evaluate_single_finding
    from services.cpe_artifact_service import ReleaseStore
    from services.nvd_cve_service import feed_carries_nvd_cve, nvd_fetch_enabled
    from services.settings_service import SettingsService
    settings = settings or SettingsService()
    now = now or _now()
    store = ReleaseStore(session, None, fetch=False, now=now)
    gatherer = Gatherer(session, store, refresh_on=nvd_fetch_enabled(settings) or feed_carries_nvd_cve(settings),
                        now=now)
    summary = {'days': days, 'closed': 0, 'in_scope': 0, 'failed': 0, 'results': dict.fromkeys(RESULTS, 0),
               'by_closure': {}, 'implicit_agreement': {}, 'signatures': {}}
    ids = [fid for (fid,) in _closed_scope(session, now, days).with_entities(NativeFinding.id).all()]
    summary['closed'] = len(ids)
    signatures = defaultdict(set)
    try:
        for offset in range(0, len(ids), BATCH):
            chunk = ids[offset:offset + BATCH]
            findings = (session.query(NativeFinding).options(undefer(NativeFinding.scanner_evidence))
                        .filter(NativeFinding.id.in_(chunk)).order_by(NativeFinding.id).all())
            stored = {fid: verdict for fid, verdict in session.query(V.finding_id, V.verdict)
                      .filter(V.finding_id.in_(chunk)).all()}
            for finding in findings:
                try:
                    name_verdict = stored.get(finding.id)
                    if name_verdict is None:
                        name_verdict = evaluate_single_finding(finding, session).get('verdict')
                    facts = gatherer.facts(finding, SimpleNamespace(verdict=name_verdict))
                    outcome = decide(facts) if facts is not None else None
                except Exception as exc:   # noqa: BLE001 — one finding never stops the measurement
                    logger.warning('CPE measurement: finding %s could not be evaluated: %s', finding.id,
                                   type(exc).__name__)
                    summary['failed'] += 1
                    session.rollback()
                    continue
                if outcome is None:
                    continue
                summary['in_scope'] += 1
                result = outcome['result']
                summary['results'][result] += 1
                closure = _closure_of(session, finding)
                key = f'{result}:{closure}'
                summary['by_closure'][key] = summary['by_closure'].get(key, 0) + 1
                if result in FP_SUGGESTED_RESULTS:
                    signature = signature_of(facts['ecosystem'], facts['package'], outcome['evidence'])
                    signatures[result].add(signature)
                    if closure == 'person_fp':
                        for basis in outcome['basis']:
                            name = f'{result}:{basis}'
                            summary['implicit_agreement'][name] = summary['implicit_agreement'].get(name, 0) + 1
    finally:
        # Nothing of this run is kept: whatever a read staged is discarded here.
        session.rollback()
    summary['signatures'] = {result: len(found) for result, found in sorted(signatures.items())}
    return summary


def store_measurement(session, *, settings=None):
    return store_run(session, MEASURE_RUN, measure_closed(session, settings=settings))


def claim_run_slot(session, kind, now=None) -> bool:
    """Whether this request may start a dry run (`dry_run`) or a measurement (`measure`): none of that kind started
    within RUN_WINDOW, on any worker (a time-windowed claim)."""
    from services.job_claim_service import claim_time_window
    return claim_time_window(session, RUN_CLAIM_NAMES[kind], RUN_WINDOW.total_seconds(),
                             now=now or datetime.now(timezone.utc))


def trigger_run(app, kind):
    """"Compute now", for an admin: the dry run or the measurement in the background; the request returns at once."""
    import threading

    def _worker():
        with app.app_context():
            from models import db
            try:
                if kind == 'measure':
                    store_measurement(db.session)
                else:
                    store_dry_run_summary(db.session, trigger=DRY_RUN_MANUAL)
            except Exception as exc:   # noqa: BLE001 — a background thread has nobody to raise to
                logger.error('CPE check %s failed: %s', kind, type(exc).__name__)
                db.session.rollback()

    thread = threading.Thread(target=_worker, daemon=True)
    thread.start()
    return thread


def _artifact_routes(session, settings):
    """Per ecosystem where boundary releases can be read from: `profile` (a registry profile), `public` (the public
    registry, ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED) or `none`."""
    from sqlalchemy import func
    from models.native import NativePackageRegistry
    from services.advisory_content_service import public_download_enabled
    profiles = {eco for (eco,) in session.query(func.lower(NativePackageRegistry.ecosystem))
                .filter(NativePackageRegistry.enabled.is_(True)).distinct().all()}
    public = public_download_enabled(settings)
    return {eco: ('profile' if eco in profiles else 'public' if public else 'none') for eco in D2_ECOSYSTEMS}


def readiness(session, *, settings=None, now=None):
    """The Advisory tab's CPE readiness card (plan §4, "Readiness"): what the check has to work with and what it
    found. `state` is `ready`, `incomplete` (`gaps` names what is missing) or `blind` (no NVD data for the CVEs in
    scope, or no way to read a release: fix_invariant cannot see either side of a boundary)."""
    from sqlalchemy import cast, func
    from sqlalchemy.dialects.postgresql import JSONB
    from models.native import NativeArtifactReleaseDigest, NativeFinding, NativeFindingAdvisoryVerdict as V, NativeNvdCve
    from services.findings_service import FindingsService
    from services import nvd_product_map
    from services.nvd_cve_service import SCANNER_PREFIX, feed_carries_nvd_cve, nvd_fetch_enabled
    from services.settings_service import SettingsService
    settings = settings or SettingsService()
    now = now or _now()
    enabled = cpe_check_enabled(settings)
    refresh_on = nvd_fetch_enabled(settings) or feed_carries_nvd_cve(settings)

    cves = sorted({(cve or '').strip().upper() for (cve,) in _open_scope_query(session, NativeFinding.cve).all()
                   if (cve or '').strip()})
    nvd_rows = (session.query(NativeNvdCve.cve, NativeNvdCve.source, NativeNvdCve.checked_at)
                .filter(NativeNvdCve.cve.in_(cves)).all()) if cves else []
    from_nvd = [r for r in nvd_rows if not (r.source or '').startswith(SCANNER_PREFIX)]
    nvd = {'in_scope': len(cves), 'from_nvd': len(from_nvd), 'scanner_only': len(nvd_rows) - len(from_nvd),
           'missing': len(cves) - len(nvd_rows), 'refresh_on': refresh_on,
           'stale': sum(1 for r in from_nvd if refresh_on and r.checked_at and now - r.checked_at > NVD_MAX_AGE),
           'oldest_check': min((r.checked_at for r in from_nvd if r.checked_at), default=None)}

    stale, last_ingest = advisory_ingest_stale(session, now)
    routes = _artifact_routes(session, settings)
    stored = (session.query(func.count(NativeArtifactReleaseDigest.id))
              .filter(NativeArtifactReleaseDigest.status == 'ok', NativeArtifactReleaseDigest.version != '').scalar() or 0)
    artifacts = {'routes': routes, 'stored': stored, 'blind': all(r == 'none' for r in routes.values()) and not stored}

    dc_open = (session.query(func.count(NativeFinding.id))
               .filter(cast(NativeFinding.tags, JSONB).contains(['dependency-check']),
                       FindingsService._robust_active_filter()))
    open_dc = dc_open.scalar() or 0
    with_evidence = dc_open.filter(NativeFinding.scanner_evidence.isnot(None)).scalar() or 0
    nvd_source = dc_open.filter(NativeFinding.scanner_evidence['vuln_source'].astext == 'NVD').scalar() or 0
    evidence = {'open_dc': open_dc, 'with_evidence': with_evidence, 'without': open_dc - with_evidence,
                'nvd_source': nvd_source}

    results = dict.fromkeys(RESULTS, 0)
    blind_reasons, repos = {}, {'checked': 0, 'package_repo': 0}
    # CPE-02-F4: how the open results read their product's history (display only: no gap, no state).
    history = dict.fromkeys(HISTORY_READINGS, 0)
    history['not_computed'] = 0
    for result, basis, ev in _open_scope_query(session, V.cpe_result, V.cpe_basis, V.cpe_evidence) \
            .filter(V.cpe_result.isnot(None)).all():
        results[result] = results.get(result, 0) + 1
        if result == BLIND:
            for reason in basis or []:
                blind_reasons[reason] = blind_reasons.get(reason, 0) + 1
        ev = _ev(ev)
        first = (ev.get('history') or [None])[0] if isinstance(ev.get('history'), list) else None
        reading = (first or {}).get('reading') if isinstance(first, dict) else None
        history[reading if reading in HISTORY_READINGS else 'not_computed'] += 1
        if ev:
            repos['checked'] += 1
            if (ev.get('repo') or {}).get('package'):
                repos['package_repo'] += 1

    brake_count = session.query(func.count(V.finding_id)).filter(V.cpe_auto_action == 'human_reopened').scalar() or 0
    runs = {'dry_run': latest_dry_run_summary(session), 'measure': latest_run(session, (MEASURE_RUN,))}
    precision = precision_by_basis(session)

    gaps = []
    if not enabled:
        gaps.append('check_off')
    if nvd['missing']:
        gaps.append('nvd_missing')
    if nvd['stale']:
        gaps.append('nvd_stale')
    if stale:
        gaps.append('advisory_stale')
    if evidence['without']:
        gaps.append('evidence_missing')
    if artifacts['blind']:
        gaps.append('artifacts_blind')
    if brake_count:
        gaps.append('brake')
    if runs['dry_run'] is None:
        gaps.append('no_dry_run')
    blind = artifacts['blind'] or (nvd['in_scope'] > 0 and not nvd_rows)
    state = 'blind' if blind else ('incomplete' if gaps else 'ready')
    return {'enabled': enabled, 'state': state, 'gaps': gaps, 'nvd': nvd,
            'advisory': {'stale': stale, 'last_ingest': last_ingest}, 'artifacts': artifacts, 'evidence': evidence,
            'repos': repos, 'results': results, 'blind_reasons': dict(sorted(blind_reasons.items())),
            'product_map': nvd_product_map.state(session), 'history': history,
            'precision': precision, 'brake': {'engaged': bool(brake_count), 'reopened': brake_count}, 'runs': runs}
