"""CNA-PKG-01: approved CNA-to-package signals for Inventory Watch only.

No advisory rows or inferred fix versions are written. The CNA's original affected entries live in n_nvd_cve;
package ranges are ephemeral Match objects, seen only by Inventory Watch. A finding carrying SIGNAL_TAG is
closed or reopened only from current inventory evidence. Scanner silence, withdrawn records and mapping changes
never authorize a transition.
Discovery shares the content sync's client, request/time budget, switch, claim and Job Health run.
"""
from datetime import timedelta
from urllib.parse import urlsplit

from services import nvd_cve_service as nvd
from services.cpe_mapping_service import canonical_product, is_exact, pattern_matches
from services.parsers.cpe import repo_url

SIGNAL_TAG = 'cna-inventory-signal'
SOURCE = 'cna_inventory'             # ephemeral only; never stored in n_advisory_intel
DISCOVERY_DAYS = 7
MAX_DISCOVERY_REQUESTS = 10


def approved_mappings(session):
    """Active, reviewed, exact package mappings, including packages no longer installed."""
    from models.native import NativeCpePackageMapping as Mapping
    rows = (session.query(Mapping).filter(Mapping.active.is_(True), Mapping.reviewed_at.isnot(None),
                                        Mapping.reviewed_by != '', Mapping.evidence_url != '').order_by(Mapping.id))
    mappings = [{'id': m.id, 'ecosystem': m.ecosystem, 'pattern': m.package_pattern,
                 'vendor': m.cpe_vendor, 'product': m.cpe_product, 'evidence_url': m.evidence_url,
                 'canonical': canonical_product(m.cpe_vendor, m.cpe_product)} for m in rows]
    return [m for m in mappings if is_exact(m) and m['ecosystem'] in ('pypi', 'npm', 'maven')]


def installed_mappings(session):
    """Approved exact mappings represented in the current inventory. No automatic approval."""
    from models.native import NativeScanComponent as Component
    from services.scan_component_service import current_list_tests, component_key
    from services.inventory_match_common import CHUNK
    from sqlalchemy import tuple_
    mappings = approved_mappings(session)
    if not mappings:
        return []
    tests = sorted({t for ts in current_list_tests(session).values() for t in ts})
    keys = {(m['ecosystem'], component_key(m['ecosystem'], m['pattern'])) for m in mappings}
    installed = set()
    for start in range(0, len(tests), CHUNK):
        installed.update(session.query(Component.ecosystem, Component.package).filter(
            Component.test_id.in_(tests[start:start + CHUNK]),
            tuple_(Component.ecosystem, Component.package).in_(sorted(keys))).distinct())
    return [m for m in mappings if (m['ecosystem'], component_key(m['ecosystem'], m['pattern'])) in installed]


def _collection_ecosystem(url):
    """Strict registry hosts; substrings such as pypi.org.attacker.invalid are never identities."""
    try:
        host = (urlsplit(url or '').hostname or '').lower()
    except ValueError:
        return None
    return {'pypi.org': 'pypi', 'www.pypi.org': 'pypi', 'registry.npmjs.org': 'npm',
            'www.npmjs.com': 'npm', 'npmjs.com': 'npm', 'repo.maven.apache.org': 'maven',
            'repo1.maven.org': 'maven', 'maven.org': 'maven'}.get(host)


def entry_matches(entry, mapping):
    """An approved mapping plus explicit registry identity, repository evidence, or exact vendor/product.

    A bare packageName without an ecosystem (php-src) is deliberately not a language package identity.
    No fuzzy names, Maven group wildcards, repo guessing or network metadata lookups.
    """
    if entry.get('packageName'):
        eco = _collection_ecosystem(entry.get('collectionURL'))
        return bool(eco and pattern_matches(mapping, eco, entry['packageName']))
    evidence = repo_url(mapping['evidence_url'])
    repo = repo_url(entry.get('repo'))
    if repo and evidence and repo == evidence:
        return True
    identity = canonical_product(entry.get('vendor'), entry.get('product'))
    if identity == mapping['canonical']:
        return True
    # A reviewed GitHub repository URL is also evidence for that owner's product spelling.
    if evidence and evidence.startswith('github.com/'):
        owner, _, product = evidence[len('github.com/'):].partition('/')
        return identity == canonical_product(owner, product)
    return False


def ranges_for(entry, ecosystem):
    """Explicit affected ranges/singletons only, evaluated with the package ecosystem's comparator.

    Discrete lists remain a union of singletons (no invented gaps); 1.90 equals 1.90.0. Keep the entire bounded
    list, including its upper end. Ignore git bounds and unsupported change points, wildcards and defaults.
    """
    from services.no_fix_outcome import compare_versions
    if entry.get('versions_truncated') or entry.get('version_changes'):
        return []
    ranges = []
    for version in entry.get('versions') or []:
        if version.get('status') != 'affected' or version.get('versionType') in ('git', 'date'):
            continue
        lower = version.get('version')
        if not lower or compare_versions(lower, lower, ecosystem) is None:
            continue
        upper = version.get('lessThan') or version.get('lessThanOrEqual')
        if upper:
            if compare_versions(upper, upper, ecosystem) is None:
                continue
            if compare_versions(lower, upper, ecosystem) > 0:
                continue
            op = '<' if version.get('lessThan') else '<='
            ranges.append(f'>= {lower}, {op} {upper}')
        else:
            ranges.append(f'== {lower}')
    return sorted(set(ranges))


def relevant(packages, mappings):
    return any(entry_matches(entry, mapping) and ranges_for(entry, mapping['ecosystem'])
               for entry in packages for mapping in mappings)


def store_records(session, cves, mappings=None):
    """Store raw NVD applicability for approved installed products, not inferred package ranges. Caller commits.

    Refresh already-held CVEs too, so a rejected/withdrawn CNA entry is not retained as current evidence.
    """
    from models.native import NativeNvdCve
    mappings = installed_mappings(session) if mappings is None else mappings
    if not mappings:
        return 0
    held = {c for (c,) in session.query(NativeNvdCve.cve).filter(
        NativeNvdCve.cve.in_([c.get('id') for c in cves])).all()}
    rows = []
    for cve in cves:
        row = nvd.reduce_nvd_record(cve)
        if not row or not nvd.storable(row['cve'], row['vuln_status'], row['app_matches'], row['app_products'],
                                        cna_packages=row['cna_packages'], references=cve.get('references')):
            continue
        if row['cve'] in held or relevant(row['cna_packages'], mappings):
            rows.append(row)
    return nvd.write_rows(session, rows, source=nvd.SOURCE_API)


def discover(session, client, budget, state, stats, now, mappings=None):
    """Weekly complete product search, resumable paging, oldest/incomplete product first, at most 1/4 of the run.

    NVD CPE queries miss CNA-only CVEs (live measurement: 0/3); keywordSearch found 3/3. Keywords discover only:
    each candidate is checked against the CNA and approved installed mapping before it is stored.
    A changed page total restarts the product; a failure advances no cursor. No missing/closure meaning.
    """
    from services.nvd_content_service import _write
    mappings = installed_mappings(session) if mappings is None else mappings
    products = sorted({m['product'] for m in mappings})
    cursors = {k: dict(v) for k, v in (state.cna_discovery or {}).items() if k in products}
    limit = min(MAX_DISCOVERY_REQUESTS, max(1, client.max_requests // 4))
    used = 0
    for product in sorted(products, key=lambda p: (cursors.get(p, {}).get('checked') or '', p)):
        cursor = cursors.get(product, {})
        checked = nvd._parse_time(cursor.get('checked'))
        if checked and now - checked < timedelta(days=DISCOVERY_DAYS):
            continue
        while used < limit:
            budget.check()
            used += 1
            stats['cna_requests'] += 1
            page = client.for_product(product, cursor.get('index', 0))
            if page['startIndex'] != cursor.get('index', 0):
                raise nvd.NvdApiError('page_gap', 200)
            stats['ok_requests'] += 1
            cves = list(nvd._cves_of(page))
            total = page['totalResults']
            if cursor.get('total') is not None and cursor['total'] != total:
                cursor = {'index': 0, 'total': total}
            else:
                if not cves and page['startIndex'] < total:
                    raise nvd.NvdApiError('page_gap', 200)
                candidates = [c for c in cves if relevant(nvd.clean_cna_packages(nvd.api_cna_packages(c)), mappings)]
                written, skipped = _write(session, candidates, mappings=mappings)
                stats['written'] += written
                stats['skipped'] += skipped
                stats['cna_candidates'] += len(candidates)
                index = page['startIndex'] + len(cves)
                cursor = {'index': index, 'total': total}
                if index >= total:
                    cursor = {'index': 0, 'checked': now.isoformat()}
            cursors[product] = cursor
            state.cna_discovery = {k: dict(v) for k, v in cursors.items()}
            session.commit()
            if cursor.get('checked'):
                break
        if used >= limit:
            break


def package_ranges(session, cve, ecosystem, package, cache):
    """Current CNA evidence for the lifecycle, not a lifecycle decision. Missing evidence authorizes nothing.

    Read approved mappings independently of installed packages so a package's disappearance can still be judged.
    The caller owns this pass's cache; withdrawn/rejected records and missing/deactivated mappings yield no ranges.
    """
    from models.native import NativeNvdCve
    key = ('cna_ranges', cve, ecosystem, package)
    if key not in cache:
        if 'cna_approved_mappings' not in cache:
            cache['cna_approved_mappings'] = approved_mappings(session)
        mappings = [m for m in cache['cna_approved_mappings'] if pattern_matches(m, ecosystem, package)]
        row = session.get(NativeNvdCve, cve)
        specs = set()
        if (mappings and row is not None and nvd.is_nvd_source(row.source)
                and row.vuln_status not in ('Rejected', 'Withdrawn')):
            for entry in row.cna_packages or []:
                if any(entry_matches(entry, m) for m in mappings):
                    specs.update(ranges_for(entry, ecosystem))
        cache[key] = [{'vulnerable_version_range': spec, 'first_patched_version': None}
                      for spec in sorted(specs)]
    return cache[key]


def matched_rows(session, test_env):
    """Transient Inventory Watch Match rows. Never a NativeAdvisoryIntel row or evidence for another reader."""
    from models.native import NativeNvdCve, NativeScanComponent
    from services.inventory_match_common import CHUNK, Match
    mappings = installed_mappings(session)
    if not mappings:
        return
    from sqlalchemy import tuple_
    from services.scan_component_service import component_key
    records = {}
    for row in session.query(NativeNvdCve.cve, NativeNvdCve.cna_packages, NativeNvdCve.source,
                             NativeNvdCve.vuln_status, NativeNvdCve.published_at, NativeNvdCve.fetched_at).filter(
            NativeNvdCve.cna_packages.isnot(None), NativeNvdCve.cna_packages != []).yield_per(500):
        if not nvd.is_nvd_source(row.source) or row.vuln_status == 'Rejected':
            continue
        for entry in row.cna_packages or []:
            for mapping in mappings:
                if entry_matches(entry, mapping):
                    for spec in ranges_for(entry, mapping['ecosystem']):
                        key = (mapping['ecosystem'], component_key(mapping['ecosystem'], mapping['pattern']))
                        records.setdefault(key, []).append((row.cve, spec, row.published_at, row.fetched_at))
    if not records:
        return
    tests = sorted(test_env)
    for start in range(0, len(tests), CHUNK):
        components = session.query(NativeScanComponent).filter(
            NativeScanComponent.test_id.in_(tests[start:start + CHUNK]),
            tuple_(NativeScanComponent.ecosystem, NativeScanComponent.package).in_(sorted(records)))
        for c in components:
            for cve, spec, published, fetched in records.get((c.ecosystem, c.package), ()):
                yield Match(c.id, c.test_id, c.ecosystem, c.package, c.name, c.version, cve, cve,
                            spec, None, None, f'https://www.cve.org/CVERecord?id={cve}', SOURCE,
                            fetched, fetched, published, None)
