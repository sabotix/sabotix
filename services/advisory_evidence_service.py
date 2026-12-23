"""Authoritative package evidence for AI-assisted SCA triage.

The LLM may explain evidence, but it must not invent the machine-verifiable
fact that an advisory names a different package. This module resolves that
fact from the local advisory table (``n_advisory_intel``, filled by the OSV
archives or the intel feed) and returns a small JSON-safe snapshot that can be
persisted with the review. It sends no request: the live GitHub Advisory
lookup was removed (INT-09 part 8).
"""

import logging
from datetime import datetime, timezone

from services.advisory_ecosystems import canonical_ecosystem
from services.advisory_intel_sources import feed_rows

logger = logging.getLogger(__name__)

# Known umbrella / uber / shaded artifact definitions for Maven ecosystems.
# Maps umbrella artifact name (lowercase) -> list of bundled module patterns.
# A pattern ending with '*' matches any artifact starting with that prefix.
KNOWN_UMBRELLA_ARTIFACTS = {
    'maven': {
        'io.netty:netty-all': [
            'io.netty:*',
        ],
        'org.apache.hbase.thirdparty:hbase-shaded-netty': [
            'io.netty:*',
        ],
        'org.apache.hbase.thirdparty:hbase-shaded-protobuf': [
            'com.google.protobuf:*',
        ],
        'org.apache.hbase.thirdparty:hbase-shaded-miscellaneous': [
            'com.google.guava:*',
        ],
        'org.apache.hadoop:hadoop-client': [
            'org.apache.hadoop:hadoop-common',
            'org.apache.hadoop:hadoop-hdfs',
            'org.apache.hadoop:hadoop-mapreduce-client-*',
            'org.apache.hadoop:hadoop-yarn-*',
        ],
        'com.amazonaws:aws-java-sdk': [
            'com.amazonaws:aws-java-sdk-*',
        ],
        'software.amazon.awssdk:aws-sdk-java': [
            'software.amazon.awssdk:*',
        ],
        'com.google.protobuf:protobuf-java-util': [
            'com.google.protobuf:protobuf-java',
        ],
        'org.apache.parquet:parquet-column': [
            'org.apache.parquet:*',
        ],
    }
}


def _matches_umbrella(ecosystem, umbrella_candidate, module_candidate):
    """Check if umbrella_candidate is a known umbrella packaging module_candidate."""
    if ecosystem != 'maven':
        return False
    umbrella = (umbrella_candidate or '').strip().lower()
    module = (module_candidate or '').strip().lower()
    if not umbrella or not module or umbrella == module:
        return False

    known_map = KNOWN_UMBRELLA_ARTIFACTS.get('maven', {})
    patterns = known_map.get(umbrella, [])
    for pat in patterns:
        pat_lower = pat.lower()
        if pat_lower.endswith('*'):
            prefix = pat_lower[:-1]
            if module.startswith(prefix):
                return True
        elif module == pat_lower:
            return True
    return False


def _same_maven_group(pkg1, pkg2):
    """Check if two Maven package names share the same non-empty groupId."""
    p1 = (pkg1 or '').strip().lower()
    p2 = (pkg2 or '').strip().lower()
    if ':' not in p1 or ':' not in p2:
        return False
    g1 = p1.split(':', 1)[0].strip()
    g2 = p2.split(':', 1)[0].strip()
    if not g1 or not g2:
        return False
    return g1 == g2


def _evaluate_package_match(ecosystem, package_name, comparable):
    """Evaluate exact match, umbrella match, and same-group relationship.

    Returns a dict with:
        package_match: bool (exact name match)
        umbrella_match: bool (known umbrella / bundled module relationship)
        umbrella_details: dict | None
        same_group_different_artifact: bool (shared groupId for unlisted artifacts)
        machine_verified_package_mismatch: bool (authoritative mismatch between
            definitively different vendors/projects; False when packages share a Maven
            groupId to prevent falsely rejecting shaded or multi-module components)
    """
    target = _normalise_package(ecosystem, package_name)
    exact_match = False
    umbrella_match = False
    umbrella_details = None
    same_group_match = False

    for item in comparable:
        item_pkg = _normalise_package(ecosystem, item.get('name'))
        if not item_pkg or not target:
            continue
        if item_pkg == target:
            exact_match = True
        elif _matches_umbrella(ecosystem, target, item_pkg):
            umbrella_match = True
            if not umbrella_details:
                umbrella_details = {
                    'umbrella_package': target,
                    'matched_advisory_package': item.get('name'),
                    'direction': 'target_is_umbrella',
                }
        elif _matches_umbrella(ecosystem, item_pkg, target):
            umbrella_match = True
            if not umbrella_details:
                umbrella_details = {
                    'umbrella_package': item.get('name'),
                    'matched_advisory_package': target,
                    'direction': 'advisory_is_umbrella',
                }
        elif ecosystem == 'maven' and _same_maven_group(target, item_pkg):
            same_group_match = True

    return {
        'package_match': exact_match,
        'umbrella_match': umbrella_match,
        'umbrella_details': umbrella_details,
        'same_group_different_artifact': bool(
            same_group_match and not exact_match and not umbrella_match
        ),
        'machine_verified_package_mismatch': bool(
            comparable
            and not exact_match
            and not umbrella_match
            and not same_group_match
        ),
    }


def _normalise_package(ecosystem, name):
    value = (name or '').strip().lower()
    if ecosystem == 'pypi':
        # PEP 508 extras are not part of the project name (`googleapis-common-protos[grpc]`, finding 239336).
        from services.advisory_ecosystems import without_extras
        value = without_extras(value).replace('_', '-').replace('.', '-')
    return value


def _comparable_packages(packages, ecosystem):
    """The advisory packages in the finding's ecosystem, compared by canonical name.

    Each branch used to compare raw strings, and the local one asked for GitHub's
    `pip` while the table held OSV's `pypi` (ADV-01).
    """
    expected = canonical_ecosystem(ecosystem)
    if not expected:
        return list(packages)
    return [item for item in packages if canonical_ecosystem(item.get('ecosystem')) == expected]


#: ADV-23: what the AI review is told about an OS package, in plain words. LLM input, not translated.
NO_ADVISORY_SOURCE_NOTE = (
    'No advisory source for operating-system packages is loaded: the local advisory database holds only language '
    'package ecosystems (PyPI, npm, Maven, NuGet, Go, crates.io, RubyGems, Packagist), not the security advisories '
    'of any Linux distribution (Debian, Ubuntu, Alpine, Red Hat...). This package was therefore not compared with an '
    'advisory, and nothing was looked up. The absence of advisory data says nothing about whether the finding is '
    'real; do not judge it a package mismatch or a false positive on advisory grounds.')

#: The two answers a lookup gives when it found nothing (NOFIX-BOUNDS-01). `unavailable` keeps its stored meaning,
#: "the local table has no row for this CVE and package" (stored evidence, AI review and the auto-apply gates read
#: it); `read_failed` is new and means the read raised, so nothing is known either way.
LOOKUP_NO_ADVISORY = 'unavailable'
LOOKUP_READ_FAILED = 'read_failed'

#: FREV-01 part 2: what an unanswered local lookup means. `lookup_status='unavailable'` and `source=
#: 'github_advisory_database'` stay as they were (stored evidence and the auto-apply gates read them); this note sits
#: beside them so the model does not read an empty local table as "the CVE does not exist". LLM input, not translated.
NO_LOCAL_ADVISORY_NOTE = (
    'The local advisory table (OSV/GHSA feed) has no row for this CVE and package. This is not evidence that the CVE '
    'does not exist or does not affect the package, and no live lookup was made. See cve_record, when present, for '
    'what this installation holds about the CVE from other sources.')


def no_advisory_source_evidence(cve, ecosystem, package_name, finding=None):
    """The advisory evidence of an OS package (ADV-23): `lookup_status='no_advisory_source'`, nothing looked up.

    Same keys as `collect_advisory_evidence`, so every reader of the stored evidence reads it as before (no match,
    no mismatch, not found). Adds `note` (`NO_ADVISORY_SOURCE_NOTE`) and, from the finding, the distribution, its
    release and the distribution's own fix status as the scanner reported them.
    """
    result = {
        'source': 'none',
        'lookup_status': 'no_advisory_source',
        'cve': (cve or '').strip().upper() or None,
        'ecosystem': ecosystem,
        'finding_package': package_name,
        'affected_packages': [],
        'advisory_ids': [],
        'advisory_urls': [],
        'package_match': None,
        'umbrella_match': False,
        'umbrella_details': None,
        'same_group_different_artifact': False,
        'machine_verified_package_mismatch': False,
        'fetched_at': None,
        'note': NO_ADVISORY_SOURCE_NOTE,
    }
    if finding is not None:
        from services.os_identity import finding_os
        family, release = finding_os(finding)
        result['operating_system'] = {'family': family, 'release': release}
        result['vendor_fix_status'] = getattr(finding, 'vendor_fix_status', None)
    return result


def collect_advisory_evidence(cve, ecosystem, package_name, *, advisory_id=None):
    """Collect authoritative package identity evidence from the local advisory table.

    ADV-12: `advisory_id` (a GHSA id) is the key when there is no CVE -- a finding its scanner reported only under
    the advisory's id, whose CVE our table does not know. `cve` in the result stays None then.

    Reads the local ``n_advisory_intel`` table and nothing else: no caller, bulk or interactive, reaches the network
    (INT-09 part 8 removed the live GitHub fallback; ADV-02 and AIR-01 had already closed it to bulk callers).

    Returns a dict that AI review stores as ``AIReview.evidence_json['advisory']``:
      - source: 'local_advisory_database' when the table had the advisory, else the unchanged label
        'github_advisory_database' (the default of an unanswered lookup, kept so stored evidence reads as before)
      - lookup_status: 'found' | 'unavailable' (the local table has no row for it: `LOOKUP_NO_ADVISORY`) |
        'read_failed' (the read itself raised: `LOOKUP_READ_FAILED`, NOFIX-BOUNDS-01) | 'insufficient_identity' (an
        older stored review may carry 'not_found', which the removed live lookup wrote)
      - cve: normalised CVE identifier
      - ecosystem: caller-supplied ecosystem
      - finding_package: caller-supplied package name
      - affected_packages: list of {ecosystem, name, vulnerable_version_range, first_patched_version}
      - advisory_ids: list of GHSA IDs
      - advisory_urls: list of HTML advisory links
      - package_match: bool | None
      - umbrella_match: bool
      - umbrella_details: dict | None
      - same_group_different_artifact: bool
      - machine_verified_package_mismatch: bool (True only when comparable packages
        are found and none match or share an umbrella / Maven group relationship)
      - fetched_at: ISO8601 string or None
    """
    result = {
        'source': 'github_advisory_database',
        'lookup_status': LOOKUP_NO_ADVISORY,
        'cve': (cve or '').strip().upper() or None,
        'ecosystem': ecosystem,
        'finding_package': package_name,
        'affected_packages': [],
        'advisory_ids': [],
        'advisory_urls': [],
        'package_match': None,
        'umbrella_match': False,
        'umbrella_details': None,
        'same_group_different_artifact': False,
        'machine_verified_package_mismatch': False,
        'fetched_at': None,
    }
    # ADV-17: the same key rule as the deterministic verdict judge.
    from services.advisory_identity import advisory_lookup_key
    from services.advisory_ecosystems import is_os_ecosystem
    if is_os_ecosystem(ecosystem):
        # ADV-23: no distribution's advisories are loaded; a lookup would compare the package with
        # language ecosystems' records only.
        return no_advisory_source_evidence(cve, ecosystem, package_name)
    lookup_key = advisory_lookup_key(result['cve'], advisory_id)
    if not lookup_key or not ecosystem or not package_name:
        result['lookup_status'] = 'insufficient_identity'
        return result

    match_ecosystem = canonical_ecosystem(ecosystem)

    # The local NativeAdvisoryIntel table is the only source.
    try:
        from models import db
        from models.native import NativeAdvisoryIntel

        cve_key = lookup_key
        # In a savepoint: this runs in the caller's session, and a failed
        # statement would otherwise leave it aborted for everything after.
        with db.session.begin_nested():
            local_rows = db.session.query(NativeAdvisoryIntel).filter(
                db.or_(NativeAdvisoryIntel.cve == cve_key, NativeAdvisoryIntel.advisory_id == cve_key), feed_rows()
            ).all()
        if local_rows:
            advisory_ids = sorted(list({r.advisory_id for r in local_rows if r.advisory_id}))
            advisory_urls = sorted(list({r.advisory_url for r in local_rows if r.advisory_url}))
            packages = [
                {
                    'ecosystem': r.ecosystem,
                    'name': r.package_name,
                    'vulnerable_version_range': r.vulnerable_version_range,
                    'first_patched_version': r.first_patched_version,
                }
                for r in local_rows
            ]
            result['source'] = 'local_advisory_database'
            result['advisory_ids'] = advisory_ids
            result['advisory_urls'] = advisory_urls
            result['affected_packages'] = packages
            result['lookup_status'] = 'found'
            latest_dt = max((r.updated_at for r in local_rows if r.updated_at), default=None)
            result['fetched_at'] = latest_dt.isoformat() if latest_dt else datetime.now(timezone.utc).isoformat()

            comparable = _comparable_packages(packages, ecosystem)
            match_eval = _evaluate_package_match(match_ecosystem, package_name, comparable)
            result.update(match_eval)
            return result
    except Exception as exc:
        # NOFIX-BOUNDS-01: a read that failed is not "the table has no advisory". It has its own status, so a caller
        # that reschedules on it (the awaiting-fix sweep retries it the next night) does not treat a CVE the feed
        # never carried as a passing fault, and does not park a row for weeks because the table was briefly unreadable.
        logger.warning("Local advisory lookup failed for %s: %s", lookup_key, exc)
        result['lookup_status'] = LOOKUP_READ_FAILED
        return result
    if result['lookup_status'] == LOOKUP_NO_ADVISORY:
        result['note'] = NO_LOCAL_ADVISORY_NOTE
    return result


# -- The merged CVE record as AI evidence (FREV-01 part 2) -------------------------------------------------------

#: What a scanner-source record is worth, in plain words. LLM input, not translated.
CVE_RECORD_NOTE = (
    "A scanner-source record is the scanner's copy of a vulnerability database (OSS Index, NVD). It shows that the CVE "
    "is published and names this package; it is not independent confirmation, and it does not make the advisory "
    "lookup 'found'.")

#: The keys of `evidence['cve_record']` (read by services/ai_prompt_inventory.py, which tells the owner what is sent).
CVE_RECORD_KEYS = ('sources', 'description', 'cvss', 'cwe_ids', 'references', 'published_at', 'modified_at', 'epss',
                   'kev', 'note')
CVE_RECORD_DESCRIPTION_CHARS = 600
CVE_RECORD_MAX_CVSS = 5
CVE_RECORD_MAX_REFERENCES = 10
_CVE_RECORD_URL_CHARS = 200


def source_is_independent(source):
    """True for a source that is not a scanner's own copy: NVD, CISA KEV and a published advisory (`advisory:<id>`).
    A scanner (`trivy`, `dependency_check`), a scanner's advisory copy (`osv_scanner:<id>`) and any name not known
    here are False: an unknown source is never counted as independent confirmation."""
    from services import cve_record_service as records
    source = str(source or '')
    if source in records.SCANNER_SOURCES or source.startswith(records.SCANNER_ADVISORY_PREFIX):
        return False
    return source in (records.NVD_SOURCE, 'kev') or source.startswith(records.ADVISORY_PREFIX)


def _norm_text(value):
    return ' '.join(str(value or '').split()).lower()


def _iso(value):
    if value is None or value == '':
        return None
    return value.isoformat() if hasattr(value, 'isoformat') else str(value)


def _dated(sourced):
    if sourced is None or not getattr(sourced, 'value', None):
        return None
    return {'value': _iso(sourced.value), 'source': sourced.source,
            'independent': source_is_independent(sourced.source)}


def cve_record_evidence(session, cve, *, finding=None):
    """The merged CVE record (`cve_record_service.load_record`: NVD, advisories, KEV and the scanners' own records) with
    EPSS and KEV, each value labelled by the source it came from and by whether that source is `independent` of the
    scanner (FREV-01 part 2). Returns None when no source holds a record of the CVE, and on a read failure: this is
    context for the model, never a reason a review cannot run.

    Read-only, sends nothing. It never feeds `machine_verified`, `evidence_quality` or an auto-apply gate: those read
    the top-level advisory keys, and a scanner-only record is not a `lookup_status='found'`.
    """
    cve = (cve or '').strip().upper()
    if not cve:
        return None
    try:
        from services import cve_record_service as records
        from models.native import NativeVulnIntel
        with session.begin_nested():
            record = records.load_record(session, cve)
            intel = session.get(NativeVulnIntel, cve)
    except Exception:
        logger.warning("AI evidence: CVE record of %s not read", cve, exc_info=True)
        return None
    if record.empty:
        return None

    description = None
    if record.description is not None and record.description.value:
        text = str(record.description.value).strip()
        description = {
            'text': text[:CVE_RECORD_DESCRIPTION_CHARS],
            'source': record.description.source,
            'provider': record.description.provider or None,
            'independent': source_is_independent(record.description.source),
        }
        finding_text = _norm_text(getattr(finding, 'description', None)) if finding is not None else ''
        mine = _norm_text(text)
        # The scanner's text is copied onto the finding at import: the same words are one source, not two.
        if finding_text and mine and (mine == finding_text or (len(mine) >= 20 and mine in finding_text)):
            description['same_as_finding_description'] = True

    cvss = []
    for entry in record.cvss[:CVE_RECORD_MAX_CVSS]:
        item = {'version': entry.version, 'score': entry.score, 'severity': entry.severity or None,
                'vector': entry.vector or None, 'provider': entry.provider or None,
                'sources': list(entry.sources), 'primary': bool(entry.primary),
                'independent': any(source_is_independent(s) for s in entry.sources)}
        if entry.score_computed:
            item['score_computed'] = True
        cvss.append(item)

    cwe_ids = [{'id': cwe_id, 'sources': list(sources),
                'independent': any(source_is_independent(s) for s in sources)}
               for cwe_id, sources in record.cwe_ids]
    references = [{'url': str(ref.url)[:_CVE_RECORD_URL_CHARS], 'sources': list(ref.sources)}
                  for ref in record.references[:CVE_RECORD_MAX_REFERENCES]]

    epss = None
    kev = None
    if intel is not None:
        if intel.epss_score is not None:
            epss = {'score': intel.epss_score, 'as_of': _iso(intel.updated_at.date() if intel.updated_at else None),
                    'source': 'epss', 'independent': True}
        kev = {'listed': bool(intel.kev_listed),
               'date_added': _iso(intel.kev_date_added) if intel.kev_listed else None,
               'source': 'kev', 'independent': True}

    return {
        'sources': [{'source': source, 'independent': source_is_independent(source)} for source in record.sources],
        'description': description,
        'cvss': cvss,
        'cwe_ids': cwe_ids,
        'references': references,
        'published_at': _dated(record.published_at),
        'modified_at': _dated(record.modified_at),
        'epss': epss,
        'kev': kev,
        'note': CVE_RECORD_NOTE,
    }


# -- The AI card's view of the stored evidence (ADV-11) ---------------------------------------------------------

#: How many of the advisory's packages the card lists before "+N more".
CARD_PACKAGE_LIMIT = 3
_GITHUB_ADVISORY_URL = 'https://github.com/advisories/'


def _card_source_label(advisory_ids):
    """Where the evidence came from, by its advisory ids: GHSA ids are GitHub's, the rest (PYSEC, GO, …) OSV's.
    The stored `source` only says local table or unanswered, not which feed the table's rows came from."""
    ids = [str(i) for i in advisory_ids or [] if i]
    labels = []
    if any(i.upper().startswith('GHSA-') for i in ids) or not ids:
        labels.append('GitHub Advisory')
    if any(not i.upper().startswith('GHSA-') for i in ids):
        labels.append('OSV')
    return ', '.join(labels)


def _card_link(evidence):
    """(cve_page_id, external_url): the one link the card offers.

    Our own CVE page when the evidence names a valid CVE; else our own page of its first valid advisory id (ADV-12:
    `/cve/<GHSA>`; CVP-12: also one of OSV's own ids, `/cve/<PYSEC-...>`; it goes on to the CVE page when the advisory
    has one); otherwise the first GitHub
    advisory URL, as an external link. The one place that decides it.
    """
    from services.advisory_identity import normalize_advisory_id
    from services.cve_page_service import normalize_cve_id
    cve_page_id = normalize_cve_id(evidence.get('cve')) if isinstance(evidence.get('cve'), str) else None
    if cve_page_id:
        return cve_page_id, None
    advisory_page_id = next((g for g in map(normalize_advisory_id, evidence.get('advisory_ids') or []) if g), None)
    if advisory_page_id:
        return advisory_page_id, None
    external = next((url for url in evidence.get('advisory_urls') or []
                     if isinstance(url, str) and url.startswith(_GITHUB_ADVISORY_URL)), None)
    return None, external


def _recorded_at(value):
    """The evidence's fetched_at (ISO 8601) as a naive UTC datetime for the templates' |utc_to_ist, or None."""
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def describe_for_card(evidence, finding_version=None):
    """What the AI false-positive card shows of `AIReview.evidence_json['advisory']`, or None.

    Only evidence whose lookup found the advisory is shown. Every value is plain text for autoescaped output: the
    package names, ranges and versions come from the advisory feed.
    """
    if not isinstance(evidence, dict) or evidence.get('lookup_status') != 'found':
        return None

    def text(value):
        return str(value).strip() if value not in (None, '') else ''

    packages = [p for p in evidence.get('affected_packages') or [] if isinstance(p, dict) and text(p.get('name'))]
    affected = [{'name': text(p.get('name')), 'ecosystem': text(p.get('ecosystem')),
                 'range': text(p.get('vulnerable_version_range')), 'fixed': text(p.get('first_patched_version'))}
                for p in packages[:CARD_PACKAGE_LIMIT]]
    cve_page_id, external_url = _card_link(evidence)
    return {
        'finding_package': text(evidence.get('finding_package')),
        'finding_version': text(finding_version),
        'affected': affected,
        'more': max(0, len(packages) - CARD_PACKAGE_LIMIT),
        'source_label': _card_source_label(evidence.get('advisory_ids')),
        'recorded_at': _recorded_at(evidence.get('fetched_at')),
        'cve_page_id': cve_page_id,
        'external_url': external_url,
    }


# -- ADV-16: the stored content check, as evidence for the AI review --------------------------------------------------

#: What each content check outcome and result means, for the model. Plain English: prompts are not translated.
#: `aggregate` and `nearest_published` (ADV-16) are the two a reader cannot guess from the name.
CONTENT_OUTCOME_MEANINGS = {
    'bundled': "this artifact holds most of the advisory package's code files",
    'relocated_bundle': "this artifact holds the advisory package's classes under another package name",
    'partial': "this artifact shares some code files with the advisory package",
    'disjoint': "this artifact holds none of the advisory package's code files",
    'no_code': 'this artifact holds no code at all',
    'aggregate': ('the advisory names a Maven coordinate that carries no code (its jar does not exist, its POM says '
                  'packaging=pom and names no modules, dependencies or relocation, and a distribution archive of '
                  'that version is published). It says nothing about this artifact; the result comes from the other '
                  'packages the advisory names, and with none it is undecided'),
    'unavailable': 'an artifact could not be read or no version could be chosen: no answer',
    'unsupported': 'not a Maven, PyPI or npm pair: not compared',
}
CONTENT_BASIS_MEANINGS = {
    'nearest_published': ('none of the vulnerable versions is published any more (the registry deleted them), so the '
                          'advisory package was compared at the nearest published version named in advisory_version, '
                          'not at a vulnerable one'),
}
CONTENT_HOLDS_MEANINGS = {
    'resources': ('this artifact has no class files but carries web resources, JavaScript or native libraries '
                  '(.so, .dll, .dylib, .jnilib), which the content index does not list: not proof that it holds no '
                  'code'),
    'no_class_unchecked': ('this artifact has no class files, and nobody checked whether it carries web resources, '
                           'JavaScript or native libraries: not proof that it holds no code'),
    # ADV-16-F2: the advisory side. Keyed `advisory_<value>` here, because `resources` and `no_class_unchecked` already
    # mean the finding's artifact; the package says `advisory_holds: <value>`.
    'advisory_resources': ("the advisory package's artifact has no class files but carries web resources, JavaScript "
                           'or native libraries (.so, .dll, .dylib, .jnilib), which the content index does not list: '
                           'there is nothing to compare, so the pair is undecided'),
    'advisory_no_class_checked': ("the advisory package's artifact holds no code files (a Maven jar with no classes, or a "
                                  'PyPI package with no modules, such as a meta-package whose code is in another '
                                  'package), and it has no web resources, scripts or native libraries either: there '
                                  'is nothing to compare, so the pair is undecided'),
    'advisory_no_class_unchecked': ("the advisory package's artifact has no class files, and nobody checked whether "
                                    'it carries web resources, JavaScript or native libraries: there is nothing to '
                                    'compare, so the pair is undecided'),
    'advisory_not_found': ("the advisory package's artifact was not found in the registry: there is nothing to "
                           'compare, so the pair is undecided'),
    'advisory_error': ("reading the advisory package's artifact failed: there is nothing to compare, so the pair is "
                       'undecided'),
    'advisory_too_large': ("the advisory package's artifact is too large to read: there is nothing to compare, so the "
                           'pair is undecided'),
    'advisory_no_versions': ('no version of the advisory package could be chosen from its published versions: there '
                             'is nothing to compare, so the pair is undecided'),
}
#: ADV-16 round two: outcomes only a comparison of the two file lists gives. A stand-in version's basis is explained
#: (here and on the finding card) only for a pair that was compared: with these, or with file counts in its evidence.
#: Round three: the stand-in fields themselves (STAND_IN_FIELDS) reach the AI evidence under the same condition.
COMPARED_OUTCOMES = ('disjoint', 'bundled', 'relocated_bundle', 'partial')
STAND_IN_FIELDS = ('advisory_version_basis', 'vulnerable_versions_published')


def content_pair_compared(item) -> bool:
    """Whether one pair of the stored content evidence was actually compared."""
    return item.get('advisory_entries') is not None or item.get('outcome') in COMPARED_OUTCOMES


CONTENT_RESULT_MEANINGS = {
    'carries_code': "the artifact carries the advisory package's code: the advisory applies to it",
    'partial': 'the artifact shares some code with the advisory package: do not treat it as a false positive',
    'absent': "the artifact carries none of the advisory package's code",
    'undecided': 'no answer: the artifacts could not be compared',
}


def content_check_evidence(verdict):
    """The stored content check of one finding (`NativeFindingAdvisoryVerdict`), JSON-safe, for the AI review prompt;
    None when the finding has not been checked. Each package keeps only what the model needs; `meanings` explains
    the outcome, basis and result names that occur, so the model is told what `aggregate` and `nearest_published`
    mean instead of guessing.

    ADV-16 round two: None too unless the stored result still answers the current question: the name verdict is one
    the check applies to (`CHECKED_VERDICTS`) and the advisory data it was computed from is the current one
    (`content_advisory_fingerprint` equals `advisory_fingerprint(verdict)`). A stale `absent` is not evidence."""
    from services.advisory_content_service import CHECKED_VERDICTS, advisory_fingerprint
    result = getattr(verdict, 'content_result', None)
    if not isinstance(result, str) or not result:
        return None
    if getattr(verdict, 'verdict', None) not in CHECKED_VERDICTS:
        return None
    stored = getattr(verdict, 'content_advisory_fingerprint', None)
    if not stored or stored != advisory_fingerprint(verdict):
        return None
    items = getattr(verdict, 'content_evidence', None)
    packages = []
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict) or not item.get('advisory_package'):
            continue
        compared = content_pair_compared(item)
        package = {key: item[key] for key in ('advisory_package', 'advisory_version', 'outcome', 'shared',
                                              'advisory_entries', 'finding_entries', *STAND_IN_FIELDS, 'packaging',
                                              'missing', 'finding_holds', 'advisory_holds')
                   if item.get(key) not in (None, '') and (compared or key not in STAND_IN_FIELDS)}
        if item.get('reason') == 'no_versions':
            package['advisory_holds'] = 'no_versions'     # ADV-16-F2: the no-version branch writes `reason`
        packages.append(package)
    meanings = {}
    for package in packages:
        basis = package.get('advisory_version_basis')
        for name, table in ((package.get('outcome'), CONTENT_OUTCOME_MEANINGS),
                            (basis, CONTENT_BASIS_MEANINGS),
                            (package.get('finding_holds'), CONTENT_HOLDS_MEANINGS)):
            if name in table:
                meanings[name] = table[name]
        held = package.get('advisory_holds')
        if f'advisory_{held}' in CONTENT_HOLDS_MEANINGS:
            meanings[f'advisory_{held}'] = CONTENT_HOLDS_MEANINGS[f'advisory_{held}']
    if result in CONTENT_RESULT_MEANINGS:
        meanings[f'result:{result}'] = CONTENT_RESULT_MEANINGS[result]
    return {'result': result, 'packages': packages, 'meanings': meanings}
