"""ADV-14: the risk a scanner put on the wrong package, tracked on the package the advisory names.

Dependency-Check collapses `<package>-<suffix>` packages onto the main package's CPE: in production it reports
CVE-2026-12773 on `litellm-enterprise` and `litellm-proxy-extras`, while `litellm` itself, in the same scan at an
affected version, carries no finding of it. The advisory judge sees this (ADV-09 `named_package_status`, state
`affected_untracked`), and ADV-13 keeps the wrong findings open (`risk_untracked`) because they are the CVE's only
record. Two things live here:

- **The relocated-risk view (phase 2)**: `relocated_risk_groups`, read-only, from the stored verdicts. One row per
  (scan, package the advisory names, version, CVE) with the wrong findings that point at it, scoped to the projects
  the viewer may see (`access_service.granted_project_scope`: None is everything, an empty list is nothing).
- **The derived finding (phase 3)**: `evaluate` decides, per wrong finding, which derived findings it points at;
  `dry_run_summary` counts them and samples 20; `build_derived_finding` is the finding one would be; `open_target`
  writes one; `create_derived_findings` writes what the evaluation calls for, and does nothing while
  `ADV_DERIVED_FINDINGS_ENABLED` is off (the default).
- **Phase 5**: three paths create (RETRO-01 apply, the nightly `advisory_derived_sweep` between the verdict sweep and
  the ADV-13 content sweep, and the post-import trigger); all go through `open_target`, under one advisory lock per
  environment and the partial unique index of migration 199. `lifecycle_pass` closes and reopens the derived
  findings the application made, from the scan stream; `withdraw` takes one back (the admin action, and the RETRO
  undo).

User decisions (2026-10-04): K2 own stream (one `Derived findings` test per environment, its own scan tool, so no
scanner import can close it); K3 the version comes from the wrong finding's own scan (ADV-09's same-test rule); K4
never derive from `unknown`; K5 the SLA starts at the earliest wrong finding's `date`; K6 the wrong findings close
through ADV-13's dry run and approval, not here; K7 no AI auto-triage (`derived` tag); K8 no notification at
creation (the lifecycle event names no destination).

ADV-28 part 7 adds a second kind, `advisory_absent_package` (class G): ADV-13 closed a finding because the package the
advisory names is in no scan of the project, so the closure would erase the project's only sign of the CVE. The daily
content sweep opens one derived finding per project, package, version and CVE for it (`run_absent_package_pass`), only
within the closed finding's own groupId and at its version; its lifecycle is `absent_lifecycle_decision`, not
`package_gone`. Everything else (stream, actor, tags, uid, open_target, withdraw, the switch) is shared.

The uid of a derived finding is `derived:advisory|<CVE>|<ecosystem>|<package>|<version>`; it is unique within its
environment's derived test (`uq_n_finding_derived_uid`, migration 199). Its `mitigation` names the fixed version, so No-Fix auto-RA never takes it (and No-Fix
also refuses the `derived` tag outright).
"""
import hashlib
import logging
from datetime import date, datetime, timezone
from services.advisory_intel_sources import feed_rows

logger = logging.getLogger(__name__)

DERIVED_TAG = 'derived'
VERSION_INFERRED_TAG = 'version-inferred'
RELATION_TAG_PREFIX = 'derived-relation:'
DERIVED_KIND_ADVISORY = 'advisory_relocation'
#: A derived finding an admin withdrew (or a RETRO run undid). The row stays, closed, with its uid, so nothing opens it
#: again; it tracks nothing: neither ADV-09's status nor ADV-13's tracking counts it.
DERIVED_KIND_WITHDRAWN = 'advisory_relocation_withdrawn'
#: ADV-28 part 7 (class G): the advisory's package is in no scan of the project. Same stream, actor, tags and uid format
#: as the relocation kind; its own lifecycle (`absent_lifecycle_decision`) and its own withdrawn kind.
DERIVED_KIND_ABSENT = 'advisory_absent_package'
DERIVED_KIND_ABSENT_WITHDRAWN = 'advisory_absent_package_withdrawn'
#: SBOM-01 (Inventory Watch, K1/K10): the third kind. A component of a kept inventory (`n_scan_component`) that an
#: advisory with a CVE affects, in an environment whose own scan does not report it. Same stream, actor-family, tags and
#: uid format as the other kinds (the uid is shared on purpose: one risk, one row per environment); its own matcher and
#: lifecycle live in `services/inventory_match_service.py` (its own nightly step `inventory_match_sweep` and import check).
DERIVED_KIND_INVENTORY = 'inventory_match'
DERIVED_KIND_INVENTORY_WITHDRAWN = 'inventory_match_withdrawn'
#: What people read for the kind (K10); the stored ids above never change.
INVENTORY_KIND_LABEL = 'Inventory Watch'
DERIVED_KINDS = (DERIVED_KIND_ADVISORY, DERIVED_KIND_WITHDRAWN, DERIVED_KIND_ABSENT, DERIVED_KIND_ABSENT_WITHDRAWN,
                 DERIVED_KIND_INVENTORY, DERIVED_KIND_INVENTORY_WITHDRAWN)
#: The kinds whose lifecycle runs and that `withdraw` takes back; `WITHDRAWN_KINDS` track nothing.
LIVE_KINDS = (DERIVED_KIND_ADVISORY, DERIVED_KIND_ABSENT, DERIVED_KIND_INVENTORY)
#: What the Relocated risk page's "Withdraw all" takes back: the ADV-14 / ADV-28 relocation kinds. Inventory Watch
#: findings (SBOM-01) are not about a relocated risk and are withdrawn one at a time, never by that button.
RELOCATION_KINDS = (DERIVED_KIND_ADVISORY, DERIVED_KIND_ABSENT)
WITHDRAWN_KINDS = (DERIVED_KIND_WITHDRAWN, DERIVED_KIND_ABSENT_WITHDRAWN, DERIVED_KIND_INVENTORY_WITHDRAWN)
_WITHDRAWN_OF = {DERIVED_KIND_ADVISORY: DERIVED_KIND_WITHDRAWN, DERIVED_KIND_ABSENT: DERIVED_KIND_ABSENT_WITHDRAWN,
                 DERIVED_KIND_INVENTORY: DERIVED_KIND_INVENTORY_WITHDRAWN}
#: Kinds this module's `lifecycle_pass` leaves to their own module (`inventory_match_service.lifecycle_pass`, run by the
#: intel chain step `inventory_match_sweep` and the post-import check): their closing evidence is the inventory, not the
#: scanner stream this module reads.
OWN_LIFECYCLE_KINDS = (DERIVED_KIND_INVENTORY,)
#: The nightly job's `job_run` and claim name (services/intel_chain_service.py, services/schedule.py).
SWEEP_JOB_NAME = 'advisory_derived_sweep'
#: `pg_advisory_xact_lock(namespace, environment id)`: one creator per environment at a time, so two paths cannot both
#: make the environment's derived test (the unique index is per test) or both insert one uid.
_LOCK_NAMESPACE = 14_000_014
#: The scan tool of the derived stream. Not a product name (instances are white-labelled), never import-enabled.
DERIVED_TOOL_NAME = 'Derived (advisory relocation)'
DERIVED_TEST_TITLE = 'Derived findings'
UID_PREFIX = 'derived:advisory|'
SETTING_KEY = 'ADV_DERIVED_FINDINGS_ENABLED'
SYSTEM_ACTOR_NAME = 'Advisory derived findings'
SYSTEM_ACTOR_EMAIL = 'advisory-derived@secops.local'
#: Ecosystems with a version comparator (ADV-13's `version_in_ranges`). A code constant: nobody tunes it.
DERIVED_ECOSYSTEMS = frozenset({'pypi', 'maven', 'npm'})
SAMPLE_SIZE = 20
#: Wrong findings listed per row on the view; the rest is a count and a link to the findings list.
VIEW_FINDINGS_PER_ROW = 10
#: Source finding ids named in a derived finding's description; all of them are in `derived_from_finding_ids`.
_DESCRIPTION_IDS = 20

# Why a wrong finding gets no derived finding. Stable codes: the dry run counts them, the view and the preview show
# them (`reason_label`).
REASON_STATE_UNKNOWN = 'state_unknown'          # K4: the package is there, not shown to be affected
REASON_ECOSYSTEM = 'ecosystem_not_allowed'      # no comparator for this ecosystem
REASON_IDENTITY_KIND = 'identity_kind'          # judged by an identity automation may not act on
REASON_ADVISORY_STALE = 'advisory_stale'        # advisory data older than ADVISORY_FRESHNESS
REASON_VERSION_UNKNOWN = 'version_unknown'      # K4, per version: this version cannot be shown affected
REASON_VERSIONS_DISAGREE = 'versions_disagree'  # ADV-09's and ADV-13's comparators do not both say affected
REASON_ALREADY_DERIVED = 'already_derived'      # every derived finding it points at exists already
REASON_NO_PACKAGE = 'no_package'                # the stored status names no package version
REASON_NOT_IN_STREAM = 'not_in_stream'          # the scan stream no longer holds this version (phase 5)
REASON_WITHDRAWN = 'withdrawn'                  # the derived finding it points at was withdrawn

REASONS = (REASON_STATE_UNKNOWN, REASON_ECOSYSTEM, REASON_IDENTITY_KIND, REASON_ADVISORY_STALE,
           REASON_VERSION_UNKNOWN, REASON_VERSIONS_DISAGREE, REASON_ALREADY_DERIVED, REASON_NO_PACKAGE,
           REASON_NOT_IN_STREAM, REASON_WITHDRAWN)

_SEVERITY_RANK = {'Critical': 4, 'High': 3, 'Medium': 2, 'Low': 1, 'Info': 0}


def reason_label(code):
    """The page text for a reason code, in the viewer's language."""
    from flask_babel import gettext
    return {
        REASON_STATE_UNKNOWN: gettext('Not shown to be affected (version cannot be compared)'),
        REASON_ECOSYSTEM: gettext('Ecosystem without a version comparator'),
        REASON_IDENTITY_KIND: gettext('Judged by an identity that automation does not act on'),
        REASON_ADVISORY_STALE: gettext('Advisory data older than 7 days'),
        REASON_VERSION_UNKNOWN: gettext('This version cannot be shown affected'),
        REASON_VERSIONS_DISAGREE: gettext('The version checks disagree'),
        REASON_ALREADY_DERIVED: gettext('A derived finding exists already'),
        REASON_NO_PACKAGE: gettext('No package version recorded'),
        REASON_NOT_IN_STREAM: gettext('The scan no longer holds this version'),
        REASON_WITHDRAWN: gettext('The derived finding was withdrawn'),
    }.get(code, code)


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _naive(value):
    return value.astimezone(timezone.utc).replace(tzinfo=None) if getattr(value, 'tzinfo', None) else value


# -- identity -----------------------------------------------------------------------------------------------------------

def is_derived(finding) -> bool:
    """Whether a finding is one the application opened itself."""
    return derived_values(getattr(finding, 'tags', None), getattr(finding, 'derived_kind', None))


def derived_values(tags, derived_kind) -> bool:
    """`is_derived` on a finding's two columns, for a query that reads only those."""
    return DERIVED_TAG in (tags or []) or derived_kind is not None


def package_key(ecosystem, name):
    """The package as the uid spells it: the advisory judge's normalization (`_normalise_package`)."""
    from services.advisory_evidence_service import _normalise_package
    return _normalise_package(ecosystem, name)


def derived_uid(key, ecosystem, package, version):
    """`derived:advisory|<CVE>|<ecosystem>|<package>|<version>`: CVE (or GHSA) upper case, ecosystem canonical,
    package normalized, version as the scanner wrote it (trimmed)."""
    from services.advisory_ecosystems import canonical_ecosystem
    eco = canonical_ecosystem(ecosystem) or ''
    return (f'{UID_PREFIX}{(key or "").strip().upper()}|{eco}|{package_key(eco, package)}|'
            f'{(version or "").strip()}')


def derived_hash(uid):
    return hashlib.sha256(uid.encode()).hexdigest()


def reserved_stream_refusal(scan_type, test_title):
    """Why an upload may not use this scan type or test title, or None (phase 5). The derived stream is the
    application's own: an upload under its scan tool or its test title would share or shadow it, and a scanner
    report's close-old would then close derived findings. Compared the way the import compares them: the scanner name
    as the scanner catalogue normalizes it, the title trimmed and case-insensitive."""
    from services.malicious_package_service import TEST_TITLE as MALICIOUS_TEST_TITLE, TOOL_NAME as MALICIOUS_TOOL
    from services.scanner_catalog_service import normalize_scanner_name
    # MAL-01: the malicious package check's stream is the application's own too.
    for tool in (DERIVED_TOOL_NAME, MALICIOUS_TOOL):
        if scan_type and normalize_scanner_name(scan_type) == normalize_scanner_name(tool):
            return (f"scan_type {tool!r} is reserved for the findings this application derives itself; "
                    f"no report can be uploaded under it.")
    for title in (DERIVED_TEST_TITLE, MALICIOUS_TEST_TITLE):
        if isinstance(test_title, str) and ' '.join(test_title.split()).casefold() == title.casefold():
            return (f"test_title {title!r} is reserved for the findings this application derives itself; "
                    f"choose another title for this scan stream.")
    return None


def derived_enabled(settings=None) -> bool:
    """The switch every creating path obeys (Settings → Advisory, admin only, off by default). Off stops new derived
    findings; the ones already made keep their lifecycle (`lifecycle_pass`), and `withdraw` takes them back."""
    from services.setting_registry import default_of
    from services.settings_service import SettingsService, parse_bool
    settings = settings or SettingsService()
    return parse_bool(settings.get(SETTING_KEY), default_of(SETTING_KEY), key=SETTING_KEY)


# -- deciding -----------------------------------------------------------------------------------------------------------

def _candidate_query(session, *, scope=None, finding_ids=None, project_id=None, environment_ids=None):
    """Open scanner findings whose stored verdict is a mismatch the ADV-09 status holds open (`FP_BLOCKING_STATES`),
    with their scan, environment, project and scanner. None when the scope sees nothing."""
    from sqlalchemy import func
    from models.native import (
        NativeEnvironment, NativeFinding, NativeFindingAdvisoryVerdict, NativeProject, NativeScanTool, NativeTest,
    )
    from services.advisory_verdict_service import FP_BLOCKING_STATES
    from services.findings_service import FindingsService
    if scope is not None and not scope:
        return None
    verdict = NativeFindingAdvisoryVerdict
    state = func.json_extract_path_text(verdict.named_package_status, 'state')
    query = (session.query(verdict, NativeFinding, NativeTest, NativeEnvironment, NativeProject, NativeScanTool.name)
             .join(NativeFinding, NativeFinding.id == verdict.finding_id)
             .join(NativeTest, NativeTest.id == NativeFinding.test_id)
             .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
             .join(NativeProject, NativeProject.id == NativeEnvironment.product_id)
             .outerjoin(NativeScanTool, NativeScanTool.id == NativeTest.scan_tool_id)
             .filter(verdict.verdict == 'mismatch', state.in_(sorted(FP_BLOCKING_STATES)),
                     NativeFinding.derived_kind.is_(None), FindingsService._robust_active_filter()))
    if scope is not None:
        query = query.filter(NativeProject.id.in_(list(scope)))
    if project_id is not None:
        query = query.filter(NativeProject.id == project_id)
    if finding_ids is not None:
        query = query.filter(NativeFinding.id.in_(list(finding_ids)))
    if environment_ids is not None:
        query = query.filter(NativeEnvironment.id.in_(sorted(environment_ids)))
    return query.order_by(NativeProject.name, NativeTest.id, NativeFinding.id)


def candidate_finding_ids(session, finding_ids=None, scope=None, environment_ids=None):
    query = _candidate_query(session, scope=scope, finding_ids=finding_ids, environment_ids=environment_ids)
    return [] if query is None else [finding.id for _v, finding, *_rest in query]


def _finding_gate(verdict, status, ecosystem, now):
    """The checks that hold for every package a wrong finding points at, or None."""
    from services.advisory_content_service import ADVISORY_FRESHNESS, AUTO_DISMISS_IDENTITY_KINDS
    from services.advisory_verdict_service import NAMED_PACKAGE_UNKNOWN, verdict_identity_kind
    if status.get('state') == NAMED_PACKAGE_UNKNOWN:
        return REASON_STATE_UNKNOWN
    if ecosystem not in DERIVED_ECOSYSTEMS:
        return REASON_ECOSYSTEM
    if verdict_identity_kind(verdict) not in AUTO_DISMISS_IDENTITY_KINDS:
        return REASON_IDENTITY_KIND
    as_of = verdict.advisory_data_as_of
    if as_of is None or now - _naive(as_of) > ADVISORY_FRESHNESS:
        return REASON_ADVISORY_STALE
    return None


def _ranges_for(verdict, ecosystem, name):
    """The advisory's vulnerable ranges for one package, as ADV-13 compares them. A row with no range but a fixed
    version is `< fixed` (what ADV-09 reads it as); a row with neither is every version."""
    from services.advisory_ecosystems import canonical_ecosystem
    wanted = package_key(ecosystem, name)
    ranges = []
    for row in verdict.advisory_packages or []:
        if canonical_ecosystem(row.get('canonical_ecosystem') or row.get('ecosystem')) != ecosystem:
            continue
        if package_key(ecosystem, row.get('name')) != wanted:
            continue
        version_range = (row.get('vulnerable_version_range') or '').strip()
        fixed = (row.get('first_patched_version') or '').strip()
        ranges.append(version_range or (f'<{fixed}' if fixed else ''))
    return ranges


def _pointer_gate(verdict, ecosystem, package):
    """K4 per version, then ADV-13's comparator must agree with ADV-09's: only a version both call affected."""
    from services.advisory_content_service import version_in_ranges
    if package.get('affected') is not True:
        return REASON_VERSION_UNKNOWN
    ranges = _ranges_for(verdict, ecosystem, package.get('name'))
    if not ranges or version_in_ranges(ecosystem, package.get('version'), ranges) is not True:
        return REASON_VERSIONS_DISAGREE
    return None


def _existing_derived(session, uids):
    """{(environment id, uid): (finding id, derived_kind)} of the derived findings already there: open, closed or
    withdrawn."""
    from models.native import NativeFinding, NativeTest
    if not uids:
        return {}
    rows = (session.query(NativeFinding.id, NativeFinding.unique_id_from_tool, NativeTest.environment_id,
                          NativeFinding.derived_kind)
            .join(NativeTest, NativeTest.id == NativeFinding.test_id)
            .filter(NativeFinding.derived_kind.in_(DERIVED_KINDS),
                    NativeFinding.unique_id_from_tool.in_(sorted(uids)))
            .order_by(NativeFinding.id))
    found = {}
    for finding_id, uid, environment_id, kind in rows:
        found.setdefault((environment_id, uid), (finding_id, kind))
    return found


# -- the scan stream ------------------------------------------------------------------------------------------------------
# Every upload is a new NativeTest, and a finding the next upload sees again stays in the test it first appeared in. So
# "is the package still there, at which version" is asked of the stream (environment + scan tool + test title +
# service, `DedupService.scan_stream_filters`), never of the test a wrong finding happens to sit in.

def stream_keys(session, test_ids):
    """The streams (environment, scan tool, title, service) the tests `test_ids` belong to."""
    from models.native import NativeTest
    if not test_ids:
        return frozenset()
    return frozenset(session.query(NativeTest.environment_id, NativeTest.scan_tool_id, NativeTest.title,
                                   NativeTest.service).filter(NativeTest.id.in_(sorted(test_ids))).distinct())


def stream_package_versions(session, keys, ecosystem, wanted_key, cache=None):
    """{version: [finding id]} of the package `wanted_key` (as `package_key` spells it) in the streams `keys`.

    Only scanner findings the stream still reports count: a finding the import closed because the report no longer
    had it (`mitigated` set) does not; one a person closed (false positive, accepted, out of scope) does, because its
    package is still in the scan. A version missing here is gone from every one of the streams."""
    from sqlalchemy import and_, or_
    from models.native import NativeFinding, NativeTest
    from services.advisory_ecosystems import canonical_ecosystem
    from services.dedup_service import DedupService
    from services.no_fix_auto_ra_service import resolve_ecosystem_and_package
    cache_key = (keys, ecosystem, wanted_key)
    if cache is not None and cache_key in cache:
        return cache[cache_key]
    versions = {}
    if keys and wanted_key:
        streams = [and_(*DedupService.scan_stream_filters(env, tool, title, service))
                   for env, tool, title, service in sorted(keys, key=repr)]
        # A cheap prefilter on the last name segment; `_` matches the `-`, `_` and `.` a spelling may use.
        pattern = '%' + wanted_key.split(':')[-1].replace('-', '_').replace('%', '') + '%'
        rows = (session.query(NativeFinding)
                .join(NativeTest, NativeTest.id == NativeFinding.test_id)
                .filter(or_(*streams), NativeFinding.derived_kind.is_(None), NativeFinding.mitigated.is_(None),
                        NativeFinding.component_name.ilike(pattern))
                .order_by(NativeFinding.id))
        for finding in rows:
            eco, name, _override = resolve_ecosystem_and_package(finding)
            if not name or canonical_ecosystem(eco) != ecosystem or package_key(ecosystem, name) != wanted_key:
                continue
            versions.setdefault((finding.component_version or '').strip(), []).append(finding.id)
    if cache is not None:
        cache[cache_key] = versions
    return versions


def package_presence(session, keys, environment_id, ecosystem, package, version, *, cache=None, now=None):
    """Current evidence: state (present/other_version/absent/unknown), versions and source.

    Fresh component inventories are authoritative. Without one, scanner findings can prove a version is present
    or replaced, but their silence cannot prove removal. A stale list is never evidence for closing or reopening.
    """
    from services.scan_component_service import component_key, current_list_tests, versions_present
    cache = {} if cache is None else cache
    lists_key = ('presence_lists', environment_id)
    if lists_key not in cache:
        cache[lists_key] = current_list_tests(session, [environment_id], include_stale=False, now=now).get(
            environment_id, [])
    versions = versions_present(session, environment_id, ecosystem, component_key(ecosystem, package),
                                cache[lists_key])
    source = 'inventory'
    if versions is None:
        source = 'stream'
        versions = stream_package_versions(session, keys, ecosystem, package_key(ecosystem, package), cache)
    state = ('present' if version in versions else 'other_version' if versions
             else 'absent' if source == 'inventory' else 'unknown')
    return {'state': state, 'versions': sorted(v for v in versions if v), 'source': source}


def finding_package_presence(session, finding, parsed, *, cache=None, now=None):
    from models.native import NativeFinding
    sources = [fid for fid in (finding.derived_from_finding_ids or []) if type(fid) is int]
    test_ids = {tid for (tid,) in session.query(NativeFinding.test_id).filter(NativeFinding.id.in_(sources))} \
        if sources else set()
    return package_presence(session, stream_keys(session, test_ids), finding.test.environment_id,
                            parsed[1], parsed[2], parsed[3], cache=cache, now=now)


def evaluate(session, *, scope=None, finding_ids=None, project_id=None, now=None):
    """One pass over the candidates: per wrong finding, the package versions it points at, each with its reason (None
    when it would get a derived finding), and the derived findings those make, one per (environment, uid).

    Returns {'findings': [...], 'targets': {(environment id, uid): target}}. A finding's `reason` is None when applying
    would create something for it; `already_derived` when everything it points at exists already.
    """
    from services.advisory_ecosystems import canonical_ecosystem
    now = now or _now()
    query = _candidate_query(session, scope=scope, finding_ids=finding_ids, project_id=project_id)
    findings, targets = [], {}
    for verdict, finding, test, environment, project, scanner in (query if query is not None else []):
        status = verdict.named_package_status or {}
        ecosystem = canonical_ecosystem(verdict.ecosystem)
        key = (status.get('cve') or '').strip().upper()
        gate = _finding_gate(verdict, status, ecosystem, now)
        pointers = []
        for package in status.get('packages') or []:
            if package.get('affected') is False:
                continue
            reason = gate or _pointer_gate(verdict, ecosystem, package)
            version = (package.get('version') or '').strip()
            uid = derived_uid(key, ecosystem, package.get('name'), version)
            pointer = {'name': package.get('name'), 'package_key': package_key(ecosystem, package.get('name')),
                       'version': version or None, 'affected': package.get('affected'),
                       'fixed_in': list(package.get('fixed_in') or []), 'key': key, 'uid': uid,
                       'environment_id': environment.id, 'reason': reason}
            pointers.append(pointer)
            if reason is not None:
                continue
            target = targets.get((environment.id, uid))
            if target is None:
                target = targets[(environment.id, uid)] = {
                    'uid': uid, 'hash': derived_hash(uid), 'key': key, 'ecosystem': ecosystem,
                    'package': package.get('name'), 'package_key': pointer['package_key'], 'version': version,
                    'fixed_in': list(package.get('fixed_in') or []),
                    'ranges': _ranges_for(verdict, ecosystem, package.get('name')),
                    'environment_id': environment.id, 'environment_name': environment.name,
                    'project_id': project.id, 'project_name': project.name,
                    'source_finding_ids': set(), 'source_test_ids': set(), 'wrong_packages': set(),
                    'advisory_ids': set(), 'severity': None, 'cvss': None, 'earliest_date': None,
                    'existing_id': None,
                }
            target['source_finding_ids'].add(finding.id)
            target['source_test_ids'].add(test.id)
            target['wrong_packages'].add(finding.component_name or '')
            target['advisory_ids'].update(verdict.advisory_ids or [])
            if _SEVERITY_RANK.get(finding.severity, -1) > _SEVERITY_RANK.get(target['severity'], -1):
                target['severity'] = finding.severity
            if finding.cvssv3_score is not None and (target['cvss'] is None or finding.cvssv3_score > target['cvss']):
                target['cvss'] = finding.cvssv3_score
            if finding.date and (target['earliest_date'] is None or finding.date < target['earliest_date']):
                target['earliest_date'] = finding.date
        findings.append({'finding': finding, 'verdict': verdict, 'test': test, 'environment': environment,
                         'project': project, 'scanner': scanner, 'state': status.get('state'), 'gate': gate,
                         'pointers': pointers, 'reason': None})
    existing = _existing_derived(session, {uid for (_env, uid) in targets})
    presence = {}
    for target_key, target in list(targets.items()):
        target['existing_id'], kind = existing.get(target_key, (None, None))
        target['existing_withdrawn'] = kind in WITHDRAWN_KINDS
        if target['existing_id']:
            continue
        # Phase 5: a version the scan stream no longer holds (an upgrade the wrong finding's old scan does not show)
        # would only be opened to be closed by the next lifecycle pass.
        keys = stream_keys(session, target['source_test_ids'])
        evidence = package_presence(session, keys, target['environment_id'], target['ecosystem'],
                                    target['package_key'], target['version'], cache=presence, now=now)
        target['presence'] = evidence['state']
        if evidence['state'] in ('other_version', 'absent'):
            del targets[target_key]
            for entry in findings:
                for pointer in entry['pointers']:
                    if pointer['reason'] is None and (pointer['environment_id'], pointer['uid']) == target_key:
                        pointer['reason'] = REASON_NOT_IN_STREAM
    for entry in findings:
        eligible = [p for p in entry['pointers'] if p['reason'] is None]
        if not entry['pointers']:
            entry['reason'] = entry['gate'] or REASON_NO_PACKAGE
        elif not eligible:
            entry['reason'] = entry['gate'] or entry['pointers'][0]['reason']
        elif all(targets[(p['environment_id'], p['uid'])]['existing_id'] for p in eligible):
            withdrawn = all(targets[(p['environment_id'], p['uid'])]['existing_withdrawn'] for p in eligible)
            entry['reason'] = REASON_WITHDRAWN if withdrawn else REASON_ALREADY_DERIVED
    return {'findings': findings, 'targets': targets}


# -- the view (phase 2) ---------------------------------------------------------------------------------------------------

def relocated_risk_groups(session, scope, *, project_id=None, now=None):
    """The relocated-risk view: one row per (scan, package the advisory names, version, CVE), with the open wrong
    findings that point at it and what the derived finding would be. `scope` is `granted_project_scope`'s answer:
    None every project, a list only those, an empty list nothing (no query)."""
    evaluation = evaluate(session, scope=scope, project_id=project_id, now=now)
    targets = evaluation['targets']
    groups = {}
    for entry in evaluation['findings']:
        finding, test = entry['finding'], entry['test']
        for pointer in entry['pointers']:
            group_key = (entry['project'].id, test.id, pointer['package_key'], pointer['version'] or '', pointer['key'])
            group = groups.get(group_key)
            if group is None:
                group = groups[group_key] = {
                    'project_id': entry['project'].id, 'project_name': entry['project'].name,
                    'environment_id': entry['environment'].id, 'environment_name': entry['environment'].name,
                    'test_id': test.id, 'test_title': test.title, 'scanner': entry['scanner'],
                    'scan_date': test.scan_date, 'package': pointer['name'], 'version': pointer['version'],
                    'affected': pointer['affected'], 'fixed_in': pointer['fixed_in'], 'key': pointer['key'],
                    'state': entry['state'], 'findings': [], 'reasons': [], 'eligible': False,
                    'derived_id': None, 'derived_withdrawn': False,
                }
            if all(f['id'] != finding.id for f in group['findings']):
                group['findings'].append({'id': finding.id, 'title': finding.title, 'severity': finding.severity,
                                          'component_name': finding.component_name,
                                          'component_version': finding.component_version})
            if pointer['reason'] is None:
                group['eligible'] = True
                target = targets[(pointer['environment_id'], pointer['uid'])]
                group['derived_id'] = target['existing_id']
                group['derived_withdrawn'] = target['existing_withdrawn']
            elif pointer['reason'] not in group['reasons']:
                group['reasons'].append(pointer['reason'])
    rows = []
    for group in groups.values():
        if group['derived_id'] and group['derived_withdrawn']:
            group['derived_status'] = 'withdrawn'
        elif group['derived_id']:
            group['derived_status'] = 'exists'
        elif group['eligible']:
            group['derived_status'] = 'would_create'
        else:
            group['derived_status'] = 'refused'
        group['reason'] = None if group['eligible'] else (group['reasons'][0] if group['reasons'] else None)
        group['finding_count'] = len(group['findings'])
        group['findings'].sort(key=lambda f: f['id'])
        group['shown_findings'] = group['findings'][:VIEW_FINDINGS_PER_ROW]
        rows.append(group)
    rows.sort(key=lambda g: (g['project_name'] or '', g['test_id'], g['package'] or '', g['version'] or '', g['key']))
    return rows


def view_totals(rows):
    """The view's KPI strip: rows, distinct wrong findings, and rows by what a derived finding would do."""
    ids = {f['id'] for row in rows for f in row['findings']}
    return {'rows': len(rows), 'wrong_findings': len(ids),
            'would_create': sum(1 for r in rows if r['derived_status'] == 'would_create'),
            'exists': sum(1 for r in rows if r['derived_status'] in ('exists', 'withdrawn')),
            'refused': sum(1 for r in rows if r['derived_status'] == 'refused')}


# -- the derived finding (phase 3) -----------------------------------------------------------------------------------------

def _version_key(ecosystem):
    from services.advisory_content_service import _version_rules
    return _version_rules(ecosystem)[1]


def relevant_fix(ecosystem, version, fixed_in):
    """The lowest fixed version above `version` (the fix on its own branch), or None."""
    key = _version_key(ecosystem)
    try:
        current = key(version)
        above = [fix for fix in fixed_in or [] if key(fix) > current]
        return min(above, key=key) if above else None
    except Exception:
        return None


def _mitigation(target):
    if target.get('kind') == DERIVED_KIND_ABSENT:
        return _absent_mitigation(target)
    fix = relevant_fix(target['ecosystem'], target['version'], target['fixed_in'])
    if fix:
        return f"Upgrade {target['package']} to {fix} or later."
    if target['fixed_in']:
        return f"Upgrade {target['package']} to a fixed version ({', '.join(target['fixed_in'])})."
    return f"No fixed version of {target['package']} is published for {target['key']} yet."


def _description(target):
    """Fixed sentences the application writes; names come from the stored component names, never scanner prose."""
    if target.get('kind') == DERIVED_KIND_ABSENT:
        return _absent_description(target)
    ids = sorted(target['source_finding_ids'])
    shown = ', '.join(f'#{fid}' for fid in ids[:_DESCRIPTION_IDS])
    more = f' and {len(ids) - _DESCRIPTION_IDS} more' if len(ids) > _DESCRIPTION_IDS else ''
    wrong = ', '.join(sorted(name for name in target['wrong_packages'] if name)) or 'another package'
    advisories = ', '.join(sorted(target['advisory_ids'])) or target['key']
    ranges = '; '.join(r for r in target['ranges'] if r) or 'every version'
    tests = ', '.join(f'#{tid}' for tid in sorted(target['source_test_ids']))
    return (f"Derived finding. The scanner reported {target['key']} on {wrong} in scan {tests}, but the advisory "
            f"({advisories}) names {target['package']}, which is in the same scan at {target['version']}, inside "
            f"the vulnerable range ({ranges}). This finding tracks that risk on the package the advisory names.\n\n"
            f"Derived from finding(s) {shown}{more}.")


def _refs(session, target):
    from models.native import NativeAdvisoryIntel
    ids = sorted(target['advisory_ids'])
    urls = []
    if ids:
        urls = sorted({url for (url,) in session.query(NativeAdvisoryIntel.advisory_url)
                       .filter(NativeAdvisoryIntel.advisory_id.in_(ids), NativeAdvisoryIntel.advisory_url.isnot(None),
                               feed_rows())})
    return '\n'.join(urls or [f'https://osv.dev/vulnerability/{advisory_id}' for advisory_id in ids]) or None


def _sla_start(target):
    """The derived finding's `date`: the earliest wrong finding's date, and for the absent-package kind the earliest
    closure of its sources by ADV-13 (`closed_at`) when it is known. Only the relocation kind's SLA counts from it;
    the absent-package kind's SLA starts on the day it is made (`build_derived_finding`, owner decision t53)."""
    if target.get('kind') == DERIVED_KIND_ABSENT and target.get('closed_at'):
        return target['closed_at']
    return target['earliest_date']


def build_derived_finding(session, target, project, *, test_id=None):
    """The finding `target` would be, not added to the session: the dry run reads its deadline, creation adds it.

    K5: `date` is the earliest wrong finding's date and the deadline counts from it (the severity policy, then the
    priority-adjusted tightening the import applies). The KEV/EPSS snapshot is the live `n_vuln_intel` row's.
    ADV-28 review F5: the absent-package kind's `date` is the earliest ADV-13 closure of its sources
    (`target['closed_at']`), not their original date. Owner decision t53 (2026-10-17, option B): its SLA starts on the
    day the derived finding is made (`sla_start_date` = today, the UTC day the SLA metrics measure with), not on the
    closure day, so a backlog or a few missed nights do not give findings that are born past their deadline. On the
    closure day itself the two are the same. The relocation kind is unchanged.
    """
    from models.native import NativeFinding, NativeVulnIntel
    from services.dedup_service import DedupService
    from services.priority_service import recompute_finding_priority
    from services.sla_service import SLAService
    ident = target['key']
    is_cve = ident.startswith('CVE-')
    finding = NativeFinding(
        test_id=test_id,
        title=f"{target['package']} {target['version']} - {ident}"[:511],
        severity=target['severity'] or 'Medium',
        description=_description(target),
        mitigation=_mitigation(target),
        refs=_refs(session, target),
        active=True, verified=False, false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
        is_manual=False, under_review=False,
        date=_sla_start(target) or date.today(),
        component_name=target['package'], component_version=target['version'],
        cve=ident if is_cve else None, advisory_id=None if is_cve else ident,
        cvssv3_score=target['cvss'],
        unique_id_from_tool=target['uid'], hash_code=target['hash'],
        hash_algorithm=DedupService.HASH_ALGORITHM_VERSION,
        tags=['sca', DERIVED_TAG, f"ecosystem:{target['ecosystem']}"],
        derived_kind=target.get('kind') or DERIVED_KIND_ADVISORY,
        derived_from_finding_ids=sorted(target['source_finding_ids']),
        kev_listed=False,
    )
    if is_cve:
        intel = session.get(NativeVulnIntel, ident)
        if intel is not None:
            finding.epss_score = intel.epss_score
            finding.kev_listed = bool(intel.kev_listed)
    if finding.derived_kind == DERIVED_KIND_ABSENT:
        finding.tags += absent_relation_tags(target.get('relations') or ())
        # Owner decision t53: the SLA starts on the derivation day. `sla_start_date` is what RETRO-01 and the
        # priority tightening count from, so a later recompute keeps the same start; `date` stays the closure day.
        finding.sla_start_date = SLAService.today()
    days = SLAService.get_sla_days(finding.severity, project.id, session=session)
    if days is not None:
        finding.sla_expiration_date = SLAService.deadline_from_days(finding, days)
    recompute_finding_priority(finding, project, session=session)
    return finding


def _actor():
    from utils.audit import system_actor
    return system_actor(SYSTEM_ACTOR_NAME, email=SYSTEM_ACTOR_EMAIL)


def derived_test(session, environment_id):
    """The environment's derived stream: its own scan tool and test title, so no scanner import ever matches it."""
    from sqlalchemy.exc import IntegrityError
    from models.native import NativeScanTool, NativeTest
    tool = session.query(NativeScanTool).filter_by(name=DERIVED_TOOL_NAME).first()
    if tool is None:
        try:
            with session.begin_nested():
                tool = NativeScanTool(name=DERIVED_TOOL_NAME, static_tool=False, dynamic_tool=False,
                                      import_enabled=False)
                session.add(tool)
        except IntegrityError:
            tool = session.query(NativeScanTool).filter_by(name=DERIVED_TOOL_NAME).one()
    test = (session.query(NativeTest)
            .filter_by(environment_id=environment_id, scan_tool_id=tool.id, title=DERIVED_TEST_TITLE)
            .order_by(NativeTest.id).first())
    if test is None:
        test = NativeTest(environment_id=environment_id, scan_tool_id=tool.id, title=DERIVED_TEST_TITLE,
                          scan_date=date.today(), tags=[DERIVED_TAG])
        session.add(test)
        session.flush()
    return test


def _lock_environment(session, environment_id):
    """One creator per environment until this transaction ends: the RETRO apply, the nightly job and an import's
    trigger may run at once, and each would otherwise make its own derived test (the unique index is per test)."""
    from sqlalchemy import text
    session.execute(text('SELECT pg_advisory_xact_lock(:namespace, :environment)'),
                    {'namespace': _LOCK_NAMESPACE, 'environment': int(environment_id)})


def _derived_in_test(session, test_id, uid):
    from models.native import NativeFinding
    return (session.query(NativeFinding)
            .filter(NativeFinding.test_id == test_id, NativeFinding.unique_id_from_tool == uid,
                    NativeFinding.derived_kind.isnot(None))
            .order_by(NativeFinding.id).first())


def open_target(session, target, *, actor=None, retro_run_id=None, detail_suffix=''):
    """Open the derived finding `target` stands for, or return the one already there (open, closed or withdrawn: the
    same uid is never a second row). Every creating path comes here.

    Returns (finding, created, staged audit entry or None). Nothing is committed: the caller's transaction decides,
    and forwards the entry after its commit. Under the environment's advisory lock the existing row is looked up
    first; the partial unique index `uq_n_finding_derived_uid` (migration 199) is the guard for a writer that did
    not take the lock: its unique violation means "already there", and that row is returned.
    """
    from sqlalchemy.exc import IntegrityError
    from models.native import NativeProject
    from services.finding_state_service import record_lifecycle_event
    from services.manual_scan_service import _is_unique_violation
    from utils.audit import log_action
    actor = actor or _actor()
    _lock_environment(session, target['environment_id'])
    test = derived_test(session, target['environment_id'])
    found = _derived_in_test(session, test.id, target['uid'])
    if found is not None:
        return found, False, None
    project = session.get(NativeProject, target['project_id'])
    finding = build_derived_finding(session, target, project, test_id=test.id)
    try:
        with session.begin_nested():
            session.add(finding)
            session.flush()
    except IntegrityError as exc:
        if not _is_unique_violation(exc):
            raise
        found = _derived_in_test(session, test.id, target['uid'])
        if found is None:
            raise
        return found, False, None
    sources = sorted(target['source_finding_ids'])
    payload = {'uid': target['uid'], 'derived_from_finding_ids': sources}
    if retro_run_id is not None:
        payload['retro_run_id'] = retro_run_id
    record_lifecycle_event(
        session, finding.id, 'derived_created', new_state='active', actor_name=SYSTEM_ACTOR_NAME,
        actor_email=SYSTEM_ACTOR_EMAIL, reason=f"Derived from {len(sources)} scanner finding(s) of {target['key']}",
        payload=payload, destinations=[])
    entry = log_action(
        'derived_finding_created', target_type='finding', target_id=finding.id,
        detail=(f"Derived finding #{finding.id} opened on {target['package']} {target['version']} for "
                f"{target['key']} ({target['uid']}), from finding(s) {', '.join(f'#{i}' for i in sources[:20])}"
                f"{' and more' if len(sources) > 20 else ''}.{detail_suffix}"),
        session=session, commit=False, actor=actor)
    return finding, True, entry


def refresh_verdicts(session, finding_ids):
    """Recompute the stored advisory verdicts of the open findings among `finding_ids`, so a wrong finding's ADV-09
    status follows a derived finding that was just opened, closed or withdrawn (the page and ADV-13 read it today,
    not after tomorrow's sweep). Commits."""
    from models.native import NativeFinding
    from services.advisory_verdict_service import recompute_advisory_verdicts
    from services.findings_service import FindingsService
    if not finding_ids:
        return
    open_ids = [fid for (fid,) in session.query(NativeFinding.id).filter(
        NativeFinding.id.in_(sorted(set(finding_ids))), FindingsService._robust_active_filter())]
    if open_ids:
        recompute_advisory_verdicts(session=session, finding_ids=open_ids)


def create_derived_findings(session, *, settings=None, finding_ids=None, now=None):
    """Open the derived findings the evaluation calls for. Nothing at all while `ADV_DERIVED_FINDINGS_ENABLED` is off.

    Called by the nightly job (every candidate) and an import's trigger (`finding_ids`, the imported findings).
    Recomputes the candidates' verdicts first, so it never acts on a stored status a day old. One commit; each finding
    with its lifecycle event (no destination, K8) and its audit row under the system actor; then the wrong findings'
    verdicts again, so they read `relocated` from now on.
    """
    from utils.audit import forward_audit
    result = {'enabled': derived_enabled(settings), 'created': 0, 'existing': 0, 'finding_ids': []}
    if not result['enabled']:
        return result
    ids = candidate_finding_ids(session, finding_ids)
    if ids:
        refresh_verdicts(session, ids)
    evaluation = evaluate(session, finding_ids=ids, now=now)
    staged, sources, environments = [], set(), set()
    for (_env, _uid), target in sorted(evaluation['targets'].items(), key=lambda item: item[0]):
        if target['existing_id']:
            result['existing'] += 1
            continue
        finding, created, entry = open_target(session, target)
        sources.update(target['source_finding_ids'])
        environments.add(target['environment_id'])
        if not created:
            result['existing'] += 1
            continue
        staged.append(entry)
        result['created'] += 1
        result['finding_ids'].append(finding.id)
    session.commit()
    for entry in staged:
        forward_audit(entry)
    refresh_after_change(session, sources, environments)
    return result


def refresh_after_change(session, wrong_ids, environment_ids):
    """`refresh_verdicts` for `wrong_ids` and for every candidate (a mismatch ADV-09 holds open) in `environment_ids`:
    a wrong finding outside this pass (an import's trigger names only what it imported) may point at a derived
    finding just opened there too."""
    ids = set(wrong_ids or [])
    if environment_ids:
        ids.update(candidate_finding_ids(session, environment_ids=environment_ids))
    refresh_verdicts(session, ids)


# -- the lifecycle (phase 5) -------------------------------------------------------------------------------------------
# Only the derived findings the application made (`LIVE_KINDS`), whatever the switch says: it stops new ones, it does
# not freeze the ones there (the ADV-13 rule for its own closures). A withdrawn one is never touched again. The
# absent-package kind closes on its own evidence (`absent_lifecycle_decision`) and is never reopened.

LIFECYCLE_KEEP = 'keep'
LIFECYCLE_GONE = 'package_gone'            # the stream no longer holds the package at this version
LIFECYCLE_RANGE = 'out_of_range'           # the advisory's range no longer covers the version (both comparators)
LIFECYCLE_SCANNER = 'scanner_reports_it'   # the scanner reports the CVE on this package version itself
LIFECYCLE_SOURCE = 'source_not_closed'     # absent-package kind: no finding it came from is still closed by ADV-13
LIFECYCLE_FIXED = 'now_in_scan_fixed'      # absent-package kind: the project scans the package, only at fixed versions


def parse_uid(uid):
    """(key, ecosystem, package key, version) of a derived uid, or None."""
    if not (uid or '').startswith(UID_PREFIX):
        return None
    parts = uid[len(UID_PREFIX):].split('|', 3)
    return tuple(parts) if len(parts) == 4 else None


def _same_identity_filter(key):
    from sqlalchemy import func, or_
    from models.native import NativeFinding
    return or_(func.upper(func.trim(NativeFinding.cve)) == key, func.upper(NativeFinding.resolved_cve) == key,
               func.upper(NativeFinding.advisory_id) == key)


def scanner_rows_for(session, finding, parsed):
    """Open scanner findings in the derived finding's environment that carry its CVE on its package and version."""
    from models.native import NativeFinding, NativeTest
    from services.advisory_ecosystems import canonical_ecosystem
    from services.findings_service import FindingsService
    from services.no_fix_auto_ra_service import resolve_ecosystem_and_package
    key, ecosystem, wanted, version = parsed
    rows = (session.query(NativeFinding)
            .join(NativeTest, NativeTest.id == NativeFinding.test_id)
            .filter(NativeTest.environment_id == finding.test.environment_id, NativeFinding.derived_kind.is_(None),
                    FindingsService._robust_active_filter(), _same_identity_filter(key))
            .order_by(NativeFinding.id))
    hits = []
    for row in rows:
        eco, name, _override = resolve_ecosystem_and_package(row)
        if (name and canonical_ecosystem(eco) == ecosystem and package_key(ecosystem, name) == wanted
                and (row.component_version or '').strip() == version):
            hits.append(row)
    return hits


def _advisory_ranges(session, parsed, now):
    """(adv09 affected, adv13 in range, fresh) for the uid's version under today's advisory rows of its package."""
    from models.native import NativeAdvisoryIntel
    from services.advisory_content_service import ADVISORY_FRESHNESS, version_in_ranges
    from services.advisory_ecosystems import canonical_ecosystem
    from services.advisory_verdict_service import _version_affected
    key, ecosystem, wanted, version = parsed
    rows = [row for row in session.query(NativeAdvisoryIntel).filter(
                (NativeAdvisoryIntel.cve == key) | (NativeAdvisoryIntel.advisory_id == key), feed_rows())
            if canonical_ecosystem(row.ecosystem) == ecosystem and package_key(ecosystem, row.package_name) == wanted]
    if not rows:
        return None, None, False
    newest = max((row.updated_at for row in rows if row.updated_at), default=None)
    fresh = newest is not None and now - _naive(newest) <= ADVISORY_FRESHNESS
    results = [_version_affected(version, row.first_patched_version, row.vulnerable_version_range) for row in rows]
    adv09 = True if True in results else (None if None in results else False)
    ranges = [(row.vulnerable_version_range or '').strip()
              or (f'<{row.first_patched_version.strip()}' if (row.first_patched_version or '').strip() else '')
              for row in rows]
    return adv09, version_in_ranges(ecosystem, version, ranges), fresh


def lifecycle_decision(session, finding, *, now=None, cache=None):
    """What today's evidence says about one derived finding: (decision, detail).

    - `scanner_reports_it`: an open scanner finding in the environment carries the CVE on this package and version;
      the derived finding closes as its duplicate (the scanner's row stays the one open row);
    - `package_gone`: a fresh component inventory proves removal, or inventory/stream evidence shows only other
      versions (an upgrade or replacement);
    - `out_of_range`: today's advisory data, fresh, puts the version outside the vulnerable range by both comparators;
    - `keep`: none of these. Missing presence evidence, missing/faded advisory data and an unreadable comparison
      never authorize a closure. The wrong findings closing never closes it.
    """
    now = now or _now()
    cache = {} if cache is None else cache
    parsed = parse_uid(finding.unique_id_from_tool)
    if parsed is None:
        return LIFECYCLE_KEEP, {'why': 'unreadable uid'}
    key, ecosystem, wanted, version = parsed
    scanner = scanner_rows_for(session, finding, parsed)
    if scanner:
        return LIFECYCLE_SCANNER, {'scanner_finding_id': scanner[0].id}
    presence = finding_package_presence(session, finding, parsed, cache=cache, now=now)
    detail = {'versions': presence['versions'], 'presence': presence['state'], 'presence_source': presence['source']}
    if presence['state'] in ('other_version', 'absent'):
        return LIFECYCLE_GONE, detail
    if presence['state'] == 'unknown':
        return LIFECYCLE_KEEP, dict(detail, why='presence_unknown')
    adv09, adv13, fresh = _advisory_ranges(session, parsed, now)
    if fresh and adv09 is False and adv13 is False:
        return LIFECYCLE_RANGE, detail
    return LIFECYCLE_KEEP, dict(detail, affected=adv09 is True and adv13 is True and fresh)


def _close_reason(finding, decision, detail):
    parsed = parse_uid(finding.unique_id_from_tool)
    key, _eco, _pkg, version = parsed
    package = finding.component_name or parsed[2]
    if decision == LIFECYCLE_SCANNER:
        return (f"The scanner now reports {key} on {package} {version} itself (finding #{detail['scanner_finding_id']})."
                f" That finding is the open record; this derived finding closes as its duplicate. Its SLA and history "
                f"stay here.")
    if decision == LIFECYCLE_SOURCE:
        return (f"None of the finding(s) this was derived from is closed by the advisory content check any more (a "
                f"person reopened it, a newer import replaced it, or its content result changed): they carry the "
                f"risk of {key} themselves again. Closed as mitigated by the advisory derived findings lifecycle.")
    if decision == LIFECYCLE_FIXED:
        return (f"{package} is now in a scan at a fixed version ({', '.join(detail.get('versions') or [])}); the "
                f"advisory for {key} does not cover it. Closed as mitigated by the advisory derived findings lifecycle.")
    if decision == LIFECYCLE_GONE:
        if detail.get('presence') == 'absent':
            return (f"The component inventory no longer lists the package {package} {version}. "
                    'Closed as mitigated by the advisory derived findings lifecycle.')
        now_at = ', '.join(detail.get('versions') or [])
        return (f"The scan no longer reports {package} {version}" +
                (f"; it now has {package} {now_at}." if now_at else '; the package left the scan.') +
                ' Closed as mitigated by the advisory derived findings lifecycle.')
    return (f"Today's advisory data no longer puts {package} {version} in the vulnerable range of {key}. Closed as "
            f"mitigated by the advisory derived findings lifecycle.")


def _person_reopened(session, finding_id):
    """Whether anyone but this lifecycle reopened the derived finding: then closing it again is theirs to decide."""
    from models.native import NativeFindingLifecycleEvent
    return session.query(NativeFindingLifecycleEvent.id).filter(
        NativeFindingLifecycleEvent.finding_id == finding_id, NativeFindingLifecycleEvent.event_type == 'reopened',
        (NativeFindingLifecycleEvent.actor_email.is_(None))
        | (NativeFindingLifecycleEvent.actor_email != SYSTEM_ACTOR_EMAIL)).first() is not None


def closed_by_lifecycle(session, finding):
    """Whether the derived finding's latest state change is this lifecycle closing it as mitigated (so it may reopen
    it). A relocation duplicate can return only after its scanner replacement was import-mitigated; the caller
    additionally requires independent fresh inventory and advisory evidence. Human choices are never reopened."""
    from models.native import NativeFindingLifecycleEvent
    if finding.false_p or finding.risk_accepted or finding.out_of_scope:
        return False
    last = (session.query(NativeFindingLifecycleEvent)
            .filter(NativeFindingLifecycleEvent.finding_id == finding.id,
                    NativeFindingLifecycleEvent.event_type != 'derived_created')
            .order_by(NativeFindingLifecycleEvent.created_at.desc(), NativeFindingLifecycleEvent.id.desc()).first())
    if finding.duplicate:
        from services.derived_evidence_service import scanner_closed_it
        return (LIFECYCLE_SCANNER if finding.derived_kind == DERIVED_KIND_ADVISORY and finding.mitigated is None
                and last is not None and last.event_type == 'duplicate' and last.actor_email == SYSTEM_ACTOR_EMAIL
                and scanner_closed_it(session, finding, last) else False)
    return (finding.mitigated is not None and last is not None and last.event_type == 'mitigated'
            and last.actor_email == SYSTEM_ACTOR_EMAIL)


def lifecycle_pass(session, *, now=None):
    """Close and reopen the application's own derived findings on today's evidence (`lifecycle_decision`).

    Through `finding_state_service.transition_finding_status` as the system actor: each change writes its lifecycle
    event, its note (the reason) and its audit row, and commits alone. A closed finding reopens only when this
    lifecycle closed it and current presence plus both fresh advisory comparators establish exposure. A duplicate
    handoff additionally needs independent inventory and an import-closed scanner replacement: the same row, never
    a new one. Returns counts, and the wrong findings whose verdicts it touched.
    """
    from models.native import NativeFinding
    from services.finding_state_service import transition_finding_status
    from services.findings_service import FindingsService
    from utils.async_sync import trigger_finding_sync
    now = now or _now()
    stats = {'checked': 0, 'mitigated': 0, 'duplicate': 0, 'reopened': 0, 'kept': 0, 'held_by_person': 0,
             'failed': 0}
    sources, cache = set(), {}
    # SBOM-01: the inventory kind is dispatched to its own lifecycle (OWN_LIFECYCLE_KINDS), not judged on the scanner
    # stream's evidence here.
    own = tuple(k for k in LIVE_KINDS if k not in OWN_LIFECYCLE_KINDS)
    ids = [fid for (fid,) in session.query(NativeFinding.id).filter(
        NativeFinding.derived_kind.in_(own)).order_by(NativeFinding.id)]
    open_ids = {fid for (fid,) in session.query(NativeFinding.id).filter(
        NativeFinding.id.in_(ids), FindingsService._robust_active_filter())} if ids else set()
    for finding_id in ids:
        finding = session.get(NativeFinding, finding_id)
        if finding is None or finding.derived_kind not in own:
            continue
        stats['checked'] += 1
        # ADV-28 part 7: the absent-package kind has its own decision (`package_gone` does not apply to a package that
        # was never in a scan) and is never reopened here.
        absent = finding.derived_kind == DERIVED_KIND_ABSENT
        if absent and finding_id not in open_ids:
            continue
        if absent:
            decision, detail = absent_lifecycle_decision(session, finding, now=now, cache=cache)
        else:
            decision, detail = lifecycle_decision(session, finding, now=now, cache=cache)
        try:
            if finding_id in open_ids:
                if decision == LIFECYCLE_KEEP:
                    stats['kept'] += 1
                    continue
                if _person_reopened(session, finding_id):
                    stats['held_by_person'] += 1
                    continue
                reason = _close_reason(finding, decision, detail)
                status = 'duplicate' if decision == LIFECYCLE_SCANNER else 'active'
                ok, error = transition_finding_status(
                    session, finding_id, status, decision == LIFECYCLE_SCANNER, actor=_actor(),
                    actor_email=SYSTEM_ACTOR_EMAIL, actor_name=SYSTEM_ACTOR_NAME, reason=reason, commit=False)
                if not ok:
                    raise RuntimeError(error)
                if decision == LIFECYCLE_SCANNER:
                    finding.duplicate_of_id = detail['scanner_finding_id']
                    finding.duplicate_detected_at = _now()
                    stats['duplicate'] += 1
                else:
                    stats['mitigated'] += 1
            else:
                own_close = closed_by_lifecycle(session, finding)
                if (decision != LIFECYCLE_KEEP or not detail.get('affected') or not own_close
                        or _person_reopened(session, finding_id)):
                    continue
                duplicate = own_close == LIFECYCLE_SCANNER
                if duplicate and detail.get('presence_source') != 'inventory':
                    continue
                parsed = parse_uid(finding.unique_id_from_tool)
                reason = (f"{finding.component_name or parsed[2]} {parsed[3]} is in the scan again and inside the "
                          f"vulnerable range of {parsed[0]}: reopened by the advisory derived findings lifecycle.")
                if duplicate:
                    reason = (f"The scanner closed finding #{finding.duplicate_of_id}, but the component inventory "
                              f"still lists {finding.component_name or parsed[2]} {parsed[3]} inside the vulnerable "
                              f"range of {parsed[0]}: reopened by the advisory derived findings lifecycle.")
                ok, error = transition_finding_status(
                    session, finding_id, 'duplicate' if duplicate else 'active', not duplicate, actor=_actor(),
                    actor_email=SYSTEM_ACTOR_EMAIL, actor_name=SYSTEM_ACTOR_NAME, reason=reason,
                    expected_active=False, commit=False)
                if not ok:
                    raise RuntimeError(error)
                if duplicate:
                    finding.duplicate_of_id = None
                    finding.duplicate_detected_at = None
                stats['reopened'] += 1
            session.commit()
        except Exception:
            logger.exception('Derived findings lifecycle: finding #%s failed', finding_id)
            session.rollback()
            stats['failed'] += 1
            continue
        if not absent:
            sources.update(_wrong_findings_of(session, finding))
        trigger_finding_sync(finding_id)
    stats['wrong_findings'] = sorted(sources)
    return stats


# -- withdrawing (the admin action, and the RETRO undo) ---------------------------------------------------------------

def _wrong_findings_of(session, finding):
    """The scanner findings that point at a derived finding: the ones it came from, and any whose stored verdict names
    it as where the CVE lives (`relocated_to_finding_ids`)."""
    from models.native import NativeFinding, NativeFindingAdvisoryVerdict, NativeTest
    ids = {fid for fid in (finding.derived_from_finding_ids or []) if isinstance(fid, int)}
    rows = (session.query(NativeFindingAdvisoryVerdict.finding_id, NativeFindingAdvisoryVerdict.relocated_to_finding_ids)
            .join(NativeFinding, NativeFinding.id == NativeFindingAdvisoryVerdict.finding_id)
            .join(NativeTest, NativeTest.id == NativeFinding.test_id)
            .filter(NativeTest.environment_id == finding.test.environment_id,
                    NativeFindingAdvisoryVerdict.verdict == 'mismatch'))
    for wrong_id, relocated in rows:
        if finding.id in (relocated or []):
            ids.add(wrong_id)
    return ids


def _reopen_content_closures(session, wrong_ids):
    """ADV-13 may have closed a wrong finding only because the derived finding tracked its risk. With that gone, a
    closure whose risk is untracked again is reopened, as the system (never as the admin who withdrew: ADV-06 would
    count a person's reopening as a disagreement with the content check). Returns the staged audit entries."""
    from models.native import NativeFinding, NativeFindingAdvisoryVerdict
    from services import advisory_content_service as acs
    from services.finding_state_service import transition_finding_status
    from utils.audit import log_action
    entries = []
    if not wrong_ids:
        return entries
    session.flush()
    verdicts = (session.query(NativeFindingAdvisoryVerdict)
                .filter(NativeFindingAdvisoryVerdict.finding_id.in_(sorted(wrong_ids)),
                        NativeFindingAdvisoryVerdict.auto_action == acs.AUTO_DISMISSED)
                .order_by(NativeFindingAdvisoryVerdict.finding_id).all())
    cache = {}
    for verdict in verdicts:
        wrong = session.get(NativeFinding, verdict.finding_id)
        if wrong is None or not wrong.false_p or not acs.untracked_advisory_risk(session, wrong, verdict, cache):
            continue
        reason = ('The derived finding that tracked this CVE on the package the advisory names was withdrawn, so this '
                  'finding is its only record again: the advisory content check\'s closure is reopened.')
        ok, error = transition_finding_status(
            session, wrong.id, 'false_p', False, actor=_actor(), actor_email=SYSTEM_ACTOR_EMAIL,
            actor_name=SYSTEM_ACTOR_NAME, reason=reason, commit=False)
        if not ok:
            raise RuntimeError(f'finding #{wrong.id}: {error}')
        verdict.auto_action, verdict.auto_action_at, verdict.auto_action_detail = acs.AUTO_REOPENED, _now(), reason
        entries.append(log_action('derived_withdrawal_reopened', target_type='finding', target_id=wrong.id,
                                  detail=reason, session=session, commit=False, actor=_actor()))
    return entries


def withdraw(session, finding, *, actor, actor_email, actor_name, reason):
    """Take one derived finding back, uncommitted. Returns (staged audit entries, wrong finding ids).

    An open one is closed as out of scope through `transition_finding_status` (its note is `reason`): not mitigated,
    which would count as a fix, nor a false positive, which would say the CVE is not there. A closed one gets the
    note alone. Either way `derived_kind` becomes `advisory_relocation_withdrawn`: the row and its uid stay, so no path
    opens it again, and neither ADV-09's status nor ADV-13's tracking counts it, so its wrong findings are again the
    CVE's only record (`affected_untracked`). A wrong finding ADV-13 closed meanwhile is reopened
    (`_reopen_content_closures`).
    """
    from models.native import NativeNote
    from services.finding_state_service import transition_finding_status
    from services.findings_service import FindingsService
    from models.native import NativeFinding
    from utils.audit import log_action
    is_open = session.query(NativeFinding.id).filter(
        NativeFinding.id == finding.id, FindingsService._robust_active_filter()).first() is not None
    if is_open:
        ok, error = transition_finding_status(
            session, finding.id, 'out_of_scope', True, actor=actor, actor_email=actor_email, actor_name=actor_name,
            reason=reason, commit=False)
        if not ok:
            raise RuntimeError(f'derived finding #{finding.id}: {error}')
    else:
        session.add(NativeNote(entry=f'Derived finding withdrawn: {reason}', date=_now(), private=False,
                               finding_id=finding.id))
    was_absent = finding.derived_kind == DERIVED_KIND_ABSENT
    was_inventory = finding.derived_kind == DERIVED_KIND_INVENTORY
    finding.derived_kind = _WITHDRAWN_OF.get(finding.derived_kind, DERIVED_KIND_WITHDRAWN)
    entries = [log_action('derived_finding_withdrawn', target_type='finding', target_id=finding.id,
                          detail=f'Derived finding #{finding.id} ({finding.unique_id_from_tool}) withdrawn. {reason}',
                          session=session, commit=False, actor=actor)]
    if was_absent:
        # ADV-28 part 7: ADV-13 closed these findings because the package is in no scan; the derived finding never
        # held a closure up, so there is nothing to reopen and no verdict to refresh.
        return entries, set()
    # ADV-13 tracks per project: a closure whose risk another derived finding still tracked stood until now, so the
    # wrong findings of every withdrawn derived finding of the project are checked again, not only this one's.
    wrong = (_inventory_content_closures(session, finding) if was_inventory
             else _withdrawn_wrong_ids(session, finding))
    entries.extend(_reopen_content_closures(session, wrong))
    return entries, wrong


def _inventory_content_closures(session, finding):
    """Inventory Watch's reverse dependency is environment + vulnerability identity, not its empty source list."""
    from sqlalchemy import or_
    from models.native import NativeFinding, NativeFindingAdvisoryVerdict, NativeTest
    from services.advisory_content_service import AUTO_DISMISSED
    keys = {(key or '').strip().upper() for key in (finding.cve, finding.resolved_cve, finding.advisory_id)} - {''}
    parsed = parse_uid(finding.unique_id_from_tool)
    if parsed:
        keys.add(parsed[0])
    if not keys:
        return set()
    return {fid for (fid,) in session.query(NativeFinding.id)
            .join(NativeTest, NativeTest.id == NativeFinding.test_id)
            .join(NativeFindingAdvisoryVerdict, NativeFindingAdvisoryVerdict.finding_id == NativeFinding.id)
            .filter(NativeTest.environment_id == finding.test.environment_id, NativeFinding.derived_kind.is_(None),
                    NativeFindingAdvisoryVerdict.auto_action == AUTO_DISMISSED,
                    or_(NativeFinding.cve.in_(keys), NativeFinding.resolved_cve.in_(keys),
                        NativeFinding.advisory_id.in_(keys)))}


def _withdrawn_wrong_ids(session, finding):
    """The wrong findings of every withdrawn derived finding in `finding`'s project (it included)."""
    from models.native import NativeEnvironment, NativeFinding, NativeTest
    session.flush()
    project_id = (session.query(NativeEnvironment.product_id)
                  .join(NativeTest, NativeTest.environment_id == NativeEnvironment.id)
                  .filter(NativeTest.id == finding.test_id).scalar())
    rows = (session.query(NativeFinding)
            .join(NativeTest, NativeTest.id == NativeFinding.test_id)
            .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
            .filter(NativeEnvironment.product_id == project_id,
                    NativeFinding.derived_kind == DERIVED_KIND_WITHDRAWN).all())
    ids = set()
    for row in rows:
        ids.update(_wrong_findings_of(session, row))
    return ids


def withdraw_derived_findings(session, user, *, finding_id=None):
    """The admin action: withdraw one derived finding (`finding_id`) or every one not withdrawn yet. Each commits with
    its audit rows; a summary row names the admin. Then the wrong findings' verdicts are recomputed, so their ADV-09
    status reads `affected_untracked` again at once. Returns {'withdrawn': n, 'failed': n, 'finding_ids': [...]}."""
    from models.native import NativeFinding
    from utils.async_sync import trigger_finding_sync
    from utils.audit import forward_audit, human_actor, log_action
    actor = human_actor(user)
    # One finding by id: any live kind (an Inventory Watch row's own Withdraw). All: the relocation kinds only.
    query = session.query(NativeFinding.id).filter(
        NativeFinding.derived_kind.in_(LIVE_KINDS if finding_id is not None else RELOCATION_KINDS))
    if finding_id is not None:
        query = query.filter(NativeFinding.id == finding_id)
    ids = [fid for (fid,) in query.order_by(NativeFinding.id)]
    result = {'withdrawn': 0, 'failed': int(finding_id is not None and not ids), 'finding_ids': []}
    wrong_ids, touched = set(), set()
    for fid in ids:
        finding = session.get(NativeFinding, fid)
        try:
            entries, wrong = withdraw(
                session, finding, actor=actor, actor_email=getattr(user, 'email', None),
                actor_name=getattr(user, 'name', None),
                reason=f'Withdrawn by {getattr(user, "email", None) or user.id} on the Relocated risk page.')
            session.commit()
        except Exception:
            logger.exception('Withdrawing derived finding #%s failed', fid)
            session.rollback()
            result['failed'] += 1
            continue
        for entry in entries:
            forward_audit(entry)
        wrong_ids.update(wrong)
        touched.add(fid)
        result['withdrawn'] += 1
        result['finding_ids'].append(fid)
    log_action('derived_findings_withdrawn', target_type='finding',
               target_id=str(finding_id) if finding_id is not None else None,
               detail=(f"Withdrew {result['withdrawn']} derived finding(s)"
                       f"{f' (#{finding_id})' if finding_id is not None else ' (all relocation findings)'}; {result['failed']} failed."),
               actor=actor)
    refresh_verdicts(session, wrong_ids)
    for fid in sorted(touched | wrong_ids):
        trigger_finding_sync(fid)
    return result


def withdraw_selected_findings(session, user, finding_ids):
    """Withdraw each distinct selected id through the ordinary admin action; invalid ids count as failures."""
    result = {'withdrawn': 0, 'failed': 0, 'finding_ids': []}
    seen = set()
    for value in finding_ids:
        try:
            finding_id = int(value)
        except (TypeError, ValueError):
            result['failed'] += 1
            continue
        # NativeFinding has a PostgreSQL INTEGER primary key. Reject out-of-range input before binding it.
        if finding_id < 1 or finding_id > 2147483647:
            result['failed'] += 1
            continue
        if finding_id in seen:
            continue
        seen.add(finding_id)
        item = withdraw_derived_findings(session, user, finding_id=finding_id)
        result['withdrawn'] += item['withdrawn']
        result['failed'] += item['failed']
        result['finding_ids'].extend(item['finding_ids'])
    return result


def relocation_withdrawal_count(session):
    """Installation-wide count for Withdraw all, independent of the page's filters."""
    from models.native import NativeFinding
    return session.query(NativeFinding.id).filter(NativeFinding.derived_kind.in_(RELOCATION_KINDS)).count()


def findings_opened_by_run(session, run_id, source_id):
    """The derived findings RETRO run `run_id` opened (their `derived_created` event names it) that list the wrong
    finding `source_id` among their sources: what undoing that run's item takes back."""
    import json
    from models.native import NativeFinding, NativeFindingLifecycleEvent
    events = (session.query(NativeFindingLifecycleEvent.finding_id, NativeFindingLifecycleEvent.payload_json)
              .filter(NativeFindingLifecycleEvent.event_type == 'derived_created',
                      NativeFindingLifecycleEvent.payload_json.like(f'%"retro_run_id": {int(run_id)}%')))
    ids = set()
    for finding_id, payload in events:
        try:
            if json.loads(payload or '{}').get('retro_run_id') == run_id:
                ids.add(finding_id)
        except ValueError:
            continue
    if not ids:
        return []
    rows = (session.query(NativeFinding).filter(NativeFinding.id.in_(sorted(ids)),
                                                NativeFinding.derived_kind.in_(DERIVED_KINDS))
            .order_by(NativeFinding.id).all())
    return [row for row in rows if source_id in (row.derived_from_finding_ids or [])]


def derived_ids_from(session, wrong_ids):
    """Ids of the derived findings (any state) that list one of `wrong_ids` among their sources."""
    from models.native import NativeFinding
    wanted = set(wrong_ids or [])
    if not wanted:
        return set()
    return {fid for fid, sources in session.query(NativeFinding.id, NativeFinding.derived_from_finding_ids)
            .filter(NativeFinding.derived_kind.in_(DERIVED_KINDS)) if wanted & set(sources or [])}


# -- the nightly job and the import trigger (phase 5) -------------------------------------------------------------------

def sweep_needed(session, settings=None):
    """Whether the nightly job has anything to do: the switch is on, or a derived finding it made is not withdrawn
    (its lifecycle runs whatever the switch says). Read before the claim, so an idle night records no run."""
    from models.native import NativeFinding
    if derived_enabled(settings):
        return True
    return session.query(NativeFinding.id).filter(NativeFinding.derived_kind.in_(LIVE_KINDS)).first() is not None


def run_derived_sweep(app=None):
    """The intel chain's step between the advisory verdict sweep and the ADV-13 content sweep, so the content sweep
    sees tonight's derived findings: the lifecycle of the existing ones, then creation (nothing while off).

    A daily claim (`job_claim_service.claim_date`) across every worker, then `job_run('advisory_derived_sweep')`
    around all of the work."""
    from models import db
    from services.job_claim_service import claim_date, utc_today
    from services.job_health_service import job_run

    def _execute():
        settings = app.config.get('SETTINGS_SERVICE') if app is not None else None
        if not sweep_needed(db.session, settings):
            return None
        if not claim_date(db.session, SWEEP_JOB_NAME, utc_today()):
            logger.info("Advisory derived findings: another worker already claimed today's run, skipping.")
            return None
        with job_run(SWEEP_JOB_NAME) as outcome:
            lifecycle = lifecycle_pass(db.session)
            refresh_verdicts(db.session, lifecycle['wrong_findings'])
            created = create_derived_findings(db.session, settings=settings)
            logger.info('Advisory derived findings: lifecycle %s, creation %s',
                        {k: v for k, v in lifecycle.items() if k != 'wrong_findings'}, created)
            outcome.report(succeeded=(created['created'] + lifecycle['mitigated'] + lifecycle['duplicate']
                                      + lifecycle['reopened']),
                           failed=lifecycle['failed'], processed=lifecycle['checked'] + created['created'])
            return {'lifecycle': lifecycle, 'created': created}

    if app is not None:
        with app.app_context():
            return _execute()
    return _execute()


def import_gate(settings=None):
    """The post-import trigger's gate, read before the import's verdict thread starts: never raises."""
    try:
        return derived_enabled(settings)
    except Exception:
        logger.exception('Advisory derived findings: the post-import gate could not be read')
        return False


# -- the view: derived findings that exist ------------------------------------------------------------------------------

def derived_findings_rows(session, scope, *, project_id=None):
    """The derived findings in the projects `scope` allows (None every project, [] nothing), withdrawn ones included,
    for the Relocated risk page's second table."""
    from models.native import NativeEnvironment, NativeFinding, NativeProject, NativeTest
    from services.findings_service import FindingsService
    if scope is not None and not scope:
        return []
    query = (session.query(NativeFinding, NativeEnvironment, NativeProject)
             .join(NativeTest, NativeTest.id == NativeFinding.test_id)
             .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
             .join(NativeProject, NativeProject.id == NativeEnvironment.product_id)
             .filter(NativeFinding.derived_kind.in_(DERIVED_KINDS)))
    if scope is not None:
        query = query.filter(NativeProject.id.in_(list(scope)))
    if project_id is not None:
        query = query.filter(NativeProject.id == project_id)
    rows = query.order_by(NativeProject.name, NativeEnvironment.name, NativeFinding.id).all()
    open_ids = {fid for (fid,) in session.query(NativeFinding.id).filter(
        NativeFinding.id.in_([f.id for f, _e, _p in rows]), FindingsService._robust_active_filter())} if rows else set()
    result = []
    for finding, environment, project in rows:
        parsed = parse_uid(finding.unique_id_from_tool) or ('', '', '', '')
        withdrawn = finding.derived_kind in WITHDRAWN_KINDS
        result.append({
            'id': finding.id, 'project_id': project.id, 'project_name': project.name,
            'environment_name': environment.name, 'package': finding.component_name, 'version': parsed[3],
            'key': parsed[0], 'severity': finding.severity, 'open': finding.id in open_ids, 'withdrawn': withdrawn,
            'state': 'withdrawn' if withdrawn else ('open' if finding.id in open_ids else 'closed'),
            'sources': len(finding.derived_from_finding_ids or []),
            'absent_package': finding.derived_kind in (DERIVED_KIND_ABSENT, DERIVED_KIND_ABSENT_WITHDRAWN),
            # SBOM-01 phase 3: the third kind is named in the table ("Inventory Watch"), not read as a relocation.
            'inventory_match': finding.derived_kind in (DERIVED_KIND_INVENTORY, DERIVED_KIND_INVENTORY_WITHDRAWN),
        })
    return result


def enable_confirmation(new_value):
    """The Advisory tab's confirmation text for ADV_DERIVED_FINDINGS_ENABLED (setting_registry `confirm_text`).

    On: the dry run now (`evaluate` and ADV-28 part 7's `evaluate_absent`, both read only): how many derived
    findings the next nightly run or import would open, from how many findings on the wrong package, and how many for
    a package the content check found in no scan of the project. Off: how many stay open, with their lifecycle, until
    withdrawn.
    """
    from flask_babel import gettext
    from models import db
    from models.native import NativeFinding
    from services.settings_service import parse_bool
    if parse_bool(new_value, False):
        evaluation = evaluate(db.session)
        new = sum(1 for t in evaluation['targets'].values() if not t['existing_id'])
        covered = sum(1 for entry in evaluation['findings'] if entry['reason'] is None)
        # The count of what would be opened: `evaluate_absent` leaves out targets that exist already and the ones the
        # pass skips (stale advisory data, identity kind), as `evaluate` does for the relocation kind.
        absent = sum(1 for t in evaluate_absent(db.session, absent_closed_candidates(db.session))['targets'].values()
                     if not t['existing_id'])
        return gettext('Dry run now: %(num)s derived findings would be opened, for %(wrong)s findings on the wrong '
                       'package, and %(absent)s for a package the content check found in no scan of the project. The '
                       'next nightly run opens them (the first kind also through Retroactive actions, after a preview; '
                       'at most %(cap)s of the second kind per night); the package content check may then close the '
                       'findings on the wrong package.',
                       num=new, wrong=covered, absent=absent, cap=ABSENT_CREATE_CAP)
    count = db.session.query(NativeFinding.id).filter(NativeFinding.derived_kind.in_(LIVE_KINDS)).count()
    return gettext('No new derived findings will be opened. The %(num)s existing ones stay, and still close when '
                   'their package is upgraded; withdraw them on the Relocated risk page.', num=count)


# -- ADV-28 part 7: the advisory's package is in no scan of the project (class G) ------------------------------------------
# ADV-13 closes a finding whose artifact holds none of the advisory package's code. When that package is in no finding
# of the project at all, the closure erases the project's only sign of the CVE. Train 1 counted what a derived finding
# for that package would be (`absent_package_dry_run`); train 2 opens it (`run_absent_package_pass`, behind
# ADV_DERIVED_FINDINGS_ENABLED, in the daily content sweep after the closing step).
# User decision 2026-10-14 (ADV-28 question 1 = a): derive only within the closed finding's own groupId, at its version
# (the release-train assumption: spring-boot-starter-jetty 3.5.9 -> spring-boot-autoconfigure 3.5.9). Another groupId
# gives no version (K4): no derived finding, only the `advisory_pkg_not_in_scan` evidence.
# ADV-13 keeps closing: nothing here blocks it. The derived finding is `derived_kind = advisory_absent_package`: one per
# project, package, version and CVE, in the derived stream of the environment of the earliest closed finding it came from.

ABSENT_PACKAGE_KIND = DERIVED_KIND_ABSENT
#: The key of a verdict's per-package content evidence item: the advisory names this package, no scan of the project
#: reports it, and its version is unknown (another groupId than the closed finding's). {'package', 'reason'}.
NOT_IN_SCAN_KEY = 'advisory_pkg_not_in_scan'
NOT_IN_SCAN_OTHER_GROUP = 'other_group'     # the package is in another groupId than the finding's
NOT_IN_SCAN_NO_GROUP = 'no_group'           # the finding names no groupId to compare with
NOT_IN_SCAN_NO_VERSION = 'no_version'       # the finding names no version to take
#: `pg_advisory_xact_lock(namespace, project id)`: the project holds one absent-package finding per uid, whichever
#: environment it sits in, so its creators queue per project.
_PROJECT_LOCK_NAMESPACE = 14_000_028
#: How a closed finding's package relates to the advisory's, within one groupId. A code constant, the fallback: where an
#: enrichment row (FEED-ENRICH-01 `starter_of` / `depends_on`) says the finding's package brings the advisory's in, the
#: row's kind is the label instead (`_feed_relations`). Only labels the count: any same-group package is taken to share
#: the release train, with or without a row.
DEPENDANT_PATTERNS = (
    ('starter', lambda own, advisory: own.startswith('spring-boot-starter')
     and advisory in ('spring-boot', 'spring-boot-autoconfigure')),
    ('client', lambda own, advisory: own.endswith('-client')),
    ('starter', lambda own, advisory: '-starter' in own),
    ('bom', lambda own, advisory: own.endswith('-bom')),
)
ABSENT_SAME_GROUP = 'same_group'
ABSENT_OTHER_GROUP = 'not_in_scan'          # another groupId (or no groupId): no version, no derived finding (K4)
ABSENT_NOT_AFFECTED = 'not_affected'        # same group, but the assumed version is outside the range
ABSENT_VERSION_UNKNOWN = 'version_unknown'  # same group, the assumed version cannot be compared (K4)
REASON_NO_KEY = 'no_cve_or_advisory_id'     # a closed finding with neither: nothing to put in the uid


def _relation(own_artifact, advisory_artifact, feed=None):
    """The label of a same-group row: `feed` (the kind of an enrichment row that says the finding's package brings the
    advisory's in) when there is one, else the first matching `DEPENDANT_PATTERNS` label, else `same_group`."""
    if feed:
        return feed
    for label, matches in DEPENDANT_PATTERNS:
        if matches(own_artifact, advisory_artifact):
            return label
    return ABSENT_SAME_GROUP


def _feed_relations(session, finding, verdict, ecosystem, own_package, names, cache):
    """{advisory package: relation} for the advisory packages `names` that an enrichment row says the finding's own
    package `own_package` brings in (`advisory_enrichment_service.brought_in_by`; directly or through a starter in
    between): `starter_of` or `depends_on`. A label only: it decides no state, version or derived finding."""
    from services.advisory_evidence_service import _normalise_package
    from services.advisory_enrichment_service import brought_in_by
    own = _normalise_package(ecosystem, own_package) if own_package else ''
    if not own or not names:
        return {}
    keys = [getattr(verdict, 'cve', None), getattr(finding, 'cve', None), getattr(finding, 'resolved_cve', None),
            getattr(finding, 'advisory_id', None)] + list(getattr(verdict, 'advisory_ids', None) or [])
    found = brought_in_by(session, keys=keys, ecosystem=ecosystem, packages=names, cache=cache)
    labels = {}
    for name, entries in found.items():
        for entry in entries:
            bringers = [entry['package']] + list(entry.get('via') or ())
            if any(_normalise_package(ecosystem, bringer) == own for bringer in bringers):
                labels[name] = entry['relation']
                break
    return labels


def _own_absent_derived_ids(session, project_id, cache):
    """Ids of the project's absent-package derived findings that are not withdrawn. They stand for a package that is in
    no scan, so they never count as that package being there: without this, the finding opened for a package would
    make the package "present" and the next run would find nothing to derive from."""
    from models.native import NativeEnvironment, NativeFinding, NativeTest
    key = ('absent_derived_ids', project_id)
    if key not in cache:
        cache[key] = {fid for (fid,) in session.query(NativeFinding.id)
                      .join(NativeTest, NativeTest.id == NativeFinding.test_id)
                      .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
                      .filter(NativeEnvironment.product_id == project_id,
                              NativeFinding.derived_kind == DERIVED_KIND_ABSENT)}
    return cache[key]


def _absent_rows(session, finding, verdict, cache):
    """`absent_advisory_packages` with each `not_in_scan` row's `reason` (None on the others)."""
    from services import advisory_content_service as acs
    from services.artifact_identity import differing_identity
    from services.no_fix_auto_ra_service import resolve_ecosystem_and_package
    ecosystem, found = acs._advisory_packages_in_project(session, finding, verdict, cache)
    if ecosystem not in DERIVED_ECOSYSTEMS:
        return []
    if acs.file_is_advisory_package(finding, verdict):
        return []
    ranges_by_package, _patched = acs.advisory_ranges(ecosystem, verdict.advisory_packages)
    own_derived = _own_absent_derived_ids(session, acs._project_of(session, finding, cache), cache)
    present = {acs.normalized_package_name(name) for name, _r, named, _t in found
               if any(row['id'] not in own_derived for row in named)}
    identity = differing_identity(finding)
    if identity is not None:
        own_package, own_version = identity['package'], identity['version']
    else:
        _eco, own_package, override = resolve_ecosystem_and_package(finding)
        own_version = (override or finding.component_version or '').strip()
    own_group = acs._group_of(own_package) if ecosystem == 'maven' else ''
    own_artifact = (own_package or '').split(':')[-1].lower()
    same_group = [name for name in sorted(ranges_by_package) if own_group and own_version
                  and acs._group_of(name) == own_group and acs.normalized_package_name(name) not in present]
    feed = _feed_relations(session, finding, verdict, ecosystem, own_package, same_group, cache) if same_group else {}
    rows = []
    for name, ranges in sorted(ranges_by_package.items()):
        if acs.normalized_package_name(name) in present:
            continue
        row = {'package': name, 'version': None, 'relation': None, 'reason': None}
        if not own_group or acs._group_of(name) != own_group or not own_version:
            row['state'] = ABSENT_OTHER_GROUP
            row['reason'] = (NOT_IN_SCAN_NO_GROUP if not own_group else
                             NOT_IN_SCAN_OTHER_GROUP if acs._group_of(name) != own_group else NOT_IN_SCAN_NO_VERSION)
        else:
            in_range = acs.version_in_ranges(ecosystem, own_version, ranges)
            row['version'] = own_version
            row['relation'] = _relation(own_artifact, name.split(':')[-1].lower(), feed.get(name))
            row['state'] = (ABSENT_SAME_GROUP if in_range is True
                            else ABSENT_NOT_AFFECTED if in_range is False else ABSENT_VERSION_UNKNOWN)
        rows.append(row)
    return rows


def absent_advisory_packages(session, finding, verdict, cache):
    """The advisory's packages of the finding's ecosystem that no other finding of its project names (by scanner name
    or by scanned file), each with what a derived finding for it would be: {'package', 'state', 'version',
    'relation'}. `state` is `same_group` (derivable), `not_in_scan`, `not_affected` or `version_unknown`. Empty when
    the finding's own file is one of them (ADV-28 `file_is_advisory_package`: then it is in the scan).

    The absent-package derived findings themselves do not count as the package being there (`_own_absent_derived_ids`),
    so the answer is the same before and after they are opened."""
    return [{key: row[key] for key in ('package', 'version', 'relation', 'state')}
            for row in _absent_rows(session, finding, verdict, cache)]


def absent_package_dry_run(session, items, cache=None):
    """ADV-28 part 7's dry run over (verdict, finding) pairs ADV-13 closed or would close: `findings` with at least one
    advisory package in no scan of the project, `derivable` those with a same-group package to derive, `targets` the
    derived findings that would be (one per project, package, version and CVE), `by_state` the packages by state and
    `by_relation` the derivable ones by relation. Writes nothing."""
    from services.advisory_content_service import _project_of
    cache = {} if cache is None else cache
    summary = {'findings': 0, 'derivable': 0, 'targets': 0, 'by_state': {}, 'by_relation': {}}
    targets = set()
    for verdict, finding in items:
        rows = absent_advisory_packages(session, finding, verdict, cache)
        if not rows:
            continue
        summary['findings'] += 1
        derivable = [r for r in rows if r['state'] == ABSENT_SAME_GROUP]
        if derivable:
            summary['derivable'] += 1
        for row in rows:
            summary['by_state'][row['state']] = summary['by_state'].get(row['state'], 0) + 1
        key = (verdict.cve or finding.cve or finding.advisory_id or '').strip().upper()
        project_id = _project_of(session, finding, cache)
        for row in derivable:
            summary['by_relation'][row['relation']] = summary['by_relation'].get(row['relation'], 0) + 1
            targets.add((project_id, key, package_key('maven', row['package']), row['version']))
    summary['targets'] = len(targets)
    return summary


# -- the derived finding's text -----------------------------------------------------------------------------------------

def absent_relation_tags(relations):
    """Persist relations separately from prose. Only an entirely plain same_group basis is version-inferred."""
    relations = set(relations)
    return ([f'{RELATION_TAG_PREFIX}{relation}' for relation in sorted(relations)]
            + ([VERSION_INFERRED_TAG] if relations == {ABSENT_SAME_GROUP} else []))


def absent_source_evidence(session, finding):
    """Observed coordinates and relation labels from recorded sources, used by the card and migration 272.

    No English-description parsing. Only same-Project scanner sources at the assumed version and in the target's
    group count. Old rows without sources remain unclassified; missing evidence never authorizes a backfill.
    """
    from types import SimpleNamespace
    from models.native import NativeEnvironment, NativeFinding, NativeFindingAdvisoryVerdict, NativeTest
    from services import advisory_content_service as acs
    from services.artifact_identity import differing_identity
    from services.no_fix_auto_ra_service import resolve_ecosystem_and_package
    ids = [fid for fid in (finding.derived_from_finding_ids or []) if type(fid) is int]
    if not ids:
        return []
    sources = (session.query(NativeFinding).join(NativeTest, NativeTest.id == NativeFinding.test_id)
               .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
               .filter(NativeFinding.id.in_(ids), NativeFinding.derived_kind.is_(None),
                       NativeEnvironment.product_id == finding.test.environment.product_id)
               .order_by(NativeFinding.id))
    evidence, cache = [], {}
    for source in sources:
        identity = differing_identity(source)
        eco, package, override = resolve_ecosystem_and_package(source)
        version = (override or source.component_version or '').strip()
        if identity:
            package, version = identity['package'], identity['version']
        if (eco != 'maven' or not package or not acs._group_of(package)
                or acs._group_of(package) != acs._group_of(finding.component_name)
                or version != (finding.component_version or '').strip()):
            continue
        verdict = session.query(NativeFindingAdvisoryVerdict).filter_by(finding_id=source.id).first()
        if verdict is None:
            verdict = SimpleNamespace(advisory_ids=[])
        feed = _feed_relations(session, source, verdict, 'maven', package, [finding.component_name], cache)
        relation = _relation(package.split(':')[-1].lower(), finding.component_name.split(':')[-1].lower(),
                             feed.get(finding.component_name))
        evidence.append({'package': package, 'version': version, 'relation': relation})
    return evidence


def _absent_description(target):
    """The description of an absent-package derived finding. Eager gettext (a stored sentence with names in it); the
    names come from stored component names and advisory ids, never scanner prose."""
    from flask_babel import gettext
    ids = sorted(target['source_finding_ids'])
    shown = ', '.join(f'#{fid}' for fid in ids[:_DESCRIPTION_IDS])
    if len(ids) > _DESCRIPTION_IDS:
        shown = f"{shown} {gettext('and %(num)s more', num=len(ids) - _DESCRIPTION_IDS)}"
    wrong = ', '.join(sorted(name for name in target['wrong_packages'] if name)) or gettext('another package')
    advisories = ', '.join(sorted(target['advisory_ids'])) or target['key']
    ranges = '; '.join(r for r in target['ranges'] if r) or gettext('every version')
    return (gettext('Derived finding. The scanner reported %(key)s only on %(wrong)s; the advisory (%(advisories)s) '
                    'names %(package)s, and %(package)s is in no scan of this project. The vulnerable range is '
                    '%(ranges)s. The version %(version)s is the version of %(wrong)s, taken for %(package)s because '
                    'both are in the same group and share a release train. This finding keeps the risk visible after '
                    'the advisory content check closed the finding on %(wrong)s.',
                    key=target['key'], wrong=wrong, advisories=advisories, package=target['package'], ranges=ranges,
                    version=target['version'])
            + '\n\n' + gettext('Derived from finding(s) %(ids)s.', ids=shown))


def _absent_mitigation(target):
    from flask_babel import gettext
    fix = relevant_fix(target['ecosystem'], target['version'], target['fixed_in'])
    if fix:
        head = gettext('Upgrade %(package)s to %(fix)s or later.', package=target['package'], fix=fix)
    elif target['fixed_in']:
        head = gettext('Upgrade %(package)s to a fixed version (%(fixed)s).', package=target['package'],
                       fixed=', '.join(target['fixed_in']))
    else:
        head = gettext('No fixed version of %(package)s is published for %(key)s yet.', package=target['package'],
                       key=target['key'])
    return head + ' ' + gettext('The package is in no scan of this project; its version is assumed from the finding '
                                'this was derived from.')


# -- creating them (daily, after the closing step) --------------------------------------------------------------------

def absent_closed_candidates(session):
    """(verdict, finding) pairs ADV-13 closed and still holds closed: a Maven finding with a mismatch or undecided name
    verdict, marked false positive by the content check (`auto_action = dismissed_fp`) on an `absent` result, not
    since reopened or replaced by a newer import. A finding ADV-13 would close but has not (the dry run counts those)
    is left out: its own record is still open, so nothing is erased."""
    from sqlalchemy import func
    from models.native import NativeFinding, NativeFindingAdvisoryVerdict
    from services import advisory_content_service as acs
    verdict = NativeFindingAdvisoryVerdict
    return (session.query(verdict, NativeFinding)
            .join(NativeFinding, NativeFinding.id == verdict.finding_id)
            .filter(verdict.verdict.in_(acs.CHECKED_VERDICTS), verdict.auto_action == acs.AUTO_DISMISSED,
                    verdict.content_result == acs.ABSENT, func.lower(verdict.ecosystem) == 'maven',
                    NativeFinding.false_p.is_(True), NativeFinding.mitigated.is_(None),
                    NativeFinding.derived_kind.is_(None))
            .order_by(NativeFinding.id).all())


def _absent_gate(verdict, now):
    """Why a closed finding's advisory data is not enough to open a derived finding, or None."""
    from services.advisory_content_service import ADVISORY_FRESHNESS, AUTO_DISMISS_IDENTITY_KINDS
    from services.advisory_verdict_service import verdict_identity_kind
    if verdict_identity_kind(verdict) not in AUTO_DISMISS_IDENTITY_KINDS:
        return REASON_IDENTITY_KIND
    as_of = verdict.advisory_data_as_of
    if as_of is None or now - _naive(as_of) > ADVISORY_FRESHNESS:
        return REASON_ADVISORY_STALE
    return None


def _existing_in_project(session, uids):
    """{(project id, uid): (finding id, derived_kind)}: a derived finding of any kind (withdrawn included) with that
    uid in any environment of the project. The absent-package finding is one per project, so a row in another
    environment than the one a target would be opened in counts."""
    from models.native import NativeEnvironment, NativeFinding, NativeTest
    if not uids:
        return {}
    rows = (session.query(NativeFinding.id, NativeFinding.unique_id_from_tool, NativeEnvironment.product_id,
                          NativeFinding.derived_kind)
            .join(NativeTest, NativeTest.id == NativeFinding.test_id)
            .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
            .filter(NativeFinding.derived_kind.in_(DERIVED_KINDS), NativeFinding.unique_id_from_tool.in_(sorted(uids)))
            .order_by(NativeFinding.id))
    found = {}
    for finding_id, uid, project_id, kind in rows:
        found.setdefault((project_id, uid), (finding_id, kind))
    return found


def evaluate_absent(session, items, *, now=None, cache=None):
    """One pass over the closed candidates: the derived findings they call for and the evidence to write.

    Returns {'targets': {(project id, uid): target}, 'marks': [(verdict, rows)], 'skipped': {reason: packages}}. A
    target carries what `build_derived_finding` and `open_target` read, one per project, package, version and CVE
    however many closed findings point at it; it is hosted in the environment of the lowest-numbered of them.
    Writes nothing."""
    from models.native import NativeEnvironment, NativeProject
    from services import advisory_content_service as acs
    from services.sla_service import SLAService
    now = now or _now()
    today = SLAService.today()
    cache = {} if cache is None else cache
    targets, marks, skipped, hosts = {}, [], {}, {}
    for verdict, finding in items:
        rows = _absent_rows(session, finding, verdict, cache)
        marks.append((verdict, rows))
        derivable = [r for r in rows if r['state'] == ABSENT_SAME_GROUP]
        if not derivable:
            continue
        key = (verdict.cve or finding.cve or finding.advisory_id or '').strip().upper()
        reason = REASON_NO_KEY if not key else _absent_gate(verdict, now)
        if reason:
            skipped[reason] = skipped.get(reason, 0) + len(derivable)
            continue
        project_id = acs._project_of(session, finding, cache)
        environment_id = acs._environment_of(session, finding, cache)
        ranges_by_package, patched_by_package = acs.advisory_ranges('maven', verdict.advisory_packages)
        for row in derivable:
            uid = derived_uid(key, 'maven', row['package'], row['version'])
            target = targets.get((project_id, uid))
            if target is None:
                target = targets[(project_id, uid)] = {
                    'kind': DERIVED_KIND_ABSENT, 'uid': uid, 'hash': derived_hash(uid), 'key': key,
                    'ecosystem': 'maven', 'package': row['package'], 'package_key': package_key('maven', row['package']),
                    'version': row['version'], 'fixed_in': sorted(set(patched_by_package.get(row['package'], []))),
                    'ranges': list(ranges_by_package.get(row['package'], [])),
                    'environment_id': environment_id, 'project_id': project_id,
                    'source_finding_ids': set(), 'source_test_ids': set(), 'wrong_packages': set(),
                    'advisory_ids': set(), 'severity': None, 'cvss': None, 'earliest_date': None,
                    # F5: the earliest ADV-13 closure of the sources: where the SLA starts.
                    'closed_at': None, 'existing_id': None, 'existing_kind': None, 'existing_withdrawn': False,
                    'relations': set(),
                }
            target['relations'].add(row['relation'])
            target['source_finding_ids'].add(finding.id)
            target['source_test_ids'].add(finding.test_id)
            target['wrong_packages'].add(finding.component_name or '')
            target['advisory_ids'].update(verdict.advisory_ids or [])
            if (project_id, uid) not in hosts or finding.id < hosts[(project_id, uid)][0]:
                hosts[(project_id, uid)] = (finding.id, environment_id)
            if _SEVERITY_RANK.get(finding.severity, -1) > _SEVERITY_RANK.get(target['severity'], -1):
                target['severity'] = finding.severity
            if finding.cvssv3_score is not None and (target['cvss'] is None or finding.cvssv3_score > target['cvss']):
                target['cvss'] = finding.cvssv3_score
            if finding.date and (target['earliest_date'] is None or finding.date < target['earliest_date']):
                target['earliest_date'] = finding.date
            closed_at = _naive(verdict.auto_action_at).date() if verdict.auto_action_at else today
            if target['closed_at'] is None or closed_at < target['closed_at']:
                target['closed_at'] = closed_at
    existing = _existing_in_project(session, {uid for (_project, uid) in targets})
    for target_key, target in targets.items():
        target['environment_id'] = hosts[target_key][1]
        target['existing_id'], kind = existing.get(target_key, (None, None))
        target['existing_kind'] = kind
        target['existing_withdrawn'] = kind in WITHDRAWN_KINDS
        target['environment_name'] = getattr(session.get(NativeEnvironment, target['environment_id']), 'name', None)
        target['project_name'] = getattr(session.get(NativeProject, target['project_id']), 'name', None)
    return {'targets': targets, 'marks': marks, 'skipped': skipped}


def mark_not_in_scan(verdict, rows):
    """Write `advisory_pkg_not_in_scan` on the verdict's per-package evidence item of every `not_in_scan` row, and take
    it off an item whose package is no longer one. Additive: nothing else of the evidence changes, and the content
    result is never touched. True when the evidence changed (nothing is committed)."""
    wanted = {row['package']: row for row in rows if row['state'] == ABSENT_OTHER_GROUP}
    items, changed = [], False
    for item in verdict.content_evidence or []:
        if isinstance(item, dict) and item.get('advisory_package'):
            row = wanted.get(item['advisory_package'])
            if row is not None:
                flag = {'package': row['package'], 'reason': row['reason']}
                if item.get(NOT_IN_SCAN_KEY) != flag:
                    item, changed = dict(item, **{NOT_IN_SCAN_KEY: flag}), True
            elif NOT_IN_SCAN_KEY in item:
                item, changed = {k: v for k, v in item.items() if k != NOT_IN_SCAN_KEY}, True
        items.append(item)
    if changed:
        verdict.content_evidence = items
    return changed


def _lock_project(session, project_id):
    from sqlalchemy import text
    session.execute(text('SELECT pg_advisory_xact_lock(:namespace, :project)'),
                    {'namespace': _PROJECT_LOCK_NAMESPACE, 'project': int(project_id)})


#: The most derived findings one run of `run_absent_package_pass` opens; None is no cap (the first sweep may open many).
#: User decision 2026-10-16: at most 100 per nightly run, so the first sweep does not open them all at once. What a capped run
#: leaves is counted in `capped` and opened by the next run.
ABSENT_CREATE_CAP = 100


def _refresh_existing(session, target, project_id, result):
    """ADV-28 review F2: a live candidate points at an absent-package derived finding that exists already.

    Its new source finding ids are merged into `derived_from_finding_ids` (a re-import replaces the source finding, and
    the lifecycle reads that list). When the lifecycle had closed it (mitigated, `closed_by_lifecycle`: a person's
    closure, a duplicate or a withdrawal is never reopened) and a source is closed by ADV-13 again, the same row is
    reopened, as the relocation lifecycle does: never a second row. Commits alone; a failure is counted and logged.
    """
    from models.native import NativeFinding
    from services.finding_state_service import transition_finding_status
    from utils.async_sync import trigger_finding_sync
    finding_id = target['existing_id']
    try:
        _lock_project(session, project_id)
        finding = session.get(NativeFinding, finding_id)
        if finding is None or finding.derived_kind != DERIVED_KIND_ABSENT:
            session.rollback()
            return
        have = [fid for fid in (finding.derived_from_finding_ids or []) if isinstance(fid, int)]
        merged = sorted(set(have) | set(target['source_finding_ids']))
        changed = merged != sorted(have)
        old_tags = list(finding.tags or [])
        relations = {tag[len(RELATION_TAG_PREFIX):] for tag in old_tags
                     if isinstance(tag, str) and tag.startswith(RELATION_TAG_PREFIX)}
        relations.update(target.get('relations') or ())
        new_tags = [tag for tag in old_tags if tag != VERSION_INFERRED_TAG
                    and not str(tag).startswith(RELATION_TAG_PREFIX)] + absent_relation_tags(relations)
        metadata_changed = new_tags != old_tags
        if metadata_changed:
            finding.tags = new_tags
        if changed:
            finding.derived_from_finding_ids = merged
            # The description names its sources: with a merged set it names the merged set, never fewer than the row has.
            finding.description = _absent_description({**target, 'source_finding_ids': merged})
        reopen = closed_by_lifecycle(session, finding)
        if reopen:
            reason = (f"{finding.component_name} {target['version']} is in no scan of the project, and a finding the "
                      f"advisory content check closed for {target['key']} points at it again: reopened by the "
                      f"advisory derived findings lifecycle.")
            ok, error = transition_finding_status(
                session, finding_id, 'active', True, actor=_actor(), actor_email=SYSTEM_ACTOR_EMAIL,
                actor_name=SYSTEM_ACTOR_NAME, reason=reason, commit=False)
            if not ok:
                raise RuntimeError(error)
        if not (changed or metadata_changed or reopen):
            session.rollback()
            return
        session.commit()
    except Exception:
        logger.exception('Absent-package derived findings: refreshing #%s failed', finding_id)
        session.rollback()
        result['failed'] += 1
        return
    result['merged'] += int(changed)
    if reopen:
        result['reopened'] += 1
        trigger_finding_sync(finding_id)


def run_absent_package_pass(session, *, settings=None, now=None):
    """ADV-28 part 7, daily, after ADV-13's closing step: for every finding the content check closed because the
    advisory's package is in no scan of its project, open the derived finding for that package where it can be named
    (same groupId, the closed finding's version) and write `advisory_pkg_not_in_scan` where it cannot.

    Nothing at all while `ADV_DERIVED_FINDINGS_ENABLED` is off (the dry run's `absent_package` count is all there is).
    Idempotent: a second run finds every target there (it merges new source ids into an existing row and reopens one
    the lifecycle closed, `_refresh_existing`). Never raises (the sweep it runs in goes on); a target that fails
    is counted and logged, and the next run tries it again. Each finding commits with its lifecycle event and audit row
    under the system actor; the closed findings themselves are not touched. Returns counts.
    """
    from services.sla_service import SLAService
    from utils.audit import forward_audit
    result = {'enabled': derived_enabled(settings), 'candidates': 0, 'targets': 0, 'created': 0, 'existing': 0,
              'failed': 0, 'evidence': 0, 'skipped': {}, 'born_in_breach': 0, 'by_severity': {}, 'finding_ids': [],
              'merged': 0, 'reopened': 0, 'capped': 0}
    if not result['enabled']:
        return result
    try:
        items = absent_closed_candidates(session)
        result['candidates'] = len(items)
        evaluation = evaluate_absent(session, items, now=now)
        result['skipped'] = evaluation['skipped']
        result['targets'] = len(evaluation['targets'])
        for verdict, rows in evaluation['marks']:
            if mark_not_in_scan(verdict, rows):
                result['evidence'] += 1
        session.commit()
    except Exception:
        logger.exception('Absent-package derived findings: the evaluation failed')
        session.rollback()
        result['failed'] += 1
        return result
    today = SLAService.today()
    for (project_id, uid), target in sorted(evaluation['targets'].items(), key=lambda item: repr(item[0])):
        if target['existing_id']:
            result['existing'] += 1
            if target['existing_kind'] == DERIVED_KIND_ABSENT:
                _refresh_existing(session, target, project_id, result)
            continue
        if ABSENT_CREATE_CAP is not None and result['created'] >= ABSENT_CREATE_CAP:
            result['capped'] += 1
            continue
        try:
            _lock_project(session, project_id)
            if _existing_in_project(session, {uid}).get((project_id, uid)):
                session.rollback()
                result['existing'] += 1
                continue
            finding, created, entry = open_target(session, target)
            deadline, severity = finding.sla_expiration_date, finding.severity
            session.commit()
        except Exception:
            logger.exception('Absent-package derived findings: opening %s failed', uid)
            session.rollback()
            result['failed'] += 1
            continue
        if not created:
            result['existing'] += 1
            continue
        forward_audit(entry)
        result['created'] += 1
        result['finding_ids'].append(finding.id)
        result['by_severity'][severity] = result['by_severity'].get(severity, 0) + 1
        if SLAService.deadline_breached(deadline, today):
            result['born_in_breach'] += 1
    logger.info('Absent-package derived findings: %s', {k: v for k, v in result.items() if k != 'finding_ids'})
    return result


# -- the lifecycle of the absent-package kind -----------------------------------------------------------------------------

def _real_package_findings(session, keys):
    """{CVE or advisory id: [(finding id, project id, names)]}: the open scanner findings that carry one of `keys`, with
    the names they could be the advisory package under (their component name, and the artifact their scanned file
    names). One query for every derived finding of a pass."""
    from sqlalchemy import func, or_
    from models.native import NativeEnvironment, NativeFinding, NativeTest
    from services.artifact_identity import differing_identity
    from services.findings_service import FindingsService
    if not keys:
        return {}
    rows = (session.query(NativeFinding, NativeEnvironment.product_id)
            .join(NativeTest, NativeTest.id == NativeFinding.test_id)
            .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
            .filter(NativeFinding.derived_kind.is_(None), FindingsService._robust_active_filter(),
                    NativeFinding.component_name.isnot(None),
                    or_(func.upper(func.trim(NativeFinding.cve)).in_(sorted(keys)),
                        func.upper(NativeFinding.resolved_cve).in_(sorted(keys)),
                        func.upper(NativeFinding.advisory_id).in_(sorted(keys))))
            .order_by(NativeFinding.id))
    index = {}
    for finding, project_id in rows:
        names = [finding.component_name]
        identity = differing_identity(finding)
        if identity is not None:
            names.append(identity['package'])
        for key in {(finding.cve or '').strip().upper(), (finding.resolved_cve or '').strip().upper(),
                    (finding.advisory_id or '').strip().upper()} & set(keys):
            index.setdefault(key, []).append((finding.id, project_id, names))
    return index


def _sources_still_closed(session, finding):
    """Whether any finding the derived one came from is still held closed by ADV-13: marked false positive by the
    content check, not reopened (by a person, or by the check itself), not closed by a newer import."""
    from models.native import NativeFinding, NativeFindingAdvisoryVerdict
    from services import advisory_content_service as acs
    ids = [fid for fid in (finding.derived_from_finding_ids or []) if isinstance(fid, int)]
    return bool(ids) and session.query(NativeFinding.id).join(
        NativeFindingAdvisoryVerdict, NativeFindingAdvisoryVerdict.finding_id == NativeFinding.id).filter(
        NativeFinding.id.in_(ids), NativeFinding.false_p.is_(True), NativeFinding.mitigated.is_(None),
        NativeFindingAdvisoryVerdict.auto_action == acs.AUTO_DISMISSED).first() is not None


def _outside_ranges(session, parsed, version, now):
    """Whether today's fresh advisory data puts `version` of the uid's package outside the vulnerable range by both
    comparators (the test `lifecycle_decision` uses for `out_of_range`). Unknown is False."""
    key, ecosystem, wanted, _derived_version = parsed
    adv09, adv13, fresh = _advisory_ranges(session, (key, ecosystem, wanted, version), now or _now())
    return bool(version) and fresh and adv09 is False and adv13 is False


def _scanned_versions(session, finding, project_id, cache):
    """The versions the finding's project scans of the derived finding's package (by its scanner name or its scanned
    file, open or closed findings alike: the rule `_absent_rows` uses), the project's own absent-package derived
    findings left out: they stand for the package being in no scan."""
    from services import advisory_content_service as acs
    own_derived = _own_absent_derived_ids(session, project_id, cache)
    _by_name, by_artifact = acs._project_packages(session, project_id, cache)
    artifact = acs.normalized_package_name(finding.component_name).split(':')[-1]
    return sorted({row['version'] for row in by_artifact.get(artifact, [])
                   if row['id'] not in own_derived and acs._names_package('maven', finding.component_name, [row['name']])})


def absent_lifecycle_decision(session, finding, *, now=None, cache=None):
    """What today's evidence says about one absent-package derived finding: (decision, detail).

    - `scanner_reports_it`: an open scanner finding of the same project carries the CVE on the advisory's package (by
      its name or by its scanned file): the real record arrived, so the derived finding closes as its duplicate;
    - `now_in_scan_fixed` (ADV-28 review F3): the project scans the advisory's package now, and every version of it
      that it scans is outside the advisory's ranges (fresh data, both comparators): the package is in a scan at a
      fixed version, so the derived finding closes as mitigated. A version inside the range without the CVE, one that
      cannot be compared, or stale data keeps it (that is `untracked_advisory_risk`'s ground, not ours);
    - `source_not_closed`: no finding it came from is closed by the content check any more (reopened by a person or by
      the check, or closed by a newer import): the derived finding closes as mitigated;
    - `keep`: none of these. Never `package_gone`: the package was never in a scan, so its leaving proves nothing. A
      finding with no recorded source, or an unreadable uid, is kept (unknown is not permission).
    """
    from models.native import NativeEnvironment, NativeFinding, NativeTest
    from services import advisory_content_service as acs
    cache = {} if cache is None else cache
    parsed = parse_uid(finding.unique_id_from_tool)
    if parsed is None:
        return LIFECYCLE_KEEP, {'why': 'unreadable uid'}
    key = parsed[0]
    if 'absent_real' not in cache:
        keys = {parsed_uid[0] for (uid,) in session.query(NativeFinding.unique_id_from_tool).filter(
            NativeFinding.derived_kind == DERIVED_KIND_ABSENT) if (parsed_uid := parse_uid(uid))}
        cache['absent_real'] = _real_package_findings(session, keys)
    project_key = ('absent_project', finding.test_id)
    if project_key not in cache:
        cache[project_key] = (session.query(NativeEnvironment.product_id)
                              .join(NativeTest, NativeTest.environment_id == NativeEnvironment.id)
                              .filter(NativeTest.id == finding.test_id).scalar())
    project_id = cache[project_key]
    for real_id, real_project, names in cache['absent_real'].get(key, []):
        if real_project == project_id and acs._names_package('maven', finding.component_name, names):
            return LIFECYCLE_SCANNER, {'scanner_finding_id': real_id}
    versions = _scanned_versions(session, finding, project_id, cache)
    if versions and all(_outside_ranges(session, parsed, version, now) for version in versions):
        return LIFECYCLE_FIXED, {'versions': versions}
    if finding.derived_from_finding_ids and not _sources_still_closed(session, finding):
        return LIFECYCLE_SOURCE, {}
    return LIFECYCLE_KEEP, {}


# -- the page: packages in no scan whose version is unknown ------------------------------------------------------------

def not_in_scan_rows(session, scope, *, project_id=None):
    """The Relocated risk page's third table: one row per (project, package the advisory names, CVE) that the content
    check found in no scan of the project and in another groupId than the finding's, so its version is unknown and no
    derived finding is opened (`advisory_pkg_not_in_scan` on the stored evidence of the findings ADV-13 holds closed).
    `scope` is `granted_project_scope`'s answer: None every project, a list only those, [] nothing."""
    from sqlalchemy import Text, cast
    from models.native import (
        NativeEnvironment, NativeFinding, NativeFindingAdvisoryVerdict, NativeProject, NativeTest,
    )
    from services import advisory_content_service as acs
    if scope is not None and not scope:
        return []
    verdict = NativeFindingAdvisoryVerdict
    query = (session.query(verdict, NativeFinding, NativeProject)
             .join(NativeFinding, NativeFinding.id == verdict.finding_id)
             .join(NativeTest, NativeTest.id == NativeFinding.test_id)
             .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
             .join(NativeProject, NativeProject.id == NativeEnvironment.product_id)
             .filter(verdict.auto_action == acs.AUTO_DISMISSED, NativeFinding.false_p.is_(True),
                     cast(verdict.content_evidence, Text).like(f'%{NOT_IN_SCAN_KEY}%')))
    if scope is not None:
        query = query.filter(NativeProject.id.in_(list(scope)))
    if project_id is not None:
        query = query.filter(NativeProject.id == project_id)
    groups = {}
    for row_verdict, finding, project in query.order_by(NativeProject.name, NativeFinding.id):
        key = (row_verdict.cve or finding.cve or finding.advisory_id or '').strip().upper()
        for item in row_verdict.content_evidence or []:
            flag = item.get(NOT_IN_SCAN_KEY) if isinstance(item, dict) else None
            if not isinstance(flag, dict):
                continue
            group = groups.setdefault((project.id, flag.get('package'), key), {
                'project_id': project.id, 'project_name': project.name, 'package': flag.get('package'), 'key': key,
                'reason': flag.get('reason'), 'findings': []})
            if all(f['id'] != finding.id for f in group['findings']):
                group['findings'].append({'id': finding.id, 'component_name': finding.component_name,
                                          'component_version': finding.component_version,
                                          'severity': finding.severity})
    rows = sorted(groups.values(), key=lambda g: (g['project_name'] or '', g['package'] or '', g['key']))
    for group in rows:
        group['finding_count'] = len(group['findings'])
        group['shown_findings'] = group['findings'][:VIEW_FINDINGS_PER_ROW]
    return rows


# -- the dry run (phase 3) -------------------------------------------------------------------------------------------------

def _target_row(target):
    return {'project': target['project_name'], 'environment': target['environment_name'],
            'package': target['package'], 'version': target['version'], 'key': target['key'],
            'severity': target['severity'], 'wrong_findings': len(target['source_finding_ids']),
            'scans': sorted(target['source_test_ids']), 'existing_id': target['existing_id'],
            'earliest_date': target['earliest_date'].isoformat() if target['earliest_date'] else None}


def adv13_effect(session, evaluation):
    """What ADV-13's closing would say, before and after the new derived findings exist, for the open findings with
    an `absent` content result in the projects they land in. Read-only: the derived findings are added to the
    project index ADV-13 reads (`_project_packages`) as rows that carry their CVE, nothing is written.

    Returns {'findings': n, 'before': {outcome: n}, 'after': {outcome: n}, 'changed': n}; an outcome is a
    `dismissal_blocker` reason, or `would_close`.
    """
    from models.native import NativeEnvironment, NativeFinding, NativeFindingAdvisoryVerdict, NativeTest
    from services import advisory_content_service as acs
    from services.findings_service import FindingsService
    new = [t for t in evaluation['targets'].values() if not t['existing_id']]
    project_ids = sorted({t['project_id'] for t in new})
    summary = {'findings': 0, 'before': {}, 'after': {}, 'changed': 0}
    if not project_ids:
        return summary
    cache_before, cache_after = {}, {}
    for number, target in enumerate(new, start=1):
        by_name, by_artifact = acs._project_packages(session, target['project_id'], cache_after)
        normalized = acs.normalized_package_name(target['package'])
        is_cve = target['key'].startswith('CVE-')
        row = {'id': -number, 'name': target['package'], 'version': target['version'],
               'cves': {target['key']} if is_cve else set(), 'advisory_id': '' if is_cve else target['key']}
        by_name.setdefault(normalized, []).append(row)
        by_artifact.setdefault(normalized.split(':')[-1], []).append(row)
    rows = (session.query(NativeFindingAdvisoryVerdict, NativeFinding)
            .join(NativeFinding, NativeFinding.id == NativeFindingAdvisoryVerdict.finding_id)
            .join(NativeTest, NativeTest.id == NativeFinding.test_id)
            .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
            .filter(NativeEnvironment.product_id.in_(project_ids),
                    NativeFindingAdvisoryVerdict.verdict.in_(acs.CHECKED_VERDICTS),
                    NativeFindingAdvisoryVerdict.content_result == acs.ABSENT,
                    FindingsService._robust_active_filter())
            .order_by(NativeFinding.id)).all()
    for verdict, finding in rows:
        before = acs.dismissal_blocker(session, finding, verdict, cache=cache_before) or 'would_close'
        after = acs.dismissal_blocker(session, finding, verdict, cache=cache_after) or 'would_close'
        summary['findings'] += 1
        summary['before'][before] = summary['before'].get(before, 0) + 1
        summary['after'][after] = summary['after'].get(after, 0) + 1
        if before != after:
            summary['changed'] += 1
    return summary


def dry_run_summary(session, *, now=None, evaluation=None, sample_size=SAMPLE_SIZE):
    """What creating the derived findings would do now, whether or not the switch is on. Writes nothing.

    - `wrong_findings`: the open mismatches ADV-09 holds open (affected_untracked or unknown); `covered`: those that
      would point at a new derived finding; `refused`: the rest by reason (`already_derived` among them);
    - `derived_new` / `derived_existing`: derived findings, one per (environment, uid); `per_scan` and `per_project`:
      the (scan or project, package, version, CVE) counts the plan's Q2 measured;
    - `born_in_breach`: new derived findings whose deadline is already past (in practice the relocation kind: the
      absent-package kind's SLA starts on the day it is made); `kev`: new ones on a KEV CVE;
    - `adv13`: ADV-13's closing outcomes before and after, for the projects they land in (`adv13_effect`);
    - `sample`: up to `sample_size` derived findings, new first.
    """
    from models.native import NativeProject, NativeVulnIntel
    from services.sla_service import SLAService
    now = now or _now()
    evaluation = evaluation if evaluation is not None else evaluate(session, now=now)
    targets = list(evaluation['targets'].values())
    new = [t for t in targets if not t['existing_id']]
    refused = {}
    for entry in evaluation['findings']:
        if entry['reason'] is not None:
            refused[entry['reason']] = refused.get(entry['reason'], 0) + 1
    eligible = [(entry, p) for entry in evaluation['findings'] for p in entry['pointers'] if p['reason'] is None]
    born_in_breach, projects = 0, {}
    today = SLAService.today()
    for target in new:
        project = projects.get(target['project_id']) or session.get(NativeProject, target['project_id'])
        projects[target['project_id']] = project
        deadline = build_derived_finding(session, target, project).sla_expiration_date
        if SLAService.deadline_breached(deadline, today):
            born_in_breach += 1
    kev_keys = {t['key'] for t in new if t['key'].startswith('CVE-')}
    kev = set()
    if kev_keys:
        kev = {cve for (cve,) in session.query(NativeVulnIntel.cve)
               .filter(NativeVulnIntel.cve.in_(sorted(kev_keys)), NativeVulnIntel.kev_listed.is_(True))}
    ordered = sorted(targets, key=lambda t: (bool(t['existing_id']), t['project_name'] or '', t['environment_name'] or '',
                                             t['package_key'], t['version'], t['key']))
    return {
        'computed_at': now.isoformat(),
        'enabled': derived_enabled(),
        'wrong_findings': len(evaluation['findings']),
        'covered': sum(1 for entry in evaluation['findings'] if entry['reason'] is None),
        'refused': refused,
        'derived_new': len(new),
        'derived_existing': len(targets) - len(new),
        'per_scan': len({(entry['test'].id, p['key'], p['package_key'], p['version']) for entry, p in eligible}),
        'per_project': len({(entry['project'].id, p['key'], p['package_key'], p['version']) for entry, p in eligible}),
        'born_in_breach': born_in_breach,
        'kev': sum(1 for t in new if t['key'] in kev),
        'adv13': adv13_effect(session, evaluation),
        'sample': [_target_row(t) for t in ordered[:sample_size]],
    }

