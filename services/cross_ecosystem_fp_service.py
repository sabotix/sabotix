"""ADV-29: a Dependency-Check finding whose CVE's advisories name packages of other ecosystems only, closed by a rule.

Dependency-Check matches a component to a CVE by an NVD CPE name, often through one word of the package's name (the
PyPI package `pyyaml-env-tag` matched the Go library `github.com/dhowden/tag`). ADV-19 recognises the case: every local
advisory of the CVE names packages of other ecosystems and none of the finding's own, so the verdict stays
`no_local_advisory` and its stored `named_package_status` carries the candidate (`reason='cross_ecosystem'`). Until
ADV-29 nothing closed it but a person (ADV-19 K2). This rule closes it, behind its own switch, which is off. Plan:
internal plan ADV-29 (user decisions K1, K2, K3, K7 of 2026-10-18; K4, K5, K6, K8 are
the organizer's, as recommended).

One rule, `decide`, used by every path (the shape ADV-25 set; services/kernel_header_fp_service.py):
- the live path: `run_cross_ecosystem_pass`, from the nightly threat intel chain (`run_cross_ecosystem_sweep`, right
  after the content sweep, which writes the same verdict rows) and after an import (the thread of
  `advisory_verdict_service.trigger_advisory_verdict_evaluation`, after its verdict, content and CPE steps);
- the first run: the RETRO-01 kind `cross_ecosystem_fp` (services/retro_cross_ecosystem_fp.py), with a preview, a typed
  count and an undo. That kind works whether or not the switch is on.

The verdict is never touched: it stays `no_local_advisory`, so the content check, the AI false-positive gate and the CPE
check see what they saw before. The rule writes neither `human_action` (ADV-06's record of people) nor `auto_action`
(ADV-13's column). What it closed is the false positive in force whose `false_positive` lifecycle event names its system
actor (`rule_closures`); no column of its own, no migration.

It reopens what it closed (`reopen_reason`) when the candidate is gone (an advisory of the finding's own ecosystem
arrived, or the CVE's advisories left the table), the CVE enters KEV or the finding becomes urgent, the named package's
risk would be left on no finding, or the switch is off and was turned off after the closure (K6). A person who reopens
a closure wins: it is recorded as their disagreement (`note_false_positive_withdrawn`, K8) and the rule never closes it
again (`human_action`, `fp_withdrawn`); neither after an admin undid a retroactive run that closed it (`run_undone`).
"""
import logging
from datetime import datetime, timezone
from types import SimpleNamespace

from sqlalchemy import and_, func, or_

from services.threat_intel_service import BLOCK_VERIFIED
from services.advisory_intel_sources import feed_rows

logger = logging.getLogger(__name__)

SETTING_KEY = 'ADV_CROSS_ECOSYSTEM_AUTO_FP_ENABLED'
SYSTEM_ACTOR_NAME = 'Cross-ecosystem advisory rule'
SYSTEM_ACTOR_EMAIL = 'cross-ecosystem-fp@secops.local'
#: Every bundle this rule creates is named with this prefix and the finding's id.
FP_NAME_PREFIX = 'Auto FP: cross-ecosystem advisory'
NOTE_PREFIX = 'Automatically marked as False Positive'
SWEEP_JOB_NAME = 'cross_ecosystem_auto_fp'
SWEEP_CLAIM_NAME = 'cross_ecosystem_auto_fp_job'

#: K2: the scanner whose CPE-name matching the rule is about. Package-matching scanners (Trivy, OSV, pip-audit...) name
#: the package an advisory names, so "the advisory is only in another ecosystem" there is far more often a gap in
#: this installation's advisory table than a wrong match (ADV-19's crates.io findings were a sync gap, ADV-20).
SCANNER_TAG = 'dependency-check'
#: K3: an ecosystem other ecosystems vendor (a JavaScript package inside a Maven webjar, a NuGet or PyPI static file),
#: and the Maven groups that repackage another ecosystem's code. A CVE whose advisory names npm only can be real for
#: a Maven artifact.
VENDORED_ECOSYSTEMS = frozenset({'npm'})
REPACKAGED_MAVEN_GROUP_PREFIX = 'org.webjars'
CRITICAL = 'Critical'

#: The CPE check's results the rule reads (`cpe_check_service`): `supported` blocks; `suspect` does not in this version
#: (the preview counts it, so a later release can decide on the numbers).
CPE_SUPPORTED = 'supported'
CPE_SUSPECT = 'suspect'

# Refusal reason codes (the RETRO-01 preview counts them). Scope first, then blockers, then people.
REASON_GONE = 'gone'
REASON_NOT_OPEN = 'not_open'
REASON_NO_VERDICT_ROW = 'no_verdict_row'
REASON_NOT_CANDIDATE = 'not_candidate'
REASON_ROW_NOT_JUDGED = 'row_not_judged'
REASON_NOT_CVE_IDENTITY = 'not_cve_identity'
REASON_NOT_CPE_SCANNER = 'not_cpe_matched_scanner'
REASON_ECOSYSTEM_NOT_SYNCED = 'ecosystem_not_synced'
REASON_ECOSYSTEM_NO_FRESH_ROWS = 'ecosystem_no_fresh_advisories'
REASON_VENDORED = 'vendored_ecosystem_named'
REASON_REPACKAGED = 'repackaged_artifact'
REASON_CRITICAL = 'critical'
REASON_KEV_OR_URGENT = 'kev_or_urgent'
REASON_INTEL_UNAVAILABLE = 'intel_unavailable'
REASON_RISK_WOULD_BE_UNTRACKED = 'risk_would_be_untracked'
REASON_RISK_UNTRACKED_IN_PROJECT = 'risk_untracked_in_project'
REASON_ADVISORY_STALE = 'advisory_stale'
REASON_CONTENT_CARRIES_CODE = 'content_carries_code'
REASON_CPE_SUPPORTED = 'cpe_supported'
REASON_PACKAGE_CONFIRMED = 'package_confirmed'
REASON_HUMAN_ACTION = 'human_action'
REASON_HUMAN_ASSESSMENT = 'human_assessment'
#: AUTOCLOSE-VERIFIED-01: a person verified the finding (`threat_intel_service.verified_blocker`).
REASON_VERIFIED = BLOCK_VERIFIED
REASON_FP_WITHDRAWN = 'fp_withdrawn'
REASON_RUN_UNDONE = 'run_undone'

# Why a finding the rule closed is reopened.
REOPEN_NO_LONGER_CANDIDATE = 'no_longer_candidate'
REOPEN_KEV_OR_URGENT = 'kev_or_urgent'
REOPEN_RISK_UNTRACKED = 'risk_untracked'
REOPEN_SWITCHED_OFF = 'switched_off'
REOPEN_REASONS = {
    REOPEN_NO_LONGER_CANDIDATE: ("The CVE's advisories no longer name other ecosystems only: the cross-ecosystem "
                                 "advisory rule (ADV-29) no longer applies; the finding is open again."),
    REOPEN_KEV_OR_URGENT: ('The CVE is now in CISA KEV or the finding is urgent: the cross-ecosystem advisory rule '
                           '(ADV-29) never closes those.'),
    REOPEN_RISK_UNTRACKED: ('The risk of the package the advisories name would now be left on no finding: the '
                            'cross-ecosystem advisory rule (ADV-29) leaves it to people.'),
    REOPEN_SWITCHED_OFF: 'The cross-ecosystem advisory rule (ADV-29) was switched off; what it closed is open again.',
}
#: The note a person's reopening leaves on the verdict row (K8), as ADV-13's does for its own closures.
HUMAN_REOPEN_NOTE = 'Reopened a finding the cross-ecosystem advisory rule had closed.'

#: The words of the justification's last sentence, kept in one place (the card's sentence says the same in short).
_NEVER_CLOSED = ('KEV and urgent findings, Critical findings and findings a person decided on are never closed by '
                 'this rule.')


def _now():
    return datetime.now(timezone.utc)


def _naive(value):
    if value is None:
        return None
    return value.astimezone(timezone.utc).replace(tzinfo=None) if value.tzinfo else value


def actor():
    from utils.audit import system_actor
    return system_actor(SYSTEM_ACTOR_NAME, email=SYSTEM_ACTOR_EMAIL)


def fp_name(finding_id):
    return f'{FP_NAME_PREFIX}, finding #{finding_id}'


def rule_enabled(settings=None) -> bool:
    from services.setting_registry import default_of
    from services.settings_service import SettingsService, parse_bool
    settings = settings or SettingsService()
    return parse_bool(settings.get(SETTING_KEY), default_of(SETTING_KEY), key=SETTING_KEY)


def ensure_system_user(session):
    """The rule's NativeAppUser, created on first use and committed: the bundle names it as its author. The FP path
    runs with commit=False, which never creates a user."""
    from services.finding_state_service import _resolve_user_id
    user_id = _resolve_user_id(session, SYSTEM_ACTOR_EMAIL, SYSTEM_ACTOR_NAME, commit=True)
    session.commit()
    return user_id


# -- memo helpers ---------------------------------------------------------------------------------------------------------

_MISSING = object()


def _prefetched(memo, key):
    """A fact `prefetch` stored for one finding, or `_MISSING`. Never stored lazily: a finding's state changes with
    its decision, and only the prefetch knows when its read was made."""
    return _MISSING if memo is None else memo.get(key, _MISSING)


def _cache(memo):
    """The dict `advisory_content_service` keeps its project index in, for one pass (a fresh one without a memo)."""
    return {} if memo is None else memo.setdefault('project_cache', {})


def _verdict_row(session, finding_id, memo=None):
    """The finding's stored verdict row, or None. From the memo's prefetch when it holds it; the row is the ORM
    instance of the session, so a `_lock_for_closing` before the decision has refreshed it."""
    from models.native import NativeFindingAdvisoryVerdict
    known = _prefetched(memo, ('row', finding_id))
    if known is not _MISSING:
        return known
    return session.get(NativeFindingAdvisoryVerdict, finding_id)


def _is_open(session, finding_id, memo=None) -> bool:
    from models.native import NativeFinding
    from services.findings_service import FindingsService
    known = _prefetched(memo, ('open', finding_id))
    if known is not _MISSING:
        return known
    return session.query(NativeFinding.id).filter(
        NativeFinding.id == finding_id, FindingsService._robust_active_filter()).first() is not None


def _synced_ecosystems(memo=None):
    """The canonical ecosystems the advisory download is set to: the ones whose table rows say something when none
    of them is the finding's own."""
    from services.advisory_ecosystems import canonical_set
    from services.setting_registry import default_of
    from services.settings_service import SettingsService

    def read():
        return canonical_set(str(SettingsService().get('VULN_INTEL_ADVISORY_ECOSYSTEMS')
                                 or default_of('VULN_INTEL_ADVISORY_ECOSYSTEMS')))
    if memo is None:
        return read()
    if 'synced' not in memo:
        memo['synced'] = read()
    return memo['synced']


def _ecosystem_variants(canonical):
    """The spellings `n_advisory_intel.ecosystem` may carry for a canonical ecosystem: the canonical (OSV, lower case)
    name, OSV's own spelling of it and the GitHub names that map to it (`advisory_ecosystems`)."""
    from services.advisory_ecosystems import github_aliases, osv_ecosystem_name
    variants = {canonical, osv_ecosystem_name(canonical)}
    variants.update(alias for alias, target in github_aliases() if target == canonical)
    return sorted(str(v) for v in variants if v)


def _ecosystem_has_fresh_rows(session, canonical, memo=None) -> bool:
    """Whether `n_advisory_intel` holds a row of this ecosystem updated within `ADVISORY_FRESHNESS`.

    The rule's evidence is an absence (the CVE has no advisory of the finding's own ecosystem). That says something only
    when the table really carries that ecosystem: one added to the setting whose first download failed, or one the intel
    feed does not cover, would otherwise make every Dependency-Check finding there a candidate. One indexed `EXISTS` per
    ecosystem and pass (the sync touches `updated_at` of every row it upserts, so a working sync leaves fresh rows)."""
    from models.native import NativeAdvisoryIntel
    from services import advisory_content_service as acs
    key = ('ecosystem_fresh', canonical)
    if memo is not None and key in memo:
        return memo[key]
    cutoff = _now().replace(tzinfo=None) - acs.ADVISORY_FRESHNESS
    found = session.query(NativeAdvisoryIntel.id).filter(
        NativeAdvisoryIntel.ecosystem.in_(_ecosystem_variants(canonical)),
        NativeAdvisoryIntel.updated_at >= cutoff, feed_rows()).first() is not None
    if memo is not None:
        memo[key] = found
    return found


# -- the one rule -----------------------------------------------------------------------------------------------------------

def _tags(finding):
    return {str(tag).strip().lower() for tag in (finding.tags or [])}


def _named_ecosystems(row, status):
    from services.advisory_ecosystems import canonical_ecosystem
    named = {canonical_ecosystem(e) for e in (status.get('ecosystems') or [])}
    named |= {canonical_ecosystem(p.get('canonical_ecosystem') or p.get('ecosystem'))
              for p in (row.advisory_packages or [])}
    return sorted(e for e in named if e)


def _is_repackaged(finding):
    """Whether the artifact is another ecosystem's code repackaged as a Maven one (`org.webjars*`, K3), whatever
    ecosystem the advisories name: by the scanner's name, the package it resolves to, the scanned file's own
    coordinate, or a webjars path."""
    from services.artifact_identity import differing_identity
    from services.no_fix_auto_ra_service import resolve_ecosystem_and_package
    names = [finding.component_name]
    _eco, package, _override = resolve_ecosystem_and_package(finding)
    names.append(package)
    identity = differing_identity(finding)
    if identity is not None:
        names.append(identity.get('package'))
    prefix = REPACKAGED_MAVEN_GROUP_PREFIX
    if any((name or '').strip().lower().startswith(prefix) for name in names):
        return True
    return '/webjars/' in (finding.file_path or '').replace('\\', '/').lower()


def scope_refusal(session, finding, memo=None):
    """Whether the finding is the rule's case at all, before any blocker: its reason code, or None."""
    from services.advisory_verdict_service import cross_ecosystem_candidate, verdict_identity_kind
    from services.advisory_ecosystems import canonical_ecosystem
    if finding is None:
        return REASON_GONE
    if not _is_open(session, finding.id, memo):
        return REASON_NOT_OPEN
    row = _verdict_row(session, finding.id, memo)
    if row is None:
        return REASON_NO_VERDICT_ROW
    status = cross_ecosystem_candidate(row)
    if status is None:
        # A row stored before ADV-19 (names advisory packages, no status yet): the sweep writes it tonight.
        if row.verdict == 'no_local_advisory' and row.advisory_packages and row.named_package_status is None:
            return REASON_ROW_NOT_JUDGED
        return REASON_NOT_CANDIDATE
    if verdict_identity_kind(row) != 'cve':
        return REASON_NOT_CVE_IDENTITY
    if SCANNER_TAG not in _tags(finding):
        return REASON_NOT_CPE_SCANNER
    own = canonical_ecosystem(row.ecosystem)
    if own not in _synced_ecosystems(memo):
        return REASON_ECOSYSTEM_NOT_SYNCED
    if not _ecosystem_has_fresh_rows(session, own, memo):
        return REASON_ECOSYSTEM_NO_FRESH_ROWS
    if VENDORED_ECOSYSTEMS & set(_named_ecosystems(row, status)):
        return REASON_VENDORED
    if _is_repackaged(finding):
        return REASON_REPACKAGED
    if _is_critical(finding):
        return REASON_CRITICAL
    return None


def _is_critical(finding) -> bool:
    return (finding.severity or '').strip().lower() == CRITICAL.lower()


def scope_note(finding, status):
    """The reason code of the first static scope refusal that a finding page can read without a query (the scanner,
    npm named, a repackaged artifact, Critical), or None. The candidate card says what the rule does only for a
    candidate none of these keeps with a person. The ecosystem checks, the blockers and people's decisions are not here:
    they need the database (`decide`)."""
    if SCANNER_TAG not in _tags(finding):
        return REASON_NOT_CPE_SCANNER
    if VENDORED_ECOSYSTEMS & set(status.get('ecosystems') or ()):
        return REASON_VENDORED
    if _is_repackaged(finding):
        return REASON_REPACKAGED
    if _is_critical(finding):
        return REASON_CRITICAL
    return None


def blocker_refusal(session, finding, memo=None):
    """What leaves the finding to people although it is the rule's case: KEV and urgent (`kev_or_urgent_blocker`, the
    rule every automatic close shares), a risk that would be left on no finding, advisory data that is not fresh, and
    the three signals that say the match may be right (the content check, the CPE check, a package-level
    confirmation)."""
    from services import advisory_content_service as acs
    from services.advisory_verdict_service import blocks_fp_agreement
    from services.cpe_package_confirmation import package_confirmation
    from services.threat_intel_service import BLOCK_INTEL_UNAVAILABLE, kev_or_urgent_blocker
    from services.advisory_identity import effective_cve
    row = _verdict_row(session, finding.id, memo)
    status = row.named_package_status
    intel_map = _prefetched(memo, 'intel_map')
    cve = effective_cve(finding)
    if intel_map is _MISSING or (cve and cve not in intel_map.built_for):
        # No prefetch, or a CVE it was not built from: the map says "no row" only for CVEs it was built from.
        intel_map = None
    blocker = kev_or_urgent_blocker(finding, session=session, vuln_intel_map=intel_map)
    if blocker is not None:
        return REASON_INTEL_UNAVAILABLE if blocker == BLOCK_INTEL_UNAVAILABLE else REASON_KEV_OR_URGENT
    if blocks_fp_agreement(status):
        return REASON_RISK_WOULD_BE_UNTRACKED
    if acs.untracked_risk_in_ecosystems(session, finding, row, _named_ecosystems(row, status), _cache(memo)):
        return REASON_RISK_UNTRACKED_IN_PROJECT
    as_of = row.advisory_data_as_of
    if as_of is None or _now().replace(tzinfo=None) - _naive(as_of) > acs.ADVISORY_FRESHNESS:
        return REASON_ADVISORY_STALE
    if row.content_result in (acs.CARRIES_CODE, acs.PARTIAL_RESULT):
        return REASON_CONTENT_CARRIES_CODE
    if row.cpe_result == CPE_SUPPORTED:
        return REASON_CPE_SUPPORTED
    if package_confirmation(session, finding):
        return REASON_PACKAGE_CONFIRMED
    return None


def _withdrawn_filter():
    from models.native import NativeFindingLifecycleEvent
    return and_(NativeFindingLifecycleEvent.old_state == 'false_positive',
                NativeFindingLifecycleEvent.new_state != 'false_positive',
                or_(NativeFindingLifecycleEvent.actor_email.is_(None),
                    NativeFindingLifecycleEvent.actor_email != SYSTEM_ACTOR_EMAIL))


def fp_ever_withdrawn(session, finding_id, memo=None) -> bool:
    """Whether anyone but this rule ever took the finding out of a false positive (ADV-13's sticky rule)."""
    from models.native import NativeFindingLifecycleEvent
    known = _prefetched(memo, ('withdrawn', finding_id))
    if known is not _MISSING:
        return known
    return session.query(NativeFindingLifecycleEvent.id).filter(
        NativeFindingLifecycleEvent.finding_id == finding_id, _withdrawn_filter()).first() is not None


def _undone_filter():
    from models.retro import ITEM_UNDONE, RetroRun, RetroRunItem
    from services.retro_cross_ecosystem_fp import KIND_KEY
    return and_(RetroRunItem.state == ITEM_UNDONE, RetroRun.kind == KIND_KEY)


def run_undone(session, finding_id, memo=None) -> bool:
    """Whether an admin undid a retroactive run of this rule that had closed the finding."""
    from models.retro import RetroRun, RetroRunItem
    known = _prefetched(memo, ('undone', finding_id))
    if known is not _MISSING:
        return known
    return session.query(RetroRunItem.id).join(RetroRun, RetroRun.id == RetroRunItem.run_id).filter(
        RetroRunItem.finding_id == finding_id, _undone_filter()).first() is not None


def human_refusal(session, finding, memo=None):
    """A decision a person made about this finding, which the rule does not override (ADV-06, item 5)."""
    from models.dashboard import AIReview
    from services.threat_intel_service import verified_blocker
    if verified_blocker(finding):
        return REASON_VERIFIED
    row = _verdict_row(session, finding.id, memo)
    if row is not None and row.human_action:
        return REASON_HUMAN_ACTION
    assessed = _prefetched(memo, ('assessed', finding.id))
    if assessed is _MISSING:
        assessed = session.query(AIReview.id).filter(AIReview.finding_id == finding.id,
                                                     AIReview.human_assessment.isnot(None)).first() is not None
    if assessed:
        return REASON_HUMAN_ASSESSMENT
    if fp_ever_withdrawn(session, finding.id, memo):
        return REASON_FP_WITHDRAWN
    if run_undone(session, finding.id, memo):
        return REASON_RUN_UNDONE
    return None


def decide(session, finding, memo=None):
    """(eligible, reason code): may the rule mark this finding false positive now? The one rule of every path.

    In order: it is the rule's case (`scope_refusal`), nothing leaves it to people (`blocker_refusal`), and no person
    decided otherwise (`human_refusal`). `memo` is a dict kept for one pass: what `prefetch` read for the findings it
    covered, the project index and the synced ecosystems. None or `{}` asks the database every time. The AI review's
    verdict and confidence are never read (K4); the CPE check only blocks (K5).
    """
    reason = (scope_refusal(session, finding, memo) or blocker_refusal(session, finding, memo)
              or human_refusal(session, finding, memo))
    return (reason is None), reason


#: Ids per prefetch statement; one statement a sane size, and far above the production candidate set (64).
PREFETCH_CHUNK = 10000


def prefetch(session, finding_ids, memo, *, include_open=True):
    """Read the facts `decide` needs for `finding_ids` in a few statements and store them in `memo`: each finding's
    verdict row (with the CPE check's columns), whether it is open, a person's assessment of its AI review, whether
    anyone reopened it, whether an admin undid a run for it, and the threat intel of its CVE.

    `include_open=False` leaves "is it open" to `decide`: a caller that locks each finding first (the live pass) must
    read the state after its lock, not before. The answers are the ones `decide`'s own queries give.
    """
    from sqlalchemy.orm import undefer_group
    from models.dashboard import AIReview
    from models.native import NativeFinding, NativeFindingAdvisoryVerdict, NativeFindingLifecycleEvent, NativeVulnIntel
    from models.retro import RetroRun, RetroRunItem
    from services.advisory_identity import effective_cve
    from services.cpe_check_service import CPE_COLUMN_GROUP
    from services.findings_service import FindingsService
    from services.threat_intel_service import _IntelMap
    from utils.bulk_sql import chunked

    class _PrefetchedIntel(_IntelMap):
        """`n_vuln_intel` rows for `built_for` CVEs: a miss there means "no row" only for a CVE in that set."""

        built_for = frozenset()

    ids = sorted(set(finding_ids))
    if not ids:
        return memo
    memo.setdefault('all_ids', set()).update(ids)
    covered, cves, open_ids = set(), set(), set()
    for part in chunked(ids, PREFETCH_CHUNK):
        rows = session.query(NativeFinding.id, NativeFinding.cve, NativeFinding.resolved_cve,
                             FindingsService._robust_active_filter()).filter(NativeFinding.id.in_(part)).all()
        for finding_id, cve, resolved_cve, is_open in rows:
            covered.add(finding_id)
            effective = effective_cve({'cve': cve, 'resolved_cve': resolved_cve})
            if effective:
                cves.add(effective)
            if is_open:
                open_ids.add(finding_id)

    def flagged(query_for):
        """Ids among `covered` that `query_for(part)` returns, as a set."""
        found = set()
        for part in chunked(sorted(covered), PREFETCH_CHUNK):
            found.update(finding_id for (finding_id,) in query_for(part))
        return found

    verdict_rows = {}
    for part in chunked(sorted(covered), PREFETCH_CHUNK):
        for row in (session.query(NativeFindingAdvisoryVerdict)
                    .options(undefer_group(CPE_COLUMN_GROUP))
                    .filter(NativeFindingAdvisoryVerdict.finding_id.in_(part))):
            verdict_rows[row.finding_id] = row
    assessed = flagged(lambda part: session.query(AIReview.finding_id).filter(
        AIReview.finding_id.in_(part), AIReview.human_assessment.isnot(None)).distinct())
    withdrawn = flagged(lambda part: session.query(NativeFindingLifecycleEvent.finding_id).filter(
        NativeFindingLifecycleEvent.finding_id.in_(part), _withdrawn_filter()).distinct())
    undone = flagged(lambda part: session.query(RetroRunItem.finding_id).join(
        RetroRun, RetroRun.id == RetroRunItem.run_id).filter(RetroRunItem.finding_id.in_(part),
                                                             _undone_filter()).distinct())

    intel = _PrefetchedIntel()
    intel.built_for = frozenset(cves)
    try:
        for part in chunked(sorted(cves), PREFETCH_CHUNK):
            intel.update({row.cve: row for row in session.query(NativeVulnIntel).filter(NativeVulnIntel.cve.in_(part))})
    except Exception:
        # The same answer a failed single lookup gives: no row, and `lookup_failed` (nothing closes).
        logger.warning('Cross-ecosystem rule: the threat intel prefetch failed', exc_info=True)
        session.rollback()
        intel = _PrefetchedIntel()
        intel.built_for = frozenset(cves)
        intel.failed = True
    memo['intel_map'] = intel

    for finding_id in covered:
        if include_open:
            memo[('open', finding_id)] = finding_id in open_ids
        memo[('row', finding_id)] = verdict_rows.get(finding_id)
        memo[('assessed', finding_id)] = finding_id in assessed
        memo[('withdrawn', finding_id)] = finding_id in withdrawn
        memo[('undone', finding_id)] = finding_id in undone
    return memo


def candidate_ids(session, finding_ids=None):
    """Open findings whose verdict row carries the cross-ecosystem candidate, by id. `decide` judges each.

    The JSON read is the workbench filter's (`FindingsService._build_findings_query`, `cross_ecosystem_candidate`)."""
    from models.native import NativeFinding, NativeFindingAdvisoryVerdict
    from services.advisory_verdict_service import CROSS_ECOSYSTEM
    from services.findings_service import FindingsService
    reason = func.json_extract_path_text(NativeFindingAdvisoryVerdict.named_package_status, 'reason')
    query = (session.query(NativeFinding.id)
             .join(NativeFindingAdvisoryVerdict, NativeFindingAdvisoryVerdict.finding_id == NativeFinding.id)
             .filter(NativeFindingAdvisoryVerdict.verdict == 'no_local_advisory', reason == CROSS_ECOSYSTEM,
                     FindingsService._robust_active_filter()))
    if finding_ids is not None:
        ids = list(finding_ids)
        if not ids:
            return []
        query = query.filter(NativeFinding.id.in_(ids))
    return [finding_id for (finding_id,) in query.order_by(NativeFinding.id)]


# -- closing ----------------------------------------------------------------------------------------------------------------

def _named_packages(row, limit=8):
    """The distinct `ecosystem:package` pairs the CVE's advisories name, in the order of the table, as a sentence part."""
    from services.advisory_ecosystems import canonical_ecosystem
    seen = []
    for p in row.advisory_packages or []:
        label = f"{canonical_ecosystem(p.get('canonical_ecosystem') or p.get('ecosystem')) or '?'}:{p.get('name')}"
        if label not in seen:
            seen.append(label)
    shown = ', '.join(seen[:limit])
    return shown + (f' and {len(seen) - limit} more' if len(seen) > limit else '')


def _state_sentence(row):
    """What the ADV-09 state of the named packages in this scan says (only the states the rule closes on)."""
    status = row.named_package_status or {}
    state = status.get('state')
    if state in ('relocated', 'decided_elsewhere'):
        ids = sorted({*(row.relocated_to_finding_ids or []), *(status.get('finding_ids') or [])})
        where = sorted({f"{p.get('ecosystem')}:{p.get('name')}" for p in status.get('packages') or []})
        who = ('finding ' + ', '.join(f'#{i}' for i in ids)) if ids else 'a finding'
        return (f"The risk is tracked by {who}" + (f" on {', '.join(where)}" if where else '') + '.')
    if state == 'patched':
        return 'The named package in this scan is at or above its fixed version.'
    return 'None of the named packages is in this scan or at a vulnerable version anywhere in the project.'


def justification_for(finding, row) -> str:
    """The stored justification of one closure (English, like every stored decision; the finding page shows it as
    written): the CVE, the packages its advisories name, the finding's own package, the state sentence, the
    exclusions, and where to read the advisories."""
    from services.advisory_ecosystems import canonical_ecosystem
    cve = (row.cve or finding.cve or '').strip().upper()
    ecosystem = canonical_ecosystem(row.ecosystem) or 'its own ecosystem'
    version = (finding.component_version or '').strip()
    own = f"{ecosystem}:{finding.component_name}" + (f' {version}' if version else '')
    ids = ', '.join(row.advisory_ids or [])
    return (f"Cross-ecosystem advisory candidate (ADV-29). Every advisory of {cve} names packages of other ecosystems "
            f"only ({_named_packages(row)}) and none of {ecosystem}; this finding is on {own}, which Dependency-Check "
            f"matched to the CVE through an NVD CPE name, not through a package advisory. A package of one ecosystem "
            f"does not carry another ecosystem's code (npm, which other ecosystems vendor, is outside this rule). "
            f"{_state_sentence(row)} {_NEVER_CLOSED}"
            + (f" Advisories: {ids}." if ids else '') + f" See /cve/{cve}.")


def close_finding(session, finding, *, row=None, detail_suffix=''):
    """Mark `finding` false positive through the one FP path, with its audit row in the same transaction. Commits
    nothing. Returns (bundle, staged audit entry), or None when the FP path refused (already a false positive)."""
    from services.false_positive_service import mark_false_positive
    from utils.audit import log_action
    row = row if row is not None else _verdict_row(session, finding.id)
    bundle = mark_false_positive(
        finding.id, actor=actor(), actor_email=SYSTEM_ACTOR_EMAIL, actor_name=SYSTEM_ACTOR_NAME,
        justification=justification_for(finding, row), fp_name=fp_name(finding.id), note_prefix=NOTE_PREFIX,
        commit=False)
    if bundle is None:
        return None
    entry = log_action('cross_ecosystem_auto_fp', target_type='finding', target_id=finding.id,
                       detail=(f'Marked finding #{finding.id} false positive: {finding.cve} is named by advisories of '
                               f'other ecosystems only, none of {row.ecosystem} (ADV-29).{detail_suffix}'),
                       actor=actor(), session=session, commit=False)
    return bundle, entry


def lock_and_decide(session, finding_id, memo=None):
    """(finding, eligible, reason): the finding and its verdict row read again under `FOR UPDATE`, in the order every
    writer of both uses (`advisory_content_service._lock_for_closing`, CPE-02 part 1), and decided on what is there now.
    An import worker's recompute may have rewritten the row since the candidates were read; closing on the old row
    would close a finding the next pass reopens. The caller commits or rolls back, which releases both locks."""
    from services.advisory_content_service import _lock_for_closing
    finding, row = _lock_for_closing(session, finding_id)
    if finding is None:
        return None, False, REASON_GONE
    if memo is not None:
        memo[('row', finding_id)] = row
    eligible, reason = decide(session, finding, memo)
    return finding, eligible, reason


# -- what the rule closed, and reopening it -----------------------------------------------------------------------------------

def _closures_query(session):
    from models.native import NativeFalsePositive, NativeFalsePositiveFinding, NativeFindingLifecycleEvent
    return (session.query(NativeFalsePositiveFinding.finding_id, NativeFalsePositive.id,
                          NativeFindingLifecycleEvent.created_at)
            .join(NativeFalsePositive, NativeFalsePositive.id == NativeFalsePositiveFinding.false_positive_id)
            .join(NativeFindingLifecycleEvent, and_(
                NativeFindingLifecycleEvent.finding_id == NativeFalsePositiveFinding.finding_id,
                NativeFindingLifecycleEvent.event_type == 'false_positive',
                NativeFindingLifecycleEvent.actor_email == SYSTEM_ACTOR_EMAIL,
                NativeFindingLifecycleEvent.decision_ref == func.concat('fp:', NativeFalsePositive.id)))
            .filter(NativeFalsePositive.retired_at.is_(None),
                    # The name narrows the scan cheaply (an import reads this gate); the event decides.
                    NativeFalsePositive.name.startswith(FP_NAME_PREFIX, autoescape=True)))


def rule_closures(session, finding_ids=None) -> dict:
    """{finding id: (bundle id, closed at)}: every finding whose false positive in force this rule made.

    Known by the bundle's name and its own `false_positive` lifecycle event, which names this rule's system actor: no
    column, and a bundle a person names like the rule's is not mistaken for it. A withdrawn (retired) bundle is not in
    force.
    """
    from models.native import NativeFalsePositiveFinding
    query = _closures_query(session)
    if finding_ids is not None:
        ids = list(finding_ids)
        if not ids:
            return {}
        query = query.filter(NativeFalsePositiveFinding.finding_id.in_(ids))
    return {finding_id: (bundle_id, _naive(closed_at)) for finding_id, bundle_id, closed_at in query}


def has_rule_closures(session) -> bool:
    return _closures_query(session).first() is not None


def switched_off_since(session):
    """When the switch was last turned off (naive UTC), or None when it is not known to have been.

    Read from the setting's own row (a save that turned it off) and from the settings audit (a reset to the default,
    which deletes the row). Only asked while the switch is off.
    """
    from models import SystemSetting
    from models.dashboard import AuditLog
    from services.settings_service import parse_bool
    stamps = []
    row = session.get(SystemSetting, SETTING_KEY)
    if row is not None and row.updated_at is not None and not parse_bool(row.value, False, key=SETTING_KEY):
        stamps.append(_naive(row.updated_at))
    audited = session.query(func.max(AuditLog.timestamp)).filter(
        AuditLog.target_type == 'setting', AuditLog.target_id == SETTING_KEY,
        AuditLog.action.in_(('settings_update', 'settings_reset'))).scalar()
    if audited is not None:
        stamps.append(_naive(audited))
    return max(stamps) if stamps else None


def reopen_reason(session, finding, closed_at, *, off_since=None, memo=None):
    """Why a finding the rule closed must open again, or None.

    A closed finding's verdict row is not refreshed by the nightly sweep (it recomputes the open ones), so the
    candidate is judged live here (`evaluate_single_finding`): the finding's own ecosystem may have got an advisory
    row, or the CVE's rows may be gone.
    """
    if off_since is not None and closed_at is not None and closed_at < off_since:
        return REOPEN_SWITCHED_OFF
    from services import advisory_content_service as acs
    from services.advisory_verdict_service import (blocks_fp_agreement, cross_ecosystem_candidate,
                                                    evaluate_single_finding)
    from services.threat_intel_service import BLOCK_KEV, BLOCK_URGENT, kev_or_urgent_blocker
    if kev_or_urgent_blocker(finding, session=session) in (BLOCK_KEV, BLOCK_URGENT):
        return REOPEN_KEV_OR_URGENT
    live = evaluate_single_finding(finding, session)
    status = cross_ecosystem_candidate(live)
    if status is None:
        return REOPEN_NO_LONGER_CANDIDATE
    if blocks_fp_agreement(status):
        return REOPEN_RISK_UNTRACKED
    namespace = SimpleNamespace(cve=live.get('cve'), advisory_packages=live.get('advisory_packages') or [],
                                advisory_ids=live.get('advisory_ids') or [])
    ecosystems = _named_ecosystems(namespace, status)
    if acs.untracked_risk_in_ecosystems(session, finding, namespace, ecosystems, _cache(memo)):
        return REOPEN_RISK_UNTRACKED
    return None


def reopen_finding(session, finding, reason_code, *, bundle_id=None, detail_suffix=''):
    """Withdraw the rule's false positive, with its audit row in the same transaction. Commits nothing.

    Returns the staged audit entry, or None when the finding is no longer the rule's to reopen (no longer a false
    positive, or the bundle in force is not the one the rule made).
    """
    from models.native import NativeFinding
    from services.finding_state_service import live_false_positive_bundles, transition_finding_status
    from utils.audit import log_action
    locked = session.query(NativeFinding).filter(NativeFinding.id == finding.id).with_for_update().one_or_none()
    if locked is None or not locked.false_p:
        return None
    if bundle_id is not None and bundle_id not in {b.id for b in live_false_positive_bundles(session, finding.id)}:
        return None
    reason = REOPEN_REASONS[reason_code] + detail_suffix
    ok, error = transition_finding_status(session, finding.id, 'false_p', False, actor=actor(),
                                          actor_email=SYSTEM_ACTOR_EMAIL, actor_name=SYSTEM_ACTOR_NAME,
                                          reason=reason, commit=False)
    if not ok:
        raise RuntimeError(f'finding #{finding.id}: {error}')
    return log_action('cross_ecosystem_auto_fp_reopened', target_type='finding', target_id=finding.id,
                      detail=f'Reopened finding #{finding.id} ({reason_code}): {reason}', actor=actor(),
                      session=session, commit=False)


def note_false_positive_withdrawn(session, finding_id, actor_) -> None:
    """Called by every path that takes a finding out of a false positive, before it commits (beside ADV-13's
    `advisory_content_service.note_false_positive_withdrawn`).

    When a person undoes this rule's closure, that is a disagreement with automation (K8): the verdict row's
    `human_action` becomes `cross_ecosystem_disagree`, ADV-19-F1's precision query counts it as such, and the finding
    is the person's from now on (`human_refusal`). The closure in force is the rule's when the last event that made
    the finding a false positive (`event_type='false_positive'`) names the rule's system actor. Nothing is recorded for a system actor, for a finding
    the rule did not close, or for a row that already carries an answer.
    """
    from models.native import NativeFindingAdvisoryVerdict, NativeFindingLifecycleEvent
    from utils.audit import ACTOR_HUMAN
    if getattr(actor_, 'actor_type', None) != ACTOR_HUMAN:
        return
    row = session.get(NativeFindingAdvisoryVerdict, finding_id)
    if row is None or row.human_action:
        return
    last = (session.query(NativeFindingLifecycleEvent.actor_email)
            .filter(NativeFindingLifecycleEvent.finding_id == finding_id,
                    NativeFindingLifecycleEvent.event_type == 'false_positive')
            .order_by(NativeFindingLifecycleEvent.created_at.desc(), NativeFindingLifecycleEvent.id.desc())
            .first())
    if last is None or last[0] != SYSTEM_ACTOR_EMAIL:
        return
    from services.advisory_verdict_service import CROSS_ECOSYSTEM_DISAGREE
    row.human_action = CROSS_ECOSYSTEM_DISAGREE
    row.human_action_by_id = str(actor_.user_id) if actor_.user_id else None
    row.human_action_at = _now()
    row.human_action_notes = HUMAN_REOPEN_NOTE


# -- the live pass ----------------------------------------------------------------------------------------------------------

def pass_needed(session, settings=None) -> bool:
    """Whether a pass has anything to do: the switch is on, or something the rule closed is still closed (reopening
    does not wait for the switch). The nightly step and the import's pass ask here before anything else."""
    return rule_enabled(settings) or has_rule_closures(session)


#: Findings per prefetch in the live pass. It commits once per finding, so the facts are read for a slice at a time to
#: keep what a person decided meanwhile out of reach of only a short window.
LIVE_PREFETCH_SLICE = 200


def _bump(bucket, key):
    bucket[key] = bucket.get(key, 0) + 1


def run_cross_ecosystem_pass(session, finding_ids=None, *, settings=None) -> dict:
    """Reopen what no longer holds, then (switch on) close what the rule allows.

    `finding_ids` limits both halves to those findings (an import); None is every finding (the nightly step). One
    commit per finding, so a failure costs that finding only. A finding reopened in this pass is not closed again in
    it: its stored verdict row is the one the reopening judged against live, and the night's sweep (it is open now)
    rewrites that row before the next pass.
    """
    from models.native import NativeFinding
    from utils.async_sync import trigger_finding_sync
    from utils.audit import forward_audit
    enabled = rule_enabled(settings)
    stats = {'enabled': enabled, 'closed': 0, 'reopened': {}, 'refused': {}, 'failed': 0}
    memo = {}
    reopened_now = set()

    off_since = None if enabled else switched_off_since(session)
    for finding_id, (bundle_id, closed_at) in sorted(rule_closures(session, finding_ids).items()):
        finding = session.get(NativeFinding, finding_id)
        if finding is None:
            continue
        try:
            reason = reopen_reason(session, finding, closed_at, off_since=off_since, memo=memo)
            if reason is None:
                continue
            entry = reopen_finding(session, finding, reason, bundle_id=bundle_id)
            session.commit()
        except Exception:
            logger.exception('Cross-ecosystem rule: reopening finding #%s failed', finding_id)
            session.rollback()
            stats['failed'] += 1
            continue
        if entry is not None:
            forward_audit(entry)
            trigger_finding_sync(finding_id)
            reopened_now.add(finding_id)
            _bump(stats['reopened'], reason)

    if not enabled:
        return stats

    ensure_system_user(session)
    pending = [finding_id for finding_id in candidate_ids(session, finding_ids) if finding_id not in reopened_now]
    for position, finding_id in enumerate(pending):
        if position % LIVE_PREFETCH_SLICE == 0:
            # The facts for the next slice, read together. Whether a finding is still open is read after its own lock.
            try:
                prefetch(session, pending[position:position + LIVE_PREFETCH_SLICE], memo, include_open=False)
            except Exception:
                logger.exception('Cross-ecosystem rule: the prefetch failed; deciding finding by finding')
                session.rollback()
        try:
            finding, eligible, reason = lock_and_decide(session, finding_id, memo)
            if not eligible:
                session.rollback()   # release the two row locks
                _bump(stats['refused'], reason)
                continue
            closed = close_finding(session, finding)
            if closed is None:
                session.rollback()
                _bump(stats['refused'], 'fp_refused')
                continue
            session.commit()
        except Exception:
            logger.exception('Cross-ecosystem rule: closing finding #%s failed', finding_id)
            session.rollback()
            stats['failed'] += 1
            continue
        forward_audit(closed[1])
        trigger_finding_sync(finding_id)
        stats['closed'] += 1
    return stats


def run_import_pass(app, finding_ids):
    """After an import, in the verdict thread that has just written the imported findings' rows (so the rule reads this
    import's verdict, after the content and CPE steps): the pass for those findings. The gate is read first, so an
    import while the switch is off and nothing is closed does nothing more. Never raises."""
    from models import db
    if not finding_ids:
        return None
    settings = app.config.get('SETTINGS_SERVICE')
    try:
        if not pass_needed(db.session, settings):
            return None
        return run_cross_ecosystem_pass(db.session, list(finding_ids), settings=settings)
    except Exception:
        logger.exception('Cross-ecosystem rule: post-import pass failed')
        db.session.rollback()
        return None


def run_cross_ecosystem_sweep(app):
    """The nightly step (services/intel_chain_service.py), after the verdict and content sweeps wrote tonight's rows.

    Returns before its claim when there is nothing to do (switch off and nothing closed), so such a day records no
    run; otherwise claims the day across every worker and records `job_run('cross_ecosystem_auto_fp')`.
    """
    from models import db
    from services.job_claim_service import claim_date, utc_today
    from services.job_health_service import job_run
    settings = app.config.get('SETTINGS_SERVICE')
    if not pass_needed(db.session, settings):
        return None
    if not claim_date(db.session, SWEEP_CLAIM_NAME, utc_today()):
        logger.info("Cross-ecosystem rule: another worker already claimed today's run, skipping.")
        return None
    with job_run(SWEEP_JOB_NAME) as outcome:
        stats = run_cross_ecosystem_pass(db.session, settings=settings)
        logger.info('Cross-ecosystem rule pass: %s', stats)
        outcome.report(succeeded=stats['closed'] + sum(stats['reopened'].values()), failed=stats['failed'],
                       skipped=sum(stats['refused'].values()))
        return stats


# -- the settings page ------------------------------------------------------------------------------------------------------

def switch_confirmation(new_value):
    """The confirmation text for the switch (setting_registry `confirm_text`).

    On: how many findings the latest retroactive preview of this rule found to close (the first run goes through
    that page). Off: how many findings the rule has closed, which the next nightly run reopens (K6).
    """
    from flask_babel import gettext
    from models import db
    from services.settings_service import parse_bool
    if parse_bool(new_value, False):
        from models.retro import RetroRun
        from services.retro_cross_ecosystem_fp import KIND_KEY
        run = (db.session.query(RetroRun).filter(RetroRun.kind == KIND_KEY)
               .order_by(RetroRun.previewed_at.desc(), RetroRun.id.desc()).first())
        if run is None:
            return gettext('No retroactive preview of this rule has been run, so how many open findings the next '
                           'nightly run would mark false positive is not known. Preview it under Retroactive '
                           'actions first.')
        return gettext('The latest retroactive preview (%(when)s UTC) found %(num)s open findings this rule marks '
                       'false positive. With the switch on, the nightly run and every import mark the ones still '
                       'open.', num=run.eligible_count, when=run.previewed_at.strftime('%Y-%m-%d %H:%M'))
    count = len(rule_closures(db.session))
    return gettext('%(num)s findings this rule marked false positive will be reopened by the next nightly run.',
                   num=count)
