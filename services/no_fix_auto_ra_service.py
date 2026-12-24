"""
No-Fix-Available Automatic Risk Acceptance Orchestration Service.

Determines if SCA/dependency findings are eligible for automatic risk acceptance
when no fixed version is available in upstream package registries (PyPI, npm,
Maven, or NuGet), including standards-compatible private registries.
Handles the lifecycle: eligibility checking -> registry query -> pre-approved RA creation -> reopen on release.
"""

import hashlib
import json
import logging
import re
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone, timedelta
from urllib.parse import unquote

from models import db
from models.dashboard import FindingClassification
from models.native import (
    NativeFinding,
    NativeNoFixAutoRA,
    NativeRiskAcceptance,
    NativeRiskAcceptanceFinding,
)
from services.registry_clients import (
    RegistryCheckResult,
    failed_check,
    check_pypi,
    check_npm,
    check_maven,
    check_nuget,
    pypi_version_exists,
    npm_version_exists,
    nuget_version_exists,
    find_maven_group,
)
from services.analytics import _get_product_contacts
from services.email_service import send_no_fix_reopened, send_no_fix_retired, send_no_fix_digest
from services import no_fix_retire_text
from services.no_fix_repair_service import reject_no_fix_acceptance
from services.threat_intel_service import RA_ORIGIN_NO_FIX
from services import feed_version_source, no_fix_evidence_view, no_fix_outcome
from utils.audit import forward_audit, log_action, system_actor
from sqlalchemy.exc import IntegrityError
from services.setting_registry import default_of
from services.settings_service import parse_bool

logger = logging.getLogger(__name__)

# AUDIT-09: who writes the no-fix acceptance and reopen rows (was the shared 'System Scheduler' string).
NO_FIX_ACTOR = system_actor('Awaiting-fix acceptance', email='system@scheduler')

#: The reason a row holds when a person ended its acceptance. One text, so the row, the audit detail and the
#: nightly retry all say the same thing.
_PERSON_ENDED_RA_STATUSES = ('expired', 'revoked')
_PERSON_ENDED_REASON = (
    'A person ended the awaiting-fix acceptance; it is not accepted again automatically while the '
    'package and version are unchanged.')


def _is_unique_violation(exc) -> bool:
    """True when this IntegrityError is a duplicate key (SQLSTATE 23505) and so a lost race; any other constraint
    failure (a foreign key, a not-null) is a real fault the caller must see. A claim or an insert that "lost the
    race" to a deadlock or a missing parent row is not a lost race."""
    from services.manual_scan_service import _is_unique_violation as unique_violation
    return unique_violation(exc)

_ACTIVE_CHECK_STATUSES = ('active', 'check_failed', 'pending')
#: NOFIX-REV-01-F4 (owner decision Q-C, 2026-10-23): what a threat-intel blocker means for an acceptance already in
#: force. KEV and urgent are facts about the risk and revoke it (`kev_listed`, `urgent`; a malicious package is
#: `urgent`). "We could not ask" (`intel_unavailable`) and "the score is behind the intel" (`stale_score`, `unscored`:
#: a rescore that failed or was capped leaves `intel_scored_at` behind) say nothing about the risk, so the acceptance
#: stays and the row backs off like an `unknown` outcome; the stale-evidence escalation is the way out if it lasts.
#: The same blockers still stop a NEW acceptance (`auto_action_blocker` is unchanged and fail-closed).
_TRANSIENT_BLOCKERS = frozenset({'unscored', 'stale_score', 'intel_unavailable'})
_REVOKING_BLOCKERS = frozenset({'kev_listed', 'urgent'})
#: What the note, the e-mail and the audit row say when a revoking blocker ends an acceptance. One text for the check
#: that finds the blocker on its own schedule (`is_no_fix_eligible`) and for the nightly step that looks for it in
#: every acceptance in force (`retire_threat_intel_blocked_acceptances`).
_REVOKING_BLOCKER_REASONS = {
    'kev_listed': "CVE is listed in the CISA KEV catalog",
    'urgent': "Urgent risk level findings cannot be auto risk-accepted",
}

_AMBIGUOUS_PROBE_LIMIT = 25
# SET-02: the defaults live in services/setting_registry.py, with their bounds and page.
_CATCHUP_FINDING_LIMIT = default_of('NO_FIX_CATCHUP_PAGE_SIZE')
_UNKNOWN_RETRY_DAYS = default_of('NO_FIX_UNKNOWN_RETRY_DAYS')

# ---------------------------------------------------------------------------
# NOFIX-BOUNDS-01 (owner decision 2026-10-24, internal plan NOFIX-BOUNDS-01): how one night is bounded.
# Reads are bounded by the job's wall clock, effects by count, and a row number survives only as a page size. All
# constants, no settings: nobody has a reason to tune them apart, and the cadence settings (recheck 1 day, unknown
# 7 -> 30 days, ineligible 7 days) already set how much work is due.
# ---------------------------------------------------------------------------
#: The job's reading time, counted from the job's start (the catch-up page, the KEV step and the probes included). No
#: page and no row is started after it; a row not reached stays due and is among the first tomorrow. 4.4 rows a second
#: was measured on the 0.8.26 mix, so an hour reads about 15,800 rows; the steady state the cadences imply is 20-25 min.
_SWEEP_BUDGET_SECONDS = 60 * 60
#: Rows taken per page, round-robin across the slices (`_SLICE_ORDER`). Its registry answers are fetched per page, so
#: it also bounds one burst of requests and what a page holds in memory.
_SWEEP_PAGE_SIZE = 250
#: New automatic acceptances a night. Once spent, the slices that can make one (`_CAPPED_SLICES`) stop and stay due,
#: and a check that confirms "no fix" after it leaves its row due for tomorrow (counted as waiting for the cap). The
#: acceptance slice continues: reopens are not capped (owner Q1), KEV/urgent revokes keep their own bound below.
_NEW_ACCEPTANCE_LIMIT = 200
#: Consecutive failed reads (registry answers that failed for a passing reason, or advisory or threat-intel table reads
#: that raised) that end the night. The rows not yet claimed are left exactly as they were.
_FAILURE_BREAKER_LIMIT = 20
#: A row left `checking` longer than this by a worker that died is given back at the next run's start. Twice the
#: budget: a healthy run claims nothing after its budget, and the next run starts the next day.
_CHECKING_RECOVERY_SECONDS = 2 * _SWEEP_BUDGET_SECONDS
#: The registry failures that say nothing about the package: the host did not answer, asked us to slow down, or failed
#: on its side. A row that meets one is retried the next night without a back-off, and the failure counts towards the
#: breaker. Every other failure (auth, configuration, not found, not in the feed, no version, unreadable metadata) is
#: a fact about the route or the package and keeps the usual back-off.
_TRANSIENT_REGISTRY_ERRORS = frozenset({'timeout', 'connection', 'dns', 'network', 'http_error', 'rate_limited',
                                        'unexpected'})
#: The slices, in the order a round takes one page from each. The acceptance slice first and unconditionally.
_SLICE_ORDER = ('acceptance', 'stale_evidence', 'undecided', 'main', 'unknown', 'ineligible')
#: The slices whose checks can make a new acceptance: they stop once `_NEW_ACCEPTANCE_LIMIT` is spent (owner Q2).
#: The ineligible retry keeps re-evaluating eligibility then; a row it finds eligible again waits, due, for tomorrow.
_CAPPED_SLICES = frozenset({'undecided', 'main', 'unknown'})
#: Active acceptances on stale evidence escalated to review a night (was `NO_FIX_RECHECK_ROW_LIMIT`, 1000; about 230
#: acceptances are in force, so it does not bind).
_STALE_ESCALATION_LIMIT = 1000
#: What a NULL `next_check_at` sorts as in a page's keyset (due immediately: first).
_KEY_FLOOR = datetime(1970, 1, 1)

# NOFIX-REV-01-F18: the most acceptances the nightly threat-intel step revokes in one night. It reads every acceptance
# in force (one query, one bulk intel read, no registry call) and so is not bounded by what it reads, but by what it
# does: each revoke is a commit, an audit row, a note, an e-mail and a chat message. 100 is the size of one night's
# review-case batch (`_UNDECIDED_CASE_LIMIT`); production holds 264 acceptances in all and CISA adds tens of CVEs a
# month, so a normal night revokes a handful and even a night where every one of them is blocked takes three. The rest
# stay in force and are met again tomorrow (a revoked row leaves the set, so the bound cannot starve any of them).
# A constant, not a setting: it only caps one night's fan-out.
_THREAT_INTEL_REVOKE_LIMIT = 100
#: Why a row the nightly job selected was not checked (NOFIX-REV-01-F14), for the log; the summary keeps the key.
_NOT_CHECKED_REASONS = {
    'row_gone': 'the row no longer exists',
    'ecosystem_unknown': 'its ecosystem is still unknown and the unknown-ecosystem retry did not take it',
    'not_claimed': 'another worker holds the row, or its status changed before the check could claim it',
    'budget_spent': "the night's reading time was spent before the row was reached; it stays due",
    'breaker_open': 'the failure breaker ended the night before the row was reached; it stays due',
    'acceptance_cap': "the check confirmed no fix after the night's new acceptances were spent; it stays due",
}
# Review cases opened per night for newer_release_needs_review rows that stayed undecided past the backoff cap
# (an `unknown` row gets none). The cases are the people's queue, and a thousand at once is not a queue.
_UNDECIDED_CASE_LIMIT = 100

# Legacy rows are the acceptances made under the old rule ("no newer release" =
# "no fix"), left with outcome NULL by migration 079 because nobody can now say
# what an advisory would have established for them. They are revalidated in
# BOUNDED slices, oldest first, and a row that cannot be settled after this many
# passes stops being retried and becomes a person's job instead of an endless
# background query.
_LEGACY_REVALIDATION_LIMIT = 50
_LEGACY_REVALIDATION_MAX_PASSES = 3

# ---------------------------------------------------------------------------
# Lifecycle-15: configurable queue policy. Every limit/backoff here is a
# SettingsService key with a safe fallback default; call sites never hardcode
# numbers. Values are parsed defensively — SettingsService.get is patched
# wholesale in some tests and may return arbitrary strings, so an unusable
# value falls back to the default instead of crashing a sweep. Limits stay
# limits: nothing here removes a cap to "drain faster", because the caps are
# what keep a bad night from becoming an outbound storm.
# ---------------------------------------------------------------------------
_NO_FIX_SETTING_DEFAULTS = {key: default_of(key) for key in (
    'NO_FIX_CATCHUP_PAGE_SIZE', 'NO_FIX_RECHECK_INTERVAL_DAYS', 'NO_FIX_UNKNOWN_RETRY_DAYS', 'NO_FIX_BACKOFF_CAP_DAYS',
    'NO_FIX_EVIDENCE_MAX_AGE_DAYS', 'NO_FIX_INELIGIBLE_RETRY_DAYS', 'NO_FIX_ROUTE_REQUEUE_LIMIT')}


def _no_fix_queue_setting(key, default=None):
    try:
        from flask import current_app, has_app_context
        settings = current_app.config.get('SETTINGS_SERVICE') if has_app_context() else None
        fallback = _NO_FIX_SETTING_DEFAULTS.get(key, 0) if default is None else default
        raw = settings.get(key, fallback) if settings else fallback
    except Exception:
        raw = _NO_FIX_SETTING_DEFAULTS.get(key, 0) if default is None else default
    try:
        value = int(raw)
    except (TypeError, ValueError):
        value = _NO_FIX_SETTING_DEFAULTS.get(key, 0) if default is None else default
    return max(0, value)


def _schedule_next_check(tracking_row, established: bool):
    """Write the post-check schedule: next_check_at and the failure streak.

    `established` means this check produced or kept authoritative evidence.
    Evidence-establishing checks reset the streak and schedule the plain
    recheck interval. Checks that establish nothing back off exponentially
    (base NO_FIX_UNKNOWN_RETRY_DAYS, doubling, capped at NO_FIX_BACKOFF_CAP_DAYS)
    so a dead registry is retried rarely — not every day, and not never.
    """
    now = _now()
    if established:
        tracking_row.last_success_at = now
        tracking_row.failure_streak = 0
        interval = _no_fix_queue_setting('NO_FIX_RECHECK_INTERVAL_DAYS') or 1
    else:
        tracking_row.failure_streak = (tracking_row.failure_streak or 0) + 1
        base = _no_fix_queue_setting('NO_FIX_UNKNOWN_RETRY_DAYS') or _UNKNOWN_RETRY_DAYS
        cap = _no_fix_queue_setting('NO_FIX_BACKOFF_CAP_DAYS') or base
        interval = min(base * (2 ** max(tracking_row.failure_streak - 1, 0)), cap)
    tracking_row.next_check_at = now + timedelta(days=max(interval, 0))


#: When a check that failed for a passing reason is tried again: early enough that the next nightly run finds it due
#: (the chain starts at the same time every day, and a page reads `next_check_at` against the clock of its own start),
#: late enough that tonight's run does not take it twice.
_TRANSIENT_RETRY_HOURS = 12


def _schedule_transient_retry(tracking_row):
    """NOFIX-BOUNDS-01: a check that failed for a passing reason (a registry that did not answer or asked us to slow
    down, an advisory or threat-intel table that could not be read) is tried again the next night, without the
    back-off. A failing night used to back every row it touched off for 7, 14, 28 or 30 days. The streak still advances
    on a row that holds an acceptance, because the stale-evidence escalation reads it ("checks keep failing"); on any
    other row it is left as it was, so a later real `unknown` backs off from where it stood."""
    if tracking_row.risk_acceptance_id:
        tracking_row.failure_streak = (tracking_row.failure_streak or 0) + 1
    tracking_row.next_check_at = _now() + timedelta(hours=_TRANSIENT_RETRY_HOURS)


def _signal(signals, key, value=True):
    if signals is not None:
        signals[key] = value


def _schedule_ineligible(tracking_row, reason: str):
    """An ineligible decision is a decision, not a verdict: schedule its
    re-evaluation and record why it was skipped."""
    tracking_row.status = 'ineligible'
    tracking_row.skip_reason = reason
    tracking_row.last_check_error = reason
    tracking_row.last_checked_at = _now()
    tracking_row.next_check_at = _now() + timedelta(
        days=_no_fix_queue_setting('NO_FIX_INELIGIBLE_RETRY_DAYS') or _UNKNOWN_RETRY_DAYS)


def _evidence_stale_cutoff():
    """Timestamp before which established evidence counts as stale."""
    max_age = _no_fix_queue_setting('NO_FIX_EVIDENCE_MAX_AGE_DAYS')
    if max_age <= 0:
        return None
    return _now() - timedelta(days=max_age)


def _row_has_open_stale_evidence_case(session, tracking_row) -> bool:
    from models.native import NativeReviewCase
    return session.query(NativeReviewCase.id).filter(
        NativeReviewCase.finding_id == tracking_row.finding_id,
        NativeReviewCase.source_ref == f'no_fix_stale:{tracking_row.id}',
        NativeReviewCase.status.in_(NativeReviewCase.OPEN_STATUSES),
    ).first() is not None


def _escalate_stale_evidence_row(session, tracking_row, reason: str) -> bool:
    """Hand an acceptance resting on stale evidence to a person, in force.

    Policy (Lifecycle-15): an unknown answer or a dead registry neither
    silently revokes an acceptance nor keeps it silently valid forever. The
    acceptance stays in force — auto-revoking because "we could not check"
    would be deciding from silence — but the tracking row is marked
    needs_review and a manual review case is opened so a person decides with
    fresh information. This touches ONLY the tracking row and the case: human
    risk acceptances, false positives and real mitigations on the finding are
    never modified here. Idempotent: one open case per row (source_ref).
    """
    from services import review_case_service
    if _row_has_open_stale_evidence_case(session, tracking_row):
        return False
    try:
        review_case_service.open_case(
            session,
            tracking_row.finding_id,
            review_case_service.TYPE_NO_FIX_STALE_EVIDENCE,
            'Awaiting-fix evidence is stale and the registry cannot refresh it',
            detail=reason,
            source_ref=f'no_fix_stale:{tracking_row.id}',
        )
    except Exception as exc:
        logger.warning(
            "No-Fix: failed to open stale-evidence review case for row #%s: %s",
            tracking_row.id, exc)
        return False
    tracking_row.status = 'needs_review'
    tracking_row.last_check_error = reason
    tracking_row.last_checked_at = _now()
    session.commit()
    return True


# ---------------------------------------------------------------------------
# NOFIX-REV-01-F2: rows parked in needs_review without an acceptance
# ---------------------------------------------------------------------------

def _undecided_filter():
    """A row a check could not decide and that holds no acceptance: needs_review, outcome unknown or
    newer_release_needs_review. (A needs_review row WITH an acceptance is the stale-evidence escalation's, a person's.)"""
    return db.and_(
        NativeNoFixAutoRA.status == 'needs_review',
        NativeNoFixAutoRA.risk_acceptance_id == None,
        NativeNoFixAutoRA.outcome.in_([no_fix_outcome.UNKNOWN, no_fix_outcome.NEWER_RELEASE_NEEDS_REVIEW]),
    )


def _without_evidence_filter():
    """NOFIX-REV-01-F8: an acceptance in force that no check has ever established evidence for.

    The tracking row is `active`, its linked acceptance is `approved`, and `last_success_at` is empty. Join
    `NativeRiskAcceptance` before using it. Only a view: nothing here revokes the acceptance or opens a case."""
    return db.and_(
        NativeNoFixAutoRA.status == 'active',
        NativeNoFixAutoRA.last_success_at == None,
        NativeRiskAcceptance.status == 'approved',
    )


def _undecided_cap_streak() -> int:
    """The failure streak whose next wait is the backoff cap: the first check that is scheduled at the cap."""
    base = _no_fix_queue_setting('NO_FIX_UNKNOWN_RETRY_DAYS') or _UNKNOWN_RETRY_DAYS
    cap = _no_fix_queue_setting('NO_FIX_BACKOFF_CAP_DAYS') or base
    streak = 1
    while base * (2 ** (streak - 1)) < cap:
        streak += 1
    return streak


def _undecided_source_ref(row_id) -> str:
    return f'no_fix_undecided:{row_id}'


def open_undecided_cases(session, limit=None) -> int:
    """Hand an undecided row to a person once its backoff has reached the cap and it is still undecided, but only when
    a person can act on it: outcome `newer_release_needs_review` (a newer release exists). An `unknown` row gets no case
    (organizer decision 2026-10-23): its finding is already open and under SLA, so a case adds nothing and would put
    thousands of cases into the review queue; it keeps the tile, the list and the backoff.

    One case per row (`source_ref` = `no_fix_undecided:<row id>`, the case key adds the finding and the type), and no
    second case once the first was closed: the SELECT skips every row that ever had one, and `open_case` is idempotent
    on its key as well. Bounded to `_UNDECIDED_CASE_LIMIT` a night, oldest check first. The row stays in the queue; a
    later confirmation settles it and supersedes the case. Touches only the case, never the finding's state."""
    from models.native import NativeReviewCase
    from services import review_case_service
    from sqlalchemy import cast, exists, String, literal
    ref = literal('no_fix_undecided:') + cast(NativeNoFixAutoRA.id, String)
    has_case = exists().where(db.and_(
        NativeReviewCase.finding_id == NativeNoFixAutoRA.finding_id,
        NativeReviewCase.case_type == review_case_service.TYPE_NO_FIX_UNDECIDED,
        NativeReviewCase.source_ref == ref,
    ))
    rows = session.query(NativeNoFixAutoRA).filter(
        _undecided_filter(),
        NativeNoFixAutoRA.outcome == no_fix_outcome.NEWER_RELEASE_NEEDS_REVIEW,
        NativeNoFixAutoRA.failure_streak >= _undecided_cap_streak(),
        ~has_case,
    ).order_by(NativeNoFixAutoRA.last_checked_at.asc().nullsfirst(), NativeNoFixAutoRA.id.asc()).limit(
        _UNDECIDED_CASE_LIMIT if limit is None else limit).all()
    opened = 0
    for row in rows:
        try:
            review_case_service.open_case(
                session, row.finding_id, review_case_service.TYPE_NO_FIX_UNDECIDED,
                'The awaiting-fix check could not decide this finding',
                detail=row.outcome_reason or row.last_check_error,
                source_ref=_undecided_source_ref(row.id))
            session.commit()
            opened += 1
        except Exception as exc:
            session.rollback()
            logger.warning("No-Fix: failed to open the undecided review case for row #%s: %s", row.id, exc)
    return opened


def _supersede_undecided_cases(session, rows):
    """A row a check settled (accepted, fix available, ineligible ...) no longer needs the person its case asked for."""
    from services import review_case_service
    for row in rows:
        if row is None or row.status == 'needs_review':
            continue
        try:
            review_case_service.supersede_cases(
                session, row.finding_id, review_case_service.TYPE_NO_FIX_UNDECIDED,
                reason='the automatic no-fix check settled this row', commit=True)
        except Exception as exc:
            session.rollback()
            logger.warning("No-Fix: failed to close the undecided review case for row #%s: %s", row.id, exc)


# Rows whose settled decision must be revisited when the finding or its
# evidence changes. Terminal tracking state is not an unchangeable verdict.
_NO_FIX_REVALIDATABLE_STATUSES = (
    'ineligible', 'no_ecosystem_match', 'fix_available', 'closed', 'superseded', 'reopened',
)


def _now():
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# Eligibility & Ecosystem Resolution
# ---------------------------------------------------------------------------

_DEPENDENCY_CHECK_BOILERPLATE_RE = re.compile(
    r'^Update .+ to at least the version recommended in the description$',
    re.IGNORECASE
)


def _publication_checker(tracking_row, targets=None):
    """A callable proving whether a version is really published for this package.

    An advisory can name 9.0 as the patched version while the registry the
    artifact is actually installed from has never published it — a target
    nobody can install. Routes through the same registry targets the version
    check used, so a private/authoritative route is not silently answered by a
    public mirror. Returns True / False / None; None means unproven, and
    unproven is never a confirmed fix.
    """
    ecosystem = tracking_row.ecosystem
    package_name = tracking_row.package_name

    def check(version):
        if not version:
            return None
        if targets:
            from services.package_registry_service import registry_version_exists
            for target in targets:
                answer = registry_version_exists(target, package_name, version)
                if answer is not None:
                    return answer
            return None
        return _public_version_exists(ecosystem, package_name, version)

    return check


def _public_version_exists(ecosystem, package_name, version):
    """Version existence on the public registry for this ecosystem, or None.

    While the intel feed is on (INT-09 part 3) the public registry is not asked: the feed's stored version list
    answers (`feed_version_source.version_exists`)."""
    from services import registry_clients
    try:
        if feed_version_source.feed_mode():
            return feed_version_source.version_exists(ecosystem, package_name, version)
        if ecosystem == 'pypi':
            return registry_clients.pypi_version_exists(package_name, version)
        if ecosystem == 'npm':
            return registry_clients.npm_version_exists(package_name, version)
        if ecosystem == 'nuget':
            return registry_clients.nuget_version_exists(package_name, version)
        if ecosystem == 'maven' and ':' in (package_name or ''):
            group_id, artifact_id = package_name.split(':', 1)
            return registry_clients._verify_maven_group_version(
                group_id.strip(), artifact_id.strip(), version)
    except Exception as exc:  # pragma: no cover - a probe must not decide
        logger.warning("No-Fix: publication probe failed for %s %s: %s",
                       package_name, version, exc)
    return None


def _classify_no_fix_outcome(session, tracking_row, registry_result, targets=None, signals=None):
    """(outcome, reason, evidence) for one tracking row's registry check.

    `signals` (NOFIX-BOUNDS-01) receives `read_failed='advisory'` when the advisory table read raised, `read_ok` when
    it was read (found or not)."""
    from services.advisory_evidence_service import LOOKUP_READ_FAILED, collect_advisory_evidence

    finding = session.get(NativeFinding, tracking_row.finding_id)
    cve = (getattr(finding, 'cve', None) or '').strip() if finding else ''
    advisory = {}
    if cve:
        try:
            advisory = collect_advisory_evidence(cve, tracking_row.ecosystem,
                                                 tracking_row.package_name)
        except Exception as exc:
            logger.warning("No-Fix: advisory lookup failed for %s (%s): %s",
                           tracking_row.package_name, cve, exc)
            # NOFIX-BOUNDS-01: the call raised, so nothing is known: a failed read, not "no advisory".
            advisory = {'lookup_status': LOOKUP_READ_FAILED, 'source': 'github_advisory_database'}
        if advisory.get('lookup_status') == LOOKUP_READ_FAILED:
            _signal(signals, 'read_failed', 'advisory')
        else:
            _signal(signals, 'read_ok')
    else:
        advisory = {'lookup_status': 'insufficient_identity'}

    from flask import current_app, has_app_context
    settings = current_app.config.get('SETTINGS_SERVICE') if has_app_context() else None
    policy_default = default_of('NO_FIX_TARGET_BRANCH_POLICY')
    branch_policy = settings.get('NO_FIX_TARGET_BRANCH_POLICY', policy_default) if settings else policy_default
    # Off until the effect of the local feed's ranges (ADV-10) is measured.
    trust_local_ranges = parse_bool(settings.get('NO_FIX_TRUST_LOCAL_ADVISORY_RANGES') if settings else None,
                                    default_of('NO_FIX_TRUST_LOCAL_ADVISORY_RANGES'),
                                    key='NO_FIX_TRUST_LOCAL_ADVISORY_RANGES')
    return no_fix_outcome.classify(
        registry_result=registry_result, advisory=advisory,
        ecosystem=tracking_row.ecosystem, package_name=tracking_row.package_name,
        installed_version=tracking_row.installed_version,
        publication_check=_publication_checker(tracking_row, targets),
        branch_policy=branch_policy, trust_local_ranges=trust_local_ranges)


def _store_outcome_evidence(tracking_row, evidence, previous=None):
    """Record the provenance the decision rested on, as JSON text.

    `stored_at` is when THIS row was written; the evidence's own
    `advisory_fetched_at` is when the data behind it was fetched. Keeping both
    is the point: a fresh write timestamp on a cached lookup is not fresh
    evidence, and reading one as the other is how a stale confirmation looked
    current.

    On a failed check the previous outcome's own dates are carried alongside
    (`superseded`), so the record shows when the last successful evidence was
    gathered instead of quietly losing it.
    """
    import json as _json
    from datetime import datetime as _dt, timezone as _tz
    try:
        payload = dict(evidence or {})
        payload['stored_at'] = _dt.now(_tz.utc).isoformat()
        if previous:
            try:
                prior = _json.loads(previous)
                payload['superseded'] = {
                    'outcome_evidence_stored_at': prior.get('stored_at') or prior.get('collected_at'),
                    'advisory_fetched_at': prior.get('advisory_fetched_at'),
                }
            except (TypeError, ValueError):
                pass
        tracking_row.outcome_evidence = _json.dumps(payload, default=str, sort_keys=True)
    except Exception:
        tracking_row.outcome_evidence = None


def is_no_fix_eligible(finding: NativeFinding, session=None) -> tuple[bool, str, str]:
    """Check if a finding is eligible for No-Fix-Available auto risk acceptance.

    Synchronous, zero-network evaluation with a strict sequential gate:
      (a) Must be SCA/dependency finding (via 'sca' tag or package classification),
          and a resolved ecosystem must be in NO_FIX_ECOSYSTEMS.
      (b) mitigation instructions must be empty or generic scanner boilerplate
          (e.g. OWASP Dependency-Check template). If Snyk finding has any mitigation
          string (even stringified list), it is immediately disqualified.
      (c) component_version must be present and non-empty.
      (d) risk_level must NOT be 'urgent' (hard guardrail).

    Returns:
        tuple (eligible: bool, reason_if_not: str, detail: str)
    """
    tags = finding.tags or []

    # Trivy reports OS packages and language packages through the same
    # Vulnerabilities array.  OS packages (apt/apk/rpm) have no meaningful
    # PyPI/npm/Maven/NuGet upstream and must never enter this lifecycle.
    # ADV-23-F2: `is_os_package_finding` also reads a Trivy finding stored before the `os-package` tag existed (`sca`
    # alone, on an OS result's target) as the OS package it is.
    from services.os_identity import is_os_package_finding
    if is_os_package_finding(finding):
        return False, "Operating-system packages are outside supported package registries", ""

    # ADV-14: a finding the application derived on the advisory's own package is never accepted here. Its mitigation
    # names the fixed version, which (b) below refuses anyway; the tag makes it independent of that text.
    if 'derived' in tags or getattr(finding, 'derived_kind', None):
        return False, "Derived finding: opened by the application, not accepted automatically", ""

    # (a) SCA Check
    is_sca = 'sca' in tags or 'dependency-check' in tags or 'cyclonedx' in tags
    if not is_sca:
        if session:
            c = session.query(FindingClassification).filter_by(finding_id=finding.id).first()
            if c is not None:
                if c.source_type == 'package':
                    is_sca = True
            else:
                try:
                    from services.findings_service import FindingsService
                    auto_type = FindingsService(session)._determine_auto_classification(finding)
                    if auto_type == 'package':
                        is_sca = True
                except Exception as e:
                    logger.warning(f"Failed to determine auto classification for finding #{finding.id}: {e}")

    if not is_sca:
        return False, "Finding is not classified as SCA / dependency package", ""

    # Explicit ecosystem allow-list (ADV-08). The resolver now names NuGet, Go
    # and others for the advisory judge; that must not enrol them here. An
    # unresolved identity (None) keeps its existing path through the probes.
    resolved_ecosystem, _, _ = _no_fix_identity(finding)
    not_enabled = _ecosystem_not_enabled_reason(resolved_ecosystem)
    if not_enabled:
        return False, not_enabled, ""

    # (b) Mitigation Check
    raw_mitigation = (finding.mitigation or "").strip()
    effective_mitigation = "" if _DEPENDENCY_CHECK_BOILERPLATE_RE.match(raw_mitigation) else raw_mitigation

    if 'snyk' in tags and raw_mitigation:
        return False, "Snyk finding has mitigation data present", ""
    if effective_mitigation:
        return False, "Mitigation instructions/version already provided", ""

    # (c) Component Version Check
    version = (finding.component_version or "").strip()
    if not version:
        return False, "Missing component version", ""

    # (d) Hard Guardrail: shared threat-intel policy gate.
    # Reads live KEV from NativeVulnIntel rather than the finding's stale
    # import-time columns, refuses to treat an unscored finding as 'low', and
    # refuses a score that predates the current intel row. Same gate the
    # Auto-RA rule engine and AI auto-FP use, so the three cannot drift.
    from services.threat_intel_service import (
        auto_action_blocker, BLOCK_KEV, BLOCK_URGENT, BLOCK_UNSCORED, BLOCK_STALE_SCORE, BLOCK_INTEL_UNAVAILABLE,
    )
    blocker = auto_action_blocker(finding, session=session)
    if blocker is not None:
        reasons = {
            BLOCK_KEV: _REVOKING_BLOCKER_REASONS['kev_listed'],
            BLOCK_URGENT: _REVOKING_BLOCKER_REASONS['urgent'],
            BLOCK_UNSCORED: "Finding has no computed risk level yet",
            BLOCK_STALE_SCORE: "Risk score predates the current threat intel; rescore first",
            BLOCK_INTEL_UNAVAILABLE: "The threat-intel lookup failed; try again later",
        }
        # The third value is the blocker's code (NOFIX-REV-01-F4): an acceptance in force is revoked only for
        # `_REVOKING_BLOCKERS`; the `_TRANSIENT_BLOCKERS` make the row back off instead.
        return False, reasons.get(blocker, f"Blocked by threat-intel policy ({blocker})"), blocker

    return True, "", ""


_SHADED_RE = re.compile(
    r'\(shaded:\s*([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+)(?::([A-Za-z0-9_.\-]+))?\)'
)
_JAR_NAME_VERSION_RE = re.compile(
    r'^([A-Za-z0-9][A-Za-z0-9_.\-]*?)-(\d+(?:\.\d+){1,3}(?:[.\-][A-Za-z0-9]+)*)\.jar$',
    re.IGNORECASE
)
_PERCENT_ENCODED_RE = re.compile(r'%[0-9A-Fa-f]{2}')

#: Ecosystems whose package identity the resolver can state (canonical OSV
#: names, services/advisory_ecosystems.py). Resolving one is an identity fact
#: for the advisory judge; it is NOT permission to auto-accept — see
#: NO_FIX_ECOSYSTEMS for that.
IDENTITY_ECOSYSTEMS = frozenset({
    'pypi', 'npm', 'maven', 'nuget', 'go', 'crates.io', 'rubygems', 'packagist',
})

#: Ecosystems No-Fix Auto-RA may act on. Widening this is a user decision (ADV-08): the resolver naming an ecosystem
#: must not silently enrol its findings in automatic risk acceptance. NuGet joined on 2026-10-23 (owner decision
#: NOFIX-REV-01 Q-A): the advisory data and the registry probes already cover it. It is enforced against the static
#: resolver (`is_no_fix_eligible`) AND against the tracking row's own `ecosystem` (`_perform_no_fix_check`, and every
#: place a probe, a purl hint or a registry route writes one), so an ecosystem a probe or a route named is held to it.
NO_FIX_ECOSYSTEMS = frozenset({'pypi', 'npm', 'maven', 'nuget'})


def _ecosystem_not_enabled_reason(ecosystem) -> str | None:
    """Why `ecosystem` may not be auto-accepted, or None when it may or is not resolved yet ('unknown' and empty are
    "not resolved", which the probes still work on, not an ecosystem)."""
    if not ecosystem or ecosystem == 'unknown' or ecosystem in NO_FIX_ECOSYSTEMS:
        return None
    return f"Package ecosystem '{ecosystem}' is not enabled for awaiting-fix acceptance"

#: A Go module path: first element is a host name (contains a dot), then at
#: least one more element. A valid npm name cannot contain `/` without a
#: leading `@`, so the two shapes never overlap.
_GO_MODULE_PATH_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9-]*(?:\.[A-Za-z0-9-]+)+/\S+$')
_GO_VERSION_RE = re.compile(r'^v\d+(?:\.\d+)*')

#: Manifest file names (lowercased basename) that name exactly one ecosystem.
_MANIFEST_SUFFIX_ECOSYSTEMS = (
    (('.deps.json', '.csproj', '.fsproj', '.vbproj'), 'nuget'),
    (('.gemspec',), 'rubygems'),
)
_MANIFEST_NAME_ECOSYSTEMS = {
    'packages.lock.json': 'nuget',
    'packages.config': 'nuget',
    'directory.packages.props': 'nuget',
    'go.mod': 'go',
    'go.sum': 'go',
    'cargo.lock': 'crates.io',
    'gemfile.lock': 'rubygems',
    'composer.lock': 'packagist',
}


def _manifest_ecosystem(file_path: str) -> str | None:
    """The one ecosystem a manifest file name implies, or None."""
    base = re.split(r'[/\\]', (file_path or '').strip().lower())[-1]
    if not base:
        return None
    if base in _MANIFEST_NAME_ECOSYSTEMS:
        return _MANIFEST_NAME_ECOSYSTEMS[base]
    for suffixes, ecosystem in _MANIFEST_SUFFIX_ECOSYSTEMS:
        if base.endswith(suffixes):
            return ecosystem
    return None


def _looks_like_go(comp_name: str, version: str) -> bool:
    """Go stdlib (`stdlib` @ `v1.23.12`) or a Go module path."""
    if comp_name == 'stdlib':
        return bool(_GO_VERSION_RE.match(version or ''))
    return bool(_GO_MODULE_PATH_RE.match(comp_name))


#: Trivy's `python-pkg` result is not tied to one file: its target name is the
#: literal `Python` (ADV-18). Compared exactly, case as Trivy writes it.
_TRIVY_PYTHON_TARGET = 'Python'

#: Python-owned file types. Under `site-packages/` only these say "a Python
#: package": a `.jar` (pyspark ships Hadoop jars), `.js` or `.dll` there
#: belongs to another ecosystem.
_PYTHON_FILE_SUFFIXES = ('.py', '.pyi', '.pyc', '.pyd', '.pth')


def _python_path_ecosystem(raw_file_path: str) -> str | None:
    """`pypi` when the path alone proves a Python package, else None (ADV-18).

    Three shapes, each unambiguous:
      * the target name `Python` (Trivy's `python-pkg` aggregate), exact case;
      * `<name>.dist-info/METADATA` or `<name>.egg-info/PKG-INFO`, wherever it sits;
      * a Python source/extension file below a `site-packages` directory.
    Anything else, a Dependency-Check `name:version` path included, is None.
    """
    path = (raw_file_path or '').strip()
    if path == _TRIVY_PYTHON_TARGET:
        return 'pypi'
    parts = [p for p in re.split(r'[/\\]', path.lower()) if p]
    if len(parts) >= 2:
        parent, base = parts[-2], parts[-1]
        if (parent.endswith('.dist-info') and base == 'metadata') or \
                (parent.endswith('.egg-info') and base == 'pkg-info'):
            return 'pypi'
    if 'site-packages' in parts[:-1] and parts[-1].endswith(_PYTHON_FILE_SUFFIXES):
        return 'pypi'
    return None


def _no_fix_identity(finding, purl_ecosystem=None, purl_namespace=None):
    """`resolve_ecosystem_and_package` as No-Fix has always read it: an OS ecosystem key (ADV-23) is "unresolved".

    No-Fix never acts on an OS package (`is_no_fix_eligible`), and its identity fingerprint, tracking rows and
    registry routing must not change because the advisory judge learned to name a distribution. Every No-Fix call
    site goes through here.
    """
    from services.advisory_ecosystems import is_os_ecosystem
    ecosystem, package, version_override = resolve_ecosystem_and_package(
        finding, purl_ecosystem=purl_ecosystem, purl_namespace=purl_namespace)
    if is_os_ecosystem(ecosystem):
        return None, None, None
    return ecosystem, package, version_override


def _clean_pypi_name(name: str) -> str:
    """Strip pip extras syntax like 'examplepkg[smb,s3]' -> 'examplepkg' (the one rule: `advisory_ecosystems.without_extras`)."""
    from services.advisory_ecosystems import without_extras
    return without_extras(name)


def resolve_ecosystem_and_package(
    finding: NativeFinding,
    purl_ecosystem: str | None = None,
    purl_namespace: str | None = None,
) -> tuple[str | None, str | None, str | None]:
    """Determine (ecosystem, package_name, version_override) for a finding.

    Priority:
      1. Explicit purl_ecosystem / purl_namespace hints (from parser at import time).
      2. Heuristics based on component_name, file_path, and common package formats.
      3. Ambiguous / unknown -> (None, None, version_override). Never guess Maven groups.

    Returns:
        tuple (ecosystem: one of IDENTITY_ECOSYSTEMS ('pypi', 'npm', 'maven',
        'nuget', 'go', 'crates.io', 'rubygems', 'packagist') | an OS ecosystem
        key (ADV-23) | None, package_name: str|None, version_override: str|None)

    NuGet IDs and Go module paths are returned as they are; comparisons
    downstream lowercase them.

    ADV-23: a finding its parser tagged `os-package` is read first and only as
    an OS package: (`advisory_ecosystems.os_ecosystem` of its distribution and
    release, e.g. 'debian:12', the binary package name, None). A distribution
    it cannot name gives (None, None, None); no language rule is tried on it
    (an `ecosystem:` tag an earlier registry probe wrote included). An OS key is
    an identity fact for the advisory judge only: No-Fix reads this through
    `_no_fix_identity`, which maps it back to "unresolved", and the content
    check and the suppression export accept only their language ecosystems.
    """
    from services.advisory_ecosystems import canonical_ecosystem

    comp_name = (finding.component_name or "").strip()
    raw_file_path = finding.file_path or ""
    file_path = raw_file_path.lower()
    raw_version = (finding.component_version or "").strip()

    if not comp_name:
        return None, None, None

    from services.os_identity import finding_os, is_os_package_finding
    if is_os_package_finding(finding):
        from services.advisory_ecosystems import os_ecosystem
        os_key = os_ecosystem(*finding_os(finding))
        return (os_key, comp_name, None) if os_key else (None, None, None)

    version_override = None

    # Persisted parser hints make ecosystem resolution survive the async import
    # boundary and remain available to daily retries/reimports.
    for tag in finding.tags or []:
        if not purl_ecosystem and isinstance(tag, str) and tag.startswith('ecosystem:'):
            purl_ecosystem = tag.split(':', 1)[1]
        elif not purl_namespace and isinstance(tag, str) and tag.startswith('purl-namespace:'):
            purl_namespace = tag.split(':', 1)[1].strip()

    # Maven "shaded/uber jar" pattern extraction:
    # 1-part field e.g. "hive-jdbc-4.2.0-standalone.jar (shaded:org.apache.commons:commons-lang3)"
    # or split across fields e.g. comp_name="graphql-java.jar (shaded: com.google.guava:guava", raw_version="30.0-jre)"
    shaded_m = _SHADED_RE.search(comp_name)
    if not shaded_m and raw_version:
        shaded_m = _SHADED_RE.search(f"{comp_name}:{raw_version}")

    if shaded_m:
        comp_name = f"{shaded_m.group(1)}:{shaded_m.group(2)}"
        if shaded_m.group(3):
            version_override = shaded_m.group(3)
    elif '(shaded' not in comp_name and (raw_version.lower().endswith('.js') or not (raw_version and raw_version[0].isdigit())):
        # WebJar pattern check on comp_name: e.g. 'swagger-ui-5.32.2.jar' with ' swagger-ui-es-bundle.js'
        jar_m = _JAR_NAME_VERSION_RE.match(comp_name)
        if jar_m:
            comp_name = jar_m.group(1)
            version_override = jar_m.group(2)
        elif ' ' in comp_name or '(' in comp_name or ')' in comp_name:
            # Sanity check: component name contains spaces or parentheses not matching shaded jar -> ambiguous/invalid
            return None, None, None
    elif ' ' in comp_name or '(' in comp_name or ')' in comp_name:
        # Sanity check: component name contains spaces or parentheses not matching shaded jar -> ambiguous/invalid
        return None, None, None

    # Decode percent-encoded names (e.g. %40babel%2Fcore -> @babel/core)
    if _PERCENT_ENCODED_RE.search(comp_name):
        comp_name = unquote(comp_name)
    if purl_namespace and _PERCENT_ENCODED_RE.search(purl_namespace):
        purl_namespace = unquote(purl_namespace)

    purl_ecosystem = canonical_ecosystem(purl_ecosystem)

    # 1. PURL Hints from parser
    if purl_ecosystem in IDENTITY_ECOSYSTEMS:
        if purl_ecosystem == 'pypi':
            cleaned = _clean_pypi_name(comp_name)
            if cleaned:
                return 'pypi', cleaned, version_override
        elif purl_ecosystem == 'npm':
            if comp_name:
                if purl_namespace and not comp_name.startswith('@'):
                    return 'npm', f"{purl_namespace}/{comp_name}", version_override
                return 'npm', comp_name, version_override
        elif purl_ecosystem == 'maven':
            if ':' in comp_name:
                return 'maven', comp_name, version_override
            elif purl_namespace and comp_name:
                return 'maven', f"{purl_namespace}:{comp_name}", version_override
            # Maven without group is invalid for repo1 metadata query
            return None, None, version_override
        elif purl_ecosystem in ('go', 'packagist'):
            # A PURL splits `golang.org/x/crypto` / `vendor/pkg` at the last
            # slash; parsers that store only the name need the namespace back.
            if purl_namespace and '/' not in comp_name:
                return purl_ecosystem, f"{purl_namespace}/{comp_name}", version_override
            return purl_ecosystem, comp_name, version_override
        else:
            return purl_ecosystem, comp_name, version_override

    # 2. Heuristics fallback
    # npm scoped package
    if comp_name.startswith('@') and '/' in comp_name:
        return 'npm', comp_name, version_override

    # Maven colon format (e.g. org.apache.logging.log4j:log4j-core)
    if ':' in comp_name:
        return 'maven', comp_name, version_override

    # Manifests that name one non-npm/pypi/maven ecosystem (ADV-08).
    manifest_eco = _manifest_ecosystem(file_path)
    if manifest_eco:
        return manifest_eco, comp_name, version_override

    # Go, before the node_modules rule: esbuild ships a Go binary under
    # node_modules, and Trivy reports its `stdlib` there (ADV-08).
    if _looks_like_go(comp_name, raw_version):
        return 'go', comp_name, version_override

    # Manifest file patterns
    if any(m in file_path for m in ['package.json', 'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'node_modules']):
        if comp_name:
            return 'npm', comp_name, version_override

    if any(m in file_path for m in ['requirements.txt', 'pipfile', 'poetry.lock', 'setup.py', 'pyproject.toml']):
        cleaned = _clean_pypi_name(comp_name)
        if cleaned:
            return 'pypi', cleaned, version_override

    if any(m in file_path for m in ['pom.xml', 'build.gradle', 'build.gradle.kts']):
        if ':' in comp_name:
            return 'maven', comp_name, version_override
        # Ambiguous Maven group without colon -> do not guess
        return None, None, version_override

    # Last, so it only ever names a package the rules above left unresolved:
    # Trivy's `Python` target and `*.dist-info/METADATA` paths (ADV-18).
    if _python_path_ecosystem(raw_file_path):
        cleaned = _clean_pypi_name(comp_name)
        if cleaned:
            return 'pypi', cleaned, version_override

    return None, None, version_override


_VERSION_FILE_SUFFIX_RE = re.compile(
    r'\.(min|slim|umd|esm|cjs|amd|dev|prod)(\.js)?$', re.IGNORECASE
)


def _clean_version_string(version: str) -> str:
    """Strip minified/bundle-filename suffixes like '.min' that
    sometimes leak into the version field (e.g. '1.8.2.min' -> '1.8.2')."""
    if not version:
        return version
    return _VERSION_FILE_SUFFIX_RE.sub('', version).rstrip('.')


def _probe_registries_for_ecosystem(package_name: str, version: str, feed: bool = False) -> tuple[str | None, str | None]:
    """Ambiguous fallback: verify package & exact version existence directly against PyPI, npm, and NuGet.
    
    Returns (ecosystem, package_name) only if EXACTLY ONE registry confirms the package/version exists;
    never guesses on a collision across ecosystems.

    `feed=True` (INT-09 part 3: the caller found the intel feed on) asks the feed's stored version lists instead of
    the public registries. The caller decides, not this function: the daily sweep's worker threads have no app
    context to read the setting in, and must never fall back to a public request on a read they could not make. A
    feed probe reads the database, so it runs in the caller's thread (`_executor`).
    """
    if not package_name:
        return None, None

    jar_m = _JAR_NAME_VERSION_RE.match(package_name)
    if jar_m:
        package_name = jar_m.group(1)
        raw_v = version or ""
        if not raw_v or raw_v.lower().endswith('.js') or not raw_v.strip()[0].isdigit():
            version = jar_m.group(2)

    cleaned_version = _clean_version_string(version or "")
    cleaned_pypi = _clean_pypi_name(package_name)
    if feed:
        pypi_found = feed_version_source.version_exists('pypi', cleaned_pypi, cleaned_version)
        npm_found = feed_version_source.version_exists('npm', package_name, cleaned_version)
        nuget_found = feed_version_source.version_exists('nuget', package_name, cleaned_version)
    else:
        pypi_found = pypi_version_exists(cleaned_pypi, cleaned_version)
        npm_found = npm_version_exists(package_name, cleaned_version)
        nuget_found = nuget_version_exists(package_name, cleaned_version)

    # None means the registry could not be consulted. Treating it as a
    # definitive "not found" could make a different registry look uniquely
    # authoritative and auto-accept against the wrong ecosystem.
    if None in (pypi_found, npm_found, nuget_found):
        return None, None

    found_count = sum([bool(pypi_found), bool(npm_found), bool(nuget_found)])
    if found_count != 1:
        return None, None

    if pypi_found:
        return 'pypi', cleaned_pypi
    if npm_found:
        return 'npm', package_name.lower()
    if nuget_found:
        return 'nuget', package_name

    return None, None


def _probe_maven_group_for_ecosystem(artifact_id: str, version: str, feed: bool = False) -> tuple[str | None, str | None]:
    """Ambiguous fallback: search Maven Central for single group matching artifact_id + version.
    
    Returns ('maven', 'group:artifact_id') if find_maven_group() resolves a single group,
    else (None, None). `feed=True`: the group is the one the feed's stored Maven lists hold for this artifact and
    version (see `_probe_registries_for_ecosystem`).
    """
    if not artifact_id:
        return None, None
    jar_m = _JAR_NAME_VERSION_RE.match(artifact_id)
    if jar_m:
        artifact_id = jar_m.group(1)
        raw_v = version or ""
        if not raw_v or raw_v.lower().endswith('.js') or not raw_v.strip()[0].isdigit():
            version = jar_m.group(2)
    if not version:
        return None, None
    cleaned_version = _clean_version_string(version)
    group = (feed_version_source.maven_group(artifact_id, cleaned_version) if feed
             else find_maven_group(artifact_id, cleaned_version))
    if group:
        return 'maven', f"{group}:{artifact_id}"
    return None, None


#: The job's name: its `job_run()` health row and its `ScheduledJobClaim` row (`job_claim_service.claim_date`).
JOB_NAME = 'no_fix_auto_ra'

#: What a tracking row stores in `installed_version` (NOT NULL) when the finding has no component version.
NO_VERSION = '-'
_NO_VERSION_ERROR = 'The finding records no component version, so no registry was asked about it.'


def has_real_version(version) -> bool:
    """False for a missing, blank or placeholder (`NO_VERSION`) version: it never goes to a registry client."""
    return bool((version or '').strip()) and (version or '').strip() != NO_VERSION


def _check_registry(ecosystem: str, package_name: str, current_version: str) -> RegistryCheckResult:
    """Dispatch version check to the appropriate ecosystem client."""
    if ecosystem == 'pypi':
        return check_pypi(package_name, current_version)
    elif ecosystem == 'npm':
        return check_npm(package_name, current_version)
    elif ecosystem == 'maven':
        if ':' in package_name:
            group_id, artifact_id = package_name.split(':', 1)
            return check_maven(group_id.strip(), artifact_id.strip(), current_version)
        return RegistryCheckResult(ok=False, latest_version=None, error=f"Invalid Maven package name (missing colon): {package_name}")
    elif ecosystem == 'nuget':
        return check_nuget(package_name, current_version)
    return RegistryCheckResult(ok=False, latest_version=None, error=f"Unsupported ecosystem: {ecosystem}")


# The names the registry clients use in their own messages, for a registry call that raises instead of returning.
_REGISTRY_LABELS = {'pypi': 'PyPI', 'npm': 'npm', 'maven': 'Maven Central', 'nuget': 'NuGet'}


def _run_registry_check_safely(tracking_row, targets) -> RegistryCheckResult:
    """The registry check, with an exception it raises turned into a failed result like any other.

    SEC-07 (e) for this path: the reason shown on the No-Fix dashboard is the clients' mapped one with a reference,
    and the exception itself goes to the log under that reference. `last_check_error` used to be `str(e)`.
    """
    try:
        return _run_registry_check_spec(tracking_row, targets)
    except Exception as exc:
        label = 'the configured registry' if targets else _REGISTRY_LABELS.get(tracking_row.ecosystem,
                                                                               'the package registry')
        return failed_check(exc, label, tracking_row.package_name)


def _shown_check_error(result: RegistryCheckResult) -> str | None:
    """What the dashboard shows for a failed registry result: its message, and its log reference when it has one."""
    if result.correlation_id:
        return f"{result.error} (reference {result.correlation_id})"
    return result.error


def _finding_project_id(finding: NativeFinding | None) -> int | None:
    if not finding or not finding.test or not finding.test.environment:
        return None
    return finding.test.environment.product_id


def _registry_check_spec(session, tracking_row, catalog=None):
    """Resolve a registry target set and cache key for one row.

    The catalog is taken once per sweep. When an admin changes a registry
    profile or route mid-sweep, that snapshot describes a source the deployment
    has just said is no longer authoritative — and a check STARTING after the
    change was still reading its endpoint out of the old copy. Bumping the
    row's generation did not help: such a check reads the new generation, so
    its fence passes, and an answer from the replaced source becomes the
    authoritative decision.

    A stale snapshot is therefore rebuilt here, before anything is resolved. The
    check resolves against the routing that is in force now, not the one that
    was in force when the sweep began.
    """
    from services.package_registry_service import RegistryCatalog

    if catalog is not None and catalog.is_stale(session):
        logger.info('No-Fix: registry routing changed mid-sweep; rebuilding the catalog '
                    'before checking row #%s', tracking_row.id)
        catalog = None
    catalog = catalog or RegistryCatalog(session)
    finding = session.get(NativeFinding, tracking_row.finding_id)
    targets = catalog.resolve(
        tracking_row.ecosystem,
        tracking_row.package_name,
        project_id=_finding_project_id(finding),
        pinned_profile_id=tracking_row.registry_profile_id,
    )
    # The routing generation is part of the cache key. A result cached earlier
    # in the same sweep was gathered from the previous source; reusing it would
    # reintroduce the stale answer the rebuild above just avoided.
    revision = catalog.routing_revision
    # The version source is part of the key: an answer read from the feed's lists is not one read from a registry.
    source = 'feed' if feed_version_source.feed_mode() else 'registry'
    if targets:
        key = (
            'profile',
            revision,
            source,
            tuple(target.cache_identity for target in targets),
            tracking_row.ecosystem,
            tracking_row.package_name,
            tracking_row.installed_version,
        )
    else:
        key = (
            'feed' if source == 'feed' else 'public',
            revision,
            tracking_row.ecosystem,
            tracking_row.package_name,
            tracking_row.installed_version,
        )
    return key, targets, catalog


def _run_registry_check_values(ecosystem, package_name, installed_version, targets, feed=False):
    """The registry check of one package: the customer's registry profile first (when a route matches), then the
    public registry, which is the intel feed's stored version list while the feed is on (INT-09 part 3, `feed=True`:
    the caller decides, in the thread that holds the app context). No public request is made in feed mode.

    NOFIX-REV-01-F10 (C9): the row's `installed_version` is the placeholder `'-'` (NO_VERSION) when the finding carries
    no version (the column is NOT NULL). That is not a version, and no registry client, feed table or customer
    registry is asked about it: the check fails with a fixed reason, and eligibility (which wants a component
    version) decides the row."""
    if not has_real_version(installed_version):
        return RegistryCheckResult(ok=False, latest_version=None, error=_NO_VERSION_ERROR, error_code='no_version')
    if targets:
        from services.package_registry_service import check_registry_targets
        result = check_registry_targets(
            targets,
            package_name,
            installed_version,
        )
        if result.error_code != 'not_found' or not targets[-1].allow_not_found_fallback:
            return result
        # An explicit ``next`` policy on the final custom route opts into the
        # legacy public source as the last candidate. Authoritative routes can
        # never fall through here.
    if feed:
        return feed_version_source.check(ecosystem, package_name, installed_version)
    return _check_registry(
        ecosystem,
        package_name,
        installed_version,
    )


def _run_registry_check_spec(tracking_row, targets):
    return _run_registry_check_values(
        tracking_row.ecosystem,
        tracking_row.package_name,
        tracking_row.installed_version,
        targets,
        feed=feed_version_source.feed_mode(),
    )


class _InlineExecutor:
    """`ThreadPoolExecutor`'s `submit` and context manager, run in the calling thread. Feed-mode checks and probes read
    the database, and the pool's worker threads have no app context (INT-09 part 3)."""

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False

    def submit(self, fn, *args, **kwargs):
        from concurrent.futures import Future
        future = Future()
        try:
            future.set_result(fn(*args, **kwargs))
        except Exception as exc:
            future.set_exception(exc)
        return future


def _executor(feed):
    """The pool for registry work: the usual 8 threads, or the calling thread when the intel feed answers from the
    database."""
    return _InlineExecutor() if feed else ThreadPoolExecutor(max_workers=8)


# ---------------------------------------------------------------------------
# Risk Acceptance Actions
# ---------------------------------------------------------------------------

def _terminal_finding_reason(finding: NativeFinding | None) -> str | None:
    """Return why a finding must not be auto-accepted/reopened."""
    if finding is None:
        return "Finding no longer exists"
    if finding.mitigated is not None:
        return "Finding has already been mitigated"
    if finding.false_p:
        return "Finding is marked false positive"
    if finding.duplicate:
        return "Finding is marked duplicate"
    if finding.out_of_scope:
        return "Finding is marked out of scope"
    return None


def _pending_acceptance_ineligibility(finding: NativeFinding | None, session) -> str | None:
    """Revalidate every invariant immediately before creating an Auto-RA."""
    reason = _terminal_finding_reason(finding)
    if reason:
        return reason
    if not finding.active:
        return "Finding is no longer active"
    if finding.risk_accepted:
        return "Finding is already covered by a risk acceptance"
    # AUTOCLOSE-VERIFIED-01: a person's statement that the finding is real. Asked here, where an acceptance is
    # created, and not in `is_no_fix_eligible`: that one also decides whether an acceptance already in force is
    # revoked, and verifying a finding must not silently revoke what another decision accepted.
    from services.threat_intel_service import verified_blocker
    if verified_blocker(finding):
        return "A person verified this finding"
    eligible, reason, _ = is_no_fix_eligible(finding, session=session)
    return None if eligible else reason


def _other_approved_ra_exists(session, finding_id: int, excluded_ra_id: int | None = None) -> bool:
    query = session.query(NativeRiskAcceptance.id).join(
        NativeRiskAcceptanceFinding,
        NativeRiskAcceptanceFinding.risk_acceptance_id == NativeRiskAcceptance.id,
    ).filter(
        NativeRiskAcceptanceFinding.finding_id == finding_id,
        NativeRiskAcceptance.status == 'approved',
    )
    if excluded_ra_id is not None:
        query = query.filter(NativeRiskAcceptance.id != excluded_ra_id)
    return query.first() is not None


def _stage_issue_sync(session, finding_id: int, reason: str) -> None:
    """ISSUE-EVENTS-01 part A: owe the finding's linked tracker issue (or its SCA group's) a sync, staged into the
    caller's transaction so it commits with the acceptance or the reopen that changed the finding. Not
    `record_lifecycle_event`: its hook would mark the automation's own tracking row due again. Inside a savepoint and
    best effort: a failure is logged, the finding's change still commits and the 20-minute sweep finds the link."""
    try:
        from services.issue_delivery_service import stage_issue_syncs
        with session.begin_nested():
            stage_issue_syncs(session, [finding_id], reason=reason)
    except Exception:
        logger.warning("No-Fix: the issue sync of finding #%s could not be staged; the sweep will find it",
                       finding_id, exc_info=True)


def _restore_finding_after_auto_ra(session, finding: NativeFinding, excluded_ra_id: int | None) -> bool:
    """Remove only this automation's acceptance and preserve other closure state.

    Returns True when the finding became robustly active again.
    """
    covered_elsewhere = _other_approved_ra_exists(session, finding.id, excluded_ra_id)
    finding.risk_accepted = covered_elsewhere
    if covered_elsewhere:
        finding.active = False
        _stage_issue_sync(session, finding.id, 'awaiting-fix acceptance ended, covered elsewhere')
        return False

    can_reopen = _terminal_finding_reason(finding) is None
    finding.active = can_reopen
    _stage_issue_sync(session, finding.id, 'awaiting-fix acceptance ended')
    return can_reopen


def _component_digest(finding) -> str:
    """The digest of the component (name and version) a finding carries: the first half of a decision fingerprint
    (`decision_input_fingerprint`), and the "same evidence" key of a person's ended acceptance."""
    component = '\x1f'.join([
        f'component_name={str(getattr(finding, "component_name", "") or "").strip()}',
        f'component_version={str(getattr(finding, "component_version", "") or "").strip()}',
    ])
    return hashlib.sha256(component.encode('utf-8')).hexdigest()[:16]


def _retire_acceptance_link(session, tracking_row: NativeNoFixAutoRA, finding, linked) -> bool:
    """Let go of an acceptance that is no longer approved (`linked`, or None when it is gone).

    `risk_acceptance_id` means "the acceptance in force"; a row must not keep pointing at one that ended, or the
    nightly check meets it again every night (NOFIX-REV-01-F1). The id moves to `retired_risk_acceptance_id`. The
    acceptance's own status and reason are left exactly as whoever ended it wrote them. Returns True when a person
    ended it (it is `expired`, `manual_expire_risk_acceptance`, or `revoked`, `revoke_risk_acceptance`), and then the
    digest of the component it covered is kept in `retired_component_digest` so the robot does not accept the same
    package and version again on its own; anything else (`rejected` is only ever the robot's: the threat-intel revoke,
    a published fix) is the robot's own retirement, which a later confirmed no-fix may replace.

    A finding still flagged `risk_accepted` with nothing approved behind it is put back (the same restore the reject
    path did); a finding a person already put back, or left closed on purpose, is not touched.
    """
    acceptance_id = tracking_row.risk_acceptance_id
    person_ended = linked is not None and linked.status in _PERSON_ENDED_RA_STATUSES
    if acceptance_id:
        tracking_row.retired_risk_acceptance_id = acceptance_id
    tracking_row.risk_acceptance_id = None
    tracking_row.retired_component_digest = _component_digest(finding) if person_ended and finding else None
    if finding is not None and finding.risk_accepted:
        _restore_finding_after_auto_ra(session, finding, acceptance_id)
    session.flush()
    return person_ended


def _person_ended_hold(tracking_row: NativeNoFixAutoRA, finding) -> bool:
    """True while a person's ended acceptance still stands for this row: no acceptance in force, and the finding still
    carries the component the ended acceptance covered. A different package or version is different evidence."""
    return bool(
        tracking_row.retired_component_digest
        and not tracking_row.risk_acceptance_id
        and finding is not None
        and tracking_row.retired_component_digest == _component_digest(finding)
    )


def _hold_person_ended(session, tracking_row: NativeNoFixAutoRA, acceptance_id=None) -> None:
    """Park the row as `ineligible` with the person-ended reason, on the usual slow ineligible retry. The audit row is
    written once, when the link is let go (`acceptance_id` given), never on the quiet re-checks after it, and commits
    with the row."""
    _schedule_ineligible(tracking_row, _PERSON_ENDED_REASON)
    entry = None
    try:
        if acceptance_id is not None:
            entry = log_action(
                'auto_ra_ineligible', target_type='finding', target_id=tracking_row.finding_id,
                detail=(f"Awaiting-fix acceptance #{acceptance_id} for {tracking_row.package_name} "
                        f"{tracking_row.installed_version} was ended by a person; its status was left as it is. "
                        f"{_PERSON_ENDED_REASON}"),
                actor=NO_FIX_ACTOR, session=session, commit=False)
        session.commit()
    except Exception:
        session.rollback()
        raise
    if entry is not None:
        forward_audit(entry)


def _deactivate_no_fix_ra(
    session,
    tracking_row: NativeNoFixAutoRA,
    finding: NativeFinding,
    reason: str,
    status: str,
    reopened_version: str | None = None,
    person_ended: bool = False,
    blocker: str = '',
    digest_sink: list | None = None,
) -> bool:
    """Reject this Auto-RA atomically without overriding unrelated state.

    Every end of an acceptance in force that the ROBOT decides goes through here, and then through
    `_announce_retired_acceptance` (NOFIX-REV-01-F4): a published fix, a covering acceptance, a terminal finding, a
    threat-intel revoke, a lost eligibility. A person's own act (`person_ended`) is not announced back to them.
    `blocker` is the threat-intel blocker code behind an `ineligible` revoke; `digest_sink` collects the digest line.

    Only an `approved` acceptance is rejected here. One that is already `expired` (a person ended it) or `rejected`
    was ended by somebody else, and its status and reason are theirs: rewriting them made a person's expiry read as
    the robot's rejection (NOFIX-REV-01-F1). A row that goes `ineligible` lets go of the acceptance
    (`_retire_acceptance_link`): `risk_acceptance_id` is the acceptance in force, and this one no longer is, so the
    nightly check does not meet it again and may accept the finding anew when the evidence says so.
    """
    acceptance_id = tracking_row.risk_acceptance_id
    if acceptance_id:
        # The one rejection every robot end of an acceptance makes (also the F15 repair script's).
        reject_no_fix_acceptance(session.get(NativeRiskAcceptance, acceptance_id), reason)

    reopened = _restore_finding_after_auto_ra(session, finding, acceptance_id)
    tracking_row.status = status
    tracking_row.last_check_error = None if status == 'reopened' else reason
    tracking_row.last_checked_at = _now()
    if status == 'ineligible':
        if acceptance_id:
            tracking_row.retired_risk_acceptance_id = acceptance_id
            tracking_row.risk_acceptance_id = None
        # `person_ended`: the finding was taken out of this acceptance by a person, so the row holds like a person's
        # expiry does (the robot only ever retires an acceptance by evidence, never takes a finding out of one).
        tracking_row.retired_component_digest = _component_digest(finding) if person_ended and finding else None
        _schedule_ineligible(tracking_row, _PERSON_ENDED_REASON if person_ended else reason)
    if reopened_version:
        tracking_row.reopened_at = _now()
        tracking_row.reopened_version = reopened_version

    # AUDIT-09: the row is part of the decision's transaction. If it cannot be built, nothing of the decision is
    # committed here, whatever the caller does with the exception.
    try:
        entry = log_action('auto_reopen_no_fix' if status == 'reopened' else 'auto_ra_ineligible',
                           target_type='finding', target_id=tracking_row.finding_id, detail=reason,
                           actor=NO_FIX_ACTOR, session=session, commit=False)
        session.commit()
    except Exception:
        session.rollback()
        raise
    forward_audit(entry)
    if not person_ended:
        _announce_retired_acceptance(session, tracking_row, finding, status=status, reason=reason, blocker=blocker,
                                     digest_sink=digest_sink)
    return reopened


def _announce_retired_acceptance(session, tracking_row, finding, *, status, reason, blocker='', digest_sink=None):
    """Tell people an acceptance in force ended (NOFIX-REV-01-F4, C4/C6/U1): one function for every way it ends.

    The kind comes from the row's new `status` and the blocker code (`no_fix_retire_text.retire_kind`); the version in
    the note, the e-mail and the chat message is the row's `reopened_version`, the fix the advisory names and the
    registry was proved to publish, never the registry's newest release. Nothing here decides anything: the retirement
    is committed, and every step is best effort, logged, and independent of the others. The digest line goes to
    `digest_sink` (a list the nightly job sends from); a retirement outside that job (the import path) has its note,
    e-mail and chat message and no digest line, as the old reopen had.
    """
    try:
        kind = no_fix_retire_text.retire_kind(status, blocker)
        version = tracking_row.reopened_version if kind in (
            no_fix_retire_text.FIX_AVAILABLE, no_fix_retire_text.COVERED_ELSEWHERE) else None
        finding_id = tracking_row.finding_id
        package = tracking_row.package_name
    except Exception as err:
        logger.error(f"No-Fix: retire announcement could not start for row #{getattr(tracking_row, 'id', '?')}: {err}")
        return

    from services.findings_service import FindingsService
    findings_service = FindingsService(session)
    try:
        findings_service.add_finding_note(
            finding_id, no_fix_retire_text.retire_note(kind, package, version, reason), None)
    except Exception as note_err:
        logger.warning(f"No-Fix: failed to add retire note for finding #{finding_id}: {note_err}")

    try:
        environment = finding.test.environment if finding is not None and finding.test else None
        prod_id = environment.product_id if environment else None
        if not prod_id:
            return
        prod_name = environment.product.name if environment.product else None
        contacts = _get_product_contacts(findings_service, prod_id)
        finding_dict = {'id': finding.id, 'title': finding.title, 'severity': finding.severity,
                        'product_name': prod_name}
        if digest_sink is not None:
            digest_sink.append({
                'kind': kind,
                'finding_id': finding.id,
                'title': finding.title,
                'severity': finding.severity,
                'package_name': package,
                'ecosystem': tracking_row.ecosystem,
                'installed_version': tracking_row.installed_version,
                'new_version': version,
                'reason': reason,
                'product_id': prod_id,
                'product_name': prod_name,
            })

        try:
            if kind == no_fix_retire_text.FIX_AVAILABLE:
                send_no_fix_reopened(contacts, finding_dict, tracking_row)
            else:
                send_no_fix_retired(contacts, finding_dict, tracking_row, kind, reason)
        except Exception as mail_err:
            logger.error(f"No-Fix: retire e-mail failed for finding #{finding_id}: {mail_err}")

        try:
            from models.native import NativeNotificationConfig
            from services.chat_notification_service import (no_fix_reopened_message, no_fix_retired_message, page_link,
                                                             send_slack_notification, send_teams_notification)
            cfg = session.query(NativeNotificationConfig).filter_by(product_id=prod_id).first()
            if cfg and cfg.channels_enabled:
                if kind == no_fix_retire_text.FIX_AVAILABLE:
                    chat_title, chat_msg = no_fix_reopened_message(
                        package, tracking_row.ecosystem, version, tracking_row.installed_version,
                        finding.title, finding.severity)
                else:
                    chat_title, chat_msg = no_fix_retired_message(
                        kind, package, tracking_row.ecosystem, version, finding.title, finding.severity, reason)
                link = page_link('finding', finding.id)
                # (webhook_url, title, message, severity=...): a call without the message raised TypeError into this
                # except for a long time, and a caught exception is not a delivery.
                if cfg.slack_webhook_url:
                    send_slack_notification(cfg.slack_webhook_url, chat_title, chat_msg, severity=finding.severity,
                                            link=link)
                if cfg.teams_webhook_url:
                    send_teams_notification(cfg.teams_webhook_url, chat_title, chat_msg, severity=finding.severity,
                                            link=link)
        except Exception as chat_err:
            logger.warning(f"No-Fix: chat notification failed for finding #{finding_id}: {chat_err}")
    except Exception as notify_err:
        logger.error(f"No-Fix: retire notification failed for finding #{finding_id}: {notify_err}")


def create_no_fix_risk_acceptance(session, tracking_row: NativeNoFixAutoRA, dojo_service) -> NativeRiskAcceptance | None:
    """Create an approved NativeRiskAcceptance container for a no-fix finding."""
    finding = session.get(NativeFinding, tracking_row.finding_id) if hasattr(session, 'get') else session.query(NativeFinding).get(tracking_row.finding_id)
    if tracking_row.risk_acceptance_id:
        linked = session.get(NativeRiskAcceptance, tracking_row.risk_acceptance_id)
        if linked is not None and linked.status == 'approved':
            return linked
        # A stale link to an acceptance that ended is not "already created": returning it left the finding without
        # an acceptance for ever (NOFIX-REV-01-F1). Let it go, and decide anew.
        retired_id = tracking_row.risk_acceptance_id
        if _retire_acceptance_link(session, tracking_row, finding, linked):
            _hold_person_ended(session, tracking_row, retired_id)
            return None
    if _person_ended_hold(tracking_row, finding):
        _hold_person_ended(session, tracking_row)
        return None

    ineligible_reason = _pending_acceptance_ineligibility(finding, session)
    if ineligible_reason:
        _schedule_ineligible(tracking_row, ineligible_reason)
        session.commit()
        return None

    today_str = datetime.now(timezone.utc).strftime('%Y-%m-%d')
    ra = NativeRiskAcceptance(
        name=f"Awaiting-fix acceptance ({tracking_row.package_name})",
        proof=(
            f"Checked on {today_str}: an advisory covers '{tracking_row.package_name}' "
            f"{tracking_row.installed_version} and names no patched version, and {tracking_row.ecosystem} "
            f"lists no newer release. Accepted until a fix is published."
        ),
        created_by_id=None,
        owner_id=None,
        status='approved',
        approved_by_id=None,
        approved_at=_now(),
        origin=RA_ORIGIN_NO_FIX,
    )
    session.add(ra)
    session.flush()

    session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=tracking_row.finding_id))
    # Keep the finding mutation, RA, link, audit and tracking transition in
    # one transaction. FindingsService.toggle_finding_status() commits internally
    # and previously split this operation into two partially durable halves.
    finding.risk_accepted = True
    finding.active = False
    _stage_issue_sync(session, finding.id, 'awaiting-fix acceptance created')

    tracking_row.risk_acceptance_id = ra.id
    tracking_row.retired_component_digest = None  # a new acceptance in force ends the person-ended hold
    tracking_row.status = 'active'
    tracking_row.last_checked_at = _now()
    # AUDIT-09: acceptance and audit row commit together or not at all.
    try:
        entry = log_action(
            'auto_risk_accept', target_type='risk_acceptance', target_id=ra.id,
            detail=(
                f"Awaiting-fix acceptance created for finding #{tracking_row.finding_id} "
                f"({tracking_row.package_name} {tracking_row.installed_version}): an advisory covers this version "
                f"and names no patched version, and {tracking_row.ecosystem} lists no newer release."
            ),
            actor=NO_FIX_ACTOR, session=session, commit=False)
        session.commit()
    except Exception:
        session.rollback()
        raise
    forward_audit(entry)
    return ra


def reopen_no_fix_finding(session, tracking_row: NativeNoFixAutoRA, dojo_service, new_version: str,
                          digest_sink: list | None = None):
    """Reopen a previously auto-risk-accepted finding when a new version is published upstream."""
    finding = session.get(NativeFinding, tracking_row.finding_id)
    if not finding:
        tracking_row.status = 'ineligible'
        tracking_row.last_check_error = 'Finding no longer exists'
        tracking_row.last_checked_at = _now()
        session.commit()
        return False

    reason = (
        f"Fix {new_version} was published for '{tracking_row.package_name}' "
        f"— awaiting-fix acceptance ended by the nightly recheck."
    )
    if _terminal_finding_reason(finding):
        status = 'closed'
    elif _other_approved_ra_exists(session, finding.id, tracking_row.risk_acceptance_id):
        status = 'superseded'
    else:
        status = 'reopened'
    return _deactivate_no_fix_ra(
        session,
        tracking_row,
        finding,
        reason=reason,
        status=status,
        reopened_version=new_version,
        digest_sink=digest_sink,
    )


# ---------------------------------------------------------------------------
# Row Worker & Dispatcher
# ---------------------------------------------------------------------------

def _claim_tracking_row(session, tracking_row: NativeNoFixAutoRA, *, evidence_only=False, recheck_undecided=False):
    """Atomically claim one row so the nightly sweep, the manual sweep and any other worker cannot race.

    A needs_review row is claimed for evidence only, or (F2) for a recheck when it holds no acceptance."""
    original_status = tracking_row.status
    undecided = recheck_undecided and not tracking_row.risk_acceptance_id
    allowed = _ACTIVE_CHECK_STATUSES + (('needs_review',) if evidence_only or undecided else ())
    if original_status not in allowed:
        return None, None

    result = session.execute(
        db.update(NativeNoFixAutoRA)
        .where(
            NativeNoFixAutoRA.id == tracking_row.id,
            NativeNoFixAutoRA.status == original_status,
        )
        .values(status='checking', last_checked_at=_now())
    )
    if result.rowcount != 1:
        session.rollback()
        return None, None
    session.commit()
    session.expire_all()
    return session.get(NativeNoFixAutoRA, tracking_row.id), original_status


def _hold_identity(session, row, expected_identity, expected_routing=None) -> bool:
    """Re-assert the package identity this check was made against, and hold it.

    A conditional UPDATE, not a SELECT: the test lives in the write's own WHERE
    clause, and no COMMIT follows, so on PostgreSQL the row lock taken here is
    still held when the caller commits its decision. A check reads the identity,
    then spends real time on the network; if a reimport or an analyst edit moved
    the finding from 1.0 to 2.0 in that window, the verdict coming back is about
    a package nobody is asking about. Discarding it costs one recheck; writing
    it down leaves an acceptance resting on evidence about something else.
    """
    conditions = [NativeNoFixAutoRA.id == row.id,
                  NativeNoFixAutoRA.identity_version == expected_identity]
    if expected_routing is not None:
        # The routing generation is asserted in the SAME statement, as a
        # correlated subquery, rather than read first and compared in Python.
        # The row's own generation is not enough: a registry profile can be
        # replaced without the bounded requeue ever reaching this row, and then
        # the row fence passes while the answer came from the source that was
        # replaced.
        from models import SystemSetting
        from services.package_registry_service import ROUTING_REVISION_SETTING
        current = (db.select(db.func.coalesce(SystemSetting.value, '0'))
                   .where(SystemSetting.key == ROUTING_REVISION_SETTING)
                   .scalar_subquery())
        conditions.append(db.func.coalesce(current, '0') == str(expected_routing))
    result = session.execute(
        db.update(NativeNoFixAutoRA).where(*conditions).values(last_checked_at=_now())
    )
    return result.rowcount == 1


def _abandon_stale_check(session, row_id, expected_identity):
    """Give the row back to the queue after its inputs changed underneath it."""
    session.rollback()
    session.execute(
        db.update(NativeNoFixAutoRA)
        .where(NativeNoFixAutoRA.id == row_id,
               NativeNoFixAutoRA.status == 'checking')
        .values(status='pending', next_check_at=None, last_checked_at=_now())
    )
    session.commit()
    logger.info("No-Fix: discarded a check on row #%s — the package identity moved "
                "from version %s while the registry was being queried.",
                row_id, expected_identity)

def _perform_no_fix_check(
    session,
    tracking_row: NativeNoFixAutoRA,
    dojo_service,
    cache: dict | None = None,
    registry_catalog=None,
    evidence_only: bool = False,
    recheck_undecided: bool = False,
    retired_sink: list | None = None,
    not_claimed_sink: list | None = None,
    acceptance_allowed=None,
    signals: dict | None = None,
):
    """Check upstream registry for a single NativeNoFixAutoRA tracking row.

    NOFIX-BOUNDS-01: `acceptance_allowed` (a callable, None = always) is asked when the check confirms no fix on a row
    without an acceptance. When it answers False (the night's new acceptances are spent) nothing is written: the row
    goes back to the status it had, keeps its `next_check_at` (so it is due tomorrow) and `signals['deferred']` says so.
    `signals` (a dict, optional) also receives what the nightly breaker counts: `registry_key` and `registry_result`
    of a registry answer fetched inside this check, `read_failed` ('advisory', 'intel' or 'exception') for a table read
    that raised, `read_ok` when the advisory table was read.

    `not_claimed_sink` (NOFIX-REV-01-F14) receives the row's id when the row could not be claimed (another worker holds
    it, or its status is not one a check takes), so the nightly job can count a row it selected and did not check.

    `retired_sink` (NOFIX-REV-01-F4) collects the digest line of an acceptance this check ended
    (`_announce_retired_acceptance`); the nightly job passes one and sends the digest from it.

    `recheck_undecided=True` lets a needs_review row WITHOUT an acceptance through the claim (NOFIX-REV-01-F2): the
    check decides it like a pending one.

    `evidence_only=True` establishes and records what the check FOUND — outcome,
    reason, evidence, timestamps — and performs no lifecycle mutation: no
    acceptance created, none deactivated, no finding reopened. Gathering evidence
    and acting on it are different operations with different authorization, and
    a caller that says it is only revalidating evidence must not silently reopen
    findings or create acceptances as a side effect.
    """
    claimed_row, original_status = _claim_tracking_row(
        session, tracking_row, evidence_only=evidence_only, recheck_undecided=recheck_undecided)
    if claimed_row is None:
        if not_claimed_sink is not None:
            not_claimed_sink.append(tracking_row.id)
        return None
    tracking_row = claimed_row
    # The identity this check is about to be made against. Re-asserted in the
    # write that records the verdict, so a decision reached about version 1.0
    # is never applied to a row that now says 2.0.
    expected_identity = tracking_row.identity_version or 0

    try:
        finding = session.get(NativeFinding, tracking_row.finding_id)

        # NOFIX-REV-01-F1: an acceptance that is no longer approved (a person expired it, the threat-intel revoke or a
        # published fix rejected it) is not "the acceptance in force". Let go of the link before anything reads it, and
        # leave the acceptance's own status and reason as whoever ended it wrote them. A person's ended acceptance
        # holds the row; the robot's own retirement lets the row be decided anew like any row with no acceptance.
        if tracking_row.risk_acceptance_id and not evidence_only:
            linked_ra = session.get(NativeRiskAcceptance, tracking_row.risk_acceptance_id)
            if linked_ra is None or linked_ra.status != 'approved':
                retired_id = tracking_row.risk_acceptance_id
                person_ended = _retire_acceptance_link(session, tracking_row, finding, linked_ra)
                original_status = 'pending'
                if person_ended:
                    _hold_person_ended(session, tracking_row, retired_id)
                    return None

        terminal_reason = _terminal_finding_reason(finding)
        if terminal_reason:
            if tracking_row.risk_acceptance_id and finding and not evidence_only:
                _deactivate_no_fix_ra(
                    session, tracking_row, finding, terminal_reason, status='closed', digest_sink=retired_sink
                )
            else:
                tracking_row.status = 'ineligible'
                tracking_row.last_check_error = terminal_reason
                tracking_row.last_checked_at = _now()
                _schedule_ineligible(tracking_row, terminal_reason)
                session.commit()
            return None

        eligible, eligibility_reason, blocker = is_no_fix_eligible(finding, session=session)
        if eligible:
            # F3 (NOFIX-REV-01 C3): the allow-list also holds against the ecosystem THIS ROW carries, which a probe, a
            # purl hint or a registry route may have named, not only against the static resolver `is_no_fix_eligible`
            # reads. An acceptance already in force on such a row is retired like any ineligibility.
            eligibility_reason = _ecosystem_not_enabled_reason(tracking_row.ecosystem)
            eligible = eligibility_reason is None
            blocker = ''
        if not eligible:
            if blocker == 'intel_unavailable':
                _signal(signals, 'read_failed', 'intel')
            if tracking_row.risk_acceptance_id and not evidence_only and blocker in _TRANSIENT_BLOCKERS:
                # NOFIX-REV-01-F4 (owner decision Q-C): "we could not ask the threat intel" or "the score is behind
                # it" is not a fact about the risk. The acceptance stays in force and the row backs off like an
                # `unknown` outcome (the stale-evidence escalation is the way out if it lasts). Only KEV and urgent
                # (`_REVOKING_BLOCKERS`), a terminal finding and the other eligibility failures revoke.
                # NOFIX-BOUNDS-01 leaves this as the owner decided it: an acceptance in force is met every night by
                # the KEV/urgent step whatever its schedule, and by the stale-evidence slice once its evidence ages.
                tracking_row.status = 'active'
                tracking_row.last_check_error = eligibility_reason
                tracking_row.last_checked_at = _now()
                _schedule_next_check(tracking_row, established=False)
                session.commit()
                return None
            if not tracking_row.risk_acceptance_id and not evidence_only and blocker in _TRANSIENT_BLOCKERS:
                # NOFIX-BOUNDS-01 (review trap 2): a row without an acceptance used to be written `ineligible` for 7
                # days when the threat-intel read failed or the score was behind the intel. Neither is a fact about
                # the finding: the row keeps the status it had and is looked at again the next night.
                tracking_row.status = original_status or 'pending'
                tracking_row.last_check_error = eligibility_reason
                tracking_row.last_checked_at = _now()
                _schedule_transient_retry(tracking_row)
                session.commit()
                return None
            if tracking_row.risk_acceptance_id and not evidence_only:
                _deactivate_no_fix_ra(
                    session, tracking_row, finding, eligibility_reason, status='ineligible',
                    blocker=blocker if blocker in _REVOKING_BLOCKERS else '', digest_sink=retired_sink
                )
            else:
                tracking_row.status = 'ineligible'
                tracking_row.last_check_error = eligibility_reason
                tracking_row.last_checked_at = _now()
                _schedule_ineligible(tracking_row, eligibility_reason)
                session.commit()
            return None

        # A person ended this row's acceptance and the package and version are the ones it covered: the robot does
        # not accept them again by itself, and it does not look at a registry for it either.
        if not evidence_only and _person_ended_hold(tracking_row, finding):
            _hold_person_ended(session, tracking_row)
            return None

        # An eligibility re-check that passed invalidates a previously recorded
        # skip reason (Lifecycle-15).
        tracking_row.skip_reason = None

        if tracking_row.risk_acceptance_id:
            tracked_ra = session.get(NativeRiskAcceptance, tracking_row.risk_acceptance_id)
            if not tracked_ra or tracked_ra.status != 'approved' or not finding.risk_accepted:
                if evidence_only:
                    tracking_row.last_check_error = (
                        'Finding is no longer covered by this awaiting-fix acceptance.')
                    tracking_row.last_checked_at = _now()
                    session.commit()
                    return None
                # The acceptance is approved but the finding is not accepted by it: a person took the finding out of
                # it or put it back in play. The robot cleans the empty acceptance up and does not accept it again.
                _deactivate_no_fix_ra(
                    session,
                    tracking_row,
                    finding,
                    'Finding is no longer covered by this awaiting-fix acceptance.',
                    status='ineligible',
                    person_ended=True,
                )
                return None
        else:
            pending_reason = _pending_acceptance_ineligibility(finding, session)
            if pending_reason:
                tracking_row.status = 'ineligible'
                tracking_row.last_check_error = pending_reason
                tracking_row.last_checked_at = _now()
                _schedule_ineligible(tracking_row, pending_reason)
                session.commit()
                return None

        cache_key, registry_targets, registry_catalog = _registry_check_spec(
            session, tracking_row, registry_catalog
        )
        # The routing generation these targets were resolved against. Asserted
        # again in the write below, because the routing can also move AFTER
        # resolution and before the decision lands. None when the resolver did
        # not hand back a catalog: there is then no routing generation to
        # assert, and inventing one would fence against a number nobody
        # resolved anything with. The row's own generation still applies.
        resolved_routing = getattr(registry_catalog, 'routing_revision', None)
        _signal(signals, 'registry_key', cache_key)
        if cache is not None and cache_key in cache:
            result = cache[cache_key]
        else:
            result = _run_registry_check_safely(tracking_row, registry_targets)
            _signal(signals, 'registry_result', result)
            if cache is not None:
                cache[cache_key] = result

        # From here on the function WRITES a decision. Everything above read
        # the identity and talked to a registry, which takes real time; the
        # fence goes exactly here, between the last read and the first write.
        if not _hold_identity(session, tracking_row, expected_identity,
                              expected_routing=resolved_routing):
            _abandon_stale_check(session, tracking_row.id, expected_identity)
            return None

        if result.registry_profile_id is not None:
            tracking_row.registry_profile_id = result.registry_profile_id

        if not result.ok:
            # A failed check is an OUTCOME, not a gap. Previously this returned
            # before the classifier, so a row kept its old `confirmed_no_fix`
            # outcome and its old evidence while `last_checked_at` moved
            # forward: a check that never succeeded looked like one that had
            # just re-confirmed the acceptance.
            outcome, outcome_reason, outcome_evidence = _classify_no_fix_outcome(
                session, tracking_row, result, registry_targets, signals=signals)
            tracking_row.outcome = outcome
            tracking_row.outcome_reason = outcome_reason
            _store_outcome_evidence(tracking_row, outcome_evidence,
                                    previous=tracking_row.outcome_evidence)
            tracking_row.status = 'active' if tracking_row.risk_acceptance_id else 'check_failed'
            tracking_row.last_check_error = _shown_check_error(result)
            tracking_row.last_checked_at = _now()
            # A failed attempt establishes nothing: back the row off instead of
            # letting last_checked_at alone say "freshly looked at" (Lifecycle-15).
            # NOFIX-BOUNDS-01: unless the failure says nothing about the package (the registry did not answer, asked
            # us to slow down, or failed on its side): that row is tried again the next night.
            if result.error_code in _TRANSIENT_REGISTRY_ERRORS:
                _schedule_transient_retry(tracking_row)
            else:
                _schedule_next_check(tracking_row, established=False)
            session.commit()
            return

        tracking_row.last_check_error = None
        tracking_row.last_checked_at = _now()
        # The inputs THIS decision is being made against, recorded with it. A
        # later revalidation compares against this rather than re-deriving what
        # "changed" ought to mean.
        tracking_row.decision_inputs = decision_input_fingerprint(
            session, finding, tracking_row)

        # What the check actually ESTABLISHED, which is not the same question
        # as "does the registry have something newer". A registry knows nothing
        # about the CVE: a newer release does not mean it fixes this
        # vulnerability, and no newer release does not mean the vulnerability
        # is unfixable. Reading one as the other is what auto-accepted risk on
        # the strength of a version number.
        outcome, outcome_reason, outcome_evidence = _classify_no_fix_outcome(
            session, tracking_row, result, registry_targets, signals=signals)

        if (outcome == no_fix_outcome.CONFIRMED_NO_FIX and not evidence_only and original_status != 'active'
                and acceptance_allowed is not None and not acceptance_allowed()):
            # NOFIX-BOUNDS-01 (review trap 6, owner Q2): tonight's new acceptances are spent. The row is neither
            # accepted nor rescheduled as `unknown` (that would back it off for a week): everything this check wrote
            # is rolled back, the row returns to the status it had with its `next_check_at` unchanged, and it is due
            # tomorrow.
            session.rollback()
            session.execute(
                db.update(NativeNoFixAutoRA)
                .where(NativeNoFixAutoRA.id == tracking_row.id, NativeNoFixAutoRA.status == 'checking')
                .values(status=original_status)
            )
            session.commit()
            _signal(signals, 'deferred', 'acceptance_cap')
            return None

        tracking_row.outcome = outcome
        tracking_row.outcome_reason = outcome_reason
        _store_outcome_evidence(tracking_row, outcome_evidence,
                                previous=tracking_row.outcome_evidence)

        if outcome == no_fix_outcome.CHECK_FAILED:
            # NOFIX-BOUNDS-01 (review trap 1): the registry answered, the advisory table could not be read. A failed
            # check, tried again the next night; an acceptance in force stays as it is.
            if evidence_only:
                tracking_row.status = original_status or tracking_row.status
            else:
                tracking_row.status = 'active' if tracking_row.risk_acceptance_id else 'check_failed'
            tracking_row.last_check_error = outcome_reason
            _schedule_transient_retry(tracking_row)
            session.commit()
            return result

        # Last-attempt vs last-success (Lifecycle-15): a confirmed outcome is
        # the only thing that refreshes `last_success_at` — evidence age, the
        # validity question for an active acceptance, is judged on it, never on
        # the attempt time. An unknown/needs-review answer establishes nothing
        # and backs the row off instead.
        established = outcome in (no_fix_outcome.CONFIRMED_NO_FIX,
                                  no_fix_outcome.CONFIRMED_FIX_AVAILABLE)
        _schedule_next_check(tracking_row, established=established)

        if evidence_only:
            # The evidence is recorded; the decision is somebody else's call.
            tracking_row.status = original_status or tracking_row.status
            session.commit()
        elif outcome == no_fix_outcome.CONFIRMED_NO_FIX:
            if original_status != 'active':
                create_no_fix_risk_acceptance(session, tracking_row, dojo_service)
            else:
                tracking_row.status = 'active'
                session.commit()
        elif outcome == no_fix_outcome.CONFIRMED_FIX_AVAILABLE:
            if original_status == 'active':
                # The version the ADVISORY names and the registry was proved to
                # publish — not `result.latest_version`, which is whatever the
                # registry happens to serve as newest and may be a different
                # release, or None. Telling someone to upgrade to the wrong
                # target is a worse answer than telling them nothing.
                reopen_no_fix_finding(
                    session, tracking_row, dojo_service,
                    outcome_evidence.get('verified_patched_version') or result.latest_version,
                    digest_sink=retired_sink)
            else:
                tracking_row.status = 'fix_available'
                # NOFIX-BOUNDS-01 (review trap 7): no slice reads `fix_available` (the robot has nothing to decide: a
                # fix is published and the finding is open), so a due date on it was one nobody kept. A revalidation
                # (an identity, route or lifecycle change) puts the row back to `pending` when there is something to
                # decide again.
                tracking_row.next_check_at = None
                session.commit()
        else:
            # newer_release_needs_review / unknown: not a fix and not a no-fix.
            # Nothing is accepted automatically, and an acceptance already in
            # force is left to its owner rather than silently revoked on a
            # signal that establishes nothing.
            tracking_row.status = 'active' if original_status == 'active' else 'needs_review'
            tracking_row.last_check_error = outcome_reason
            logger.info("No-Fix: finding #%s -> %s (%s)",
                        tracking_row.finding_id, outcome, outcome_reason)
            session.commit()

        return result

    except Exception as e:
        # The dashboard shows last_check_error: a fixed text and a reference, the exception only in the log (SEC-07 e).
        reference = uuid.uuid4().hex[:12]
        logger.exception(f"Error checking no-fix status for row #{tracking_row.id} [ref {reference}]: {e}")
        session.rollback()
        _signal(signals, 'read_failed', 'exception')
        failed_row = session.get(NativeNoFixAutoRA, tracking_row.id)
        if failed_row:
            failed_row.last_check_error = f"Check failed (reference {reference})"
            failed_row.status = 'active' if failed_row.risk_acceptance_id else 'check_failed'
            failed_row.last_checked_at = _now()
            # NOFIX-BOUNDS-01: an exception is not a fact about the package; the next night tries again, and a run of
            # them ends the night through the breaker.
            _schedule_transient_retry(failed_row)
            session.commit()
        return None


def _track_ineligible_finding(session, finding: NativeFinding, reason: str):
    """Record WHY a finding was skipped instead of leaving it untracked.

    Catch-up starvation fix, half one (Lifecycle-15): an ineligible finding
    that was silently skipped stayed permanently untracked, so the id-ordered
    catch-up window kept re-reading it every night and an eligible finding
    sitting behind a thousand such rows was NEVER reached. Recording the
    decision as a tracking row (status='ineligible', skip_reason=reason)
    advances the window AND makes the decision inspectable and re-evaluable:
    revalidate_tracking_for_finding flips it back to pending when the finding
    changes, and the daily bounded ineligible retry re-checks it. Idempotent
    via the finding_id unique constraint.
    """
    try:
        row = NativeNoFixAutoRA(
            finding_id=finding.id,
            ecosystem='unknown',
            package_name=(finding.component_name or '').strip() or '(no component)',
            installed_version=(finding.component_version or '').strip() or NO_VERSION,
            status='ineligible',
            skip_reason=reason,
            first_checked_at=_now(),
            last_checked_at=_now(),
        )
        _schedule_ineligible(row, reason)
        session.add(row)
        session.commit()
        return row.id
    except IntegrityError as exc:
        session.rollback()
        if not _is_unique_violation(exc):
            raise  # not a lost race to another worker's row: a foreign key or a deadlock is a real fault
        return None
    except Exception as e:
        session.rollback()
        logger.warning(f"Failed to record ineligible tracking row for finding #{finding.id}: {e}")
        return None


def _resolve_and_track_ambiguous_findings(
    session, dojo_service, findings: list[NativeFinding], cache: dict | None = None
) -> list[int]:
    """For findings whose ecosystem couldn't be resolved statically,
    probe PyPI/npm/NuGet (and Maven Central as last resort), then
    create a NativeNoFixAutoRA row (status='pending') or, if still
    unresolved, status='no_ecosystem_match'. Returns the ids of newly
    created rows."""
    if not findings:
        return []

    from services.package_registry_service import RegistryCatalog
    registry_catalog = RegistryCatalog(session)

    untracked_eligible = []
    needs_probe_pairs = set()
    for finding in findings:
        eligible, reason, _ = is_no_fix_eligible(finding, session=session)
        if not eligible:
            # Lifecycle-15: record the skip instead of leaving the finding
            # permanently untracked — see _track_ineligible_finding.
            _track_ineligible_finding(session, finding, reason)
            continue

        ecosystem, package_name, ver_override = _no_fix_identity(finding)
        if not ecosystem:
            ecosystem, routed_package = registry_catalog.resolve_unknown(
                package_name or (finding.component_name or '').strip(),
                _finding_project_id(finding),
            )
            if routed_package:
                package_name = routed_package
        untracked_eligible.append((finding, ecosystem, package_name, ver_override))
        if not ecosystem:
            comp_name = package_name or (finding.component_name or "").strip()
            comp_ver = ver_override or (finding.component_version or "").strip()
            if comp_name:
                needs_probe_pairs.add((comp_name, comp_ver))

    probe_cache = {}
    probe_pairs = sorted(needs_probe_pairs)[:_AMBIGUOUS_PROBE_LIMIT]
    if probe_pairs:
        feed_on = feed_version_source.feed_mode()

        def _probe_worker(pair):
            c_name, c_ver = pair
            eco, pkg = (_probe_registries_for_ecosystem(c_name, c_ver, feed=True) if feed_on
                        else _probe_registries_for_ecosystem(c_name, c_ver))
            return pair, eco, pkg

        with _executor(feed_on) as executor:
            futures = [executor.submit(_probe_worker, pair) for pair in probe_pairs]
            for future in as_completed(futures):
                try:
                    pair, eco, pkg = future.result()
                    probe_cache[pair] = (eco, pkg)
                except Exception as pe:
                    logger.warning(f"Error during registry probe for {pair}: {pe}")

        # Maven Central search fallback for pairs unresolved by PyPI/npm/NuGet
        unresolved_pairs = {
            pair for pair in probe_pairs
            if not probe_cache.get(pair) or probe_cache[pair] == (None, None)
        }
        if unresolved_pairs:
            with _executor(feed_on) as executor:
                futures = {
                    executor.submit(_probe_maven_group_for_ecosystem, name, ver,
                                    **({'feed': True} if feed_on else {})): (name, ver)
                    for name, ver in unresolved_pairs
                }
                for future in as_completed(futures):
                    pair = futures[future]
                    try:
                        eco, pkg = future.result()
                    except Exception as pe:
                        logger.warning(f"Error during Maven registry probe for {pair}: {pe}")
                        continue
                    if eco and pkg:
                        probe_cache[pair] = (eco, pkg)

    created_ids = []
    for finding, eco, pkg, ver_override in untracked_eligible:
        effective_ver = ver_override or (finding.component_version or "").strip()
        effective_pkg = pkg or (finding.component_name or "").strip()
        if not eco:
            comp_pair = (effective_pkg, effective_ver)
            eco, probe_pkg = probe_cache.get(comp_pair, (None, None))
            if probe_pkg:
                effective_pkg = probe_pkg

        # A probe or a registry route named this ecosystem; hold it to the allow-list before a row says "pending".
        not_enabled = _ecosystem_not_enabled_reason(eco)
        if not_enabled:
            _track_ineligible_finding(session, finding, not_enabled)
            continue

        try:
            if eco and effective_pkg:
                row = NativeNoFixAutoRA(
                    finding_id=finding.id,
                    ecosystem=eco,
                    package_name=effective_pkg,
                    installed_version=effective_ver,
                    status='pending',
                    first_checked_at=_now(),
                    last_checked_at=_now(),
                )
            else:
                row = NativeNoFixAutoRA(
                    finding_id=finding.id,
                    ecosystem='unknown',
                    package_name=effective_pkg,
                    installed_version=effective_ver,
                    status='no_ecosystem_match',
                    last_check_error='Registry lookup was inconclusive; ecosystem could not be determined',
                    first_checked_at=_now(),
                    last_checked_at=_now(),
                )
            session.add(row)
            session.commit()
            created_ids.append(row.id)
        except IntegrityError as exc:
            session.rollback()
            if not _is_unique_violation(exc):
                raise  # only a duplicate finding_id is a lost race
        except Exception as e:
            session.rollback()
            logger.warning(f"Failed to create tracking row for finding #{finding.id}: {e}")

    return created_ids


def trigger_no_fix_check(app, finding_ids: list[int], purl_hints: dict[int, tuple[str, str]] | None = None):
    """Queue a scan import's new findings for the awaiting-fix sweep; check nothing (NOFIX-IMPORT-01, 0.8.27).

    Runs inside the import's request, after its commit. Each finding becomes one tracking row: `ineligible` with its
    reason (`_track_ineligible_finding`, the usual retry), or `pending` and due (`next_check_at` NULL) with the identity
    that can be named without a network call (the static resolver and the scanner's purl hint). A finding whose
    ecosystem or package is not named yet becomes a `pending` row with ecosystem `unknown`, which the nightly
    unknown-ecosystem slice resolves (registry routes, probes) and checks in the same page.

    No registry request, no probe, no thread and no acceptance here. The night's sweep (`run_no_fix_daily_job`, the
    05:15 chain step and the manual sweep alike) takes these rows under its own bounds: the reading time, pages, the
    new-acceptance cap, the failure breaker and the transient retry, through the one claim and identity fence, and its
    digest names what it accepted. A NULL due date sorts first, so an import's rows are the first page of their slice.
    Until 0.8.27 a daemon thread of the web worker checked every row of the import here with none of those bounds,
    outside the night's cap and digest (review `internal plan`, "the pattern to retire").

    Returns {'queued': rows due for the sweep, 'ineligible': rows recorded as ineligible}.
    """
    counts = {'queued': 0, 'ineligible': 0}
    if not finding_ids:
        return counts

    purl_hints = purl_hints or {}
    with app.app_context():
        findings = db.session.query(NativeFinding).filter(NativeFinding.id.in_(finding_ids)).all()
        for finding in findings:
            eligible, reason, _ = is_no_fix_eligible(finding, session=db.session)
            if not eligible:
                # Lifecycle-15: record the skip reason and schedule
                # re-evaluation instead of leaving the finding untracked.
                if _track_ineligible_finding(db.session, finding, reason):
                    counts['ineligible'] += 1
                continue

            hint_eco, hint_ns = purl_hints.get(finding.id, (None, None))
            ecosystem, package_name, version_override = _no_fix_identity(
                finding, purl_ecosystem=hint_eco, purl_namespace=hint_ns
            )
            if ecosystem and package_name:
                # The purl hint may name an ecosystem the static resolver did not (`is_no_fix_eligible` does not see
                # it).
                not_enabled = _ecosystem_not_enabled_reason(ecosystem)
                if not_enabled:
                    if _track_ineligible_finding(db.session, finding, not_enabled):
                        counts['ineligible'] += 1
                    continue
            else:
                # Not named without asking a registry: the unknown-ecosystem slice names it tonight.
                ecosystem = 'unknown'
                package_name = (package_name or finding.component_name or '').strip()

            try:
                row = NativeNoFixAutoRA(
                    finding_id=finding.id,
                    ecosystem=ecosystem,
                    package_name=package_name,
                    installed_version=version_override or (finding.component_version or ""),
                    status='pending',
                    next_check_at=None,
                    first_checked_at=_now(),
                    last_checked_at=_now(),
                )
                db.session.add(row)
                db.session.commit()
                counts['queued'] += 1
            except IntegrityError as exc:
                db.session.rollback()
                if not _is_unique_violation(exc):
                    raise  # only a duplicate finding_id is a lost race
            except Exception as e:
                db.session.rollback()
                logger.warning(f"Failed to create NativeNoFixAutoRA row for finding #{finding.id}: {e}")

    if counts['queued'] or counts['ineligible']:
        logger.info("No-Fix: an import queued %s rows for the nightly sweep and recorded %s as ineligible.",
                    counts['queued'], counts['ineligible'])
    return counts


def legacy_rows_needing_revalidation(session, limit=None):
    """One bounded slice of legacy and unresolved revalidation rows.

    The cursor is `last_checked_at`: every pass moves the rows it touched to the
    back of the queue, so successive passes walk the whole backlog without a
    stored offset that could skip or repeat rows as the set changes underneath.
    A persisted unknown/error after an interrupted pass remains selectable.
    Only confirmed evidence or an existing manual handoff retires the work.
    """
    from sqlalchemy import and_, or_, exists, cast, String, literal
    from models.native import NativeReviewCase
    unresolved = [no_fix_outcome.UNKNOWN, no_fix_outcome.CHECK_FAILED,
                  no_fix_outcome.NEWER_RELEASE_NEEDS_REVIEW]
    # A row with an open manual handoff (legacy escalation OR stale-evidence
    # escalation) belongs to a person, not to this pass.
    legacy_ref = literal('legacy_no_fix:') + cast(NativeNoFixAutoRA.id, String)
    stale_ref = literal('no_fix_stale:') + cast(NativeNoFixAutoRA.id, String)
    handed_off = exists().where(and_(
        NativeReviewCase.finding_id == NativeNoFixAutoRA.finding_id,
        NativeReviewCase.source_ref.in_([legacy_ref, stale_ref]),
        NativeReviewCase.status.in_(NativeReviewCase.OPEN_STATUSES),
    ))
    rows = (session.query(NativeNoFixAutoRA)
            .filter(or_(NativeNoFixAutoRA.outcome.is_(None),
                        and_(NativeNoFixAutoRA.revalidation_passes > 0,
                             NativeNoFixAutoRA.outcome.in_(unresolved))),
                    ~handed_off,
                    NativeNoFixAutoRA.status.in_(['active', 'pending', 'needs_review', 'check_failed']))
            .order_by(NativeNoFixAutoRA.last_checked_at.asc().nullsfirst(),
                      NativeNoFixAutoRA.id.asc())
            .limit(int(limit or _LEGACY_REVALIDATION_LIMIT))
            .all())
    return rows


def revalidate_legacy_rows(session, dojo_service, limit=None, registry_catalog=None):
    """Re-establish, in bounded slices, what the legacy acceptances actually rest on.

    A NULL outcome never grants automatic authority — `may_auto_accept(None)` is
    False — so these acceptances are already inert with respect to new automatic
    decisions. This is about closing the question, not about acting on them.

    Terminal contract, so a row cannot be revalidated forever:

    * confirmed fix/no-fix evidence settles a row;
    * unknown/error/review-needed outcomes remain retryable across restarts;
    * a row that has been through `_LEGACY_REVALIDATION_MAX_PASSES` without
      settling gets a manual review case with a named owner and a due date, and
      is marked so it is no longer picked up here.

    Deliberately does NOT revoke, reopen or re-accept anything in bulk. Changing
    live acceptances in production is a separate, explicitly authorized
    operation.
    """
    rows = legacy_rows_needing_revalidation(session, limit=limit)
    settled = escalated = 0
    for row in rows:
        passes = (row.revalidation_passes or 0) + 1
        row.revalidation_passes = passes
        session.commit()
        try:
            _perform_no_fix_check(session, row, dojo_service,
                                  registry_catalog=registry_catalog,
                                  evidence_only=True)
        except Exception as exc:
            logger.warning("No-Fix: legacy revalidation of row #%s failed: %s", row.id, exc)
        session.refresh(row)
        if row.outcome in (no_fix_outcome.CONFIRMED_NO_FIX,
                           no_fix_outcome.CONFIRMED_FIX_AVAILABLE):
            settled += 1
            continue
        if passes >= _LEGACY_REVALIDATION_MAX_PASSES:
            if _escalate_legacy_row(session, row):
                escalated += 1
    return {'examined': len(rows), 'settled': settled, 'escalated': escalated}


def _legacy_escalation_owner(session, row):
    """Who should answer for this acceptance: its owner, then its creator.

    Returns None rather than inventing an assignee — the queue shows that as
    unassigned, which is true, instead of naming somebody who never took it on.
    """
    try:
        if not row.risk_acceptance_id:
            return None, None
        ra = session.get(NativeRiskAcceptance, row.risk_acceptance_id)
        if ra is None:
            return None, None
        return (ra.owner_id or ra.created_by_id), ra.expiration_date
    except Exception:  # pragma: no cover - defensive
        return None, None


def _escalate_legacy_row(session, row):
    """Hand one unresolvable legacy acceptance to a person, and stop retrying it.

    The order matters and it used to be the wrong way round. The terminal marker
    was written and committed whether or not the handoff succeeded, so a row that
    never reached the queue was also removed from the set the revalidation pass
    selects — it fell out of the automatic path AND out of the manual one, and
    nothing would ever look at it again. "Stop retrying it" is only safe once
    somebody actually has it.

    So the case is opened first, and the marker is only written if that worked.
    A failure leaves the row exactly as it was: still NULL-outcome, still
    selected by the next pass, still retryable.
    """
    from services import review_case_service

    reason = (
        f'Automatic revalidation could not establish an outcome after '
        f'{row.revalidation_passes} passes; this acceptance rests on the legacy rule '
        f'("no newer release" read as "no fix") and needs a person.')
    owner_id, due_date = _legacy_escalation_owner(session, row)
    try:
        review_case_service.open_case(
            session, row.finding_id, review_case_service.TYPE_NEEDS_REVIEW,
            reason=reason,
            detail=f'{row.ecosystem}:{row.package_name}@{row.installed_version}',
            source_ref=f'legacy_no_fix:{row.id}',
            owner_id=owner_id,
            due_date=due_date)
    except Exception as exc:
        logger.warning("No-Fix: legacy row #%s NOT retired — could not queue it for "
                       "manual review: %s", row.id, exc)
        session.rollback()
        return False

    row.outcome = no_fix_outcome.UNKNOWN
    row.outcome_reason = reason
    session.add(row)
    session.commit()
    return True


def _resolve_current_identity(session, finding):
    """The package identity the finding describes RIGHT NOW.

    Returns (ecosystem, package_name, installed_version) with any component
    left as None when the current finding does not establish it. A resolver
    that gives up on an ambiguous component says nothing about the package —
    which is NOT the same as saying the old one still applies. Callers must
    treat an unresolved answer as unknown, never as confirmation.
    """
    if finding is None:
        return None, None, None
    version = (getattr(finding, 'component_version', None) or '').strip() or None
    try:
        ecosystem, package, version_override = _no_fix_identity(finding)
    except Exception:  # pragma: no cover - a resolver failure must not decide
        logger.warning("No-Fix: identity resolution failed for finding #%s",
                       getattr(finding, 'id', None), exc_info=True)
        return None, None, version
    return ecosystem, package, (version_override or version)


#: The finding fields an automatic no-fix decision actually rests on. Not a
#: list of "identity" fields: `is_no_fix_eligible` reads the mitigation text and
#: the classification, and the suppression flags decide whether the row should
#: be tracked at all. Anything here changing means the decision was made against
#: facts that no longer hold.
_DECISION_INPUT_FIELDS = (
    'component_name', 'component_version', 'mitigation', 'cve', 'severity',
    'active', 'false_p', 'risk_accepted', 'out_of_scope', 'duplicate',
    'is_mitigated', 'verified',
)


def decision_input_fingerprint(session, finding, row=None, route_identity=None):
    """A digest of everything the decision on this row rests on.

    Comparing a fixed list of "identity" fields answers "did the package
    change?". The question that matters is "do the inputs this decision was
    made against still stand?", and those include the finding facts that decide
    eligibility and the registry source that answered. A digest is used rather
    than field-by-field comparison so an input nobody remembered to enumerate
    still invalidates the decision instead of quietly outliving it.

    The classification lives in its own table, so it is read here rather than
    assumed absent.
    """
    parts = []
    for field in _DECISION_INPUT_FIELDS:
        parts.append(f'{field}={str(getattr(finding, field, "") or "").strip()}')

    ecosystem, package, version = _resolve_current_identity(session, finding)
    # An UNRESOLVED identity is its own distinct value, never an empty string
    # that happens to match a previous unresolved one for a different package.
    parts.append(f'resolved={ecosystem or "?"}|{package or "?"}|{version or "?"}')

    classification = None
    try:
        from models.dashboard import FindingClassification
        classification = (session.query(FindingClassification)
                          .filter_by(finding_id=getattr(finding, 'id', None))
                          .first())
    except Exception:  # pragma: no cover - classification is optional context
        classification = None
    parts.append('classification=' + str(getattr(classification, 'source_type', '') or ''))

    if route_identity is None and row is not None:
        route_identity = f'{row.ecosystem}|{row.package_name}|{row.registry_profile_id}'
    parts.append(f'source={route_identity or ""}')

    # Stored as "<component digest>:<full digest>". The component half is kept
    # separately because two different questions are asked of this value later:
    # "do the inputs still hold?" (the whole thing) and "is this a DIFFERENT
    # package?" (only the component). Deriving the second from the row's
    # ecosystem was wrong — that field can be set from a parser purl hint or an
    # admin route, so "it resolved before and does not now" does not establish
    # that the component moved.
    return (_component_digest(finding) + ':'
            + hashlib.sha256('\x1f'.join(parts).encode('utf-8')).hexdigest())


def _component_half(stored):
    """The component digest out of a stored fingerprint, or None when unknown."""
    if not stored or ':' not in stored:
        return None
    return stored.split(':', 1)[0]


def _invalidate_decision(row, *, reason=None):
    """Drop everything established about inputs that no longer hold, and fence.

    A `confirmed_no_fix` reached against version 1.0, an unmodified mitigation
    and the old registry is not weak evidence about the current state — it is
    evidence about a different question. Carrying it forward is how an
    acceptance outlives the thing it accepted.

    Bumping the generation fences any check already in flight: its decision
    write re-asserts this value and is discarded when it moved.
    """
    row.outcome = None
    row.outcome_reason = None
    row.outcome_evidence = None
    row.decision_inputs = None
    row.last_success_at = None
    row.failure_streak = 0
    row.identity_version = (row.identity_version or 0) + 1
    row.next_check_at = None  # due immediately
    row.skip_reason = reason
    row.last_check_error = None


def revalidate_tracking_for_finding(session, finding_id: int, reason: str = '') -> bool:
    """Re-open a tracking decision whose inputs no longer hold.

    Lifecycle-15: terminal tracking state değişmez son karar sayılmaz. A row
    decided as ineligible/closed/superseded/fix_available was a decision made
    against then-current data; when the finding changes or is reopened, that
    decision must be re-evaluated, not quietly outlived.

    Three corrections, each one a case of answering a narrower question than
    the one asked.

    **It committed.** Called from `record_lifecycle_event`, which documents an
    in-transaction, `commit=False` contract, it ran `session.commit()` — so a
    write failing later in the caller could no longer be rolled back, and any
    row lock the caller held was released early. A helper invoked inside
    somebody else's transaction does not own that transaction.

    **It only looked at terminal rows.** Status decides whether a settled
    DECISION is reopened; the inputs decide whether the evidence still
    describes what is in front of us. Different questions, and the second one
    applies to every row, including an acceptance in force.

    **It compared the package triple.** That answers "did the package change?".
    An analyst editing the mitigation flips eligibility without touching the
    triple; a reclassification does the same; a component whose new name cannot
    be resolved leaves the triple's resolved half empty while the finding is
    now about something else entirely. The comparison is now a digest of every
    input the decision rested on (`decision_input_fingerprint`), so an input
    nobody enumerated still invalidates the decision.

    An acceptance in force is never revoked here — changed inputs are not
    evidence that a fix exists. The row goes back in the queue to be decided
    against what is true now.
    """
    row = session.query(NativeNoFixAutoRA).filter_by(finding_id=finding_id).first()
    if row is None:
        return False

    finding = session.get(NativeFinding, finding_id)
    ecosystem, package, version = _resolve_current_identity(session, finding)
    fingerprint = decision_input_fingerprint(session, finding, row)
    # NULL means this row's inputs were never recorded — unknown, which is not
    # the same as unchanged. Re-check rather than trust.
    inputs_changed = (row.decision_inputs or '') != fingerprint

    revisit_decision = row.status in _NO_FIX_REVALIDATABLE_STATUSES
    if not inputs_changed and not revisit_decision:
        return False

    if inputs_changed:
        # Refresh what CAN be established. Version is a plain field, so it is
        # always answerable — including when it has been emptied, which is a
        # change like any other. Ecosystem and package come from a resolver
        # that legitimately gives up: overwrite them only with another resolved
        # answer, so a failed resolution does not erase an identity somebody
        # established.
        row.installed_version = version or NO_VERSION
        if package:
            row.package_name = package
        if ecosystem:
            row.ecosystem = ecosystem
        # A component that CHANGED and cannot be resolved is a different
        # package we cannot name, and the old name must not be checked as if it
        # were the current one. A component that did not change simply still
        # does not resolve — unchanged, not newly unknown. When no previous
        # component was recorded the answer is unknown, and unknown does not
        # authorise blanking an identity somebody established.
        previous_component = _component_half(row.decision_inputs)
        component_changed = (previous_component is not None
                             and previous_component != _component_half(fingerprint))
        became_unresolvable = (component_changed
                               and bool(getattr(finding, 'component_name', None))
                               and not package)
        _invalidate_decision(
            row,
            reason=('The component changed to one that cannot be resolved to a '
                    'package; no automatic decision may be made on the old identity.'
                    if became_unresolvable else None))
        if became_unresolvable:
            row.ecosystem = 'unknown'
        # The pinned profile was chosen for the old name.
        row.registry_profile_id = None

    if revisit_decision or row.status not in ('active', 'checking'):
        row.status = 'pending'
    if not inputs_changed:
        row.skip_reason = None
        row.last_check_error = None
        row.next_check_at = None
    row.last_checked_at = _now()
    session.flush()
    logger.info("No-Fix: tracking row #%s revalidated (%s; inputs_changed=%s)",
                row.id, reason, inputs_changed)
    return True


#: Where the last bounded requeue pass for each route stopped. A LIMIT with no
#: cursor is not a bounded sweep, it is a permanently truncated one.
ROUTE_REQUEUE_CURSOR_SETTING = 'NO_FIX_ROUTE_REQUEUE_CURSOR'


def _route_cursor_key(route):
    route_id = getattr(route, 'id', None)
    return f'{ROUTE_REQUEUE_CURSOR_SETTING}:{route_id}' if route_id else ROUTE_REQUEUE_CURSOR_SETTING


def _read_int_cursor(session, key):
    """Resume position, or 0. Never raises: a lost cursor repeats work, never skips it."""
    try:
        from models import SystemSetting
        row = session.get(SystemSetting, key)
        return int((row.value or '0')) if row else 0
    except Exception:
        return 0


def _write_int_cursor(session, key, value):
    try:
        from models import SystemSetting
        row = session.get(SystemSetting, key)
        if row is None:
            session.add(SystemSetting(
                key=key, value=str(value),
                description='Rotating position of the No-Fix registry-route requeue sweep'))
        else:
            row.value = str(value)
    except Exception as exc:  # pragma: no cover
        logger.warning("No-Fix: could not persist route requeue cursor %s: %s", key, exc)


def _route_scoped_rows(session, route, after_id, limit):
    """One bounded page of candidate rows past `after_id`, project scope in SQL.

    The project filter has to run in the DATABASE. Applied in Python after the
    LIMIT, it reduces a page instead of selecting one, so a page full of other
    projects' rows returns nothing and the sweep stalls there.
    """
    from models.native import NativeTest, NativeEnvironment
    query = session.query(NativeNoFixAutoRA).filter(
        # 'pending' and 'checking' are here deliberately. A row being checked
        # RIGHT NOW is being checked against the source the admin just replaced,
        # and it is the one row whose in-flight answer most needs fencing.
        NativeNoFixAutoRA.status.in_(
            ('check_failed', 'no_ecosystem_match', 'fix_available', 'active',
             'pending', 'checking')),
        NativeNoFixAutoRA.id > after_id,
    )
    if getattr(route, 'project_id', None) is not None:
        query = (query.join(NativeFinding, NativeFinding.id == NativeNoFixAutoRA.finding_id)
                      .join(NativeTest, NativeTest.id == NativeFinding.test_id)
                      .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
                      .filter(NativeEnvironment.product_id == route.project_id))
    return query.order_by(NativeNoFixAutoRA.id.asc()).limit(limit).all()


def requeue_rows_for_registry_route(session, route, limit=None) -> int:
    """Requeue the tracking rows a registry-route change invalidated.

    Lifecycle-15: the old route requeue only touched failed/fix-available rows.
    An ACTIVE acceptance resting on evidence gathered via the old route was
    left standing on evidence the admin just said is no longer this package's
    authoritative source. Such rows are requeued for re-decision with the new
    route: the acceptance stays in force (a route change alone is not evidence
    a fix exists) and the next recheck re-decides it — confirmed fix evidence
    reopens it through the normal path, confirmed no-fix re-establishes it.

    **Bounded AND advancing.** The first version took the oldest `limit` rows
    and then tested each for a route match in Python. Rows that did not match
    were left exactly as they were — same status, same `last_checked_at` — so
    the next call selected the same page, tested the same non-matching rows and
    made the same no progress. A matching row sitting behind one page of
    unrelated ones was never reached, however many times an admin re-ran it.
    Two things fix that, and they answer different halves of it: the project
    scope is applied in SQL so a page is SELECTED rather than reduced, and a
    persisted keyset cursor over `id` makes each pass resume past whatever the
    last one examined — matching or not. The cursor wraps at the end, so a
    fully-swept queue starts over rather than parking forever.

    Name matching stays in Python deliberately: `registry_route_candidate`
    carries the Maven namespace enrichment and prefix/exact rules, and a second
    copy of that logic expressed in SQL is a copy that will disagree with the
    first one.
    """
    from services.package_registry_service import (registry_route_candidate,
                                                    bump_routing_revision)
    limit = int(limit or _no_fix_queue_setting('NO_FIX_ROUTE_REQUEUE_LIMIT'))
    if limit <= 0:
        return 0

    # Bumped FIRST, and for the whole deployment rather than per row. The
    # bounded pass below only reaches `limit` rows, so a row it has not got to
    # yet would otherwise keep being checked against the source this route
    # change replaced — and a sweep already holding a catalog snapshot would
    # keep resolving from it. The generation invalidates both immediately;
    # walking the rows is how their own state catches up.
    bump_routing_revision(session)

    cursor_key = _route_cursor_key(route)
    after_id = _read_int_cursor(session, cursor_key)
    rows = _route_scoped_rows(session, route, after_id, limit)
    wrapped = False
    if after_id and len(rows) < limit:
        # The tail ran out before the budget did. Continue from the beginning
        # within this same pass rather than stopping short: a caller that asked
        # for a full sweep gets one, and the cursor cannot park past the last id.
        seen = {row.id for row in rows}
        wrapped = True
        for row in _route_scoped_rows(session, route, 0, limit - len(rows)):
            if row.id not in seen:
                rows.append(row)

    matched = 0
    last_examined = after_id
    for row in rows:
        last_examined = row.id
        candidate = registry_route_candidate(route, row.package_name)
        if not candidate:
            continue
        # Every matched row is invalidated, whether or not the NAME changed.
        # This ran only when the candidate or ecosystem differed, which reads
        # the route change as a rename — but a route says which registry is
        # authoritative for a package, so redirecting `demo` from one registry
        # to another leaves the name identical and the answer completely
        # different. The old `confirmed_no_fix` came from a source the admin
        # has just said is not the authority any more; keeping it, and keeping
        # the generation, also left an in-flight check against the old endpoint
        # free to write its result.
        _invalidate_decision(row)
        row.ecosystem = route.ecosystem
        row.package_name = candidate
        row.registry_profile_id = None
        # An active acceptance stays linked and in force; it is re-decided by
        # the recheck, not silently revoked here. A row mid-check keeps its
        # claim — the fence returns it to the queue when its answer arrives.
        if row.status != 'checking':
            row.status = 'active' if row.risk_acceptance_id else 'pending'
            # A route can name an ecosystem the allow-list does not hold. A row with no acceptance says so now; one
            # with an acceptance in force is retired by its recheck, which holds the row's ecosystem to the list.
            not_enabled = _ecosystem_not_enabled_reason(row.ecosystem)
            if not_enabled and not row.risk_acceptance_id:
                _schedule_ineligible(row, not_enabled)
        matched += 1

    # Written whether or not anything matched — advancing past rows this route
    # does not own is the whole point. A pass that wrapped has covered the head
    # again, so it restarts rather than resuming from the middle.
    _write_int_cursor(session, cursor_key, 0 if wrapped else last_examined)
    session.commit()
    return matched


def retire_threat_intel_blocked_acceptances(session, retired_sink=None, limit=None) -> dict:
    """NOFIX-REV-01-F18: a KEV listing or an `urgent` risk level reaches EVERY acceptance in force tonight.

    A row's own check revokes an acceptance only when the row is next due, and a row whose checks establish nothing
    backs off to 7, 14, 28 and 30 days (about 230 legacy acceptances in production), so a CVE that became KEV could
    stay accepted for a month. This step asks `threat_intel_service.kev_or_urgent_blocker`, the same question the row's
    check asks (live KEV, stored `risk_level` 'urgent', a malicious package), of every `active` row whose linked
    acceptance is `approved` and still covers a live finding, whatever `next_check_at` says, and ends the blocked ones
    through the one retire path (`_deactivate_no_fix_ra`, then `_announce_retired_acceptance`: kind threat_intel).

    No registry call: one query for the candidates, one bulk read of the live intel rows of their CVEs, the rest in
    memory. Only the revoking blockers act (owner decision Q-C). `unscored` and `stale_score` are not asked at all
    (`kev_or_urgent_blocker` does not return them); `intel_unavailable` (a failed read of the intel table flags the
    whole map, and every row then answers it) revokes nothing and is counted as `transient`. A finding that is
    terminal is left to its row's own check (`closed`). At most
    `limit` (`_THREAT_INTEL_REVOKE_LIMIT`) are revoked a night, in id order; a revoked row leaves the set, so the rest
    follow tomorrow. Idempotent: a retired row is `ineligible` and no longer a candidate. It runs inside the job's
    daily claim.

    Returns the counts the job reports: examined, revoked, deferred (blocked, over the bound), transient (a blocker
    that revokes nothing), claim_lost, failed.
    """
    from services.advisory_identity import effective_cve
    from services.priority_service import bulk_lookup_vuln_intel
    from services.threat_intel_service import kev_or_urgent_blocker

    limit = _THREAT_INTEL_REVOKE_LIMIT if limit is None else limit
    summary = {'examined': 0, 'revoked': 0, 'deferred': 0, 'transient': 0, 'claim_lost': 0, 'failed': 0}
    pairs = session.query(NativeNoFixAutoRA, NativeFinding).join(
        NativeFinding, NativeFinding.id == NativeNoFixAutoRA.finding_id,
    ).join(
        NativeRiskAcceptance, NativeRiskAcceptance.id == NativeNoFixAutoRA.risk_acceptance_id,
    ).filter(
        NativeNoFixAutoRA.status == 'active',
        NativeRiskAcceptance.status == 'approved',
        NativeFinding.risk_accepted == True,
        NativeFinding.mitigated == None,
        NativeFinding.false_p == False,
        NativeFinding.duplicate == False,
        NativeFinding.out_of_scope == False,
    ).order_by(NativeNoFixAutoRA.id.asc()).all()
    summary['examined'] = len(pairs)
    if not pairs:
        return summary

    intel_map = bulk_lookup_vuln_intel({effective_cve(f) for _row, f in pairs}, with_authority=False)
    blocked = []
    for row, finding in pairs:
        blocker = kev_or_urgent_blocker(finding, vuln_intel_map=intel_map)
        if blocker in _REVOKING_BLOCKERS:
            blocked.append((row.id, blocker))
        elif blocker:
            summary['transient'] += 1

    summary['deferred'] = max(0, len(blocked) - limit)
    for row_id, blocker in blocked[:limit]:
        row = session.get(NativeNoFixAutoRA, row_id)
        claimed, _original = _claim_tracking_row(session, row)
        if claimed is None:
            summary['claim_lost'] += 1
            continue
        try:
            finding = session.get(NativeFinding, claimed.finding_id)
            _deactivate_no_fix_ra(
                session, claimed, finding, _REVOKING_BLOCKER_REASONS[blocker], status='ineligible',
                blocker=blocker, digest_sink=retired_sink)
            summary['revoked'] += 1
        except Exception:
            session.rollback()
            summary['failed'] += 1
            logger.exception("No-Fix threat-intel step: could not end the acceptance on row #%s", row_id)
            # The claim left the row `checking`; nothing was decided, so it goes back to what it was.
            session.execute(db.update(NativeNoFixAutoRA).where(
                NativeNoFixAutoRA.id == row_id, NativeNoFixAutoRA.status == 'checking',
            ).values(status='active'))
            session.commit()
    if summary['deferred']:
        logger.warning(
            "No-Fix threat-intel step: %s more acceptances are blocked by KEV or urgent than the nightly bound of %s; "
            "they stay in force until tomorrow.", summary['deferred'], limit)
    return summary


def _monotonic():
    """The sweep's clock, a function so a test can move it (NOFIX-BOUNDS-01)."""
    return time.monotonic()


class _SweepRun:
    """One night's bounds and counts (NOFIX-BOUNDS-01): the reading deadline, the new-acceptance quota, the failure
    breaker, the registry answers already fetched tonight, and per slice the pages and rows taken."""

    def __init__(self, started, allow_new_acceptances):
        self.started = started
        self.deadline = started + _SWEEP_BUDGET_SECONDS
        self.allow_new_acceptances = allow_new_acceptances
        #: A row checked at or after this moment is not taken again tonight, whatever its new `next_check_at` says.
        self.run_started_at = _now()
        self.stale_cutoff = _evidence_stale_cutoff()
        self.ended_by = None          # None while running; 'budget' | 'breaker'
        self.accepted = 0
        self.waited_for_cap = 0
        self.transient_failures = 0
        self._registry_streak = 0
        self._read_streak = 0
        self.cache = {}
        self.slices = {name: {'pages': 0, 'rows': 0, 'checked': 0, 'seconds': 0.0, 'stopped': None}
                       for name in _SLICE_ORDER}

    def stopped(self) -> bool:
        """True once the budget is spent or the breaker opened; nothing new is started after that."""
        if self.ended_by is None and _monotonic() >= self.deadline:
            self.ended_by = 'budget'
        return self.ended_by is not None

    def cap_spent(self) -> bool:
        return self.accepted >= _NEW_ACCEPTANCE_LIMIT

    def acceptance_allowed(self) -> bool:
        return self.allow_new_acceptances and not self.cap_spent()

    def registry_answer(self, failed: bool):
        """One registry answer fetched tonight (a cached answer is not a new one)."""
        if failed:
            self.transient_failures += 1
            self._registry_streak += 1
        else:
            self._registry_streak = 0
        self._trip()

    def read_answer(self, failed: bool):
        """One advisory or threat-intel table read."""
        if failed:
            self.transient_failures += 1
            self._read_streak += 1
        else:
            self._read_streak = 0
        self._trip()

    def _trip(self):
        if self.ended_by is None and max(self._registry_streak, self._read_streak) >= _FAILURE_BREAKER_LIMIT:
            self.ended_by = 'breaker'
            logger.warning("No-Fix Daily Job: %s consecutive failed reads; the failure breaker ends the night. The "
                           "rows not yet claimed are left as they were and stay due.", _FAILURE_BREAKER_LIMIT)

    def stop_reason(self) -> str:
        return 'breaker_open' if self.ended_by == 'breaker' else 'budget_spent'


def _transient_registry_failure(result) -> bool:
    return (result is not None and not getattr(result, 'ok', False)
            and getattr(result, 'error_code', None) in _TRANSIENT_REGISTRY_ERRORS)


def _due_key():
    return db.func.coalesce(NativeNoFixAutoRA.next_check_at, _KEY_FLOOR)


def _slice_filters(name, run, now):
    """(filters, keyset key) of one slice for a page read at `now`, or None when the slice does not run tonight.

    The slices do not overlap: an acceptance in force is the acceptance slice's (and, while it is not due but its
    evidence is stale, the stale-evidence slice's); an undecided row is a `needs_review` row without one; the main
    slice takes the other checkable rows with a known ecosystem; the unknown slice the rows whose ecosystem is not
    resolved yet; the ineligible retry the `ineligible` rows. `fix_available` is read by none (NOFIX-BOUNDS-01, review
    trap 7). A checked row is rescheduled past `now`, so it leaves its slice; the keyset cursor keeps a row a page could
    not claim from being read again. Two slices also leave out a row touched since the run began: the stale-evidence
    slice (the acceptance slice may have just checked it) and the unknown slice (the catch-up page has just probed it).
    """
    R = NativeNoFixAutoRA
    due = db.or_(R.next_check_at == None, R.next_check_at <= now)  # noqa: E711
    untouched_tonight = db.or_(R.last_checked_at == None, R.last_checked_at < run.run_started_at)  # noqa: E711
    holds = db.and_(R.status == 'active', R.risk_acceptance_id != None)  # noqa: E711
    if name == 'acceptance':
        return [holds, due], _due_key()
    if name == 'stale_evidence':
        # Lifecycle-15: an acceptance whose evidence is older than the maximum age is due whatever its schedule says.
        if run.stale_cutoff is None:
            return None
        return [holds, R.last_success_at != None, R.last_success_at < run.stale_cutoff,  # noqa: E711
                R.next_check_at != None, R.next_check_at > now, untouched_tonight], R.last_success_at  # noqa: E711
    if not run.allow_new_acceptances:
        # With the switch off only the acceptances already made (and an `active` row without one) are looked at.
        if name == 'main':
            return [R.status == 'active', R.risk_acceptance_id == None, R.ecosystem != 'unknown',  # noqa: E711
                    due], _due_key()
        return None
    if name == 'undecided':
        return [_undecided_filter(), due], _due_key()
    if name == 'main':
        # NOFIX-REV-01-F14: only rows the loop can check; an unknown ecosystem is the unknown slice's.
        return [R.status.in_(_ACTIVE_CHECK_STATUSES), db.not_(holds), R.ecosystem != 'unknown', due], _due_key()
    if name == 'unknown':
        return [db.or_(R.status == 'no_ecosystem_match', db.and_(R.status == 'pending', R.ecosystem == 'unknown')),
                due, untouched_tonight], _due_key()
    if name == 'ineligible':
        return [R.status == 'ineligible', due], _due_key()
    return None


def _next_page(session, filters, key, cursor):
    """The next page of a slice: at most `_SWEEP_PAGE_SIZE` ids after `cursor` in (key, id) order, and the new cursor.

    A keyset, not an exclusion list: a row the page could not claim, or left due, is behind the cursor and is not read
    again tonight, and the statement stays the same size however much was read before it (review trap 4)."""
    from sqlalchemy import literal, tuple_
    R = NativeNoFixAutoRA
    query = session.query(R.id, key.label('page_key')).filter(*filters)
    if cursor is not None:
        query = query.filter(tuple_(key, R.id) > tuple_(literal(cursor[0]), literal(cursor[1])))
    rows = query.order_by(key.asc(), R.id.asc()).limit(_SWEEP_PAGE_SIZE).all()
    if not rows:
        return [], cursor
    return [r.id for r in rows], (rows[-1].page_key, rows[-1].id)


def _resolve_unknown_rows(session, registry_catalog, rows, run):
    """The unknown-ecosystem retry of one page: name each row's ecosystem from the finding, a registry route or the
    registries' own answers; a resolved row becomes `pending` (checked in the same page), an unresolved one backs
    off. Returns the ids it dealt with."""
    no_eco_probe_pairs = set()
    for r in rows:
        finding = session.get(NativeFinding, r.finding_id)
        if finding:
            eco, pkg, ver_override = _no_fix_identity(finding)
            if not eco:
                eco, routed_pkg = registry_catalog.resolve_unknown(
                    pkg or (finding.component_name or '').strip(),
                    _finding_project_id(finding),
                )
                if routed_pkg:
                    pkg = routed_pkg
            if not eco:
                comp_name = pkg or (finding.component_name or "").strip()
                comp_ver = ver_override or (finding.component_version or "").strip()
                if comp_name:
                    no_eco_probe_pairs.add((comp_name, comp_ver))

    no_eco_probe_cache = {}
    if no_eco_probe_pairs:
        feed_on = feed_version_source.feed_mode()
        probe_options = {'feed': True} if feed_on else {}
        with _executor(feed_on) as executor:
            futures = {executor.submit(_probe_registries_for_ecosystem, name, ver, **probe_options): (name, ver)
                       for name, ver in no_eco_probe_pairs}
            for future in as_completed(futures):
                pair = futures[future]
                try:
                    no_eco_probe_cache[pair] = future.result()
                except Exception as pe:
                    logger.warning(f"Error during retry probe for {pair}: {pe}")
                    no_eco_probe_cache[pair] = (None, None)

        # Maven Central search fallback for retry pairs unresolved by PyPI/npm/NuGet
        unresolved_retry = {pair for pair in no_eco_probe_pairs
                            if not no_eco_probe_cache.get(pair) or no_eco_probe_cache[pair] == (None, None)}
        if unresolved_retry and not run.stopped():
            with _executor(feed_on) as executor:
                futures = {
                    executor.submit(_probe_maven_group_for_ecosystem, name, ver, **probe_options): (name, ver)
                    for name, ver in unresolved_retry
                }
                for future in as_completed(futures):
                    pair = futures[future]
                    try:
                        eco, pkg = future.result()
                    except Exception as pe:
                        logger.warning(f"Error during retry Maven probe for {pair}: {pe}")
                        continue
                    if eco and pkg:
                        no_eco_probe_cache[pair] = (eco, pkg)

    handled = set()
    for r in rows:
        finding = session.get(NativeFinding, r.finding_id)
        if not finding:
            continue
        handled.add(r.id)
        eco, pkg, ver_override = _no_fix_identity(finding)
        if not eco:
            eco, routed_pkg = registry_catalog.resolve_unknown(
                pkg or (finding.component_name or '').strip(),
                _finding_project_id(finding),
            )
            if routed_pkg:
                pkg = routed_pkg
        effective_ver = ver_override or (finding.component_version or "").strip()
        effective_pkg = pkg or (finding.component_name or "").strip()
        if not eco:
            comp_pair = (effective_pkg, effective_ver)
            eco, probe_pkg = no_eco_probe_cache.get(comp_pair, (None, None))
            if probe_pkg:
                effective_pkg = probe_pkg

        if eco and effective_pkg:
            r.ecosystem = eco
            r.package_name = effective_pkg
            if ver_override:
                r.installed_version = ver_override
            not_enabled = _ecosystem_not_enabled_reason(eco)
            if not_enabled:
                # Named by a probe or a route, and not on the allow-list: the row says so, on the slow retry.
                _schedule_ineligible(r, not_enabled)
            else:
                r.status = 'pending'
                r.last_check_error = None
                r.last_checked_at = _now()
                r.next_check_at = None  # resolved: checked in this page
        else:
            r.last_checked_at = _now()
            r.last_check_error = 'Registry lookup was inconclusive; ecosystem could not be determined'
            # Unresolved resolution backs off too — retrying every unresolved package every day was the multi-hour
            # sweep.
            _schedule_next_check(r, established=False)
        session.commit()
    return handled


class _NightContext:
    """What every page of one night writes into: the summary, the digest lists, the rows not checked."""

    def __init__(self, summary, findings_service, registry_catalog, retired_lines):
        self.summary = summary
        self.findings_service = findings_service
        self.registry_catalog = registry_catalog
        self.retired_lines = retired_lines
        self.accepted_details = []
        self.skipped_ids = {}
        self.undecided_seen = []

    def skip(self, reason, ids):
        if ids:
            self.skipped_ids.setdefault(reason, []).extend(ids)


def _prefetch_registry_answers(run, check_specs):
    """The registry answers of one page that tonight has not fetched yet, in parallel (8 threads, or in this thread in
    feed mode). Each answer is counted by the breaker; when the budget runs out or the breaker opens, the requests not
    started are cancelled."""
    pending = {key: spec for key, spec in check_specs.items() if key not in run.cache}
    if not pending or run.stopped():
        return
    # INT-09 part 3: while the intel feed is on the checks read the database, so they run in this thread.
    feed_on = feed_version_source.feed_mode()
    check_options = {'feed': True} if feed_on else {}

    def _check_worker(key, ecosystem, package_name, installed_version, targets):
        return key, _run_registry_check_values(ecosystem, package_name, installed_version, targets, **check_options)

    raised = False
    with _executor(feed_on) as executor:
        futures = {executor.submit(_check_worker, key, *spec): key for key, spec in pending.items()}
        for future in as_completed(futures):
            key = futures[future]
            try:
                _key, result = future.result()
                run.cache[key] = result
                run.registry_answer(_transient_registry_failure(result))
            except Exception as ce:
                raised = True
                logger.warning(f"Error checking registry for {key}: {ce}")
                run.registry_answer(True)
            if run.stopped():
                for other in futures:
                    other.cancel()
                break
    if raised and feed_on:
        # A feed read that raised ran in this session: give the transaction back before the next statement.
        db.session.rollback()


def _check_page(run, ctx, slice_name, ids, handled_by_resolution=frozenset()):
    """Check the rows of one page: what was selected is checked, or named with the reason it was not."""
    state = run.slices[slice_name]
    undecided = slice_name == 'undecided'
    recheck_rows = []
    for rid in ids:
        r = db.session.get(NativeNoFixAutoRA, rid)
        if r is None:
            reason = 'row_gone'
        elif r.ecosystem == 'unknown':
            reason = None if rid in handled_by_resolution else 'ecosystem_unknown'
        elif r.status in _ACTIVE_CHECK_STATUSES or (
                undecided and r.status == 'needs_review' and not r.risk_acceptance_id):
            recheck_rows.append(r)
            continue
        else:
            reason = None if rid in handled_by_resolution else f'status_{r.status}'
        if reason:
            ctx.skip(reason, [rid])
    if undecided:
        ctx.undecided_seen.extend(r.id for r in recheck_rows)

    check_specs = {}
    for row in recheck_rows:
        key, targets, _ = _registry_check_spec(db.session, row, ctx.registry_catalog)
        check_specs.setdefault(key, (row.ecosystem, row.package_name, row.installed_version, targets))
    _prefetch_registry_answers(run, check_specs)

    for index, row in enumerate(recheck_rows):
        if run.stopped():
            ctx.skip(run.stop_reason(), [r.id for r in recheck_rows[index:]])
            break
        prev_status = row.status
        # An acceptance this check ends is announced inside the check (`_announce_retired_acceptance`: note,
        # e-mail, chat), once, whatever the way it ended; its digest line lands in `retired_lines`.
        not_claimed = []
        signals = {}
        _perform_no_fix_check(
            db.session,
            row,
            ctx.findings_service,
            cache=run.cache,
            registry_catalog=ctx.registry_catalog,
            recheck_undecided=(prev_status == 'needs_review'),
            retired_sink=ctx.retired_lines,
            not_claimed_sink=not_claimed,
            acceptance_allowed=run.acceptance_allowed,
            signals=signals,
        )
        if 'registry_result' in signals:
            run.registry_answer(_transient_registry_failure(signals['registry_result']))
        if signals.get('read_failed'):
            run.read_answer(True)
        elif signals.get('read_ok'):
            run.read_answer(False)
        if not_claimed:
            ctx.skip('not_claimed', [row.id])
            continue
        if signals.get('deferred'):
            run.waited_for_cap += 1
            ctx.skip('acceptance_cap', [row.id])
            continue
        ctx.summary['checked'] += 1
        state['checked'] += 1

        # A new acceptance: a row that had none and now has one. `check_failed` is such a row (a check that fails keeps
        # `active` only when an acceptance is in force), so its way to `active` is an acceptance for the digest too.
        if prev_status in ('pending', 'needs_review', 'check_failed') and row.status == 'active':
            run.accepted += 1
            try:
                finding = db.session.get(NativeFinding, row.finding_id)
                if finding and finding.test and finding.test.environment:
                    prod_id = finding.test.environment.product_id
                    prod_name = finding.test.environment.product.name if finding.test.environment.product else None
                    if prod_id:
                        ctx.accepted_details.append({
                            'finding_id': finding.id,
                            'title': finding.title,
                            'severity': finding.severity,
                            'package_name': row.package_name,
                            'ecosystem': row.ecosystem,
                            'installed_version': row.installed_version,
                            'product_id': prod_id,
                            'product_name': prod_name,
                        })
            except Exception as acc_err:
                logger.warning(f"No-Fix Daily Job: failed to resolve product for accepted finding #{row.finding_id}: "
                               f"{acc_err}")


def _check_with_resolution(run, ctx, slice_name, ids):
    """Resolve the ecosystem of the rows that have none yet, then check the page (NOFIX-REV-01-F14): the unknown
    slice's pages, and the rows the ineligible retry found eligible again (a row that became eligible carries
    `ecosystem='unknown'` until it is resolved)."""
    rows = [db.session.get(NativeNoFixAutoRA, rid) for rid in ids]
    rows = [r for r in rows if r and (r.status == 'no_ecosystem_match'
                                      or (r.status == 'pending' and r.ecosystem == 'unknown'))]
    handled = _resolve_unknown_rows(db.session, ctx.registry_catalog, rows, run) if rows else set()
    ctx.summary['unknown_retried'] += len(handled)
    _check_page(run, ctx, slice_name, ids, handled_by_resolution=handled)


def _retry_ineligible_page(run, ctx, ids):
    """The ineligible retry's page (Lifecycle-15): eligibility only, no registry. A decision made against then-current
    data is re-checked on a slow cadence, so a silent change (version backfilled, classification corrected, mitigation
    cleared by hand) is eventually seen. A row eligible again becomes `pending` and is checked in this page while new
    acceptances may still be made; otherwise it waits, due, for tomorrow."""
    state = run.slices['ineligible']
    promoted = []
    for index, rid in enumerate(ids):
        if run.stopped():
            ctx.skip(run.stop_reason(), ids[index:])
            break
        row = db.session.get(NativeNoFixAutoRA, rid)
        if row is None:
            ctx.skip('row_gone', [rid])
            continue
        if row.status != 'ineligible':
            ctx.skip(f'status_{row.status}', [rid])
            continue
        finding = db.session.get(NativeFinding, row.finding_id)
        if finding is None:
            ctx.skip('row_gone', [rid])
            continue
        if _person_ended_hold(row, finding):
            # A person ended its acceptance and nothing about the package changed: keep it parked, quietly.
            _schedule_ineligible(row, _PERSON_ENDED_REASON)
        else:
            eligible, reason, blocker = is_no_fix_eligible(finding, session=db.session)
            if blocker == 'intel_unavailable':
                run.read_answer(True)
            if eligible:
                row.status = 'pending'
                row.skip_reason = None
                row.last_check_error = None
                row.next_check_at = None  # due now
                promoted.append(row.id)
            elif blocker in _TRANSIENT_BLOCKERS:
                # NOFIX-BOUNDS-01: only a passing blocker stands in the way now (a failed threat-intel read, a score
                # behind the intel): no longer an ineligibility, and looked at again the next night.
                row.status = 'pending'
                row.skip_reason = None
                row.last_check_error = reason
                _schedule_transient_retry(row)
            else:
                _schedule_ineligible(row, reason)
        db.session.commit()
        if not promoted or promoted[-1] != rid:
            ctx.summary['checked'] += 1
            state['checked'] += 1
    if promoted and run.acceptance_allowed() and not run.stopped():
        # Checked in this page; the check counts them.
        _check_with_resolution(run, ctx, 'ineligible', promoted)
    elif promoted:
        # Re-evaluated and eligible again; their check waits, due, for tomorrow (the cap is spent or the run ended).
        ctx.summary['checked'] += len(promoted)
        state['checked'] += len(promoted)


def _run_slices(run, ctx):
    """Round-robin over the slices, one page each per round, the acceptance slice first, until every slice has no
    due row left, the budget is spent or the breaker opens (NOFIX-BOUNDS-01, review trap 5)."""
    cursors = {}
    while not run.stopped():
        took = False
        for name in _SLICE_ORDER:
            state = run.slices[name]
            if state['stopped']:
                continue
            if name in _CAPPED_SLICES and run.cap_spent():
                # Owner Q2: the new acceptances are spent; these pages stop and their rows stay due for tomorrow.
                state['stopped'] = 'cap'
                continue
            if run.stopped():
                break
            spec = _slice_filters(name, run, _now())
            if spec is None:
                state['stopped'] = 'off'
                continue
            filters, key = spec
            ids, cursors[name] = _next_page(db.session, filters, key, cursors.get(name))
            if not ids:
                state['stopped'] = 'done'
                continue
            took = True
            state['pages'] += 1
            state['rows'] += len(ids)
            ctx.summary['selected'] += len(ids)
            began = _monotonic()
            if name == 'ineligible':
                _retry_ineligible_page(run, ctx, ids)
            elif name == 'unknown':
                _check_with_resolution(run, ctx, 'unknown', ids)
            else:
                _check_page(run, ctx, name, ids)
            state['seconds'] += _monotonic() - began
            logger.info("No-Fix Daily Job: %s page %s, %s rows, %.1f s.", name, state['pages'], len(ids),
                        _monotonic() - began)
        if not took:
            break


def summary_text(summary) -> str:
    """The night in fixed words and numbers, for the log and the Job Health note (NOFIX-BOUNDS-01): how the run ended,
    per slice the pages and rows taken, and what waited for the acceptance cap."""
    ended = {'budget': 'ended by the time budget', 'breaker': 'ended by the failure breaker'}.get(
        summary.get('ended_by'), 'complete')
    parts = [f"{ended} after {summary.get('elapsed_seconds', 0)} s of {summary.get('budget_seconds', 0)} s"]
    for name in _SLICE_ORDER:
        state = (summary.get('slices') or {}).get(name)
        if not state or (not state.get('pages') and state.get('stopped') in (None, 'off', 'done')):
            continue
        stop = {'cap': ', stopped at the acceptance cap'}.get(state.get('stopped'), '')
        parts.append(f"{name} {state.get('pages', 0)} pages, {state.get('rows', 0)} rows, "
                     f"{state.get('checked', 0)} checked{stop}")
    threat_intel = summary.get('threat_intel') or {}
    not_checked = sum((summary.get('not_checked') or {}).values())
    cap = summary.get('acceptance_limit', _NEW_ACCEPTANCE_LIMIT)
    parts += [
        f"{summary.get('checked', 0)} checked",
        f"{not_checked} selected and not checked",
        f"{summary.get('accepted', 0)} accepted of {cap}" + (' (cap reached)' if summary.get('cap_reached') else ''),
        f"{summary.get('waited_for_cap', 0)} waited for the cap",
        f"{summary.get('reopened', 0)} reopened",
        f"{summary.get('ended', 0)} ended",
        f"{threat_intel.get('revoked', 0)} revoked for KEV or urgent",
        f"{threat_intel.get('deferred', 0)} over the nightly bound",
        f"{summary.get('transient_failures', 0)} failed reads",
    ]
    return '; '.join(parts)


def report_job_summary(outcome, summary):
    """Hand the nightly job's counts to Job Health (`JobOutcome`): rows checked as `succeeded`, rows selected and not
    checked as `skipped`, and one note of fixed words and numbers (`summary_text`). A night the failure breaker ended
    reports the failures that opened it as `failed`, so the run reads partial (or failed when nothing was checked)
    instead of green. `summary` is what `run_no_fix_daily_job` returned; None reports nothing."""
    if not isinstance(summary, dict) or not summary or outcome is None:
        return
    not_checked = sum(summary.get('not_checked', {}).values())
    failed = _FAILURE_BREAKER_LIMIT if summary.get('ended_by') == 'breaker' else 0
    outcome.report(succeeded=summary.get('checked', 0), skipped=not_checked, failed=failed,
                   processed=summary.get('selected', 0))
    outcome.note(summary_text(summary))


def _send_no_fix_job_digest(findings_service, accepted_details, reopened_details, ended_details):
    """The per-product digest of one night: what was accepted, what reopened, what ended."""
    if not (accepted_details or reopened_details or ended_details):
        return
    by_product = {}
    for key, items in (('accepted', accepted_details), ('reopened', reopened_details), ('ended', ended_details)):
        for item in items:
            entry = by_product.setdefault(
                item['product_id'], {'name': item['product_name'], 'accepted': [], 'reopened': [], 'ended': []})
            entry[key].append(item)
    # The sweep still ran for every project -- it is data hygiene, and its rows must stay warm in case the flag comes
    # back off. Only the mail stops for a project nobody is developing.
    from services.scope_service import out_of_development_product_ids
    ood_ids = out_of_development_product_ids()

    for prod_id, data in by_product.items():
        try:
            if prod_id in ood_ids:
                continue
            contacts = _get_product_contacts(findings_service, prod_id)
            if not contacts:
                continue
            send_no_fix_digest(contacts, data['name'] or f"Product #{prod_id}", prod_id, data['accepted'],
                               data['reopened'], ended=data['ended'])
        except Exception as digest_err:
            logger.error(f"No-Fix Daily Job: digest send failed for product {prod_id}: {digest_err}")


def run_no_fix_daily_job(app, allow_new_acceptances=True):
    """
    Nightly scheduled job for No-Fix-Available Automated Risk Acceptance (also the manual sweep: the same function,
    the same bounds):
    1. Catch-up sweep: identifies active, untracked SCA findings that no import queued
       and creates pending tracking rows.
    1b. Threat intel (NOFIX-REV-01-F18): every acceptance in force that KEV or `urgent` now blocks is revoked tonight,
       whatever its row's `next_check_at` says (`retire_threat_intel_blocked_acceptances`).
    2. The slices (NOFIX-BOUNDS-01): pages of `_SWEEP_PAGE_SIZE` rows taken round-robin (acceptance, stale evidence,
       undecided, main, unknown ecosystem, ineligible retry) until no slice has a due row left, the reading time
       (`_SWEEP_BUDGET_SECONDS`, counted from this function's start) is spent or the failure breaker opens. At most
       `_NEW_ACCEPTANCE_LIMIT` new acceptances; reopens are not capped.

    Returns a summary dict (`selected`, `checked`, `not_checked` {reason: count}, `accepted`, `reopened`, `ended`,
    `threat_intel`, `unknown_retried`, and NOFIX-BOUNDS-01's `ended_by`, `elapsed_seconds`, `budget_seconds`,
    `acceptance_limit`, `cap_reached`, `waited_for_cap`, `transient_failures`, `slices` {name: pages, rows, checked,
    seconds, stopped}); `report_job_summary` hands it to Job Health. A row the night selected and did not check is
    logged with its reason and counted in `not_checked`, never dropped without a word (NOFIX-REV-01-F14).
    """
    from services.findings_service import FindingsService
    from services.registry_clients import reset_rate_limits

    run = _SweepRun(_monotonic(), allow_new_acceptances)
    logger.info("Running No-Fix Auto-RA daily sweep job...")
    summary = {'selected': 0, 'checked': 0, 'not_checked': {}, 'accepted': 0, 'reopened': 0, 'ended': 0,
               'threat_intel': {}, 'unknown_retried': 0}
    # The digest lines of every acceptance this night ends: the threat-intel step and the checks both write here.
    retired_lines = []
    # A registry that said "slow down" yesterday is asked again tonight.
    reset_rate_limits()

    # Recover row-level claims orphaned by a worker/pod termination. A live registry request is bounded to 10 s and a
    # run claims nothing after its reading time, so a claim older than twice that cannot be a healthy check.
    with app.app_context():
        stale_checking = db.session.query(NativeNoFixAutoRA).filter(
            NativeNoFixAutoRA.status == 'checking',
            NativeNoFixAutoRA.last_checked_at < (_now() - timedelta(seconds=_CHECKING_RECOVERY_SECONDS)),
        ).all()
        for row in stale_checking:
            row.status = 'active' if row.risk_acceptance_id else 'check_failed'
            row.last_check_error = 'Previous registry check was interrupted before completion.'
        if stale_checking:
            db.session.commit()

    # Part 1: Catch-up sweep on untracked active findings. When the feature is
    # disabled we still recheck existing active Auto-RAs for newly published
    # fixes, but must never create a new acceptance.
    if allow_new_acceptances:
        with app.app_context():
            # Fair catch-up (Lifecycle-15): ineligible findings are recorded as
            # tracking rows by _track_ineligible_finding, so the subquery below
            # advances past them instead of the id-ordered head permanently
            # blocking an eligible finding behind it. Page size configurable;
            # always a bound — never "drain everything".
            page_size = _no_fix_queue_setting('NO_FIX_CATCHUP_PAGE_SIZE') or _CATCHUP_FINDING_LIMIT
            subq = db.session.query(NativeNoFixAutoRA.finding_id)
            untracked_findings = db.session.query(NativeFinding).filter(
                NativeFinding.active == True,
                NativeFinding.mitigated == None,
                NativeFinding.false_p == False,
                NativeFinding.duplicate == False,
                NativeFinding.out_of_scope == False,
                NativeFinding.risk_accepted == False,
                ~NativeFinding.id.in_(subq)
            ).order_by(NativeFinding.id.asc()).limit(page_size).all()

            findings_service = FindingsService(db.session)
            created_ids = _resolve_and_track_ambiguous_findings(db.session, findings_service, untracked_findings)

            if len(created_ids) > 0:
                logger.info(f"No-Fix Daily Job: created {len(created_ids)} new tracking rows during catch-up sweep.")

    # Part 1b (NOFIX-REV-01-F18): KEV and urgent reach every acceptance in force tonight, after the chain's rescore and
    # EPSS/KEV steps (this job is step 6 of it) and before the slices, so a revoked row is not rechecked below. It runs
    # with the switch off too (the same reason the acceptance slice does), and a failure of it never stops the
    # slices: they are the registry's evidence, this step is the threat intel's.
    with app.app_context():
        try:
            summary['threat_intel'] = retire_threat_intel_blocked_acceptances(db.session, retired_sink=retired_lines)
        except Exception:
            db.session.rollback()
            logger.exception("No-Fix Daily Job: the threat-intel step failed; the checks below still run.")
            summary['threat_intel'] = {'examined': 0, 'revoked': 0, 'deferred': 0, 'transient': 0,
                                       'claim_lost': 0, 'failed': 1}
        logger.info(
            "No-Fix Daily Job threat-intel step: %(examined)s acceptances in force examined, %(revoked)s revoked for "
            "KEV or urgent, %(deferred)s over the nightly bound, %(transient)s with a blocker that revokes nothing, "
            "%(claim_lost)s skipped (row claimed elsewhere), %(failed)s failed.", summary['threat_intel'])

    # Part 2 (NOFIX-BOUNDS-01): the slices, paged and round-robin, inside the job's reading time.
    with app.app_context():
        findings_service = FindingsService(db.session)
        from services.package_registry_service import RegistryCatalog
        ctx = _NightContext(summary, findings_service, RegistryCatalog(db.session), retired_lines)
        run.stale_cutoff = _evidence_stale_cutoff()
        _run_slices(run, ctx)

        # The digest's "reopened" list is the fix kind; every other way an acceptance ended is the "ended" list.
        reopened_details = [d for d in retired_lines if d['kind'] == no_fix_retire_text.FIX_AVAILABLE]
        ended_details = [d for d in retired_lines if d['kind'] != no_fix_retire_text.FIX_AVAILABLE]

        # F2: a row a check settled tonight no longer needs its case; a row still undecided past the backoff cap
        # gets one (bounded, idempotent).
        if ctx.undecided_seen:
            _supersede_undecided_cases(
                db.session, [db.session.get(NativeNoFixAutoRA, rid) for rid in ctx.undecided_seen])
        if allow_new_acceptances:
            opened_cases = open_undecided_cases(db.session)
            if opened_cases:
                logger.info("No-Fix Daily Job: opened %s review cases for rows still undecided past the backoff cap.",
                            opened_cases)

        # Lifecycle-15: stale-evidence escalation. An active acceptance whose
        # evidence has passed the maximum accepted age while checks keep
        # failing (failure_streak > 0, e.g. a long registry outage) must not
        # stay silently valid forever. The acceptance stays in force and the
        # finding is untouched; the row is marked needs_review and a manual
        # review case is opened so a person decides. Bounded and idempotent.
        stale_cutoff = _evidence_stale_cutoff()
        escalated_stale = 0
        if stale_cutoff is not None:
            stale_rows = db.session.query(NativeNoFixAutoRA).filter(
                NativeNoFixAutoRA.status == 'active',
                NativeNoFixAutoRA.risk_acceptance_id != None,
                NativeNoFixAutoRA.failure_streak > 0,
                NativeNoFixAutoRA.last_success_at != None,
                NativeNoFixAutoRA.last_success_at < stale_cutoff,
            ).order_by(NativeNoFixAutoRA.last_success_at.asc()).limit(_STALE_ESCALATION_LIMIT).all()
            for row in stale_rows:
                try:
                    if _escalate_stale_evidence_row(
                        db.session, row,
                        'Evidence is older than the maximum accepted age and the '
                        'registry could not be reached to refresh it.',
                    ):
                        escalated_stale += 1
                except Exception as esc_err:
                    logger.warning(
                        "No-Fix Daily Job: stale-evidence escalation failed for row #%s: %s",
                        row.id, esc_err)
            if escalated_stale:
                logger.info(
                    "No-Fix Daily Job: escalated %s active acceptances with stale evidence to manual review.",
                    escalated_stale)

        _send_no_fix_job_digest(findings_service, ctx.accepted_details, reopened_details, ended_details)

        # NOFIX-REV-01-F14: a row selected and not checked is named with its reason, and counted in the summary the
        # job reports to Job Health.
        for reason, ids in sorted(ctx.skipped_ids.items()):
            summary['not_checked'][reason] = len(ids)
            logger.warning(
                "No-Fix Daily Job: %s selected rows were not checked (%s); first ids: %s",
                len(ids),
                _NOT_CHECKED_REASONS.get(reason) or f"its status is {reason.removeprefix('status_')}, which a check "
                                                    "does not take tonight",
                ids[:20])
        summary.update({
            'accepted': run.accepted,
            'reopened': len(reopened_details),
            'ended': len(ended_details),
            'ended_by': run.ended_by or 'complete',
            'elapsed_seconds': int(_monotonic() - run.started),
            'budget_seconds': _SWEEP_BUDGET_SECONDS,
            'acceptance_limit': _NEW_ACCEPTANCE_LIMIT,
            'cap_reached': run.cap_spent(),
            'waited_for_cap': run.waited_for_cap,
            'transient_failures': run.transient_failures,
            'slices': {name: dict(state, seconds=round(state['seconds'], 1)) for name, state in run.slices.items()},
        })
        logger.info("No-Fix Daily Job summary: %s", summary_text(summary))
    return summary


def get_no_fix_queue_health(session=None) -> dict:
    """The No-Fix queue's health: its caps, the due backlog, the oldest due row, active acceptances on stale
    evidence, and active findings not yet tracked. One reader for the No-Fix page and the Retroactive actions page
    (RETRO-01), so the two cannot show different numbers."""
    from sqlalchemy import func, and_, or_
    session = session or db.session
    # Lifecycle-15: real queue health for the caps — how much due work is
    # actually waiting, how old the oldest due row is, how many active
    # acceptances rest on stale evidence, and how many active findings are
    # still untracked. All Python-side timestamps (dialect-safe), all bounded
    # counts. Caps themselves are visible so fairness is inspectable.
    queue_health = {
        # NOFIX-BOUNDS-01: the night's bounds are constants (reading time, page, new acceptances); shown, not set.
        'budget_minutes': _SWEEP_BUDGET_SECONDS // 60,
        'page_size': _SWEEP_PAGE_SIZE,
        'new_acceptance_limit': _NEW_ACCEPTANCE_LIMIT,
        'catchup_page_size': _no_fix_queue_setting('NO_FIX_CATCHUP_PAGE_SIZE'),
        'evidence_max_age_days': _no_fix_queue_setting('NO_FIX_EVIDENCE_MAX_AGE_DAYS'),
        'due_backlog': None,
        'oldest_due_at': None,
        'stale_evidence_active': None,
        'untracked_active_findings': None,
    }
    try:
        now = _now()
        due_backlog = session.query(func.count(NativeNoFixAutoRA.id)).filter(
            NativeNoFixAutoRA.status.in_(_ACTIVE_CHECK_STATUSES),
            or_(NativeNoFixAutoRA.next_check_at == None,
                NativeNoFixAutoRA.next_check_at <= now),
        ).scalar()
        queue_health['due_backlog'] = int(due_backlog or 0)

        oldest_due = session.query(func.min(NativeNoFixAutoRA.next_check_at)).filter(
            NativeNoFixAutoRA.status.in_(_ACTIVE_CHECK_STATUSES),
        ).scalar()
        queue_health['oldest_due_at'] = oldest_due

        stale_cutoff = _evidence_stale_cutoff()
        if stale_cutoff is not None:
            stale_active = session.query(func.count(NativeNoFixAutoRA.id)).filter(
                NativeNoFixAutoRA.status == 'active',
                NativeNoFixAutoRA.risk_acceptance_id != None,
                or_(
                    and_(NativeNoFixAutoRA.last_success_at != None,
                         NativeNoFixAutoRA.last_success_at < stale_cutoff),
                    and_(NativeNoFixAutoRA.last_success_at == None,
                         NativeNoFixAutoRA.outcome == None),
                ),
            ).scalar()
            queue_health['stale_evidence_active'] = int(stale_active or 0)

        from services.findings_service import FindingsService
        untracked = session.query(func.count(NativeFinding.id)).filter(
            FindingsService._robust_active_filter(),
            ~NativeFinding.id.in_(session.query(NativeNoFixAutoRA.finding_id)),
        ).scalar()
        queue_health['untracked_active_findings'] = int(untracked or 0)
    except Exception as e:
        logger.warning(f"Failed to query No-Fix queue health: {e}")
    return queue_health


def get_no_fix_auto_ra_summary(session=None, limit=100, row_id=None) -> dict:
    """Return summary statistics and recent rows for the awaiting-fix monitoring page.

    `row_id` (the page's `?row=`) adds `selected`, that one tracking row with its evidence: one more statement, only
    when asked."""
    if session is None:
        session = db.session

    from sqlalchemy import func, and_, or_
    from sqlalchemy.orm import joinedload

    counts = {
        'active': 0,
        'pending': 0,
        'checking': 0,
        'fix_available': 0,
        'ineligible': 0,
        'closed': 0,
        'superseded': 0,
        'check_failed': 0,
        'reopened': 0,
        'no_ecosystem_match': 0,
    }
    try:
        status_counts = (
            session.query(NativeNoFixAutoRA.status, func.count(NativeNoFixAutoRA.id))
            .group_by(NativeNoFixAutoRA.status)
            .all()
        )
        for st, cnt in status_counts:
            counts[st] = cnt
    except Exception as e:
        logger.warning(f"Failed to query No-Fix Auto-RA counts: {e}")

    queue_health = get_no_fix_queue_health(session)

    def _evidence(r):
        try:
            data = json.loads(r.outcome_evidence) if r.outcome_evidence else {}
        except (TypeError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _row_to_dict(r):
        finding = r.finding
        evidence = _evidence(r)
        return {
            'id': r.id,
            'finding_id': r.finding_id,
            'finding_title': finding.title if finding else 'Unknown Finding',
            'finding_severity': finding.severity if finding else 'Info',
            'finding_file_path': finding.file_path if finding else '',
            'ecosystem': r.ecosystem,
            'package_name': r.package_name,
            'installed_version': r.installed_version,
            'status': r.status,
            'first_checked_at': r.first_checked_at,
            'last_checked_at': r.last_checked_at,
            'last_check_error': r.last_check_error,
            'reopened_at': r.reopened_at,
            'reopened_version': r.reopened_version,
            'registry_profile_id': r.registry_profile_id,
            'registry_name': r.registry_profile.name if r.registry_profile else None,
            # INT-09 part 3: the version list came from the intel feed (the dashboard names it, translated), and why a
            # failed check failed, so the page can word `not_in_feed` for the person instead of showing stored English.
            'via_feed': evidence.get('registry_name') == feed_version_source.REGISTRY_NAME,
            'check_error_code': evidence.get('registry_error_code'),
            # Lifecycle-15 scheduling/evidence fields for the dashboard.
            'last_success_at': r.last_success_at,
            'next_check_at': r.next_check_at,
            'failure_streak': r.failure_streak,
            'skip_reason': r.skip_reason,
        }

    # 1. Check failed rows (ordered by last_checked_at desc)
    check_failed_rows = []
    try:
        cf_query = (
            session.query(NativeNoFixAutoRA)
            .options(
                joinedload(NativeNoFixAutoRA.finding),
                joinedload(NativeNoFixAutoRA.registry_profile),
            )
            .filter(NativeNoFixAutoRA.status == 'check_failed')
            .order_by(NativeNoFixAutoRA.last_checked_at.desc())
            .limit(limit)
            .all()
        )
        check_failed_rows = [_row_to_dict(r) for r in cf_query]
    except Exception as e:
        logger.warning(f"Failed to query check_failed rows: {e}")

    # 2. Recently reopened rows (ordered by reopened_at desc)
    recently_reopened_rows = []
    try:
        ro_query = (
            session.query(NativeNoFixAutoRA)
            .options(
                joinedload(NativeNoFixAutoRA.finding),
                joinedload(NativeNoFixAutoRA.registry_profile),
            )
            .filter(NativeNoFixAutoRA.status == 'reopened')
            .order_by(NativeNoFixAutoRA.reopened_at.desc())
            .limit(limit)
            .all()
        )
        recently_reopened_rows = [_row_to_dict(r) for r in ro_query]
    except Exception as e:
        logger.warning(f"Failed to query recently_reopened rows: {e}")

    # 3. Recently active rows (status='active', ordered by last_checked_at desc)
    recently_active_rows = []
    try:
        act_query = (
            session.query(NativeNoFixAutoRA)
            .options(
                joinedload(NativeNoFixAutoRA.finding),
                joinedload(NativeNoFixAutoRA.registry_profile),
            )
            .filter(NativeNoFixAutoRA.status == 'active')
            .order_by(NativeNoFixAutoRA.last_checked_at.desc())
            .limit(limit)
            .all()
        )
        recently_active_rows = [_row_to_dict(r) for r in act_query]
    except Exception as e:
        logger.warning(f"Failed to query recently_active rows: {e}")

    # 4. No ecosystem match rows (status='no_ecosystem_match', ordered by last_checked_at desc)
    no_ecosystem_match_rows = []
    try:
        nem_query = (
            session.query(NativeNoFixAutoRA)
            .options(
                joinedload(NativeNoFixAutoRA.finding),
                joinedload(NativeNoFixAutoRA.registry_profile),
            )
            .filter(NativeNoFixAutoRA.status == 'no_ecosystem_match')
            .order_by(NativeNoFixAutoRA.last_checked_at.desc())
            .limit(limit)
            .all()
        )
        no_ecosystem_match_rows = [_row_to_dict(r) for r in nem_query]
    except Exception as e:
        logger.warning(f"Failed to query no_ecosystem_match rows: {e}")

    # 5. F2: rows no check could decide, with no acceptance (needs_review): the tile's numbers and the oldest-checked list.
    undecided = {'total': 0, 'due': 0, 'oldest_checked_at': None, 'open_cases': 0,
                 'page_size': _SWEEP_PAGE_SIZE}
    undecided_rows = []
    try:
        due_now = or_(NativeNoFixAutoRA.next_check_at == None, NativeNoFixAutoRA.next_check_at <= _now())
        total, due, oldest = session.query(
            func.count(NativeNoFixAutoRA.id),
            func.count(NativeNoFixAutoRA.id).filter(due_now),
            func.min(NativeNoFixAutoRA.last_checked_at),
        ).filter(_undecided_filter()).one()
        undecided.update(total=int(total or 0), due=int(due or 0), oldest_checked_at=oldest)
        from models.native import NativeReviewCase
        from services.review_case_service import TYPE_NO_FIX_UNDECIDED
        undecided['open_cases'] = int(session.query(func.count(NativeReviewCase.id)).filter(
            NativeReviewCase.case_type == TYPE_NO_FIX_UNDECIDED,
            NativeReviewCase.status.in_(NativeReviewCase.OPEN_STATUSES)).scalar() or 0)
        und_query = (
            session.query(NativeNoFixAutoRA)
            .options(joinedload(NativeNoFixAutoRA.finding), joinedload(NativeNoFixAutoRA.registry_profile))
            .filter(_undecided_filter())
            .order_by(NativeNoFixAutoRA.last_checked_at.asc().nullsfirst(), NativeNoFixAutoRA.id.asc())
            .limit(limit).all()
        )
        undecided_rows = [dict(_row_to_dict(r), outcome=r.outcome, outcome_reason=r.outcome_reason)
                          for r in und_query]
    except Exception as e:
        logger.warning(f"Failed to query undecided (needs_review) rows: {e}")

    # 6. F8: acceptances in force without evidence (outcome unknown, never a successful check): tile numbers and the list,
    # oldest acceptance first. A view only; the acceptances stay in force.
    without_evidence = {'total': 0, 'oldest_accepted_at': None}
    without_evidence_rows = []
    try:
        accepted_at = func.coalesce(NativeRiskAcceptance.approved_at, NativeRiskAcceptance.created_at)
        total, oldest = session.query(func.count(NativeNoFixAutoRA.id), func.min(accepted_at)).join(
            NativeRiskAcceptance, NativeRiskAcceptance.id == NativeNoFixAutoRA.risk_acceptance_id,
        ).filter(_without_evidence_filter()).one()
        without_evidence.update(total=int(total or 0), oldest_accepted_at=oldest)
        if without_evidence['total']:
            we_query = (
                session.query(NativeNoFixAutoRA, accepted_at)
                .join(NativeRiskAcceptance, NativeRiskAcceptance.id == NativeNoFixAutoRA.risk_acceptance_id)
                .options(joinedload(NativeNoFixAutoRA.finding), joinedload(NativeNoFixAutoRA.registry_profile))
                .filter(_without_evidence_filter())
                .order_by(accepted_at.asc(), NativeNoFixAutoRA.id.asc())
                .limit(limit).all()
            )
            without_evidence_rows = [
                dict(_row_to_dict(r), evidence=no_fix_evidence_view.evidence_view(r), accepted_at=at)
                for r, at in we_query]
    except Exception as e:
        logger.warning(f"Failed to query acceptances without evidence: {e}")

    selected = None
    if row_id:
        try:
            r = (session.query(NativeNoFixAutoRA)
                 .options(joinedload(NativeNoFixAutoRA.finding), joinedload(NativeNoFixAutoRA.registry_profile))
                 .filter(NativeNoFixAutoRA.id == row_id).first())
            if r is not None:
                selected = dict(_row_to_dict(r), evidence=no_fix_evidence_view.evidence_view(r))
        except Exception as e:
            logger.warning(f"Failed to query the selected tracking row: {e}")

    try:
        feed_mode = feed_version_source.feed_mode()
    except Exception as exc:
        logger.warning('No-Fix summary: could not read whether the intel feed is on: %s', exc)
        feed_mode = False

    return {
        'counts': counts,
        'undecided': undecided,
        'undecided_rows': undecided_rows,
        'without_evidence': without_evidence,
        'without_evidence_rows': without_evidence_rows,
        'selected': selected,
        'feed_mode': feed_mode,
        'queue_health': queue_health,
        'check_failed_rows': check_failed_rows,
        'no_ecosystem_match_rows': no_ecosystem_match_rows,
        'recently_reopened_rows': recently_reopened_rows,
        'recently_active_rows': recently_active_rows,
    }
