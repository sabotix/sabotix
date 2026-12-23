"""CPE-EXTRAS-02: a Dependency-Check finding whose CVE came only from a CPE made up from a pip extras name, closed as a
false positive by a rule behind a switch that is off.

Dependency-Check builds a CPE from every extras name of a pip requirement, with the requirement's own version: the line
`example[smb,elasticsearch]==0.2.25` gives `cpe:2.3:a:elasticsearch:elasticsearch:0.2.25`, and NVD then matches the
Elasticsearch server's CVEs to the requirement. CPE-EXTRAS-01 (`cpe_check_service.extras_made_products`) recognises
such a CPE: when every product Dependency-Check matched was made up that way, the CPE check stores
`cpe_result='unknown'` with `cpe_basis=['pip_extras_match']`. A person closed four of them on 2026-10-16; the scanner's
uid carries the version, so the next release brought them back as new findings. This rule closes them, behind its own
switch, which is off. Plan: internal plan CPE-EXTRAS-02 (owner decision 2026-10-19,
internal plan, row CPE-EXTRAS-02).

One rule, `decide`, used by every path (the shape ADV-25 and ADV-29 set; services/cross_ecosystem_fp_service.py):
- the live path: `run_pip_extras_pass`, from the nightly threat intel chain (`run_pip_extras_sweep`, right after
  `cpe_check_sweep`, which writes the rows it reads). There is no post-import pass: the CPE check result it rests on is
  the sweep's;
- the first run: the RETRO-01 kind `pip_extras_fp` (services/retro_pip_extras_fp.py), with a preview, a typed count and
  an undo. That kind works whether or not the switch is on.

The stored CPE result is necessary, not sufficient. `decide` evaluates the CPE check again for the finding, live and
from local tables only (`live_check`: `cpe_check_service.Gatherer` over a store that never fetches, then
`cpe_check_service.decide`), and closes only when that live result is the stored one. The live facts also carry what the
check's `pip_extras_match` branch returns before reading: the package-level claims (`supporting`: an OSS Index claim,
the CNA naming this package, a package-matching scanner on the same CVE, a person who disagreed). Any of them refuses.

The OSS Index exclusion (the CVE must not come from OSS Index naming this package) is decided from four stored facts,
each enough to refuse: the stored evidence's `dc.ossindex_claim`, the finding's own `scanner_evidence.ossindex_claim`
(the parser writes it only when an OSS Index reference names this package, `_ossindex_claims`), a vulnerability source
other than `NVD` in either of them (`OSSINDEX` is outside the CPE check altogether, and an unknown source, which a
merge of two report rows that disagree gives, may hide one), and the live facts' `supporting` list. The package-level
confirmation every closing rule asks (`cpe_package_confirmation.package_confirmation`) reads the claim once more.

The verdict row is never touched: the rule writes neither `human_action` (ADV-06's record of people) nor `auto_action`
(ADV-13's column), as ADV-25 and ADV-29 do not. What it closed is the false positive in force whose `false_positive`
lifecycle event names its system actor (`rule_closures`); no column of its own, no migration.

It reopens what it closed (`reopen_reason`) when the condition no longer holds, judged live because the CPE check and
the verdict sweep only re-evaluate open findings: the name verdict left `no_local_advisory`, the CPE check no longer
reaches the finding, or reaches it with another result than `pip_extras_match` (a result that is `blind` for want of
data is not a change and reopens nothing); also when a package-level signal appears, the CVE enters KEV or the
finding becomes urgent, the risk would be left on no finding, or the switch is off and was turned off after the
closure. A person who reopens a closure wins: the rule never closes it again (`fp_withdrawn`), and neither after an
admin undid a retroactive run that closed it (`run_undone`).
"""
import logging
from datetime import datetime, timezone
from types import SimpleNamespace

from sqlalchemy import and_, func, or_

from services.threat_intel_service import BLOCK_VERIFIED

logger = logging.getLogger(__name__)

SETTING_KEY = 'CPE_EXTRAS_AUTO_FP_ENABLED'
SYSTEM_ACTOR_NAME = 'Pip extras CPE rule'
SYSTEM_ACTOR_EMAIL = 'pip-extras-fp@secops.local'
#: Every bundle this rule creates is named with this prefix and the finding's id.
FP_NAME_PREFIX = 'Auto FP: CPE made up from a pip extras name'
NOTE_PREFIX = 'Automatically marked as False Positive'
SWEEP_JOB_NAME = 'pip_extras_auto_fp'
SWEEP_CLAIM_NAME = 'pip_extras_auto_fp_job'

SCANNER_TAG = 'dependency-check'
ECOSYSTEM = 'pypi'
CRITICAL = 'Critical'
#: The CPE check's stored answer this rule closes on, exactly: the result and the whole basis.
CPE_RESULT = 'unknown'
CPE_BASIS = ['pip_extras_match']
#: Dependency-Check's vulnerability source for a CVE matched through an NVD CPE. Anything else (OSS Index, an unknown
#: source) is not this rule's case.
NVD_SOURCE = 'NVD'

# Refusal reason codes (the RETRO-01 preview counts them). Scope first, then blockers, then people.
REASON_GONE = 'gone'
REASON_NOT_OPEN = 'not_open'
REASON_NOT_CPE_SCANNER = 'not_cpe_matched_scanner'
REASON_NO_VERDICT_ROW = 'no_verdict_row'
REASON_NOT_PYPI = 'not_pypi'
REASON_NOT_PIP_EXTRAS = 'not_pip_extras_match'
REASON_CRITICAL = 'critical'
REASON_KEV_OR_URGENT = 'kev_or_urgent'
REASON_INTEL_UNAVAILABLE = 'intel_unavailable'
REASON_UNSCORED = 'unscored'
REASON_STALE_SCORE = 'stale_score'
REASON_CPE_CHECK_OFF = 'cpe_check_off'
REASON_ADVISORY_STALE = 'advisory_stale'
REASON_ECOSYSTEM_NO_FRESH_ROWS = 'ecosystem_no_fresh_advisories'
REASON_OSSINDEX_CLAIM = 'ossindex_claim'
REASON_SOURCE_NOT_NVD = 'source_not_nvd'
REASON_ALREADY_ACTED = 'already_acted'
REASON_CPE_NOT_CURRENT = 'cpe_not_current'
REASON_MATCH_SUPPORTED = 'match_supported'
REASON_RISK_WOULD_BE_UNTRACKED = 'risk_would_be_untracked'
REASON_RISK_UNTRACKED_IN_PROJECT = 'risk_untracked_in_project'
REASON_PACKAGE_CONFIRMED = 'package_confirmed'
REASON_HUMAN_ACTION = 'human_action'
REASON_HUMAN_ASSESSMENT = 'human_assessment'
#: AUTOCLOSE-VERIFIED-01: a person verified the finding (`threat_intel_service.verified_blocker`).
REASON_VERIFIED = BLOCK_VERIFIED
REASON_FP_WITHDRAWN = 'fp_withdrawn'
REASON_RUN_UNDONE = 'run_undone'

# Why a finding the rule closed is reopened.
REOPEN_NO_LONGER_HOLDS = 'no_longer_holds'
REOPEN_PACKAGE_CONFIRMED = 'package_confirmed'
REOPEN_KEV_OR_URGENT = 'kev_or_urgent'
REOPEN_RISK_UNTRACKED = 'risk_untracked'
REOPEN_SWITCHED_OFF = 'switched_off'
REOPEN_REASONS = {
    REOPEN_NO_LONGER_HOLDS: ('The CPE check no longer finds that the CVE came only from a CPE made up from a pip extras '
                             'name: the pip extras CPE rule (CPE-EXTRAS-02) no longer applies; the finding is open '
                             'again.'),
    REOPEN_PACKAGE_CONFIRMED: ('A package-level signal (OSS Index, the CNA, another scanner, a person) now ties the CVE '
                               'to this package: the pip extras CPE rule (CPE-EXTRAS-02) leaves it to people.'),
    REOPEN_KEV_OR_URGENT: ('The CVE is now in CISA KEV or the finding is urgent: the pip extras CPE rule (CPE-EXTRAS-02) '
                           'never closes those.'),
    REOPEN_RISK_UNTRACKED: ("The risk of a package the CVE's advisories name would now be left on no finding: the pip "
                            "extras CPE rule (CPE-EXTRAS-02) leaves it to people."),
    REOPEN_SWITCHED_OFF: 'The pip extras CPE rule (CPE-EXTRAS-02) was switched off; what it closed is open again.',
}

_NEVER_CLOSED = ('KEV, urgent, unscored and Critical findings, findings OSS Index or another package-level signal ties '
                 'to this package, and findings a person decided on are never closed by this rule.')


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


# -- memo helpers -----------------------------------------------------------------------------------------------------
#
# The memo is a dict for one pass (a preview, an apply, a nightly run). It holds only facts that are the same for every
# finding of the pass (settings, the advisory sync's age, the live check's shared indexes), never a finding's state.

def _memo_get(memo, key, compute):
    if memo is None:
        return compute()
    if key not in memo:
        memo[key] = compute()
    return memo[key]


def _cache(memo):
    """The dict `advisory_content_service` keeps its project index in, for one pass (a fresh one without a memo)."""
    return {} if memo is None else memo.setdefault('project_cache', {})


def _cpe_check_on(memo=None) -> bool:
    from services.cpe_check_service import cpe_check_enabled
    return _memo_get(memo, 'cpe_check_on', cpe_check_enabled)


def _advisory_stale(session, memo=None) -> bool:
    from services.cpe_check_service import advisory_ingest_stale
    return _memo_get(memo, 'advisory_stale', lambda: advisory_ingest_stale(session)[0])


def _pypi_fresh(session, memo=None) -> bool:
    """Whether the advisory table carries PyPI and a sync touched it within ADVISORY_FRESHNESS (ADV-29's reading)."""
    from services.cross_ecosystem_fp_service import _ecosystem_has_fresh_rows, _synced_ecosystems
    return ECOSYSTEM in _synced_ecosystems(memo) and _ecosystem_has_fresh_rows(session, ECOSYSTEM, memo)


def _gatherer(session, memo=None):
    """A `cpe_check_service.Gatherer` over a store that reads `n_artifact_release_digest` and never fetches: the
    evaluation the import's CPE pass makes (`run_cpe_check(fetch=False)`). One per pass: it shares its indexes."""
    def build():
        from services import cpe_check_service as ccs
        from services.cpe_artifact_service import ReleaseStore
        from services.nvd_cve_service import feed_carries_nvd_cve, nvd_fetch_enabled
        from services.settings_service import SettingsService
        settings = SettingsService()
        now = ccs._now()
        refresh_on = nvd_fetch_enabled(settings) or feed_carries_nvd_cve(settings)
        return ccs.Gatherer(session, ReleaseStore(session, None, fetch=False, now=now), refresh_on=refresh_on, now=now)
    return _memo_get(memo, 'gatherer', build)


# -- the one rule -------------------------------------------------------------------------------------------------------

def _tags(finding):
    return {str(tag).strip().lower() for tag in (finding.tags or [])}


def _verdict_row(session, finding_id):
    from sqlalchemy.orm import undefer_group
    from models.native import NativeFindingAdvisoryVerdict
    from services.cpe_check_service import CPE_COLUMN_GROUP
    return (session.query(NativeFindingAdvisoryVerdict).options(undefer_group(CPE_COLUMN_GROUP))
            .filter(NativeFindingAdvisoryVerdict.finding_id == finding_id).first())


def _is_open(session, finding_id) -> bool:
    from models.native import NativeFinding
    from services.findings_service import FindingsService
    return session.query(NativeFinding.id).filter(
        NativeFinding.id == finding_id, FindingsService._robust_active_filter()).first() is not None


def _is_critical(finding) -> bool:
    return (finding.severity or '').strip().lower() == CRITICAL.lower()


def _evidence(value):
    return value if isinstance(value, dict) else {}


def is_pip_extras_result(row) -> bool:
    """The stored CPE check answer is exactly this rule's: `unknown` on the basis `['pip_extras_match']` and nothing
    else (in every other answer the extras name is only shown beside the real reasons)."""
    return (row is not None and row.verdict == 'no_local_advisory' and row.cpe_result == CPE_RESULT
            and list(row.cpe_basis or []) == CPE_BASIS)


def scope_refusal(session, finding, row):
    """Whether the finding is the rule's case at all, before any blocker: its reason code, or None.

    The scanner is read from the `dependency-check` tag only: the CPE check evaluates nothing without it
    (`Gatherer.facts`), so no finding without it can carry the basis this rule reads."""
    from services.advisory_ecosystems import canonical_ecosystem
    if finding is None:
        return REASON_GONE
    if not _is_open(session, finding.id):
        return REASON_NOT_OPEN
    if SCANNER_TAG not in _tags(finding):
        return REASON_NOT_CPE_SCANNER
    if row is None:
        return REASON_NO_VERDICT_ROW
    if canonical_ecosystem(row.ecosystem) != ECOSYSTEM:
        return REASON_NOT_PYPI
    if not is_pip_extras_result(row):
        return REASON_NOT_PIP_EXTRAS
    if _is_critical(finding):
        return REASON_CRITICAL
    return None


def ossindex_refusal(finding, row):
    """The OSS Index exclusion, from the stored facts (module docstring): a claim that OSS Index names this package, or
    a vulnerability source other than NVD, in the CPE check's stored evidence or in the scanner's own evidence."""
    stored = _evidence(_evidence(row.cpe_evidence).get('dc'))
    scanner = _evidence(finding.scanner_evidence)
    if stored.get('ossindex_claim') or scanner.get('ossindex_claim'):
        return REASON_OSSINDEX_CLAIM
    if stored.get('source') != NVD_SOURCE or scanner.get('vuln_source') != NVD_SOURCE:
        return REASON_SOURCE_NOT_NVD
    return None


_LIVE_FAILED = object()


def live_check(session, finding, verdict_value, memo=None):
    """(facts, outcome) of the CPE check evaluated now for `finding` under the name verdict `verdict_value`, from local
    tables only; (None, None) when the check does not reach the finding; `_LIVE_FAILED` when it could not be evaluated.
    Runs in a savepoint, so a failed read leaves the caller's transaction (and its row locks) usable."""
    from services import cpe_check_service as ccs
    try:
        with session.begin_nested():
            facts = _gatherer(session, memo).facts(finding, SimpleNamespace(verdict=verdict_value))
            outcome = ccs.decide(facts) if facts is not None else None
    except Exception as exc:   # noqa: BLE001 — one finding's evaluation never stops a pass
        logger.warning('Pip extras rule: the CPE check of finding %s could not be evaluated: %s', finding.id,
                       type(exc).__name__)
        return _LIVE_FAILED
    return facts, outcome


def _named_ecosystems(advisory_packages):
    from services.advisory_ecosystems import canonical_ecosystem
    named = {canonical_ecosystem(p.get('canonical_ecosystem') or p.get('ecosystem')) for p in advisory_packages or []}
    return sorted(e for e in named if e)


def blocker_refusal(session, finding, row, memo=None):
    """What leaves the finding to people although it is the rule's case: the whole automatic-action blocker (KEV,
    urgent, unscored, a stale score, an unreadable intel lookup), data that is not current (the CPE check switched off,
    the advisory sync, PyPI's advisory rows, the stored CPE result against the live one), the OSS Index exclusion, a
    package-level signal, another automation's action, and a risk that would be left on no finding."""
    from services import advisory_content_service as acs
    from services.advisory_verdict_service import blocks_fp_agreement
    from services.cpe_package_confirmation import package_confirmation
    from services.threat_intel_service import (BLOCK_INTEL_UNAVAILABLE, BLOCK_STALE_SCORE, BLOCK_UNSCORED,
                                               auto_action_blocker)
    blocker = auto_action_blocker(finding, session=session)
    if blocker is not None:
        return {BLOCK_INTEL_UNAVAILABLE: REASON_INTEL_UNAVAILABLE, BLOCK_UNSCORED: REASON_UNSCORED,
                BLOCK_STALE_SCORE: REASON_STALE_SCORE}.get(blocker, REASON_KEV_OR_URGENT)
    if not _cpe_check_on(memo):
        return REASON_CPE_CHECK_OFF
    if _advisory_stale(session, memo):
        return REASON_ADVISORY_STALE
    if not _pypi_fresh(session, memo):
        return REASON_ECOSYSTEM_NO_FRESH_ROWS
    refusal = ossindex_refusal(finding, row)
    if refusal:
        return refusal
    if row.auto_action or row.cpe_auto_action:
        return REASON_ALREADY_ACTED
    live = live_check(session, finding, row.verdict, memo)
    if live is _LIVE_FAILED:
        return REASON_CPE_NOT_CURRENT
    facts, outcome = live
    if outcome is None or outcome['result'] != CPE_RESULT or outcome['basis'] != CPE_BASIS:
        return REASON_CPE_NOT_CURRENT
    if facts.get('supporting'):
        return REASON_MATCH_SUPPORTED
    if blocks_fp_agreement(row.named_package_status):
        return REASON_RISK_WOULD_BE_UNTRACKED
    ecosystems = _named_ecosystems(row.advisory_packages)
    if ecosystems and acs.untracked_risk_in_ecosystems(session, finding, row, ecosystems, _cache(memo)):
        return REASON_RISK_UNTRACKED_IN_PROJECT
    if package_confirmation(session, finding):
        return REASON_PACKAGE_CONFIRMED
    return None


def _withdrawn_filter():
    from models.native import NativeFindingLifecycleEvent
    return and_(NativeFindingLifecycleEvent.old_state == 'false_positive',
                NativeFindingLifecycleEvent.new_state != 'false_positive',
                or_(NativeFindingLifecycleEvent.actor_email.is_(None),
                    NativeFindingLifecycleEvent.actor_email != SYSTEM_ACTOR_EMAIL))


def fp_ever_withdrawn(session, finding_id) -> bool:
    """Whether anyone but this rule ever took the finding out of a false positive (ADV-13's sticky rule)."""
    from models.native import NativeFindingLifecycleEvent
    return session.query(NativeFindingLifecycleEvent.id).filter(
        NativeFindingLifecycleEvent.finding_id == finding_id, _withdrawn_filter()).first() is not None


def run_undone(session, finding_id) -> bool:
    """Whether an admin undid a retroactive run of this rule that had closed the finding."""
    from models.retro import ITEM_UNDONE, RetroRun, RetroRunItem
    from services.retro_pip_extras_fp import KIND_KEY
    return session.query(RetroRunItem.id).join(RetroRun, RetroRun.id == RetroRunItem.run_id).filter(
        RetroRunItem.finding_id == finding_id, RetroRunItem.state == ITEM_UNDONE,
        RetroRun.kind == KIND_KEY).first() is not None


def human_refusal(session, finding, row):
    """A decision a person made about this finding, which the rule does not override (ADV-06, item 5): an answer on
    its advisory verdict or on its CPE result, an assessment of its AI review, a reopened false positive."""
    from models.dashboard import AIReview
    from services.threat_intel_service import verified_blocker
    if verified_blocker(finding):
        return REASON_VERIFIED
    if row.human_action or row.cpe_human_action:
        return REASON_HUMAN_ACTION
    if session.query(AIReview.id).filter(AIReview.finding_id == finding.id,
                                         AIReview.human_assessment.isnot(None)).first() is not None:
        return REASON_HUMAN_ASSESSMENT
    if fp_ever_withdrawn(session, finding.id):
        return REASON_FP_WITHDRAWN
    if run_undone(session, finding.id):
        return REASON_RUN_UNDONE
    return None


def decide(session, finding, memo=None, *, row=None):
    """(eligible, reason code): may the rule mark this finding false positive now? The one rule of every path.

    In order, as ADV-25 and ADV-29: it is the rule's case (`scope_refusal`), nothing leaves it to people
    (`blocker_refusal`, which also evaluates the CPE check again), and no person decided otherwise (`human_refusal`).
    `row` is the verdict row when the caller holds it under a lock (`lock_and_decide`); otherwise it is read. `memo`
    is a dict kept for one pass (facts that are the same for every finding); None asks every time.
    """
    if finding is not None and row is None:
        row = _verdict_row(session, finding.id)
    reason = scope_refusal(session, finding, row)
    if reason is None:
        reason = blocker_refusal(session, finding, row, memo) or human_refusal(session, finding, row)
    return (reason is None), reason


def candidate_ids(session, finding_ids=None):
    """Open Dependency-Check findings whose stored CPE check result carries `pip_extras_match`, by id. `decide` judges
    each (the basis must be exactly that one)."""
    from sqlalchemy import cast
    from sqlalchemy.dialects.postgresql import JSONB
    from models.native import NativeFinding, NativeFindingAdvisoryVerdict as V
    from services.findings_service import FindingsService
    query = (session.query(NativeFinding.id).join(V, V.finding_id == NativeFinding.id)
             .filter(V.verdict == 'no_local_advisory', V.cpe_result == CPE_RESULT,
                     V.cpe_basis.contains(CPE_BASIS),
                     cast(NativeFinding.tags, JSONB).contains([SCANNER_TAG]),
                     FindingsService._robust_active_filter()))
    if finding_ids is not None:
        ids = list(finding_ids)
        if not ids:
            return []
        query = query.filter(NativeFinding.id.in_(ids))
    return [finding_id for (finding_id,) in query.order_by(NativeFinding.id)]


def lock_and_decide(session, finding_id, memo=None):
    """(finding, eligible, reason): the finding and its verdict row read again under `FOR UPDATE`, in the order every
    writer of both uses (`advisory_content_service._lock_for_closing`), and decided on what is there now. The caller
    commits or rolls back, which releases both locks."""
    from services.advisory_content_service import _lock_for_closing
    from services.cpe_check_service import CPE_COLUMN_GROUP
    from sqlalchemy.orm import undefer_group
    from models.native import NativeFindingAdvisoryVerdict
    finding, row = _lock_for_closing(session, finding_id)
    if finding is None:
        return None, False, REASON_GONE
    if row is not None:
        # The deferred CPE columns, read under the same lock (the row was refreshed with `populate_existing`).
        row = (session.query(NativeFindingAdvisoryVerdict).options(undefer_group(CPE_COLUMN_GROUP))
               .populate_existing().filter(NativeFindingAdvisoryVerdict.finding_id == finding_id).one())
    eligible, reason = decide(session, finding, memo, row=row)
    return finding, eligible, reason


# -- what the CPE was made up from, and closing -------------------------------------------------------------------------

def made_up(finding):
    """{'extras': [...], 'cpes': [...], 'matched': [...], 'products': [...]}: for this CVE, the `vendor:product` of the
    made-up CPEs Dependency-Check matched (`cpe_check_service.extras_made_products`, narrowed to the matched products as
    the CPE check's `pip_extras` fact is), the extras names they were made from, the dependency CPEs themselves and the
    CVE's CPEs matched to them, from the finding's scanner evidence. Other extras of the requirement, made up but not
    matched for this CVE, are not named."""
    from services import cpe_check_service as ccs
    from services.advisory_ecosystems import extras_of
    evidence = _evidence(finding.scanner_evidence)
    made = ccs.extras_made_products(evidence, finding.component_name, finding.component_version)
    matched_products = {ccs._product_of(m) for m in evidence.get('matched') or [] if isinstance(m, dict)}
    products = (made & matched_products) or made
    cpes, keys = [], set()
    for cpe in evidence.get('dependency_cpes') or []:
        if isinstance(cpe, dict) and ccs._product_of(cpe) in products:
            if cpe.get('cpe') and cpe['cpe'] not in cpes:
                cpes.append(cpe['cpe'])
            keys.add(ccs._extras_key(cpe.get('product')))
            keys.add(ccs._extras_key(f"{cpe.get('vendor') or ''}-{cpe.get('product') or ''}"))
    extras = [name for name in extras_of(finding.component_name) if ccs._extras_key(name) in keys]
    matched = [m.get('cpe') for m in evidence.get('matched') or []
               if isinstance(m, dict) and m.get('cpe') and ccs._product_of(m) in products]
    return {'extras': extras, 'cpes': cpes, 'matched': matched, 'products': sorted(products)}


def _listed(values, limit=5):
    values = list(dict.fromkeys(v for v in values if v))
    shown = ', '.join(values[:limit])
    return (shown + (f' and {len(values) - limit} more' if len(values) > limit else '')) or 'unknown'


def justification_for(finding) -> str:
    """The stored justification of one closure (English, like every stored decision; the finding page shows it as
    written): the CVE, the requirement, the extras names, the CPE Dependency-Check made up and what NVD matched."""
    from services.advisory_ecosystems import without_extras
    parts = made_up(finding)
    cve = (finding.cve or '').strip().upper()
    package = without_extras(finding.component_name or '') or finding.component_name
    version = (finding.component_version or '').strip()
    return (f"CVE matched through a CPE made up from a pip extras name (CPE-EXTRAS-02). The requirement "
            f"{finding.component_name}{' ' + version if version else ''} names the extras {_listed(parts['extras'])}; "
            f"Dependency-Check built the CPE {_listed(parts['cpes'])} from those names with the requirement's own "
            f"version, and NVD matched {cve} to that product ({_listed(parts['matched'])}). An extras name selects "
            f"optional dependencies of {package}; it is not {package}, and {cve} is not a vulnerability of {package}. "
            f"An optional dependency installed through an extra is a package of its own, with its own version, and is "
            f"reported on its own when the scan sees it. Nothing else ties {cve} to {package}: no OSS Index claim, no "
            f"package-level signal, no advisory of this package. {_NEVER_CLOSED} See /cve/{cve}.")


def close_finding(session, finding, *, detail_suffix=''):
    """Mark `finding` false positive through the one FP path, with its audit row in the same transaction. Commits
    nothing. Returns (bundle, staged audit entry), or None when the FP path refused (already a false positive)."""
    from services.false_positive_service import mark_false_positive
    from utils.audit import log_action
    bundle = mark_false_positive(
        finding.id, actor=actor(), actor_email=SYSTEM_ACTOR_EMAIL, actor_name=SYSTEM_ACTOR_NAME,
        justification=justification_for(finding), fp_name=fp_name(finding.id), note_prefix=NOTE_PREFIX, commit=False)
    if bundle is None:
        return None
    parts = made_up(finding)
    entry = log_action('pip_extras_auto_fp', target_type='finding', target_id=finding.id,
                       detail=(f'Marked finding #{finding.id} false positive: {finding.cve} came from the CPE '
                               f'{_listed(parts["cpes"])} that Dependency-Check made up from the pip extras name(s) '
                               f'{_listed(parts["extras"])} of {finding.component_name} (CPE-EXTRAS-02).{detail_suffix}'),
                       actor=actor(), session=session, commit=False)
    return bundle, entry


# -- what the rule closed, and reopening it -----------------------------------------------------------------------------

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
                    # The name narrows the scan cheaply; the event decides.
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

    A closed finding is outside the nightly verdict sweep and the CPE check (both evaluate open findings), so its stored
    row stays as it was at the closure; the condition is judged live here: the name verdict
    (`evaluate_single_finding`), then the CPE check over it (`live_check`). A live result that is `blind` (the NVD
    record is missing, stale or not analysed) says nothing about the match and reopens nothing; neither does an
    evaluation that failed.
    """
    if off_since is not None and closed_at is not None and closed_at < off_since:
        return REOPEN_SWITCHED_OFF
    from services import advisory_content_service as acs
    from services.advisory_verdict_service import blocks_fp_agreement, evaluate_single_finding
    from services.cpe_check_service import BLIND
    from services.cpe_package_confirmation import package_confirmation
    from services.threat_intel_service import BLOCK_KEV, BLOCK_URGENT, kev_or_urgent_blocker
    if kev_or_urgent_blocker(finding, session=session) in (BLOCK_KEV, BLOCK_URGENT):
        return REOPEN_KEV_OR_URGENT
    name = evaluate_single_finding(finding, session)
    if name.get('verdict') != 'no_local_advisory':
        return REOPEN_NO_LONGER_HOLDS
    scanner = _evidence(finding.scanner_evidence)
    if scanner.get('ossindex_claim'):
        return REOPEN_PACKAGE_CONFIRMED
    if scanner.get('vuln_source') != NVD_SOURCE:
        return REOPEN_NO_LONGER_HOLDS
    live = live_check(session, finding, name['verdict'], memo)
    if live is _LIVE_FAILED:
        return None
    facts, outcome = live
    if outcome is None:
        return REOPEN_NO_LONGER_HOLDS
    if outcome['result'] == BLIND:
        return None
    if outcome['result'] != CPE_RESULT or outcome['basis'] != CPE_BASIS:
        return REOPEN_NO_LONGER_HOLDS
    if facts.get('supporting') or package_confirmation(session, finding):
        return REOPEN_PACKAGE_CONFIRMED
    if blocks_fp_agreement(name.get('named_package_status')):
        return REOPEN_RISK_UNTRACKED
    namespace = SimpleNamespace(cve=name.get('cve'), advisory_packages=name.get('advisory_packages') or [],
                                advisory_ids=name.get('advisory_ids') or [])
    ecosystems = _named_ecosystems(namespace.advisory_packages)
    if ecosystems and acs.untracked_risk_in_ecosystems(session, finding, namespace, ecosystems, _cache(memo)):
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
    return log_action('pip_extras_auto_fp_reopened', target_type='finding', target_id=finding.id,
                      detail=f'Reopened finding #{finding.id} ({reason_code}): {reason}', actor=actor(),
                      session=session, commit=False)


# -- the live pass ------------------------------------------------------------------------------------------------------

def pass_needed(session, settings=None) -> bool:
    """Whether a pass has anything to do: the switch is on, or something the rule closed is still closed (reopening
    does not wait for the switch). The nightly step asks here before anything else."""
    return rule_enabled(settings) or has_rule_closures(session)


def _bump(bucket, key):
    bucket[key] = bucket.get(key, 0) + 1


def run_pip_extras_pass(session, finding_ids=None, *, settings=None) -> dict:
    """Reopen what no longer holds, then (switch on) close what the rule allows.

    `finding_ids` limits both halves to those findings; None is every finding (the nightly step). One commit per
    finding, so a failure costs that finding only. A finding reopened in this pass is not closed again in it.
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
            logger.exception('Pip extras rule: reopening finding #%s failed', finding_id)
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
    for finding_id in [fid for fid in candidate_ids(session, finding_ids) if fid not in reopened_now]:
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
            logger.exception('Pip extras rule: closing finding #%s failed', finding_id)
            session.rollback()
            stats['failed'] += 1
            continue
        forward_audit(closed[1])
        trigger_finding_sync(finding_id)
        stats['closed'] += 1
    return stats


def run_pip_extras_sweep(app):
    """The nightly step (services/intel_chain_service.py), right after `cpe_check_sweep` wrote tonight's results.

    Returns before its claim when there is nothing to do (switch off and nothing closed), so such a day records no
    run; otherwise claims the day across every worker and records `job_run('pip_extras_auto_fp')`.
    """
    from models import db
    from services.job_claim_service import claim_date, utc_today
    from services.job_health_service import job_run
    settings = app.config.get('SETTINGS_SERVICE')
    if not pass_needed(db.session, settings):
        return None
    if not claim_date(db.session, SWEEP_CLAIM_NAME, utc_today()):
        logger.info("Pip extras rule: another worker already claimed today's run, skipping.")
        return None
    with job_run(SWEEP_JOB_NAME) as outcome:
        stats = run_pip_extras_pass(db.session, settings=settings)
        logger.info('Pip extras rule pass: %s', stats)
        outcome.report(succeeded=stats['closed'] + sum(stats['reopened'].values()), failed=stats['failed'],
                       skipped=sum(stats['refused'].values()))
        return stats


# -- the settings page ----------------------------------------------------------------------------------------------------

def switch_confirmation(new_value):
    """The confirmation text for the switch (setting_registry `confirm_text`), in the words ADV-25 and ADV-29 use.

    On: how many findings the latest retroactive preview of this rule found to close (the first run goes through that
    page). Off: how many findings the rule has closed, which the next nightly run reopens.
    """
    from flask_babel import gettext
    from models import db
    from services.settings_service import parse_bool
    if parse_bool(new_value, False):
        from models.retro import RetroRun
        from services.retro_pip_extras_fp import KIND_KEY
        run = (db.session.query(RetroRun).filter(RetroRun.kind == KIND_KEY)
               .order_by(RetroRun.previewed_at.desc(), RetroRun.id.desc()).first())
        if run is None:
            return gettext('No retroactive preview of this rule has been run, so how many open findings the next '
                           'nightly run would mark false positive is not known. Preview it under Retroactive '
                           'actions first.')
        return gettext('The latest retroactive preview (%(when)s UTC) found %(num)s open findings this rule marks '
                       'false positive. With the switch on, the nightly run marks the ones still open.',
                       num=run.eligible_count, when=run.previewed_at.strftime('%Y-%m-%d %H:%M'))
    count = len(rule_closures(db.session))
    return gettext('%(num)s findings this rule marked false positive will be reopened by the next nightly run.',
                   num=count)
