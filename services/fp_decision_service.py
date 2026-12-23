"""FP-DECISION-CARD-01: one decision card on the finding page instead of three "mark false positive" buttons.

Plan: internal plan FP-DECISION-CARD-01. A Dependency-Check finding can carry three checks that each lean
"false positive": the package identity check (ADV-19 cross-ecosystem candidate, or the ADV-04 mismatch), the CPE check
(CPE-02 part 8) and the AI review. Each used to carry its own button and route. The card shows the three verdicts, one
reason, one scope and two actions; `apply_decision` writes, per finding in scope, every record the three old paths
wrote, so no precision or learning column stops being written:

- the false positive bundle, flags, lifecycle event and note (`false_positive_service.mark_false_positive`);
- the identity answer (`human_action*`: `record_cross_ecosystem_answer`, or the mismatch's own columns);
- the CPE label (`cpe_human_action*`) on every included finding of the scope;
- the AI review's human assessment (`AIReview.human_assessment*`), for admin and sec_admin only (today's rule);
- one decision audit row per finding (`mark_false_positive` or `finding_kept_valid`).

Nothing here is reachable by automation: `apply_decision` refuses anything but a person (`NotAHumanDecision`), and
the KEV/urgent guard of the three automations (`threat_intel_service.kev_or_urgent_blocker`) is not touched; a person
may mark a KEV finding false positive here, which is the point of the card.

The scope "This artifact" is the CPE check's same-jar set (`cpe_check_service.same_jar_set(...)['included']`) less the
siblings whose own identity check says they are the CVE's only record (`artifact_scope`), resolved on the server from
the stored rows, never read from the form.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

from flask_babel import gettext

DECISION_FP = 'false_positive'
DECISION_VALID = 'valid'
DECISIONS = (DECISION_FP, DECISION_VALID)
SCOPE_FINDING = 'finding'
SCOPE_ARTIFACT = 'artifact'
SCOPES = (SCOPE_FINDING, SCOPE_ARTIFACT)

#: The decision audit rows (one per finding in scope). `mark_false_positive` is the action every FP path writes;
#: `finding_kept_valid` is new with the card (owner decision Q4, 2026-10-24) and is in the evidence pack's list.
AUDIT_FP = 'mark_false_positive'
AUDIT_VALID = 'finding_kept_valid'

NOTE_PREFIX = 'Marked false positive on the decision card'
MAX_REASON_CHARS = 2000            # cpe_check_service.MAX_NOTE_CHARS; the CPE label's note column takes as much

#: The completed AI review verdicts (the finding page and the AI apply route read the same list).
COMPLETED_REVIEW_VERDICTS = ('confirmed', 'flagged', 'needs_review', 'agree', 'disagree')

LEAN_FP, LEAN_VALID, LEAN_NONE = 'fp', 'valid', 'none'
KIND_IDENTITY, KIND_CPE, KIND_AI = 'identity', 'cpe', 'ai'
ASSESSORS = ('admin', 'sec_admin')    # the roles whose AI assessment trains the automation gate


class DecisionRefused(Exception):
    """The decision cannot be taken as asked; the message is written for the person (translated)."""


class NotAHumanDecision(DecisionRefused):
    """The card's decision was asked by something that is not a signed-in person (a job, a token, nobody)."""


def fp_name(finding):
    """The bundle name of a decision card false positive (siblings get the same name, as on the CPE path)."""
    return f"Decision card FP: {finding.component_name or ''} {finding.component_version or ''}".strip()


# -- reading the checks -----------------------------------------------------------------------------------------------

def latest_completed_review(session, finding_id):
    """The newest completed AI review of a finding (any flow), as the AI apply route and the finding page read it."""
    from models.dashboard import AIReview
    return (session.query(AIReview)
            .filter(AIReview.finding_id == finding_id, AIReview.verdict.in_(COMPLETED_REVIEW_VERDICTS))
            .order_by(AIReview.created_at.desc(), AIReview.id.desc())
            .first())


def latest_assessments(session, finding_ids):
    """{finding id: `describe_ai_assessment` of its newest completed AI review}, one statement for a page of findings
    (an empty page asks too). Only the columns the label needs: a review's evidence is large."""
    from models.dashboard import AIReview
    from services.ai_review_service import describe_ai_assessment
    rows = (session.query(AIReview.finding_id, AIReview.status_type, AIReview.verdict, AIReview.reverted)
            .filter(AIReview.finding_id.in_(finding_ids), AIReview.verdict.in_(COMPLETED_REVIEW_VERDICTS))
            .distinct(AIReview.finding_id)
            .order_by(AIReview.finding_id, AIReview.created_at.desc(), AIReview.id.desc()))
    described = ((fid, describe_ai_assessment(status_type, verdict, reverted))
                 for fid, status_type, verdict, reverted in rows)
    return {fid: assessment for fid, assessment in described if assessment}


def verdict_row_for(session, finding_id):
    """The finding's stored advisory verdict row with its CPE columns loaded, or None."""
    from sqlalchemy.orm import undefer_group
    from models.native import NativeFindingAdvisoryVerdict as V
    from services.cpe_check_service import CPE_COLUMN_GROUP
    return (session.query(V).options(undefer_group(CPE_COLUMN_GROUP)).filter(V.finding_id == finding_id).first())


def kept_valid_at(session, finding_id):
    """When a person last kept this finding open as valid on the card (the latest `finding_kept_valid` row), or None.

    A developer's "Valid — keep open" writes no AI assessment (only admin and sec_admin calibrate the AI gate), so this
    row is what says the AI's recommendation was answered. Read only when an AI check leans false positive."""
    from sqlalchemy import func
    from models.dashboard import AuditLog
    return (session.query(func.max(AuditLog.timestamp))
            .filter(AuditLog.action == AUDIT_VALID, AuditLog.target_type == 'finding',
                    AuditLog.target_id == str(finding_id))
            .scalar())


def _naive(value):
    if value is None:
        return None
    return value.replace(tzinfo=None) if value.tzinfo is not None else value


_UNSET = object()


def _identity_check(session, finding, row, xe_status):
    if row is None:
        return None
    if xe_status is _UNSET:
        from services.advisory_verdict_service import cross_ecosystem_candidate_for
        xe_status, _ = cross_ecosystem_candidate_for(session, finding, row)
    packages = []
    for p in row.advisory_packages or []:
        if isinstance(p, dict) and p.get('name'):
            key = f"{p.get('ecosystem') or ''}:{p.get('name')}"
            if key.lower() not in {k.lower() for k in packages}:
                packages.append(key)
    base = {'kind': KIND_IDENTITY, 'packages': packages, 'ecosystem': row.ecosystem,
            'own_package': (f"{row.ecosystem}:{finding.component_name}" if row.ecosystem
                            else (finding.component_name or '')),
            'decided': row.human_action, 'decided_at': row.human_action_at}
    if xe_status is not None:
        decided = row.human_action
        return dict(base, flavour='cross_ecosystem', status=xe_status, lean=LEAN_FP,
                    disagreed=decided == 'cross_ecosystem_disagree')
    if row.verdict == 'mismatch':
        return dict(base, flavour='mismatch', status=None, lean=LEAN_FP, disagreed=row.human_action == 'disagree')
    if row.verdict == 'match':
        return dict(base, flavour='match', status=None, lean=LEAN_VALID, decided=None, disagreed=False)
    return None


def _cpe_check(finding, row, settings=None):
    from services import cpe_check_service as ccs
    if row is None or row.verdict != 'no_local_advisory' or row.cpe_result is None:
        return None
    if 'dependency-check' not in (finding.tags if isinstance(finding.tags, list) else []):
        return None
    if not ccs.cpe_check_enabled(settings):
        return None
    evidence = row.cpe_evidence if isinstance(row.cpe_evidence, dict) else {}
    if ccs.suggests_fp(row.cpe_result, evidence) and ccs.MANUAL_FP_SUGGESTION:
        lean = LEAN_FP      # K1 = (a): with the switch off the CPE check suggests no false positive
    elif row.cpe_result == ccs.SUPPORTED:
        lean = LEAN_VALID
    else:
        lean = LEAN_NONE
    return {'kind': KIND_CPE, 'result': row.cpe_result, 'basis': list(row.cpe_basis or []), 'evidence': evidence,
            'lean': lean, 'decided': row.cpe_human_action, 'decided_at': row.cpe_human_action_at,
            'disagreed': row.cpe_human_action == ccs.DISAGREE}


def _ai_check(review):
    from services.signal_conflict_service import ai_confirms_valid, ai_recommends_false_positive
    if review is None or review.status_type != 'AUTO_TRIAGE' or review.reverted:
        return None
    if ai_recommends_false_positive(review):
        lean = LEAN_FP
    elif ai_confirms_valid(review):
        lean = LEAN_VALID
    else:
        lean = LEAN_NONE
    pct = int(round(review.confidence * 100)) if review.confidence is not None else None
    return {'kind': KIND_AI, 'review': review, 'lean': lean, 'pct': pct, 'reason_code': review.reason_code,
            'reviewed_at': review.created_at, 'decided': review.human_assessment,
            'decided_at': review.assessed_at, 'disagreed': review.human_assessment == 'incorrect'}


def checks_for(session, finding, *, verdict_row=_UNSET, completed_review=_UNSET, xe_status=_UNSET, settings=None):
    """The checks drawn on the card for this finding, in the card's order (identity, CPE, AI); absent ones left out.

    Each is a dict with `kind`, `lean` (`fp`, `valid`, `none`), `decided` (what a person recorded on that check, or
    None) and `disagreed`. The finding page passes what it has already loaded; the route reads them itself, through the
    same functions, so what the card shows is what the route accepts."""
    if verdict_row is _UNSET:
        verdict_row = verdict_row_for(session, finding.id)
    if completed_review is _UNSET:
        completed_review = latest_completed_review(session, finding.id)
    checks = [c for c in (_identity_check(session, finding, verdict_row, xe_status),
                          _cpe_check(finding, verdict_row, settings),
                          _ai_check(completed_review)) if c is not None]
    ai = next((c for c in checks if c['kind'] == KIND_AI), None)
    if ai is not None and ai['lean'] == LEAN_FP and not ai['disagreed']:
        kept = kept_valid_at(session, finding.id)
        reviewed = _naive(ai['reviewed_at'])
        if kept is not None and (reviewed is None or _naive(kept) >= reviewed):
            ai['disagreed'] = True
            ai['kept_valid_at'] = kept
    return checks


def is_answerable(check):
    """A check that leans false positive and that no person has answered yet. An AI review a person assessed as
    correct still counts (agreeing is not answering the finding); identity and CPE answers are recorded once."""
    if check['lean'] != LEAN_FP or check['disagreed']:
        return False
    if check['kind'] == KIND_AI:
        return True
    return not check['decided']


def answerable(checks):
    return [c for c in checks if is_answerable(c)]


def counting(checks):
    """The checks the summary counts: every drawn check no person has answered (disagreed or recorded)."""
    out = []
    for c in checks:
        if c['disagreed']:
            continue
        if c['kind'] != KIND_AI and c['decided']:
            continue
        out.append(c)
    return out


def _check(checks, kind):
    return next((c for c in checks if c['kind'] == kind), None)


def fp_blocker(session, finding, checks, verdict_row=_UNSET):
    """Why "Mark false positive" must not be offered for this finding, or None (ADV-09, plan §3.6).

    The identity check's rule (`advisory_verdict_service.fp_agreement_blocker`: this finding is the CVE's only record in
    the test while the advisory's package is there, not shown patched), the same rule the old "Agree" buttons used; and
    the CPE check's `not_in_set` (the finding is not in its own same-jar set)."""
    from services import advisory_verdict_service as avs
    identity = _check(checks, KIND_IDENTITY)
    if identity is not None and is_answerable(identity):
        if identity['flavour'] == 'cross_ecosystem':
            reason = avs.fp_agreement_blocker(identity['status'])
        else:
            reason = avs.fp_agreement_blocker(avs.named_package_status(session, finding))
        if reason:
            return reason
    cpe = _check(checks, KIND_CPE)
    if cpe is not None and is_answerable(cpe):
        jar = artifact_set(session, finding, verdict_row=verdict_row)
        if jar is not None and not any(item['this'] for item in jar['included']):
            return gettext("This finding is not open in the CPE check's scope.")
    return None


def artifact_set(session, finding, *, verdict_row=_UNSET):
    """The CPE check's same-jar set for this finding (`included`, `excluded`), or None when the CPE check does not
    suggest a false positive for it. Exactly `cpe_check_service.same_jar_set`, no second definition."""
    from services import cpe_check_service as ccs
    if verdict_row is _UNSET:
        verdict_row = verdict_row_for(session, finding.id)
    if verdict_row is None or not ccs.suggests_fp(verdict_row.cpe_result, verdict_row.cpe_evidence):
        return None
    return ccs.same_jar_set(session, finding, verdict_row)


#: Why a sibling of the same-jar set is left out of "This artifact" by the card (on top of `same_jar_set`'s reasons).
SIBLING_ONLY_RECORD = 'only_record'


def _identity_blocker(session, row):
    """The ADV-09 refusal for one verdict row (the rule `fp_blocker` asks for the clicked finding): its cross-ecosystem
    candidate's status, or its mismatch's named-package status, says it is the CVE's only record in its test."""
    from services import advisory_verdict_service as avs
    status, _ = avs.cross_ecosystem_candidate_for(session, row.finding, row)
    if status is None and row.verdict == 'mismatch':
        status = avs.resolve_named_package_status(session, row.finding, row.verdict, row.named_package_status)
    return avs.fp_agreement_blocker(status) if status else None


def artifact_scope(session, finding, jar):
    """The "This artifact" scope: the same-jar set less every sibling that may not be closed on its own (its identity
    check's ADV-09 rule: closing it would leave the CVE's risk on no finding). Such a sibling moves to `excluded` with
    reason `only_record`, so the card lists it under "Not included" and the decision never closes it. The card and
    `apply_decision` both read the scope through this function, so the count confirmed is the set closed."""
    from models.native import NativeFindingAdvisoryVerdict as V
    if jar is None:
        return None
    sibling_ids = [item['id'] for item in jar['included'] if not item['this']]
    if not sibling_ids:
        return jar
    rows = {row.finding_id: row for row in session.query(V).filter(V.finding_id.in_(sibling_ids)).all()}
    included, blocked = [], []
    for item in jar['included']:
        row = rows.get(item['id'])
        if not item['this'] and row is not None and _identity_blocker(session, row):
            blocked.append(dict(item, reason=SIBLING_ONLY_RECORD))
        else:
            included.append(item)
    if not blocked:
        return jar
    return {'included': included, 'excluded': list(jar['excluded']) + blocked}


def artifact_scope_available(jar, blocked):
    """The "This artifact" radio is drawn (and accepted) only when the set holds this finding and at least one more,
    and "Mark false positive" is not withheld for this finding."""
    if jar is None or blocked:
        return False
    return any(item['this'] for item in jar['included']) and len(jar['included']) > 1


# -- the prefilled reason ---------------------------------------------------------------------------------------------

def _first_sentence(text, limit=200):
    plain = re.sub(r'[`*_#>\[\]]', '', text or '').strip()
    plain = ' '.join(plain.split())
    match = re.match(r'(.+?[.!?])(\s|$)', plain)
    sentence = match.group(1) if match else plain
    return sentence if len(sentence) <= limit else sentence[:limit - 1].rstrip() + '…'


def _product_of(cpe):
    product = (cpe['evidence'].get('checked_product') or '') if cpe else ''
    return product.split(':')[-1] if product else ''


def reason_prefill(finding, checks):
    """The reason field's starting text, built from the checks that lean false positive, in the viewer's language
    (eager `gettext`: never cached, LazyString is unescaped). Stored as the person submits it."""
    from services.locale_service import enum_label
    from services import cpe_check_service as ccs
    live = counting(checks)
    identity = next((c for c in live if c['kind'] == KIND_IDENTITY and c['lean'] == LEAN_FP), None)
    cpe = next((c for c in live if c['kind'] == KIND_CPE and c['lean'] == LEAN_FP), None)
    ai = next((c for c in live if c['kind'] == KIND_AI), None)
    parts = []
    product = _product_of(cpe) or (identity['packages'][0].split(':', 1)[-1] if identity and identity['packages']
                                   else '')
    cve = (finding.cve or '').strip()
    if product and cve.upper().startswith('CVE-') and finding.component_name:
        parts.append(gettext("CVE-%(id)s is a %(product)s vulnerability; %(package)s %(version)s does not carry the "
                             "affected code.", id=cve[4:], product=product, package=finding.component_name,
                             version=finding.component_version or ''))
    if identity is not None and identity['packages']:
        parts.append(gettext("Package identity: the advisories name %(packages)s only.",
                             packages=', '.join(identity['packages'])))
    if cpe is not None:
        repo = cpe['evidence'].get('repo') or {}
        if repo.get('relation') == 'differs' or {'repo_differs', 'repo_anchored_differs'} & set(cpe['basis']):
            parts.append(gettext("CPE check: likely a different product, the fix is in another repository."))
        elif cpe['result'] == ccs.REFUTED:
            parts.append(gettext("CPE check: refuted, the matched product is not this package."))
        else:
            parts.append(gettext("CPE check: likely a different product."))
    if ai is not None and ai['lean'] == LEAN_FP:
        reason = (enum_label(ai['reason_code'], 'ai_reason_code', default=ai['reason_code'].replace('_', ' '))
                  if ai['reason_code'] else gettext('Legacy AI recommendation'))
        if ai['pct'] is not None:
            parts.append(gettext("AI review: %(reason)s (%(pct)s%%).", reason=reason, pct=ai['pct']))
        else:
            parts.append(gettext("AI review: %(reason)s.", reason=reason))
    elif ai is not None and ai['lean'] == LEAN_VALID and (identity or cpe):
        parts.append(gettext("AI review: valid at %(pct)s%%: %(sentence)s", pct=ai['pct'] if ai['pct'] is not None
                             else '?', sentence=_first_sentence(ai['review'].reasoning)))
    return ' '.join(parts)[:MAX_REASON_CHARS]


def summary(checks):
    """The line under the verdicts: {'tone': 'ok'|'warn', 'text'}, or None when nothing is counted."""
    live = counting(checks)
    if not live:
        return None
    fp = [c for c in live if c['lean'] == LEAN_FP]
    valid = [c for c in live if c['lean'] == LEAN_VALID]
    total = len(live)
    if fp and valid:
        if any(c['kind'] == KIND_AI for c in valid):
            return {'tone': 'warn', 'text': gettext(
                "The checks disagree: %(fp)s point to a false positive, the AI says the finding is valid.", fp=len(fp))}
        return {'tone': 'warn', 'text': gettext(
            "The checks disagree: %(fp)s point to a false positive, %(valid)s to a valid finding.",
            fp=len(fp), valid=len(valid))}
    if not fp:
        return None
    if len(fp) == total:
        if total == 1:
            return {'tone': 'ok', 'text': gettext("1 check points to a false positive.")}
        return {'tone': 'ok', 'text': gettext("All %(total)s checks point to a false positive.", total=total)}
    return {'tone': 'ok', 'text': gettext("%(n)s of %(total)s checks point to a false positive.",
                                          n=len(fp), total=total)}


# -- the view model ---------------------------------------------------------------------------------------------------

def build_card(session, finding, *, user, verdict_row=_UNSET, completed_review=_UNSET, xe_status=_UNSET,
               cpe_card=None, resolved_intel=None, project_id=None, settings=None):
    """The dict `partials/fp_decision_card.html` draws, or None when there is no card for this finding.

    The card is drawn for an open finding (active, not a false positive) with at least one check that leans false
    positive, answered or not: once drawn, the three old forms are not (owner decision Q5). The form is drawn only
    when `can_decide` says so; `can_mark_fp` decides whether "Mark false positive" is offered (ADV-09)."""
    from services.action_capability_service import ActionCapabilityService as Caps
    from services.findings_service import FindingsService
    if finding is None or not FindingsService.is_robust_active(finding):
        return None
    if verdict_row is _UNSET:
        verdict_row = verdict_row_for(session, finding.id)
    checks = checks_for(session, finding, verdict_row=verdict_row, completed_review=completed_review,
                        xe_status=xe_status, settings=settings)
    if not any(c['lean'] == LEAN_FP for c in checks):
        return None
    can_decide = Caps.can_finding_decide(session, user, finding, project_id=project_id, checks=checks)
    can_mark_fp = Caps.can_finding_decide_fp(session, user, finding, project_id=project_id, checks=checks,
                                             verdict_row=verdict_row)
    blocker = None
    if can_decide and not can_mark_fp and can_mark_fp.reason_code == 'risk_would_be_untracked':
        blocker = can_mark_fp.reason
    cpe = _check(checks, KIND_CPE)
    jar = None
    if cpe is not None and cpe['lean'] == LEAN_FP:
        jar = (cpe_card or {}).get('jar') if cpe_card and cpe_card.get('jar') is not None else \
            artifact_set(session, finding, verdict_row=verdict_row)
    scoped = artifact_scope(session, finding, jar) if (can_decide and jar is not None) else None
    scope = scoped if artifact_scope_available(scoped, bool(blocker)) else None
    artifact = None
    if jar is not None:
        artifact = {'package': finding.component_name, 'version': finding.component_version,
                    'ecosystem': verdict_row.ecosystem if verdict_row is not None else None,
                    'open': len(jar['included']) + len(jar['excluded']), 'same': len(jar['included']),
                    'same_result': (cpe_card or {}).get('same_result')}
    readonly = None
    if not can_decide and answerable(checks):
        readonly = (gettext("Project is excluded by policy.") if can_decide.reason_code == 'project_excluded'
                    else gettext("Developer access is required to decide.")
                    if can_decide.reason_code == 'insufficient_role' else None)
    kept = next((c.get('kept_valid_at') for c in checks if c.get('kept_valid_at')), None)
    return {
        'checks': checks,
        'kinds': [c['kind'] for c in checks],
        'summary': summary(checks),
        'artifact': artifact,
        'scope': scope,
        'reason_prefill': reason_prefill(finding, checks) if can_decide else '',
        'blocker': blocker,
        'kev': bool(getattr(resolved_intel, 'kev', False)),
        'urgent': ((getattr(finding, 'risk_level', None) or '').strip().lower() == 'urgent'
                   or (getattr(finding, 'derived_kind', None) or '') in ('malicious_package',
                                                                        'malicious_package_withdrawn')),
        'can_decide': can_decide,
        'can_mark_fp': can_mark_fp,
        'readonly': readonly,
        'kept_valid_at': kept,
        'answerable': bool(answerable(checks)),
        'max_reason': MAX_REASON_CHARS,
    }


# -- the decision -----------------------------------------------------------------------------------------------------

def _require_person(user):
    """The card's decision is a person's: a signed-in dashboard user with an id and a role, never an audit actor
    (`system_actor`, `api_token_actor`), a string or None."""
    from utils.audit import AuditActor, human_actor
    if user is None or isinstance(user, (AuditActor, str, bytes)):
        raise NotAHumanDecision(gettext("Only a person can decide on this finding."))
    if getattr(user, 'role', None) in (None, '', 'system', 'api_token') or getattr(user, 'id', None) is None:
        raise NotAHumanDecision(gettext("Only a person can decide on this finding."))
    try:
        return human_actor(user)
    except TypeError as exc:
        raise NotAHumanDecision(gettext("Only a person can decide on this finding.")) from exc


def _record_mismatch_answer(row, action, actor_id, notes):
    """The ADV-04 mismatch answer, as `routes/projects.triage_advisory_verdict` records it, once."""
    if row is None or row.verdict != 'mismatch' or row.human_action:
        return False
    row.human_action = action
    row.human_action_by_id = str(actor_id)
    row.human_action_at = datetime.now(timezone.utc)
    row.human_action_notes = notes
    return True


def _assess_ai(review, assessment, user, reason):
    review.human_assessment = assessment
    review.assessed_by_email = user.email
    review.assessed_at = datetime.now(timezone.utc)
    review.assessment_note = reason


def _check_words(checks, recorded):
    words = []
    for kind in (KIND_IDENTITY, KIND_CPE, KIND_AI):
        c = _check(checks, kind)
        if c is None:
            continue
        word = recorded.get(kind) or ('answered before' if not is_answerable(c) and c['lean'] == LEAN_FP
                                      else f"not recorded ({c['lean']})")
        if kind == KIND_AI and c.get('pct') is not None:
            word = f"{word}({c['pct']}%)"
        words.append(f"{kind}={word}")
    return ', '.join(words) or 'none'


def apply_decision(session, finding, *, decision, scope, reason, user, dojo_service=None, checks=None):
    """Stage one decision for `finding` (and, with `scope='artifact'`, its same-jar set) in the caller's transaction.

    The caller commits it with the primary finding's audit row (`commit_audited_transaction(outcome['audit_action'],
    ..., detail=outcome['audit_detail'])`); the siblings' audit rows are staged here. Refuses a non-person
    (`NotAHumanDecision`) and anything the card would not have offered (`DecisionRefused`).

    Returns {decision, scope, ids, closed, failed, labelled, excluded, ai_assessed, identity, blocked, audit_action,
    audit_detail}."""
    from models.native import NativeFindingAdvisoryVerdict as V
    from sqlalchemy.orm import undefer_group
    from services import advisory_verdict_service as avs
    from services import cpe_check_service as ccs
    from services.false_positive_service import mark_false_positive
    from services.findings_service import FindingsService
    from utils.audit import log_action

    actor = _require_person(user)
    if decision not in DECISIONS or scope not in SCOPES:
        raise DecisionRefused(gettext("Invalid action specified."))
    reason = (reason or '').strip()[:MAX_REASON_CHARS]
    if not reason:
        raise DecisionRefused(gettext("A reason is required to decide."))
    if not FindingsService.is_robust_active(finding):
        raise DecisionRefused(gettext("This finding is already closed."))

    verdict_row = verdict_row_for(session, finding.id)
    if checks is None:
        checks = checks_for(session, finding, verdict_row=verdict_row)
    if not answerable(checks):
        raise DecisionRefused(gettext("No check on this finding waits for a decision."))
    blocker = fp_blocker(session, finding, checks, verdict_row=verdict_row)
    if decision == DECISION_FP and blocker:
        raise DecisionRefused(blocker)

    cpe = _check(checks, KIND_CPE)
    jar = artifact_set(session, finding, verdict_row=verdict_row) if (cpe and is_answerable(cpe)) else None
    if scope == SCOPE_ARTIFACT:
        jar = artifact_scope(session, finding, jar)
    ids = [finding.id]
    excluded = []
    if scope == SCOPE_ARTIFACT:
        if not artifact_scope_available(jar, bool(blocker)):
            raise DecisionRefused(gettext("This finding has no artifact scope to decide for."))
        ids += [item['id'] for item in jar['included'] if item['id'] != finding.id]
        excluded = jar['excluded']

    identity = _check(checks, KIND_IDENTITY)
    ai = _check(checks, KIND_AI)
    outcome = {'decision': decision, 'scope': scope, 'ids': ids, 'closed': [], 'failed': [], 'labelled': [],
               'excluded': excluded, 'ai_assessed': False, 'identity': [], 'blocked': bool(blocker),
               'audit_action': AUDIT_FP if decision == DECISION_FP else AUDIT_VALID}
    recorded = {}

    if decision == DECISION_FP:
        for fid in ids:
            closed = mark_false_positive(fid, dojo_service=dojo_service, actor=actor, actor_email=user.email,
                                         actor_name=user.name, justification=reason, fp_name=fp_name(finding),
                                         note_prefix=NOTE_PREFIX, commit=False)
            if not closed:
                if fid == finding.id:
                    raise DecisionRefused(gettext("Could not mark finding as false positive."))
                outcome['failed'].append(fid)
                continue
            outcome['closed'].append(fid)
            # The three "agreement on another path" recorders; disjoint by verdict, each a no-op unless its row is
            # undecided and of its kind.
            if avs.record_cross_ecosystem_answer(session, fid, 'agree', actor_id=user.id, notes=reason) or \
                    avs.record_human_fp_agreement(session, fid, actor_id=user.id, notes=reason):
                outcome['identity'].append(fid)
        label_ids = outcome['closed']
        label = ccs.AGREE_FP
    else:
        keep = 'agree_keep_open' if blocker else 'disagree'
        for fid in ids:
            row = session.query(V).filter(V.finding_id == fid).first()
            if row is not None and not row.human_action:
                if avs.cross_ecosystem_candidate_for(session, row.finding, row)[0] is not None:
                    if avs.record_cross_ecosystem_answer(session, fid, keep, actor_id=user.id, notes=reason):
                        outcome['identity'].append(fid)
                elif _record_mismatch_answer(row, 'agree_kept_open' if blocker else 'disagree', user.id, reason):
                    outcome['identity'].append(fid)
        label_ids = ids
        label = ccs.AGREE_KEEP_OPEN if blocker else ccs.DISAGREE

    # The CPE label part 10 measures, on every included finding of the scope (only an undecided row that the check
    # suggests a false positive for, as `record_human_label` and `apply_feedback` write it).
    if label_ids:
        for row in (session.query(V).options(undefer_group(ccs.CPE_COLUMN_GROUP))
                    .filter(V.finding_id.in_(label_ids), V.verdict == 'no_local_advisory').all()):
            if row.cpe_human_action or not ccs.suggests_fp(row.cpe_result, row.cpe_evidence):
                continue
            ccs._label(row, label, user.id, reason)
            outcome['labelled'].append(row.finding_id)
        outcome['labelled'].sort(key=ids.index)

    # The AI review's human assessment: admin and sec_admin only (developers do not train the automation gate).
    if ai is not None and not blocker and getattr(user, 'role', None) in ASSESSORS and ai['lean'] != LEAN_NONE:
        agrees = (ai['lean'] == LEAN_FP) == (decision == DECISION_FP)
        _assess_ai(ai['review'], 'correct' if agrees else 'incorrect', user, reason)
        outcome['ai_assessed'] = True
        recorded[KIND_AI] = 'agree' if agrees else 'disagree'

    if identity is not None and finding.id in outcome['identity']:
        recorded[KIND_IDENTITY] = ('agree' if decision == DECISION_FP else ('keep_open' if blocker else 'disagree'))
    if cpe is not None and finding.id in outcome['labelled']:
        recorded[KIND_CPE] = {ccs.AGREE_FP: 'agree', ccs.AGREE_KEEP_OPEN: 'keep_open', ccs.DISAGREE: 'disagree'}[label]

    word = 'false positive' if decision == DECISION_FP else ('kept open (ADV-09: only record of the CVE)' if blocker
                                                             else 'valid')
    not_included = ', '.join(f"#{e['id']} {e['cve']} ({e['result'] or 'not checked'}: {e['reason']})"
                             for e in excluded) or 'none'
    applied = ', '.join(f'#{i}' for i in (outcome['closed'] if decision == DECISION_FP else ids)) or 'none'
    detail = (f"decision card: {word}; checks: {_check_words(checks, recorded)}; scope={scope}; "
              f"{'closed' if decision == DECISION_FP else 'kept open'} {applied}; not included: {not_included}"
              + (f"; failed: {', '.join(f'#{i}' for i in outcome['failed'])}" if outcome['failed'] else '')
              + f"; reason: {reason}")
    outcome['audit_detail'] = detail

    # One decision row per sibling (the primary's is the caller's commit_audited_transaction row).
    for fid in (outcome['closed'] if decision == DECISION_FP else ids):
        if fid == finding.id:
            continue
        log_action(outcome['audit_action'], target_type='finding', target_id=fid,
                   detail=f"Finding #{fid} decided with finding #{finding.id}'s decision card ({word}): {reason}",
                   session=session, commit=False, actor=actor)
    return outcome
