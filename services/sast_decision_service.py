"""SAST-05 part 2: the decision an earlier finding on the same code carries, offered and rejected by people.

Part 1 (import) moves a false positive to its new line only when that cannot be the wrong finding. What it leaves
alone ends up as an open finding beside a decided one with the same `sast_identity` in the same scan stream: a risk
acceptance (never carried), the same code line twice, the old finding still reported. This module:

- `previous_decisions()`: those decided findings, for the "previous decision" card on the finding page;
- `apply_previous_false_positive()`: one click, through the normal false-positive path, as a new decision whose
  justification points at the earlier one (a new bundle: withdrawing one decision must not withdraw the other);
- `risk_acceptance_prefill()`: the earlier acceptance's terms for the request form; the request itself goes through
  `risk_approval_service.create_pending_request` as always, so the second approval is never skipped;
- `reject_relocation()`: "not the same finding" on a finding part 1 moved.

User decisions, 2026-09-29 and 2026-09-30 (organizer).
"""
import logging
from datetime import date

from flask_babel import gettext

from models.native import (NativeFalsePositiveFinding, NativeFinding, NativeFindingObservation,
                           NativeRiskAcceptance, NativeRiskAcceptanceFinding, NativeTest)

logger = logging.getLogger(__name__)

#: At most this many earlier decisions are offered on one finding.
MAX_SUGGESTIONS = 3


class RelocationError(Exception):
    """A request this module refuses; `http_status` is what the route answers."""

    def __init__(self, message, http_status=409):
        super().__init__(message)
        self.http_status = http_status


def _stream_twins(session, finding):
    """Other findings of `finding`'s scan stream with the same sast_identity, newest first."""
    if not finding.sast_identity or finding.test is None:
        return []
    from services.dedup_service import DedupService
    test = finding.test
    return (session.query(NativeFinding)
            .join(NativeTest, NativeFinding.test_id == NativeTest.id)
            .filter(*DedupService.scan_stream_filters(test.environment_id, test.scan_tool_id, test.title,
                                                      test.service),
                    NativeFinding.sast_identity == finding.sast_identity,
                    NativeFinding.id != finding.id)
            .order_by(NativeFinding.id.desc())
            .all())


def _live_fp_bundle(session, finding_id):
    from services.finding_state_service import live_false_positive_bundles
    bundles = live_false_positive_bundles(session, finding_id)
    return bundles[0] if bundles else None


def _approved_ra(session, finding_id):
    """The approved, unexpired acceptance covering the finding, or None."""
    today = date.today()
    for ra in (session.query(NativeRiskAcceptance)
               .join(NativeRiskAcceptanceFinding,
                     NativeRiskAcceptanceFinding.risk_acceptance_id == NativeRiskAcceptance.id)
               .filter(NativeRiskAcceptanceFinding.finding_id == finding_id,
                       NativeRiskAcceptance.status == 'approved')
               .order_by(NativeRiskAcceptance.id.desc())):
        if ra.expiration_date is None or ra.expiration_date >= today:
            return ra
    return None


def previous_decisions(session, finding):
    """The card's rows: [{'finding', 'kind': 'fp'|'ra', 'bundle' | 'acceptance'}], newest first.

    Only for an open finding (active, neither false positive nor risk accepted) with an identity. An earlier finding
    counts when its decision is in force: a live false-positive bundle, or an approved unexpired acceptance.
    """
    from services.findings_service import FindingsService
    if not finding.sast_identity or not FindingsService.is_robust_active(finding):
        return []
    rows = []
    for twin in _stream_twins(session, finding):
        if twin.false_p:
            bundle = _live_fp_bundle(session, twin.id)
            if bundle is not None:
                rows.append({'finding': twin, 'kind': 'fp', 'bundle': bundle})
        elif twin.risk_accepted:
            ra = _approved_ra(session, twin.id)
            if ra is not None:
                rows.append({'finding': twin, 'kind': 'ra', 'acceptance': ra})
        if len(rows) >= MAX_SUGGESTIONS:
            break
    return rows


def _source(session, finding, source_id, kind):
    """The earlier decision `source_id`, checked again now: the card may be older than the data."""
    for row in previous_decisions(session, finding):
        if row['finding'].id == source_id and row['kind'] == kind:
            return row
    raise RelocationError(gettext('That earlier decision no longer applies to this finding.'))


def apply_previous_false_positive(session, finding, source_id, *, actor, actor_email, actor_name,
                                  dojo_service=None):
    """Mark `finding` false positive as finding #`source_id` was, through the normal path. Commits nothing."""
    from services.false_positive_service import mark_false_positive
    from utils.audit import log_action
    row = _source(session, finding, source_id, 'fp')
    earlier = row['bundle']
    justification = (f"Same rule, file and code line as finding #{source_id} ({earlier.name}): "
                     f"{earlier.justification}")
    fp = mark_false_positive(
        finding.id, dojo_service=dojo_service, actor=actor, actor_email=actor_email, actor_name=actor_name,
        justification=justification, fp_name=earlier.name, note_prefix='Previous decision applied',
        commit=False)
    if not fp:
        raise RelocationError(gettext('The finding could not be marked false positive.'))
    log_action('sast_previous_decision_applied', target_type='finding', target_id=str(finding.id),
               detail=(f"Finding #{finding.id} marked false positive as finding #{source_id} was "
                       f"(bundle #{earlier.id}): same rule, file and code line."),
               session=session, commit=False, actor=actor)
    return fp


def risk_acceptance_prefill(row):
    """The request form's fields from an earlier acceptance; a past expiry is not offered."""
    ra = row['acceptance']
    expiry = ra.expiration_date if ra.expiration_date and ra.expiration_date >= date.today() else None
    return {
        'justification': f"Same rule, file and code line as finding #{row['finding'].id}: {ra.proof or ''}".strip(),
        'security_recommendation': ra.security_recommendation or '',
        'expiration_date': expiry.isoformat() if expiry else '',
        'permanent': ra.expiration_date is None,
    }


def relocation(session, finding):
    """The latest `relocated` observation of the finding, or None."""
    return (session.query(NativeFindingObservation)
            .filter_by(finding_id=finding.id, outcome='relocated')
            .order_by(NativeFindingObservation.id.desc())
            .first())


def can_reject_relocation(session, finding):
    return bool(finding.false_p and finding.sast_identity
                and finding.sast_relocation_blocked != finding.sast_identity
                and relocation(session, finding) is not None)


def reject_relocation(session, finding, *, actor, actor_email, actor_name, dojo_service=None):
    """"Not the same finding": undo the false positive the import carried here, and never carry one again for this
    identity. Commits nothing.

    A bundle that covers only this finding is withdrawn the normal way. A bundle other findings share keeps them:
    only this finding's link is removed, so nobody else's decision changes.
    """
    from services.finding_state_service import live_false_positive_bundles, transition_finding_status
    from utils.audit import log_action
    moved = relocation(session, finding)
    if moved is None or not finding.false_p:
        raise RelocationError(gettext('This finding was not moved here by an import, or is no longer a false positive.'))
    if finding.sast_relocation_blocked and finding.sast_relocation_blocked == finding.sast_identity:
        raise RelocationError(gettext('This move was already rejected.'))

    unlinked = []
    for bundle in live_false_positive_bundles(session, finding.id):
        others = (session.query(NativeFalsePositiveFinding)
                  .filter(NativeFalsePositiveFinding.false_positive_id == bundle.id,
                          NativeFalsePositiveFinding.finding_id != finding.id)
                  .count())
        if others:
            session.query(NativeFalsePositiveFinding).filter_by(
                false_positive_id=bundle.id, finding_id=finding.id).delete(synchronize_session=False)
            unlinked.append(bundle.id)
    session.flush()

    shared = (f" Removed from shared false-positive bundle(s) {', '.join('#%d' % b for b in unlinked)}; "
              f"their other findings are unchanged." if unlinked else '')
    reason = (f"Relocation rejected: moved to line {finding.line} by import #{moved.test_import_id}, "
              f"but it is not the same finding.{shared}")
    ok, err = transition_finding_status(
        session, finding.id, 'false_p', False, actor=actor, actor_email=actor_email, actor_name=actor_name,
        reason=reason, dojo_service=dojo_service, commit=False)
    if not ok:
        # `err` can carry a database error's text (SEC-10): it goes to the log, the person gets a fixed message.
        logger.warning('SAST relocation rejection for finding %s failed: %s', finding.id, err)
        raise RelocationError(gettext('The false positive could not be withdrawn.'))
    finding = session.get(NativeFinding, finding.id)
    finding.sast_relocation_blocked = finding.sast_identity
    log_action('sast_relocation_rejected', target_type='finding', target_id=str(finding.id),
               detail=(f"Finding #{finding.id}: the move to line {finding.line} by import #{moved.test_import_id} "
                       f"was rejected; the false positive is withdrawn and this code line is not carried again."
                       + shared),
               session=session, commit=False, actor=actor)
    return finding
