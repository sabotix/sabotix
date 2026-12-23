"""Shared false-positive state transition used by human and AI-assisted flows."""

import json
import logging
from datetime import date
from types import SimpleNamespace

from sqlalchemy import Integer, column, select, update, values
from sqlalchemy.orm.attributes import set_committed_value
from sqlalchemy.orm.util import identity_key

from models import db
from models.native import (
    NativeFalsePositive, NativeFalsePositiveFinding, NativeFinding, NativeFindingLifecycleEvent, NativeNoFixAutoRA,
    NativeNote, NativeRiskAcceptance, NativeRiskAcceptanceFinding,
)
from services.finding_state_service import false_positive_bundle_in_force, transition_finding_status

logger = logging.getLogger(__name__)


def mark_false_positive(
    finding_id: int,
    *,
    dojo_service=None,
    actor=None,
    actor_email: str,
    actor_name: str,
    justification: str,
    fp_name: str | None = None,
    review_date=None,
    note_prefix: str = "Marked as False Positive",
    commit: bool = True,
):
    """Atomically create the FP bundle/link and close the finding via finding_state_service.

    Returns the bundle the decision was recorded on, named ``fp_name``: the one in force for the finding (a new one
    unless one already was), never a retired one. None when nothing was changed.

    ``actor`` (an ``AuditActor``) is who the status-change audit row names.
    Any further audit of the FP decision itself stays with the caller.
    """
    finding = db.session.get(NativeFinding, finding_id)
    if not finding or finding.false_p:
        return None

    justification = (justification or "").strip()
    if not justification:
        return None

    ok, err = transition_finding_status(
        db.session,
        finding_id,
        "false_p",
        True,
        actor=actor,
        actor_email=actor_email,
        actor_name=actor_name,
        reason=f"{note_prefix}: {justification}",
        review_date=review_date,
        dojo_service=dojo_service,
        commit=commit,
    )
    if not ok:
        return None

    # The bundle the transition recorded the decision on, by the lookup the transition used. Not the finding's first
    # link: a finding someone closed and reopened also links the bundle that was withdrawn, and `first()` over the
    # links returned that one. It was renamed and handed back, so the trace a caller keeps (the scanner suppression's,
    # a retroactive run's) named a decision not in force and the finding never reopened when its reason went.
    fp = false_positive_bundle_in_force(db.session, finding_id)
    if fp is None:
        return None
    if fp_name and fp.name != fp_name:
        fp.name = fp_name.strip()
        if commit:
            db.session.commit()
    return fp


# ---------------------------------------------------------------------------
# Set-based twins (PARSE-08 follow-up)
#
# `mark_false_positive` and `transition_finding_status(false_p=False)` are one finding per call: a row lock, about
# twenty statements and a flush each. An import in which a scanner suppresses a whole rule (thousands of results)
# runs them thousands of times inside one synchronous request. The two functions below write the same rows for
# many findings with a number of statements that does not depend on how many: per chunk of CHUNK findings, one
# statement per kind of row. `tests/test_parse_08_suppression_bulk.py` holds them to the one-at-a-time functions,
# row by row; a change to what a transition writes has to be made in both places, and that test says when it was not.
# ---------------------------------------------------------------------------

#: The columns of a finding a transition reads and decides on. Read under the lock, in one statement per chunk.
_LOCKED_COLUMNS = ('id', 'active', 'false_p', 'risk_accepted', 'mitigated', 'verified', 'out_of_scope', 'duplicate',
                   'state_version')


def _lock_rows(session, finding_ids):
    """`_lock_finding` for many: the state columns of each finding that still exists, read `FOR UPDATE` in id order.

    Returns {finding id: row}. Rows are locked chunk by chunk in ascending id order, the order the one-at-a-time path
    took its locks in, so two imports cannot lock each other's findings in opposite orders.
    """
    from utils.bulk_sql import chunked
    columns = [getattr(NativeFinding, name) for name in _LOCKED_COLUMNS]
    rows = {}
    for part in chunked(sorted(set(finding_ids))):
        for row in session.execute(select(*columns).where(NativeFinding.id.in_(part))
                                   .order_by(NativeFinding.id).with_for_update()):
            rows[row.id] = row
    return rows


def live_bundle_ids(session, finding_ids):
    """`live_false_positive_bundles` for many: {finding id: {ids of the bundles in force for it}}."""
    from utils.bulk_sql import chunked
    live = {}
    for part in chunked(sorted(set(finding_ids))):
        for finding_id, bundle_id in session.execute(
                select(NativeFalsePositiveFinding.finding_id, NativeFalsePositive.id)
                .join(NativeFalsePositive, NativeFalsePositive.id == NativeFalsePositiveFinding.false_positive_id)
                .where(NativeFalsePositiveFinding.finding_id.in_(part), NativeFalsePositive.retired_at.is_(None))):
            live.setdefault(finding_id, set()).add(bundle_id)
    return live


def _sync_loaded(session, finding_id, **attributes):
    """Tell the `NativeFinding` this session holds for `finding_id` (if any) what a Core UPDATE just wrote, as loaded
    state: the object is not dirty and is not read again."""
    instance = session.identity_map.get(identity_key(NativeFinding, finding_id))
    if instance is not None:
        for name, value in attributes.items():
            set_committed_value(instance, name, value)


def _write_flags(session, rows, **flags):
    """One UPDATE per chunk: `flags` on the findings of `rows`, and their `state_version` one up.

    Each row is matched on the version it was read at (under the lock): `_commit_state_version`'s rule, for a chunk.
    A row that no longer matches cannot happen while the lock is held; it is an error here, not a skipped row.
    """
    from utils.bulk_sql import chunked
    table = NativeFinding.__table__
    for part in chunked(rows):
        data = values(column('id', Integer), column('seen', Integer), name='v').data(
            [(row.id, int(row.state_version or 0)) for row in part])
        result = session.execute(
            update(table).where(table.c.id == data.c.id, table.c.state_version == data.c.seen)
            .values(state_version=table.c.state_version + 1, **flags))
        if result.rowcount != len(part):
            raise RuntimeError(f"Concurrent state modification detected: {len(part) - result.rowcount} of "
                               f"{len(part)} findings changed while they were locked; nothing was changed.")


def _lifecycle_rows(session, events):
    """Insert the lifecycle events and stage their delivery obligations (what `record_lifecycle_event` does for one).

    `events` are dicts of the `n_finding_lifecycle_event` columns plus `payload` (the dict `payload_json` is made
    from). Returns the ids of the new rows, in order.
    """
    from services.finding_state_service import LIFECYCLE_EVENT_DESTINATIONS
    from services.outbox_service import enqueue_many
    from utils.bulk_sql import insert_many
    rows = []
    for event in events:
        row = {key: value for key, value in event.items() if key != 'payload'}
        row['payload_json'] = json.dumps(event['payload'], default=str) if event['payload'] else None
        rows.append(row)
    ids = [event_id for (event_id,) in insert_many(session, NativeFindingLifecycleEvent, rows, returning=('id',))]
    enqueue_many(session, [{
        'event_type': event['event_type'],
        'event_key': f"finding_lifecycle:{event_id}",
        'destinations': LIFECYCLE_EVENT_DESTINATIONS.get(event['event_type'], ()),
        'aggregate_type': 'finding',
        'aggregate_id': event['finding_id'],
        'payload': {
            'event_id': event_id,
            'finding_id': event['finding_id'],
            'event_type': event['event_type'],
            'old_state': event['old_state'],
            'new_state': event['new_state'],
            'decision_ref': event['decision_ref'],
            'reason': event['reason'],
            'actor_email': event['actor_email'],
            'actor_name': event['actor_name'],
            'occurred_at': event['created_at'],
            'detail': event['payload'] or {},
        },
    } for event, event_id in zip(events, ids)])
    return ids


def _revalidate_no_fix_tracking(session, finding_ids, event_type):
    """`record_lifecycle_event`'s no-fix revalidation for findings that have a tracking row (only those do anything).

    One read tells which findings have one; the revalidation itself is the one-at-a-time function, which reads the
    finding, its component and the registry answers: it stays per finding, and there is no such row for the
    findings this is used on in practice (a no-fix decision is an SCA decision; a suppressed SAST or IaC result has none).
    """
    from services.no_fix_auto_ra_service import revalidate_tracking_for_finding
    from utils.bulk_sql import chunked
    tracked = set()
    for part in chunked(sorted(set(finding_ids))):
        tracked.update(finding_id for (finding_id,) in session.execute(
            select(NativeNoFixAutoRA.finding_id).where(NativeNoFixAutoRA.finding_id.in_(part))))
    for finding_id in sorted(tracked):
        try:
            revalidate_tracking_for_finding(session, finding_id, reason=f'lifecycle event: {event_type}')
        except Exception:
            logger.warning("No-Fix tracking revalidation failed for finding #%s after %s",
                           finding_id, event_type, exc_info=True)


def _old_flags(row):
    """The `old_flags` a lifecycle event keeps: the finding's flags before the change."""
    return {
        "active": row.active,
        "false_p": row.false_p,
        "risk_accepted": row.risk_accepted,
        "mitigated": row.mitigated.isoformat() if row.mitigated else None,
        "verified": row.verified,
        "out_of_scope": row.out_of_scope,
        "duplicate": row.duplicate,
    }


def mark_false_positive_bulk(
    session,
    decisions,
    *,
    actor,
    actor_email: str,
    actor_name: str,
    note_prefix: str = "Marked as False Positive",
    eligible=None,
):
    """`mark_false_positive(commit=False)` for many findings, in a number of statements that does not grow with them.

    `decisions` maps a finding id to `(justification, fp_name)`. Everything `mark_false_positive` writes is written
    here, for every finding that is closed: the bundle (named `fp_name`, owned by the actor) and its link, the
    finding's flags and a version bump, `verified` cleared with its provenance, the `false_positive` lifecycle event
    with its delivery obligation, the note and the audit row. Returns {finding id: bundle id}.

    A finding is left out of the result where `mark_false_positive` returns None: it no longer exists, it already is a
    false positive, or its justification is empty. `eligible(row)` adds the caller's own condition, checked on the
    state read under the lock (a row with `active`, `false_p`, `risk_accepted`, ...): a decision committed since the
    caller looked is seen. A finding that already has a bundle in force (a state the lifecycle avoids) is handed to
    `mark_false_positive` itself, one at a time, so its rules are not repeated for a case that does not occur.
    Never commits.
    """
    from services.finding_state_service import _now, _require_audit_actor, _resolve_user_id, _state_label
    from utils.audit import build_audit_entry, stage_audit_entries
    from utils.bulk_sql import insert_many

    result = {}
    justified = {}
    for finding_id, (justification, fp_name) in decisions.items():
        justification = (justification or "").strip()
        if justification:
            justified[finding_id] = (justification, fp_name)
    if not justified:
        return result
    session.flush()
    locked = _lock_rows(session, justified)
    for finding_id in sorted(set(justified) - set(locked)):
        logger.warning("False positive for finding #%s skipped: it no longer exists", finding_id)
    chosen = {finding_id: row for finding_id, row in locked.items()
              if not row.false_p and (eligible is None or eligible(row))}
    if not chosen:
        return result

    audit_actor = _require_audit_actor(actor, "False positive of many findings")
    in_force = live_bundle_ids(session, chosen)
    for finding_id in sorted(set(chosen) & set(in_force)):
        justification, fp_name = justified[finding_id]
        bundle = mark_false_positive(finding_id, actor=actor, actor_email=actor_email, actor_name=actor_name,
                                     justification=justification, fp_name=fp_name, note_prefix=note_prefix,
                                     commit=False)
        if bundle is not None:
            result[finding_id] = bundle.id
    ids = sorted(set(chosen) - set(in_force))
    if not ids:
        return dict(sorted(result.items()))

    actor_id = _resolve_user_id(session, actor_email, actor_name, None, commit=False)
    now = _now()
    reasons = {finding_id: f"{note_prefix}: {justified[finding_id][0]}" for finding_id in ids}

    # The bundle: created under its default name and renamed by `mark_false_positive`; here it is named at once.
    bundle_rows = []
    for finding_id in ids:
        fp_name = justified[finding_id][1]
        bundle_rows.append({
            'name': fp_name.strip() if fp_name else f"FP for Finding #{finding_id}",
            'justification': reasons[finding_id],
            'review_date': None,
            'owner_id': actor_id,
            'created_by_id': actor_id,
            'created_at': now,
        })
    bundle_ids = [bundle_id for (bundle_id,) in insert_many(session, NativeFalsePositive, bundle_rows,
                                                            returning=('id',))]
    insert_many(session, NativeFalsePositiveFinding,
                [{'false_positive_id': bundle_id, 'finding_id': finding_id}
                 for finding_id, bundle_id in zip(ids, bundle_ids)])

    # The flags, and `clear_verification`: a false positive is not a verified finding.
    _write_flags(session, [chosen[finding_id] for finding_id in ids], false_p=True, active=False, verified=False,
                 verified_source=None, verified_by_id=None, verified_at=None, verified_evidence=None)
    for finding_id in ids:
        _sync_loaded(session, finding_id, false_p=True, active=False, verified=False, verified_source=None,
                     verified_by_id=None, verified_at=None, verified_evidence=None,
                     state_version=int(chosen[finding_id].state_version or 0) + 1)

    _lifecycle_rows(session, [{
        'finding_id': finding_id,
        'event_type': 'false_positive',
        'old_state': _state_label(chosen[finding_id]),
        'new_state': 'false_positive',
        'actor_id': actor_id,
        'actor_email': actor_email,
        'actor_name': actor_name,
        'decision_ref': f"fp:{bundle_id}",
        'reason': reasons[finding_id],
        'created_at': now,
        'payload': {"old_flags": _old_flags(chosen[finding_id]), "status_type": "false_p", "value": True},
    } for finding_id, bundle_id in zip(ids, bundle_ids)])
    _revalidate_no_fix_tracking(session, ids, 'false_positive')

    insert_many(session, NativeNote, [{
        'finding_id': finding_id,
        'entry': f"Status change (false_p=True): {reasons[finding_id]}",
        'date': now,
        'author_id': actor_id,
        'private': False,
    } for finding_id in ids])
    stage_audit_entries(session, [build_audit_entry(
        "status_change", target_type="finding", target_id=finding_id,
        detail=f"Set false_p to True for finding #{finding_id}. Reason: {reasons[finding_id] or 'none'}",
        actor=audit_actor) for finding_id in ids])

    result.update(zip(ids, bundle_ids))
    return dict(sorted(result.items()))


def _risk_accepted_now(session, finding_ids):
    """The ids among `finding_ids` with a risk acceptance in force today: `compute_effective_finding_state`'s rule."""
    from utils.bulk_sql import chunked
    today = date.today()
    accepted = set()
    for part in chunked(sorted(set(finding_ids))):
        for finding_id, expiration in session.execute(
                select(NativeRiskAcceptanceFinding.finding_id, NativeRiskAcceptance.expiration_date)
                .join(NativeRiskAcceptance,
                      NativeRiskAcceptanceFinding.risk_acceptance_id == NativeRiskAcceptance.id)
                .where(NativeRiskAcceptanceFinding.finding_id.in_(part), NativeRiskAcceptance.status == "approved")):
            if expiration is None or expiration >= today:
                accepted.add(finding_id)
    return accepted


def reopen_false_positive_bulk(session, finding_ids, *, actor, actor_email: str, actor_name: str, reason: str):
    """`transition_finding_status(false_p=False, commit=False)` for many findings, in a number of statements that
    does not grow with them. Returns {finding id: whether it is open again}.

    Every bundle in force for a finding is retired (its record kept), the flag is cleared and `active` and
    `risk_accepted` are resolved from what else holds the finding (a risk acceptance in force, a mitigation, out of
    scope, a duplicate), and the `reopened` lifecycle event, its delivery obligations, the note and the audit row are
    written, as the one-at-a-time transition does. A finding that no longer exists is left out of the result. Never
    commits.
    """
    from services.finding_state_service import _now, _require_audit_actor, _resolve_user_id, _state_label
    from utils.audit import ACTOR_HUMAN, build_audit_entry, stage_audit_entries
    from utils.bulk_sql import chunked, insert_many

    if not finding_ids:
        return {}
    session.flush()
    locked = _lock_rows(session, finding_ids)
    if not locked:
        return {}
    audit_actor = _require_audit_actor(actor, "False positive withdrawal of many findings")
    actor_id = _resolve_user_id(session, actor_email, actor_name, None, commit=False)
    now = _now()
    ids = sorted(locked)

    # Withdrawn decisions are retired, not erased.
    bundle_ids = sorted({bundle_id for bundles in live_bundle_ids(session, ids).values() for bundle_id in bundles})
    for part in chunked(bundle_ids):
        session.execute(update(NativeFalsePositive.__table__)
                        .where(NativeFalsePositive.__table__.c.id.in_(part))
                        .values(retired_at=now, retired_by_id=actor_id,
                                retired_reason=reason or 'The false positive decision was withdrawn.'))
    # A withdrawn decision has nothing left to re-review: its open re-review cases are dismissed in this
    # transaction, their audit rows with them (see `dismiss_fp_review_cases_for_bundle`).
    if bundle_ids:
        from services.review_case_service import dismiss_fp_review_cases_for_bundles
        bundles = []
        for part in chunked(bundle_ids):
            bundles.extend(session.query(NativeFalsePositive).filter(NativeFalsePositive.id.in_(part)).all())
        dismiss_fp_review_cases_for_bundles(session, bundles, actor=audit_actor)

    accepted = _risk_accepted_now(session, ids)
    after = {}
    for finding_id in ids:
        row = locked[finding_id]
        risk_accepted = finding_id in accepted
        active = not (risk_accepted or row.mitigated is not None or row.out_of_scope or row.duplicate)
        after[finding_id] = SimpleNamespace(
            active=active, false_p=False, risk_accepted=risk_accepted, mitigated=row.mitigated,
            out_of_scope=row.out_of_scope, duplicate=row.duplicate)
    groups = {}
    for finding_id in ids:
        groups.setdefault((after[finding_id].active, after[finding_id].risk_accepted), []).append(locked[finding_id])
    for (active, risk_accepted), rows in groups.items():
        _write_flags(session, rows, false_p=False, active=active, risk_accepted=risk_accepted)
    for finding_id in ids:
        _sync_loaded(session, finding_id, false_p=False, active=after[finding_id].active,
                     risk_accepted=after[finding_id].risk_accepted,
                     state_version=int(locked[finding_id].state_version or 0) + 1)

    _lifecycle_rows(session, [{
        'finding_id': finding_id,
        'event_type': 'reopened',
        'old_state': _state_label(locked[finding_id]),
        'new_state': _state_label(after[finding_id]),
        'actor_id': actor_id,
        'actor_email': actor_email,
        'actor_name': actor_name,
        'decision_ref': None,
        'reason': reason,
        'created_at': now,
        'payload': {"old_flags": _old_flags(locked[finding_id]), "status_type": "false_p", "value": False},
    } for finding_id in ids])
    _revalidate_no_fix_tracking(session, ids, 'reopened')
    if getattr(audit_actor, 'actor_type', None) == ACTOR_HUMAN:
        # ADV-13: a person undoing the advisory content check's closure is ADV-06's disagreement signal.
        from services.advisory_content_service import note_false_positive_withdrawn
        # ADV-29: the same for the cross-ecosystem advisory rule's closures.
        from services.cross_ecosystem_fp_service import note_false_positive_withdrawn as note_cross_ecosystem_withdrawn
        for finding_id in ids:
            if locked[finding_id].false_p:
                note_false_positive_withdrawn(session, finding_id, audit_actor)
                note_cross_ecosystem_withdrawn(session, finding_id, audit_actor)

    insert_many(session, NativeNote, [{
        'finding_id': finding_id,
        'entry': f"Status change (false_p=False): {reason}",
        'date': now,
        'author_id': actor_id,
        'private': False,
    } for finding_id in ids])
    stage_audit_entries(session, [build_audit_entry(
        "status_change", target_type="finding", target_id=finding_id,
        detail=f"Set false_p to False for finding #{finding_id}. Reason: {reason or 'none'}",
        actor=audit_actor) for finding_id in ids])
    return {finding_id: after[finding_id].active for finding_id in ids}
