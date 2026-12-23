"""Read-only release audit. Counts gaps; never guesses or repairs decisions."""
from sqlalchemy import and_, or_, exists, func
from models.native import (NativeFinding as F, NativeRiskAcceptanceFinding as R,
                           NativeNoFixAutoRA as N)


def audit_lifecycle(session, sample_limit=20):
    """Counts plus bounded ID-only review samples; no state writes or commit."""
    with session.no_autoflush:
        return _audit_lifecycle(session, sample_limit)


def _audit_lifecycle(session, sample_limit):
    from datetime import datetime, timedelta, timezone
    from models.dashboard import AIReviewJob
    def count(predicate):
        return session.query(func.count(F.id)).filter(predicate).scalar() or 0
    result = {
        'active_with_closed_flags': count(and_(F.active.is_(True), or_(
            F.false_p.is_(True), F.risk_accepted.is_(True), F.duplicate.is_(True),
            F.out_of_scope.is_(True), F.mitigated.isnot(None)))),
        'risk_accepted_without_link': count(and_(F.risk_accepted.is_(True),
            ~exists().where(R.finding_id == F.id))),
        'no_fix_without_outcome': session.query(func.count(N.id)).filter(N.outcome.is_(None)).scalar() or 0,
        'missing_stored_sla_deadline': count(F.sla_expiration_date.is_(None)),
        'legacy_unanchored_sla': count(and_(F.sla_expiration_date.isnot(None), F.sla_start_date.is_(None))),
        'legacy_missing_hash': count(or_(F.hash_code.is_(None), F.hash_code == '')),
    }
    limit = max(0, min(int(sample_limit), 100))
    stale = and_(AIReviewJob.status.in_(('pending', 'retry')),
                 AIReviewJob.created_at < datetime.now(timezone.utc).replace(tzinfo=None)-timedelta(days=3))
    result['stale_pending_ai_jobs'] = session.query(func.count(AIReviewJob.id)).filter(stale).scalar() or 0
    result['samples'] = {
        'risk_accepted_without_link': [r[0] for r in session.query(F.id).filter(
            F.risk_accepted.is_(True), ~exists().where(R.finding_id == F.id)).order_by(F.id).limit(limit)],
        'no_fix_without_outcome': [r[0] for r in session.query(N.id).filter(
            N.outcome.is_(None)).order_by(N.id).limit(limit)],
        'legacy_missing_hash': [r[0] for r in session.query(F.id).filter(
            or_(F.hash_code.is_(None), F.hash_code == '')).order_by(F.id).limit(limit)],
        'stale_pending_ai_jobs': [r[0] for r in session.query(AIReviewJob.id).filter(
            stale).order_by(AIReviewJob.id).limit(limit)],
    }
    return result
