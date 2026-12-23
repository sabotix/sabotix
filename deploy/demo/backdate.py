"""Where the demo seed rewrites history by hand: moving what an upload or a decision just wrote into the past.

The product's own paths stamp everything with now, and have no way to say "this happened in August". A demo with six
months of history needs exactly that. So the seed runs the real path (the import service, the risk acceptance service,
the false positive service) and then this module moves the dates of the rows that call created or changed, and of no
others: `mark()` before the call, `move()` after it.

Only dates change. No status, owner or severity is rewritten. In the audit log the rows of the invented people move with
what they did, so a person's profile shows it on its day; the rows of the application itself keep the true time, which is
the night of the reset.

The second thing written by hand is the daily-snapshot history behind the trend charts (`snapshots`), computed from the
moved findings.
"""
from contextlib import contextmanager
from datetime import date, datetime, time, timedelta

from sqlalchemy import func


class Mark:
    def __init__(self, last_ids, findings):
        self.last_ids = last_ids
        self.findings = findings


def _models():
    from models import native
    from models.dashboard import AuditLog
    return {
        'finding': native.NativeFinding, 'test': native.NativeTest, 'import': native.NativeTestImport,
        'observation': native.NativeFindingObservation, 'event': native.NativeFindingLifecycleEvent,
        'note': native.NativeNote, 'ra': native.NativeRiskAcceptance, 'revision': native.NativeRiskAcceptanceRevision,
        'fp': native.NativeFalsePositive, 'audit': AuditLog,
    }


def mark(session):
    models = _models()
    finding = models['finding']
    state = {row.id: (row.sla_start_date, row.sla_expiration_date, row.mitigated) for row in session.query(
        finding.id, finding.sla_start_date, finding.sla_expiration_date, finding.mitigated)}
    return Mark({name: session.query(func.max(model.id)).scalar() or 0 for name, model in models.items()}, state)


def move(session, before, days_ago, hour=2, today=None):
    """Move what was written since `before` to `days_ago` days ago at `hour`:00."""
    today = today or date.today()
    day = today - timedelta(days=days_ago)
    when = datetime.combine(day, time(hour=hour))
    shift = today - day
    models = _models()

    def new(name):
        model = models[name]
        return session.query(model).filter(model.id > before.last_ids[name])

    for finding in new('finding'):
        finding.date = day
        finding.created = when
        if finding.sla_start_date:
            finding.sla_start_date = day
        if finding.sla_expiration_date:
            finding.sla_expiration_date -= shift
        if finding.mitigated:
            finding.mitigated = when
        if finding.verified_at:
            finding.verified_at = when
    finding_model = models['finding']
    for finding in session.query(finding_model).filter(finding_model.id <= before.last_ids['finding']):
        start, deadline, mitigated = before.findings.get(finding.id, (None, None, None))
        if finding.mitigated and not mitigated:
            finding.mitigated = when
        # A deadline that was restarted by this call (a finding that came back) starts on its day, not tonight.
        if finding.sla_expiration_date and finding.sla_expiration_date != deadline:
            finding.sla_expiration_date -= shift
        if finding.sla_start_date and finding.sla_start_date != start:
            finding.sla_start_date = day
    for test in new('test'):
        test.created = when
    for test_import in new('import'):
        test_import.created = when
    for observation in new('observation'):
        observation.observed_at = when
    for event in new('event'):
        event.created_at = when
    for note in new('note'):
        note.date = when
    for acceptance in new('ra'):
        acceptance.created_at = when
    for revision in new('revision'):
        revision.requested_at = when
    for bundle in new('fp'):
        bundle.created_at = when
    for entry in new('audit').filter(models['audit'].user_id.isnot(None)):      # only a person's row names a user
        entry.timestamp = when
    session.commit()


@contextmanager
def happened(session, when, finding=None, case=None):
    """What one person did inside the block (a note, a decision on `finding`, a step on the review case `case`) is
    moved to `when`. The small sibling of `mark` and `move`, which look at every finding."""
    from models.dashboard import AuditLog
    from models.native import NativeFindingLifecycleEvent, NativeNote, NativeReviewCase
    dated = ((NativeNote, 'date'), (NativeFindingLifecycleEvent, 'created_at'), (NativeReviewCase, 'created_at'),
             (AuditLog, 'timestamp'))
    last = {model: session.query(func.max(model.id)).scalar() or 0 for model, _column in dated}
    before = (finding.mitigated, finding.verified_at) if finding is not None else None
    yield
    session.commit()
    for model, column in dated:
        rows = session.query(model).filter(model.id > last[model])
        if model is AuditLog:
            rows = rows.filter(AuditLog.user_id.isnot(None))
        rows.update({column: when}, synchronize_session=False)
    if finding is not None:
        if finding.mitigated and finding.mitigated != before[0]:
            finding.mitigated = when
        if finding.verified_at and finding.verified_at != before[1]:
            finding.verified_at = when
    if case is not None:
        case.updated_at = when
        if case.resolved_at:
            case.resolved_at = when
    session.commit()


def decided(session, acceptance_id, days_ago, today=None):
    """Move an approval to `days_ago`: the acceptance and its approved revision."""
    from models.native import NativeRiskAcceptance, NativeRiskAcceptanceRevision
    today = today or date.today()
    when = datetime.combine(today - timedelta(days=days_ago), time(hour=9))
    acceptance = session.get(NativeRiskAcceptance, acceptance_id)
    acceptance.approved_at = when
    for revision in session.query(NativeRiskAcceptanceRevision).filter_by(risk_acceptance_id=acceptance_id):
        if revision.decided_at:
            revision.decided_at = when
    session.commit()


def snapshots(session, weeks=26, today=None):
    """One weekly snapshot per project for the last `weeks` weeks, so the trend charts have a line. Computed from the
    findings' (moved) dates: open at that time = first seen before it and not yet fixed, and not dismissed or accepted
    by then."""
    from models.dashboard import ProductSnapshot, SyncSnapshot
    from models.native import (NativeEnvironment, NativeFinding, NativeProject, NativeRiskAcceptance,
                               NativeRiskAcceptanceFinding, NativeTest)
    today = today or date.today()
    accepted = dict(session.query(NativeRiskAcceptanceFinding.finding_id, NativeRiskAcceptance.approved_at)
                    .join(NativeRiskAcceptance, NativeRiskAcceptance.id == NativeRiskAcceptanceFinding.risk_acceptance_id)
                    .filter(NativeRiskAcceptance.status == 'approved').all())
    by_project = {project.id: [] for project in session.query(NativeProject)}
    rows = (session.query(NativeEnvironment.product_id, NativeFinding)
            .join(NativeTest, NativeTest.environment_id == NativeEnvironment.id)
            .join(NativeFinding, NativeFinding.test_id == NativeTest.id))
    for project_id, finding in rows:
        by_project[project_id].append(finding)
    names = {project.id: project.name for project in session.query(NativeProject)}
    for weeks_ago in range(weeks, 0, -1):
        stamp = datetime.combine(today - timedelta(weeks=weeks_ago), time(hour=23))
        per_project = {}
        for project_id, findings in by_project.items():
            seen = [f for f in findings if f.created <= stamp]
            fixed = [f for f in seen if f.mitigated and f.mitigated.replace(tzinfo=None) <= stamp]
            open_ = [f for f in seen if not (f.mitigated and f.mitigated.replace(tzinfo=None) <= stamp)
                     and not f.false_p and not f.duplicate and not f.out_of_scope
                     and not (f.id in accepted and accepted[f.id] and accepted[f.id].replace(tzinfo=None) <= stamp)]
            critical = sum(1 for f in open_ if f.severity == 'Critical')
            high = sum(1 for f in open_ if f.severity == 'High')
            per_project[project_id] = dict(
                total=len(seen), active=len(open_), mitigated=len(fixed), critical=critical, high=high,
                sla_breaches=sum(1 for f in open_ if f.sla_expiration_date and f.sla_expiration_date < stamp.date()),
                score=float(critical * 10 + high * 5 + len(open_)))
        if not any(values['total'] for values in per_project.values()):
            continue  # before the first upload there is nothing to draw
        snapshot = SyncSnapshot(
            timestamp=stamp,
            total_findings=sum(r['total'] for r in per_project.values()),
            mitigated_findings=sum(r['mitigated'] for r in per_project.values()),
            active_findings=sum(r['active'] for r in per_project.values()),
            critical_findings=sum(r['critical'] for r in per_project.values()),
            high_findings=sum(r['high'] for r in per_project.values()),
            sla_breaches=sum(r['sla_breaches'] for r in per_project.values()))
        session.add(snapshot)
        session.flush()
        for project_id, values in per_project.items():
            session.add(ProductSnapshot(snapshot_id=snapshot.id, product_id=project_id, name=names[project_id],
                                        **values))
    session.commit()
