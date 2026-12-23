"""RETRO-01 part 5 (K5 = b, user 2026-09-30): lengthen existing SLA deadlines to a longer policy, as an option.

A deadline is written when a finding is imported and afterwards only ever tightened (priority recompute), so a
policy made longer reaches new findings only. This kind moves an open finding's stored deadline to what today's
policy gives -- `SLAService.policy_days` and `deadline_from_days`, the two halves of `deadline_for_finding` that
imports and risk-acceptance restarts use -- when, and only when, that is LATER.

Not moved, each with its reason: licence findings (they carry no deadline), findings under no enabled policy,
findings with no stored deadline (setting one would tighten, not lengthen), and findings whose policy is not longer.

The preview adds two things the SLA metrics care about: one line per policy change (severity, where the policy comes
from, old days -> new days, how many findings) and how many findings leave breach, by the metrics' own definition
(`SLAService.breach_filter`). A breached finding's recorded ("frozen") missed outcome stays in the history; its new
deadline gets its own outcome when it passes, as after a risk acceptance restart.
"""
from flask_babel import gettext, lazy_gettext, ngettext

from models.native import (
    NativeEnvironment, NativeFinding, NativePrioritizationEngine, NativeProductPrioritizationEngine,
    NativeProjectPrioritizationEngine, NativeTest, SLAInstanceConfig, SLAProductConfig, SLAProjectConfig,
    SLARiskConfig,
)

REASON_LABELS = {
    'licence': lazy_gettext('Licence finding: no deadline'),
    'no_deadline': lazy_gettext('No deadline stored (setting one would tighten)'),
    'no_project': lazy_gettext("Finding's project could not be resolved"),
    'no_policy': lazy_gettext('No enabled SLA policy'),
    'policy_not_longer': lazy_gettext('Policy is not longer than the stored deadline'),
}

_ACTOR_NAME, _ACTOR_EMAIL = 'SLA policy', 'system@scheduler'


def _project_id(finding):
    """Post-merge chain: the environment's project (never the old engagement link)."""
    environment = finding.test.environment if finding.test is not None else None
    return environment.product_id if environment is not None else None


def _policy(session, finding, project_id, memo):
    """(days, where it comes from, the severity policy's own days, the severity that applied, where that severity
    came from) for the finding now. The first three are memoised per (project, severity, risk level) for one preview or
    one apply; the last two are `effective_severity`'s own answer (`'scanner'`, or the official score's label)."""
    from services.sla_service import SLAService
    from services.effective_severity import authority_for_finding, effective_severity
    # FREV-01 part 4: the policy is the one for the higher of the scanner's severity and the CVE's official rating, so
    # a lengthening run never undoes the tightening the official score caused.
    severity, severity_source = effective_severity(finding, authority=authority_for_finding(
        session, finding, cache=memo.setdefault('authority', {}) if memo is not None else None))
    key = (project_id, severity, finding.risk_level)
    cache = memo.setdefault('policy', {}) if memo is not None else {}
    if key not in cache:
        days = SLAService.policy_days(severity, project_id, finding.risk_level, session=session)
        severity_policy = SLAService.get_sla_policy(severity, project_id, session)
        source = severity_policy.get('source')
        if days is not None and severity_policy.get('days') is not None and days < severity_policy['days']:
            source = f'risk:{finding.risk_level}'
        cache[key] = (days, source, severity_policy.get('days'))
    return (*cache[key], severity, severity_source)


def severity_phrase(severity, severity_source):
    """The severity a policy was read for, as the audit text names it: 'High', or, when the CVE's official score raised
    it (FREV-01 part 4), 'Critical (official NVD score)'. Stored text, so English like the rest of the audit detail."""
    from services.effective_severity import SOURCE_SCANNER
    if not severity_source or severity_source == SOURCE_SCANNER:
        return str(severity)
    return f'{severity} (official {severity_source} score)'


def plan(session, finding, memo=None):
    """(new deadline, days, source, severity, severity source) when today's policy lengthens the finding's deadline,
    else (None, reason)."""
    from services.parsers.base import CLASS_LICENSE, scan_class_from_tags
    from services.sla_service import SLAService
    if scan_class_from_tags(getattr(finding, 'tags', None)) == CLASS_LICENSE:
        return None, 'licence'
    if finding.sla_expiration_date is None:
        return None, 'no_deadline'
    project_id = _project_id(finding)
    if project_id is None:
        return None, 'no_project'
    days, source, _severity_days, severity, severity_source = _policy(session, finding, project_id, memo)
    if days is None:
        return None, 'no_policy'
    new = SLAService.deadline_from_days(finding, days)
    if new is None:  # a stored policy outside the bounds gives no deadline (SLA-DAYS-BOUNDS)
        return None, 'no_policy'
    if new <= finding.sla_expiration_date:
        return None, 'policy_not_longer'
    return (new, days, source, severity, severity_source), None


def _old_days(finding):
    base = finding.sla_start_date or finding.date
    return (finding.sla_expiration_date - base).days if base else None


class SlaExtensionKind:
    key = 'sla_extension'
    settings_keys = ()
    system_actor_name = _ACTOR_NAME
    uses_memo = True

    def title(self):
        return lazy_gettext('Longer SLA deadlines')

    def live_mode(self):
        return lazy_gettext('Live: deadlines only tighten')

    def reason_label(self, code):
        return REASON_LABELS.get(code, code)

    def fingerprint_extra(self, session):
        """Every input of the policy: the three SLA levels, the risk-level SLAs and which engine each project and
        portfolio uses. Any change after the preview means the admin would apply a set they did not see."""
        def rows(model, *columns):
            return sorted([[getattr(r, c) for c in columns] for r in session.query(model)], key=str)
        return {
            'instance': rows(SLAInstanceConfig, 'severity', 'days', 'enabled'),
            'portfolio': rows(SLAProductConfig, 'product_type_id', 'severity', 'days', 'enabled'),
            'project': rows(SLAProjectConfig, 'product_id', 'severity', 'days', 'enabled'),
            'risk': rows(SLARiskConfig, 'engine_id', 'risk_level', 'days', 'enabled'),
            'default_engine': rows(NativePrioritizationEngine, 'id', 'is_default'),
            'portfolio_engine': rows(NativeProductPrioritizationEngine, 'product_type_id', 'engine_id'),
            'project_engine': rows(NativeProjectPrioritizationEngine, 'product_id', 'engine_id'),
        }

    def candidates(self, session, snapshot):
        from services.findings_service import FindingsService
        return [fid for (fid,) in session.query(NativeFinding.id)
                .filter(FindingsService._robust_active_filter()).order_by(NativeFinding.id)]

    def decide(self, session, finding, snapshot, memo=None):
        planned, reason = plan(session, finding, memo)
        if planned is None:
            return False, reason
        new, days, source, severity, _severity_source = planned
        if memo is not None:
            memo.setdefault('new', {})[finding.id] = new
            change = (severity, source, _old_days(finding), days)
            changes = memo.setdefault('changes', {})
            changes[change] = changes.get(change, 0) + 1
        return True, None

    def preview_metrics(self, session, eligible_ids, snapshot, memo):
        """One line per policy change, and how many eligible findings leave breach: breached now by the metrics'
        definition (`breach_filter`), not breached at the new deadline (`deadline_breached`, its date half)."""
        from services.sla_service import SLAService
        breached = set()
        for start in range(0, len(eligible_ids), 500):
            chunk = eligible_ids[start:start + 500]
            breached.update(fid for (fid,) in session.query(NativeFinding.id)
                            .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                            .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                            .filter(NativeFinding.id.in_(chunk),
                                    SLAService.breach_filter(NativeEnvironment.product_id, NativeFinding.severity)))
        new = memo.get('new', {})
        leaves = sum(1 for fid in breached if not SLAService.deadline_breached(new.get(fid)))
        changes = [{'severity': severity, 'source': source, 'old_days': old_days, 'new_days': days, 'count': count}
                   for (severity, source, old_days, days), count in memo.get('changes', {}).items()]
        changes.sort(key=lambda c: (str(c['severity']), str(c['source']), c['old_days'] or 0, c['new_days']))
        return {'leaves_breach': leaves, 'changes': changes}

    def metric_lines(self, metrics):
        lines = []
        for change in metrics.get('changes', []):
            source = change['source'] or ''
            if source.startswith('risk:'):
                where = gettext("risk level '%(level)s'", level=source.split(':', 1)[1])
            else:
                where = {'project': gettext('project'), 'portfolio': gettext('product'),
                         'instance': gettext('instance')}.get(source, source)
            lines.append(ngettext('%(severity)s, %(where)s policy: %(old)s → %(new)s days (%(num)s finding)',
                                  '%(severity)s, %(where)s policy: %(old)s → %(new)s days (%(num)s findings)',
                                  change['count'], severity=change['severity'], where=where,
                                  old=change['old_days'] if change['old_days'] is not None else '?',
                                  new=change['new_days']))
        leaves = metrics.get('leaves_breach', 0)
        lines.append(ngettext('%(num)s finding leaves breach', '%(num)s findings leave breach', leaves))
        if leaves:
            lines.append(gettext('The SLA history keeps the missed outcome already recorded for their old deadline; '
                                 'the new deadline gets its own outcome when it passes.'))
        return lines

    def sample_row(self, finding, memo=None):
        from models import db
        planned, _reason = plan(db.session, finding, memo)
        return {'id': finding.id, 'title': finding.title, 'severity': finding.severity,
                'old_deadline': finding.sla_expiration_date.isoformat() if finding.sla_expiration_date else None,
                'new_deadline': planned[0].isoformat() if planned else None}

    def apply(self, session, finding, snapshot, ctx):
        """The run's memo (`ctx.memo`, the one its `decide` filled): the policy is looked up once per (project,
        severity, risk level) in a run, not again for every finding it moves."""
        from utils.audit import log_action, system_actor
        planned, reason = plan(session, finding, ctx.memo)
        if planned is None:
            raise RuntimeError(f'finding #{finding.id}: {reason}')
        new, days, source, severity, severity_source = planned
        old = finding.sla_expiration_date
        finding.sla_expiration_date = new
        ctx.stage(log_action(
            'sla_deadline_extended', target_type='finding', target_id=finding.id,
            detail=(f"SLA deadline of finding #{finding.id} moved from {old.isoformat()} to {new.isoformat()}: "
                    f"{severity_phrase(severity, severity_source)} policy of {days} days ({source}). Applied by retroactive run "
                    f"#{ctx.run_id}, started by {ctx.admin_email}."),
            actor=system_actor(_ACTOR_NAME, email=_ACTOR_EMAIL), session=session, commit=False))
        return f'sla:{old.isoformat()}>{new.isoformat()}'

    def undo(self, session, finding, item, ctx):
        """Put the old deadline back, unless the deadline moved since the run (then it is someone else's)."""
        from datetime import date
        from utils.audit import log_action, system_actor
        ref = item.created_ref or ''
        if finding is None or not ref.startswith('sla:') or '>' not in ref:
            return False
        old_text, new_text = ref[4:].split('>', 1)
        if finding.sla_expiration_date != date.fromisoformat(new_text):
            return False
        finding.sla_expiration_date = date.fromisoformat(old_text)
        ctx.stage(log_action(
            'sla_deadline_extension_undone', target_type='finding', target_id=finding.id,
            detail=(f"SLA deadline of finding #{finding.id} moved back from {new_text} to {old_text}: retroactive "
                    f"run #{ctx.run_id} undone by {ctx.admin_email}."),
            actor=system_actor(_ACTOR_NAME, email=_ACTOR_EMAIL), session=session, commit=False))
        return True
