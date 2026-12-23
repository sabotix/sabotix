"""RETRO-01 part 3: the Auto Risk Acceptance rules, run now over the existing findings, with a preview and an undo.

The rules already run daily (`run_auto_risk_acceptance_rules`, the last step of the nightly threat intel chain in
services/intel_chain_service.py). This kind answers "what would they accept now?", accepts it now instead of at the
next daily run, and can take it back. It shares the daily engine's parts:

- candidates are each active rule's own query (`_rule_candidate_query`);
- a finding goes to the first active rule, by id, that `_acceptance_refusal` lets accept it (`_accepting_rule`) --
  the check the daily engine re-runs at its acceptance boundary, KEV/urgent/unscored/stale included;
- it is taken with the daily engine's conditional UPDATE (`_claim_for_rule`) into a pre-approved bundle built the
  same way (`_new_auto_rule_bundle`): one bundle per rule per run, named after the run.

The "settings" whose change refuses an apply are the active rules themselves. A preview, and an apply, read them
and parse their scopes once (`_rules`), not once per finding. Undo takes a finding out of its bundle
(`remove_finding_from_risk_acceptance`) and revokes the bundle once it is empty.
"""
from flask import current_app
from flask_babel import gettext, lazy_gettext

from models.native import NativeFinding, NativeRiskAcceptance, NativeRiskAcceptanceFinding

REASON_LABELS = {
    'not_open': lazy_gettext('Finding is no longer open'),
    'no_rule': lazy_gettext('No active rule applies'),
    'gone': lazy_gettext('Finding no longer exists'),
    'scope_unresolved': lazy_gettext("Finding's project could not be resolved"),
    'out_of_scope': lazy_gettext("Outside the rule's scope"),
    'criteria': lazy_gettext("Does not match the rule's CVE or component"),
    'never_auto_accepted': lazy_gettext('Secret and licence findings are never auto-accepted'),
    'severity_above_limit': lazy_gettext("Severity above the rule's limit"),
    'risk_above_limit': lazy_gettext("Risk level above the rule's limit"),
    'state_changed': lazy_gettext('Changed while being accepted'),
    'kev_listed': lazy_gettext('Listed in CISA KEV'),
    'urgent': lazy_gettext('Urgent risk level'),
    'unscored': lazy_gettext('No risk level yet'),
    'stale_score': lazy_gettext('Risk score older than the threat intel'),
    'intel_unavailable': lazy_gettext('Threat intel could not be read'),
}

_ACTOR_NAME, _ACTOR_EMAIL = 'Auto risk acceptance rule', 'system@scheduler'


def _is_open(finding):
    return (finding.active and finding.mitigated is None and not finding.false_p and not finding.duplicate
            and not finding.out_of_scope and not finding.risk_accepted)


def _as_read(rule):
    """A copy of `rule`'s columns as read now, in no session: no commit reloads it. (Taking the session's own
    instance out of the session would take it from everyone else in the request who holds it, too.)"""
    from sqlalchemy import inspect
    return type(rule)(**{attr.key: getattr(rule, attr.key) for attr in inspect(type(rule)).column_attrs})


def _rules(session, memo):
    """The active rules with their parsed scopes and limits (`_accepting_rule`'s `parsed_rules`), read once per
    preview or apply -- `memo` lives that long -- instead of a rule query and a scope parse per finding.

    Held as read (`_as_read`): an apply's batch commit expires the session's rules, and reloading their columns
    under limits parsed from the old row would apply a rule edited mid-run as a mix of its two versions, a policy
    nobody configured. The start of an apply checked the rules against the preview's fingerprint; a rule changed
    while a run applies takes effect from the next run."""
    if memo is None:
        return None
    if 'rules' not in memo:
        from services.risk_approval_service import _active_rules, _parse_each
        memo['rules'] = list(_parse_each(session, [_as_read(rule) for rule in _active_rules(session)]))
    return memo['rules']


class AutoRiskAcceptanceKind:
    key = 'auto_risk_acceptance'
    settings_keys = ()
    system_actor_name = _ACTOR_NAME
    uses_memo = True

    def title(self):
        return lazy_gettext('Auto risk acceptance rules')

    def live_mode(self):
        # The rules run in the nightly threat intel chain, after No-Fix; the time is the chain's (OPS-02 R15).
        from services.schedule import clock
        return gettext('Live: daily, after the %(time)s threat intel downloads', time=clock('intel_chain_job'))

    def reason_label(self, code):
        return REASON_LABELS.get(code, code)

    def fingerprint_extra(self, session):
        """The active rules as configured: editing, adding or switching one off after the preview means the admin
        would apply something they did not see."""
        from services.risk_approval_service import _active_rules
        return [[rule.id, rule.rule_name, rule.target_type, rule.target_id, rule.target_ids, rule.cve,
                 rule.component_name, rule.max_severity, rule.max_risk_level] for rule in _active_rules(session)]

    def candidates(self, session, snapshot):
        from services.risk_approval_service import (
            RuleConfigError, _active_rules, _parse_rule, _rule_candidate_query,
        )
        ids = set()
        for rule in _active_rules(session):
            try:
                target_type, scope_ids, severities, _risks = _parse_rule(session, rule)
            except RuleConfigError:
                continue
            query = _rule_candidate_query(session, rule, target_type, scope_ids, severities)
            ids.update(finding_id for (finding_id,) in query.with_entities(NativeFinding.id))
        return sorted(ids)

    def decide(self, session, finding, snapshot, memo=None):
        from services.risk_approval_service import _accepting_rule
        if not _is_open(finding):
            return False, 'not_open'
        rule, _parsed, refusal = _accepting_rule(session, finding, parsed_rules=_rules(session, memo))
        if rule is None:
            return False, getattr(refusal, 'code', None) or 'no_rule'
        return True, None

    def sample_row(self, finding, memo=None):
        from models import db
        from services.risk_approval_service import _accepting_rule
        rule, _parsed, _refusal = _accepting_rule(db.session, finding, parsed_rules=_rules(db.session, memo))
        return {'id': finding.id, 'title': finding.title, 'severity': finding.severity,
                'rule': rule.rule_name if rule else None}

    def before_run(self, session, ctx):
        """Resolve each rule's creator (the bundle's approver) before any item's savepoint: the lookup creates a
        missing user and commits, which inside a savepoint would end the batch."""
        from services.risk_approval_service import _active_rules, _auto_rule_creator
        dojo_service = current_app.config.get('DOJO_SERVICE')
        ctx.cache['creators'] = {rule.id: _auto_rule_creator(rule, dojo_service) for rule in _active_rules(session)}

    def apply(self, session, finding, snapshot, ctx):
        from services.risk_approval_service import (
            _accepting_rule, _add_to_auto_rule_bundle, _auto_rule_creator, _claim_for_rule, _new_auto_rule_bundle,
        )
        from utils.audit import log_action, system_actor
        rule, parsed, refusal = _accepting_rule(session, finding, parsed_rules=_rules(session, ctx.memo))
        if rule is None:
            raise RuntimeError(f'finding #{finding.id}: {refusal}')
        refusal = _claim_for_rule(session, rule, finding.id, parsed)
        if refusal is not None:
            raise RuntimeError(f'finding #{finding.id}: {refusal}')
        # Resolved in before_run; a rule missing there (impossible after the fingerprint check) gets no approver
        # rather than a commit mid-batch.
        creator_id, creator_label = (ctx.cache.get('creators', {}).get(rule.id)
                                     or _auto_rule_creator(rule, None))
        bundles = ctx.cache.setdefault('bundles', {})
        # A bundle made by an item whose savepoint rolled back is gone: make a new one.
        ra = session.get(NativeRiskAcceptance, bundles[rule.id]) if rule.id in bundles else None
        if ra is None:
            ra = _new_auto_rule_bundle(
                session, rule, creator_id, creator_label, [finding.id],
                name=f"Auto-Rule: {rule.rule_name} (retroactive run #{ctx.run_id})",
                proof_suffix=f' Applied by retroactive run #{ctx.run_id}, started by {ctx.admin_email}.')
            bundles[rule.id] = ra.id
        else:
            _add_to_auto_rule_bundle(session, ra, finding.id)
        ctx.stage(log_action(
            'auto_risk_accept', target_type='risk_acceptance', target_id=ra.id,
            detail=(f"Pre-approved finding #{finding.id} via rule '{rule.rule_name}' (created by {creator_label}). "
                    f"Applied by retroactive run #{ctx.run_id}, started by {ctx.admin_email}."),
            actor=system_actor(_ACTOR_NAME, email=_ACTOR_EMAIL), session=session, commit=False))
        return f'ra:{ra.id}'

    def undo(self, session, finding, item, ctx):
        """Take the finding out of the run's bundle, unless it was changed since: the bundle expired or was
        revoked, the finding left it, or something decided or reopened the finding after the run."""
        from services.finding_state_service import remove_finding_from_risk_acceptance
        from services.retro_service import decided_since
        if finding is None or not finding.risk_accepted or not (item.created_ref or '').startswith('ra:'):
            return False
        ra = session.get(NativeRiskAcceptance, int(item.created_ref.split(':', 1)[1]))
        linked = ra is not None and session.query(NativeRiskAcceptanceFinding).filter_by(
            risk_acceptance_id=ra.id, finding_id=finding.id).first() is not None
        if not linked or ra.status != 'approved' or decided_since(session, finding.id, item.applied_at,
                                                                   except_ref=item.created_ref):
            return False
        ok, message = remove_finding_from_risk_acceptance(session, ra.id, finding.id, actor=ctx.actor, commit=False)
        if not ok:
            raise RuntimeError(f'finding #{finding.id}: {message}')
        session.flush()
        if not session.query(NativeRiskAcceptanceFinding).filter_by(risk_acceptance_id=ra.id).first():
            from services.risk_approval_service import record_revocation
            ra.status = 'revoked'
            record_revocation(session, ra, reason=f'Retroactive run #{ctx.run_id} undone by {ctx.admin_email}.')
        return True

    def after_commit(self, finding_ids):
        """The daily engine's issue sync, per changed finding (a thread only for findings with a linked issue)."""
        from utils.async_sync import trigger_finding_sync
        for finding_id in finding_ids:
            trigger_finding_sync(finding_id)
