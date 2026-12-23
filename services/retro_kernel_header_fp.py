"""ADV-25: the kernel header rule's first run, as a RETRO-01 kind (preview, typed count, apply, undo).

The live path (`kernel_header_fp_service.run_kernel_header_pass`) closes findings while its switch is on. This kind
asks the same `decide` of every open `linux-libc-dev` finding and closes through the same `close_finding`, so there is
one rule. It does not need the switch: the plan's order is a preview and an apply first, and the switch after it, so
that the existing findings close with the count an admin saw, not in a nightly run. The switch's value is still in the
settings fingerprint: turning it on or off between the preview and the apply refuses the apply.

Undo withdraws each false positive this run made, unless anything decided or reopened the finding since. A finding
whose closure was undone is never closed again by the rule (`run_undone`), so an undo while the switch is on is not
reversed by the next nightly run.
"""
from flask_babel import lazy_gettext

from services import kernel_header_fp_service as rule

KIND_KEY = 'kernel_header_fp'

REASON_LABELS = {
    rule.REASON_GONE: lazy_gettext('Finding no longer exists'),
    rule.REASON_NOT_OPEN: lazy_gettext('Finding is no longer open'),
    rule.REASON_PACKAGE_NAME: lazy_gettext('Package name is not exactly linux-libc-dev'),
    rule.REASON_NO_CVE: lazy_gettext('No CVE'),
    rule.REASON_NOT_TRIVY: lazy_gettext('Not reported by Trivy'),
    rule.REASON_NOT_IMAGE: lazy_gettext('Not a container image scan'),
    rule.REASON_KERNEL_IN_TEST: lazy_gettext('A kernel package is open in the same scan'),
    rule.REASON_KEV_OR_URGENT: lazy_gettext('KEV or urgent'),
    rule.REASON_INTEL_UNAVAILABLE: lazy_gettext('Threat intel could not be read'),
    rule.REASON_HUMAN_ASSESSMENT: lazy_gettext('A person assessed its AI review'),
    rule.REASON_VERIFIED: lazy_gettext('A person verified the finding'),
    rule.REASON_HUMAN_ACTION: lazy_gettext('A person decided on its advisory verdict'),
    rule.REASON_FP_WITHDRAWN: lazy_gettext('A person reopened it after a false positive'),
    rule.REASON_RUN_UNDONE: lazy_gettext('An earlier run of this rule was undone for it'),
}

SEVERITIES = ('Critical', 'High', 'Medium', 'Low', 'Info')


class KernelHeaderFpKind:
    key = KIND_KEY
    settings_keys = (rule.SETTING_KEY,)
    system_actor_name = rule.SYSTEM_ACTOR_NAME
    uses_memo = True

    def title(self):
        return lazy_gettext('Kernel CVEs on linux-libc-dev in container images')

    def live_mode(self):
        return lazy_gettext('Live: nightly and after each import, while its switch is on')

    def reason_label(self, code):
        return REASON_LABELS.get(code, code)

    def fingerprint_extra(self, session):
        return None

    def candidates(self, session, snapshot):
        return rule.candidate_ids(session)

    def prefetch(self, session, finding_ids, snapshot, memo):
        rule.prefetch(session, finding_ids, memo)

    def decide(self, session, finding, snapshot, memo=None):
        return rule.decide(session, finding, memo)

    def sample_row(self, finding, memo=None):
        return {'id': finding.id, 'title': finding.title, 'severity': finding.severity}

    def preview_metrics(self, session, eligible_ids, snapshot, memo):
        """K4: how many of each severity the run closes (the Critical ones included), before anyone applies it."""
        from sqlalchemy import func
        from models.native import NativeFinding
        from utils.bulk_sql import chunked
        counts = {}
        for part in chunked(sorted(eligible_ids)):
            for severity, count in (session.query(NativeFinding.severity, func.count(NativeFinding.id))
                                    .filter(NativeFinding.id.in_(part)).group_by(NativeFinding.severity)):
                counts[severity] = counts.get(severity, 0) + count
        return {'by_severity': counts}

    def metric_lines(self, metrics):
        from flask_babel import gettext
        counts = (metrics or {}).get('by_severity') or {}
        order = [s for s in SEVERITIES if s in counts] + sorted(s for s in counts if s not in SEVERITIES)
        if not order:
            return []
        from services.locale_service import enum_label
        parts = ', '.join(f'{enum_label(severity, "severity")}: {counts[severity]}' for severity in order)
        return [gettext('By severity: %(counts)s', counts=parts)]

    def before_run(self, session, ctx):
        """The rule's NativeAppUser, which the bundles name as their author (committed by the caller)."""
        rule.ensure_system_user(session)

    def apply(self, session, finding, snapshot, ctx):
        closed = rule.close_finding(
            session, finding,
            detail_suffix=f' Applied by retroactive run #{ctx.run_id}, started by {ctx.admin_email}.')
        if closed is None:
            raise RuntimeError(f'finding #{finding.id}: the false positive could not be created')
        bundle, entry = closed
        ctx.stage(entry)
        return f'fp:{bundle.id}'

    def undo(self, session, finding, item, ctx):
        """Withdraw the false positive this run made, unless anything happened to the finding after it."""
        from services.retro_service import decided_since
        from utils.audit import log_action
        from services.finding_state_service import live_false_positive_bundles, transition_finding_status
        if finding is None or not finding.false_p or not (item.created_ref or '').startswith('fp:'):
            return False
        bundle_id = int(item.created_ref.split(':', 1)[1])
        if bundle_id not in {b.id for b in live_false_positive_bundles(session, finding.id)}:
            return False
        if decided_since(session, finding.id, item.applied_at, except_ref=item.created_ref):
            return False
        reason = f'Retroactive run #{ctx.run_id} of the kernel header rule undone by {ctx.admin_email}.'
        ok, error = transition_finding_status(
            session, finding.id, 'false_p', False, actor=ctx.actor, actor_email=rule.SYSTEM_ACTOR_EMAIL,
            actor_name=rule.SYSTEM_ACTOR_NAME, reason=reason, commit=False)
        if not ok:
            raise RuntimeError(f'finding #{finding.id}: {error}')
        ctx.stage(log_action('kernel_header_auto_fp_undone', target_type='finding', target_id=finding.id,
                             detail=reason, actor=ctx.actor, session=session, commit=False))
        return True

    def after_commit(self, finding_ids):
        from utils.async_sync import trigger_finding_sync
        for finding_id in finding_ids:
            trigger_finding_sync(finding_id)
