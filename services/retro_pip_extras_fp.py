"""CPE-EXTRAS-02: the pip extras CPE rule's first run, as a RETRO-01 kind (preview, typed count, apply, undo).

The live path (`pip_extras_fp_service.run_pip_extras_pass`) closes findings while its switch is on. This kind asks the
same `decide` of every open Dependency-Check finding whose CPE check result carries `pip_extras_match` and closes
through the same `close_finding`, so there is one rule. It does not need the switch: the order is a preview, a typed
count and an apply first, and the switch after it, so that the existing findings close with the count an admin saw
(internal plan CPE-EXTRAS-02: the organizer reads every (package, CVE) signature of the preview before
the owner decides). The switch's value, and the two settings `decide` reads (the CPE check's switch and the advisory
ecosystems), are in the settings fingerprint: changing any of them between the preview and the apply refuses the apply.

Undo withdraws each false positive this run made, unless anything decided or reopened the finding since. A finding
whose closure was undone is never closed again by the rule (`run_undone`), so an undo while the switch is on is not
reversed by the next nightly run.
"""
from flask_babel import lazy_gettext

from services import pip_extras_fp_service as rule

KIND_KEY = 'pip_extras_fp'

REASON_LABELS = {
    rule.REASON_GONE: lazy_gettext('Finding no longer exists'),
    rule.REASON_NOT_OPEN: lazy_gettext('Finding is no longer open'),
    rule.REASON_NOT_CPE_SCANNER: lazy_gettext('Not reported by Dependency-Check'),
    rule.REASON_NO_VERDICT_ROW: lazy_gettext('No advisory verdict'),
    rule.REASON_NOT_PYPI: lazy_gettext('Not a PyPI package'),
    rule.REASON_NOT_PIP_EXTRAS: lazy_gettext('The CPE check result is not "made up from a pip extras name" alone'),
    rule.REASON_CRITICAL: lazy_gettext('Critical severity'),
    rule.REASON_KEV_OR_URGENT: lazy_gettext('KEV or urgent'),
    rule.REASON_INTEL_UNAVAILABLE: lazy_gettext('Threat intel could not be read'),
    rule.REASON_UNSCORED: lazy_gettext('Not scored yet'),
    rule.REASON_STALE_SCORE: lazy_gettext('Scored before the latest threat intel'),
    rule.REASON_CPE_CHECK_OFF: lazy_gettext('The CPE check is switched off'),
    rule.REASON_ADVISORY_STALE: lazy_gettext('Advisory data older than 7 days'),
    rule.REASON_ECOSYSTEM_NO_FRESH_ROWS: lazy_gettext('No PyPI advisory updated in the last 7 days'),
    rule.REASON_OSSINDEX_CLAIM: lazy_gettext('OSS Index names this package for the CVE'),
    rule.REASON_SOURCE_NOT_NVD: lazy_gettext("Dependency-Check's source for the CVE is not NVD"),
    rule.REASON_ALREADY_ACTED: lazy_gettext('Another automation already acted on it'),
    rule.REASON_CPE_NOT_CURRENT: lazy_gettext('The stored CPE check result is not the current one'),
    rule.REASON_MATCH_SUPPORTED: lazy_gettext('A package-level claim supports the match'),
    rule.REASON_RISK_WOULD_BE_UNTRACKED: lazy_gettext("The named package's risk in this scan would be left on no finding"),
    rule.REASON_RISK_UNTRACKED_IN_PROJECT: lazy_gettext("The named package's risk in the project would be left on no finding"),
    rule.REASON_PACKAGE_CONFIRMED: lazy_gettext('A package-level signal confirms the CVE for this package'),
    rule.REASON_HUMAN_ACTION: lazy_gettext('A person answered its advisory verdict or CPE check'),
    rule.REASON_HUMAN_ASSESSMENT: lazy_gettext('A person assessed its AI review'),
    rule.REASON_VERIFIED: lazy_gettext('A person verified the finding'),
    rule.REASON_FP_WITHDRAWN: lazy_gettext('A person reopened it after a false positive'),
    rule.REASON_RUN_UNDONE: lazy_gettext('An earlier run of this rule was undone for it'),
}

SEVERITIES = ('Critical', 'High', 'Medium', 'Low', 'Info')


def _counts_text(counts):
    return ', '.join(f'{name}: {counts[name]}' for name in sorted(counts, key=lambda n: (-counts[n], n)))


class PipExtrasFpKind:
    key = KIND_KEY
    # `decide` reads the CPE check's switch (`cpe_check_off`) and the advisory ecosystems (`ecosystem_no_fresh_...`).
    settings_keys = (rule.SETTING_KEY, 'CPE_CHECK_ENABLED', 'VULN_INTEL_ADVISORY_ECOSYSTEMS')
    system_actor_name = rule.SYSTEM_ACTOR_NAME
    uses_memo = True

    def title(self):
        return lazy_gettext('CVEs matched through a CPE made up from a pip extras name (Dependency-Check)')

    def live_mode(self):
        return lazy_gettext('Live: nightly, while its switch is on')

    def reason_label(self, code):
        return REASON_LABELS.get(code, code)

    def fingerprint_extra(self, session):
        return None

    def candidates(self, session, snapshot):
        return rule.candidate_ids(session)

    def decide(self, session, finding, snapshot, memo=None):
        return rule.decide(session, finding, memo)

    def sample_row(self, finding, memo=None):
        parts = rule.made_up(finding)
        return {'id': finding.id, 'title': finding.title, 'severity': finding.severity,
                'package': finding.component_name, 'version': finding.component_version, 'cve': finding.cve,
                'extras': parts['extras'][:5], 'made_up': parts['products'][:5]}

    def preview_metrics(self, session, eligible_ids, snapshot, memo):
        """What the organizer reads before anyone applies the run: severity, the products Dependency-Check made up, and
        the distinct (package, CVE) signatures of what would close."""
        from models.native import NativeFinding
        from utils.bulk_sql import chunked
        by_severity, by_product, signatures = {}, {}, set()
        for part in chunked(sorted(set(eligible_ids))):
            for finding in session.query(NativeFinding).filter(NativeFinding.id.in_(part)):
                by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
                for product in rule.made_up(finding)['products'] or ['?']:
                    by_product[product] = by_product.get(product, 0) + 1
                signatures.add(((finding.component_name or '').strip().lower(), (finding.cve or '').strip().upper()))
        return {'by_severity': by_severity, 'by_product': by_product, 'signatures': len(signatures)}

    def metric_lines(self, metrics):
        from flask_babel import gettext
        metrics = metrics or {}
        lines = []
        counts = metrics.get('by_severity') or {}
        if counts:
            from services.locale_service import enum_label
            order = [s for s in SEVERITIES if s in counts] + sorted(s for s in counts if s not in SEVERITIES)
            parts = ', '.join(f'{enum_label(severity, "severity")}: {counts[severity]}' for severity in order)
            lines.append(gettext('By severity: %(counts)s', counts=parts))
        if metrics.get('by_product'):
            lines.append(gettext('Products Dependency-Check made up from an extras name: %(counts)s',
                                 counts=_counts_text(metrics['by_product'])))
        if 'signatures' in metrics:
            lines.append(gettext('Distinct package and CVE pairs that would close: %(num)s', num=metrics['signatures']))
        return lines

    def before_run(self, session, ctx):
        """The rule's NativeAppUser, which the bundles name as their author (committed by the caller)."""
        rule.ensure_system_user(session)

    def apply(self, session, finding, snapshot, ctx):
        """Close the finding. The decision is asked again here, on the finding and its verdict row read under
        `FOR UPDATE` (`lock_and_decide`): the run's own decision was made on what the batch read before."""
        locked, eligible, reason = rule.lock_and_decide(session, finding.id, ctx.memo)
        if not eligible:
            raise RuntimeError(f'finding #{finding.id}: no longer eligible ({reason})')
        closed = rule.close_finding(
            session, locked,
            detail_suffix=f' Applied by retroactive run #{ctx.run_id}, started by {ctx.admin_email}.')
        if closed is None:
            raise RuntimeError(f'finding #{finding.id}: the false positive could not be created')
        bundle, entry = closed
        ctx.stage(entry)
        return f'fp:{bundle.id}'

    def undo(self, session, finding, item, ctx):
        """Withdraw the false positive this run made, unless anything happened to the finding after it."""
        from services.finding_state_service import live_false_positive_bundles, transition_finding_status
        from services.retro_service import decided_since
        from utils.audit import log_action
        if finding is None or not finding.false_p or not (item.created_ref or '').startswith('fp:'):
            return False
        bundle_id = int(item.created_ref.split(':', 1)[1])
        if bundle_id not in {b.id for b in live_false_positive_bundles(session, finding.id)}:
            return False
        if decided_since(session, finding.id, item.applied_at, except_ref=item.created_ref):
            return False
        reason = f'Retroactive run #{ctx.run_id} of the pip extras CPE rule undone by {ctx.admin_email}.'
        ok, error = transition_finding_status(
            session, finding.id, 'false_p', False, actor=ctx.actor, actor_email=rule.SYSTEM_ACTOR_EMAIL,
            actor_name=rule.SYSTEM_ACTOR_NAME, reason=reason, commit=False)
        if not ok:
            raise RuntimeError(f'finding #{finding.id}: {error}')
        ctx.stage(log_action('pip_extras_auto_fp_undone', target_type='finding', target_id=finding.id,
                             detail=reason, actor=ctx.actor, session=session, commit=False))
        return True

    def after_commit(self, finding_ids):
        from utils.async_sync import trigger_finding_sync
        for finding_id in finding_ids:
            trigger_finding_sync(finding_id)
