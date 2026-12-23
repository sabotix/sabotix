"""ADV-29: the cross-ecosystem advisory rule's first run, as a RETRO-01 kind (preview, typed count, apply, undo).

The live path (`cross_ecosystem_fp_service.run_cross_ecosystem_pass`) closes findings while its switch is on. This kind
asks the same `decide` of every open cross-ecosystem candidate and closes through the same `close_finding`, so there is
one rule. It does not need the switch: the order is a preview, a typed count and an apply first, and the switch after
it, so that the existing findings close with the count an admin saw (plan: the organizer reads every
(package, CVE) signature of the preview before the user approves). The switch's value, and the advisory ecosystems the
rule reads, are in the settings fingerprint: changing either between the preview and the apply refuses the apply.

Undo withdraws each false positive this run made, unless anything decided or reopened the finding since. A finding
whose closure was undone is never closed again by the rule (`run_undone`), so an undo while the switch is on is not
reversed by the next nightly run.
"""
from flask_babel import lazy_gettext

from services import cross_ecosystem_fp_service as rule

KIND_KEY = 'cross_ecosystem_fp'

REASON_LABELS = {
    rule.REASON_GONE: lazy_gettext('Finding no longer exists'),
    rule.REASON_NOT_OPEN: lazy_gettext('Finding is no longer open'),
    rule.REASON_NO_VERDICT_ROW: lazy_gettext('No advisory verdict'),
    rule.REASON_NOT_CANDIDATE: lazy_gettext('Not a cross-ecosystem candidate'),
    rule.REASON_ROW_NOT_JUDGED: lazy_gettext("Verdict stored before the candidate was judged; tonight's sweep writes it"),
    rule.REASON_NOT_CVE_IDENTITY: lazy_gettext("Judged by an advisory id, not the scanner's CVE"),
    rule.REASON_NOT_CPE_SCANNER: lazy_gettext('Not reported by Dependency-Check'),
    rule.REASON_ECOSYSTEM_NOT_SYNCED: lazy_gettext("The finding's ecosystem is not one the advisory download covers"),
    rule.REASON_ECOSYSTEM_NO_FRESH_ROWS: lazy_gettext("No advisory of the finding's own ecosystem updated in the last 7 days"),
    rule.REASON_VENDORED: lazy_gettext('The advisories name npm, which other ecosystems vendor'),
    rule.REASON_REPACKAGED: lazy_gettext('A repackaged artifact (webjars)'),
    rule.REASON_CRITICAL: lazy_gettext('Critical severity'),
    rule.REASON_KEV_OR_URGENT: lazy_gettext('KEV or urgent'),
    rule.REASON_INTEL_UNAVAILABLE: lazy_gettext('Threat intel could not be read'),
    rule.REASON_RISK_WOULD_BE_UNTRACKED: lazy_gettext("The named package's risk in this scan would be left on no finding"),
    rule.REASON_RISK_UNTRACKED_IN_PROJECT: lazy_gettext("The named package's risk in the project would be left on no finding"),
    rule.REASON_ADVISORY_STALE: lazy_gettext('Advisory data older than 7 days'),
    rule.REASON_CONTENT_CARRIES_CODE: lazy_gettext("The content check found the advisory package's code"),
    rule.REASON_CPE_SUPPORTED: lazy_gettext('The CPE check supports the match'),
    rule.REASON_PACKAGE_CONFIRMED: lazy_gettext('A package-level signal confirms the CVE for this package'),
    rule.REASON_HUMAN_ACTION: lazy_gettext('A person decided on its advisory verdict'),
    rule.REASON_HUMAN_ASSESSMENT: lazy_gettext('A person assessed its AI review'),
    rule.REASON_VERIFIED: lazy_gettext('A person verified the finding'),
    rule.REASON_FP_WITHDRAWN: lazy_gettext('A person reopened it after a false positive'),
    rule.REASON_RUN_UNDONE: lazy_gettext('An earlier run of this rule was undone for it'),
}

SEVERITIES = ('Critical', 'High', 'Medium', 'Low', 'Info')
#: Package-matching scanners, named apart in the preview's scanner split; any other tag set reads "other".
SCANNER_LABELS = (('dependency-check', 'Dependency-Check'), ('trivy', 'Trivy'), ('osv', 'OSV'), ('snyk', 'Snyk'),
                  ('pip-audit', 'pip-audit'), ('npm-audit', 'npm audit'))


def _row(memo, finding_id):
    return (memo or {}).get(('row', finding_id))


def _counts_text(counts):
    return ', '.join(f'{name}: {counts[name]}' for name in sorted(counts, key=lambda n: (-counts[n], n)))


class CrossEcosystemFpKind:
    key = KIND_KEY
    # The advisory ecosystems the download covers are read by `decide` (`ecosystem_not_synced`).
    settings_keys = (rule.SETTING_KEY, 'VULN_INTEL_ADVISORY_ECOSYSTEMS')
    system_actor_name = rule.SYSTEM_ACTOR_NAME
    uses_memo = True

    def title(self):
        return lazy_gettext('CVEs named only in other ecosystems (cross-ecosystem candidates)')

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
        row = _row(memo, finding.id)
        named = []
        for package in (row.advisory_packages or []) if row is not None else []:
            label = f"{package.get('canonical_ecosystem') or package.get('ecosystem')}:{package.get('name')}"
            if label not in named:
                named.append(label)
        return {'id': finding.id, 'title': finding.title, 'severity': finding.severity,
                'package': finding.component_name, 'version': finding.component_version, 'cve': finding.cve,
                'named': named[:5]}

    def preview_metrics(self, session, eligible_ids, snapshot, memo):
        """What the organizer reads before anyone applies the run: severity, the ecosystem pair, the ADV-09 state, the
        distinct (package, CVE) signatures of what would close, the scanner of every candidate (so what K2 leaves out
        is visible), and how many of those that would close the CPE check calls `suspect` (not a blocker here)."""
        from models.native import NativeFinding
        from utils.bulk_sql import chunked
        eligible = set(eligible_ids)
        by_severity, by_state, by_pair, signatures, by_scanner = {}, {}, {}, set(), {}
        suspect = 0
        everything = sorted(set((memo or {}).get('all_ids') or ()) | eligible)
        for part in chunked(everything):
            for finding in session.query(NativeFinding.id, NativeFinding.severity, NativeFinding.component_name,
                                         NativeFinding.cve, NativeFinding.tags).filter(NativeFinding.id.in_(part)):
                tags = {str(tag).strip().lower() for tag in (finding.tags or [])}
                label = next((name for tag, name in SCANNER_LABELS if tag in tags), 'other')
                by_scanner[label] = by_scanner.get(label, 0) + 1
                if finding.id not in eligible:
                    continue
                row = _row(memo, finding.id)
                status = (row.named_package_status or {}) if row is not None else {}
                by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
                by_state[status.get('state') or 'unknown'] = by_state.get(status.get('state') or 'unknown', 0) + 1
                pair = f"{row.ecosystem if row is not None else '?'} -> {', '.join(status.get('ecosystems') or [])}"
                by_pair[pair] = by_pair.get(pair, 0) + 1
                signatures.add(((finding.component_name or '').strip().lower(), (finding.cve or '').strip().upper()))
                if row is not None and row.cpe_result == rule.CPE_SUSPECT:
                    suspect += 1
        return {'by_severity': by_severity, 'by_state': by_state, 'by_ecosystem': by_pair,
                'signatures': len(signatures), 'by_scanner': by_scanner, 'cpe_suspect': suspect}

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
        if metrics.get('by_ecosystem'):
            lines.append(gettext('Finding ecosystem and the ecosystems its advisories name: %(counts)s',
                                 counts=_counts_text(metrics['by_ecosystem'])))
        if metrics.get('by_state'):
            lines.append(gettext('State of the named packages in the scan: %(counts)s',
                                 counts=_counts_text(metrics['by_state'])))
        if metrics.get('by_scanner'):
            lines.append(gettext('Scanner of every candidate: %(counts)s', counts=_counts_text(metrics['by_scanner'])))
        if 'signatures' in metrics:
            lines.append(gettext('Distinct package and CVE pairs that would close: %(num)s', num=metrics['signatures']))
        if metrics.get('cpe_suspect'):
            lines.append(gettext('The CPE check calls %(num)s of them suspect (not a reason to keep them open in this '
                                 'version)', num=metrics['cpe_suspect']))
        return lines

    def before_run(self, session, ctx):
        """The rule's NativeAppUser, which the bundles name as their author (committed by the caller)."""
        rule.ensure_system_user(session)

    def apply(self, session, finding, snapshot, ctx):
        """Close the finding. The decision is asked again here, on the finding and its verdict row read under
        `FOR UPDATE` (`lock_and_decide`): the run's own decision was made on what the batch read before."""
        locked, eligible, reason = rule.lock_and_decide(session, finding.id)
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
        reason = f'Retroactive run #{ctx.run_id} of the cross-ecosystem advisory rule undone by {ctx.admin_email}.'
        ok, error = transition_finding_status(
            session, finding.id, 'false_p', False, actor=ctx.actor, actor_email=rule.SYSTEM_ACTOR_EMAIL,
            actor_name=rule.SYSTEM_ACTOR_NAME, reason=reason, commit=False)
        if not ok:
            raise RuntimeError(f'finding #{finding.id}: {error}')
        ctx.stage(log_action('cross_ecosystem_auto_fp_undone', target_type='finding', target_id=finding.id,
                             detail=reason, actor=ctx.actor, session=session, commit=False))
        return True

    def after_commit(self, finding_ids):
        from utils.async_sync import trigger_finding_sync
        for finding_id in finding_ids:
            trigger_finding_sync(finding_id)
