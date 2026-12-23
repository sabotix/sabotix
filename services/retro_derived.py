"""ADV-14: the derived findings as a RETRO-01 kind; the first creation in production goes through it.

The candidates are the open scanner findings whose advisory mismatch ADV-09 holds open (`affected_untracked`,
`unknown`): the scanner put the CVE on the wrong package. A candidate is eligible when it points at a derived finding
that does not exist yet (`derived_finding_service.evaluate`); the preview's own figures (`preview_metrics`) are the
derived findings themselves, which the per-finding counts cannot show: several wrong findings point at one derived
finding (234 wrong findings, 3 derived findings in production, 2026-10-04).

Apply (phase 5) opens, for each eligible wrong finding, the derived findings it points at, through the same
`open_target` the nightly job and the import trigger use: one environment lock, and the partial unique index of
migration 199, so a finding another path opened meanwhile is reused, never doubled. The typed count is the eligible
wrong findings. It is only possible while `ADV_DERIVED_FINDINGS_ENABLED` is on (`preview_only` follows the switch),
and the switch is in the settings fingerprint, so a preview made while it was off is applied only after a new one.

Undo is the withdraw action (`derived_finding_service.withdraw`), for the derived findings this run opened: each one
that a person has not decided about since.
"""
from flask_babel import gettext, lazy_gettext, ngettext

from services import derived_finding_service as derived

KIND_KEY = 'advisory_derived'


class DerivedFindingKind:
    key = KIND_KEY
    settings_keys = (derived.SETTING_KEY,)
    system_actor_name = derived.SYSTEM_ACTOR_NAME
    uses_memo = True

    @property
    def preview_only(self):
        """While the switch is off the kind previews and never applies (`retro_service.start_apply`)."""
        return not derived.derived_enabled()

    def preview_only_text(self):
        return lazy_gettext('Preview only: derived findings are switched off (Settings → Advisory). Turn them on, '
                            'preview again, then apply.')

    def title(self):
        return lazy_gettext('Findings on the package the advisory names')

    def live_mode(self):
        if derived.derived_enabled():
            return lazy_gettext('On: the nightly run and every import open them')
        return lazy_gettext('Off: nothing is opened')

    def count_label(self, count):
        return ngettext('finding on the wrong package would point at a new derived finding',
                        'findings on the wrong package would point at a new derived finding', count)

    def reason_label(self, code):
        return derived.reason_label(code)

    def fingerprint_extra(self, session):
        return None

    def candidates(self, session, snapshot):
        return derived.candidate_finding_ids(session)

    def _evaluation(self, session, memo):
        if memo is None:
            return derived.evaluate(session)
        if 'evaluation' not in memo:
            memo['evaluation'] = derived.evaluate(session)
            memo['by_finding'] = {entry['finding'].id: entry for entry in memo['evaluation']['findings']}
        return memo['evaluation']

    def decide(self, session, finding, snapshot, memo=None):
        evaluation = self._evaluation(session, memo)
        by_finding = memo['by_finding'] if memo is not None else {
            entry['finding'].id: entry for entry in evaluation['findings']}
        entry = by_finding.get(finding.id)
        if entry is None:
            # Not a candidate any more (closed, or its verdict changed between the two reads).
            return False, 'not_candidate'
        return (entry['reason'] is None), entry['reason']

    def sample_row(self, finding, memo=None):
        entry = (memo or {}).get('by_finding', {}).get(finding.id)
        points = []
        if entry is not None:
            targets = memo['evaluation']['targets']
            for pointer in entry['pointers']:
                if pointer['reason'] is None and not targets[(pointer['environment_id'], pointer['uid'])]['existing_id']:
                    points.append(f"{pointer['name']} {pointer['version']} · {pointer['key']}")
        return {'id': finding.id, 'title': finding.title, 'severity': finding.severity, 'derived': points}

    def preview_metrics(self, session, eligible_ids, snapshot, memo):
        return derived.dry_run_summary(session, evaluation=self._evaluation(session, memo))

    def metric_lines(self, metrics):
        lines = [
            ngettext('%(num)s derived finding would be opened', '%(num)s derived findings would be opened',
                     metrics.get('derived_new', 0)),
            ngettext('%(num)s exists already', '%(num)s exist already', metrics.get('derived_existing', 0)),
            gettext('Per scan: %(scan)s; per project: %(project)s (package, version and CVE)',
                    scan=metrics.get('per_scan', 0), project=metrics.get('per_project', 0)),
            ngettext('%(num)s would be past its SLA deadline at once (counted from the first scanner finding)',
                     '%(num)s would be past their SLA deadline at once (counted from the first scanner finding)',
                     metrics.get('born_in_breach', 0)),
        ]
        if metrics.get('kev'):
            lines.append(ngettext('%(num)s is on a KEV-listed CVE (urgent)', '%(num)s are on a KEV-listed CVE (urgent)',
                                  metrics['kev']))
        adv13 = metrics.get('adv13') or {}
        if adv13.get('findings'):
            before, after = adv13.get('before', {}), adv13.get('after', {})
            lines.append(gettext('Content check closing in those projects, before → after: would close %(b)s → '
                                 '%(a)s; held for untracked risk %(ub)s → %(ua)s',
                                 b=before.get('would_close', 0), a=after.get('would_close', 0),
                                 ub=before.get('risk_untracked', 0), ua=after.get('risk_untracked', 0)))
        for row in metrics.get('sample', []):
            if row.get('existing_id'):
                continue
            lines.append(gettext('%(package)s %(version)s · %(key)s in %(project)s / %(environment)s: from %(num)s '
                                 'scanner finding(s)', package=row['package'], version=row['version'], key=row['key'],
                                 project=row['project'], environment=row['environment'], num=row['wrong_findings']))
        return lines

    def apply(self, session, finding, snapshot, ctx):
        """Open the derived findings this wrong finding points at (`open_target`: one already there, from an earlier
        item of this run or from another path, is reused). Refuses while the switch is off."""
        if not derived.derived_enabled():
            raise RuntimeError('ADV_DERIVED_FINDINGS_ENABLED is off')
        self._evaluation(session, ctx.memo)
        entry = ctx.memo['by_finding'].get(finding.id)
        targets = ctx.memo['evaluation']['targets']
        suffix = f' Applied by retroactive run #{ctx.run_id}, started by {ctx.admin_email}.'
        for pointer in (entry or {}).get('pointers', []):
            if pointer['reason'] is not None:
                continue
            target = targets[(pointer['environment_id'], pointer['uid'])]
            if target['existing_id']:
                continue
            _row, created, audit = derived.open_target(session, target, actor=ctx.actor, retro_run_id=ctx.run_id,
                                                       detail_suffix=suffix)
            if created:
                ctx.stage(audit)
        return f'derived-run:{ctx.run_id}'

    def undo(self, session, finding, item, ctx):
        """Withdraw the derived findings this run opened that this wrong finding pointed at, unless a person decided
        about one since (then it is theirs, and the item is skipped). One withdrawn already counts as reversed."""
        from services.retro_service import decided_since
        reversed_all = True
        for row in derived.findings_opened_by_run(session, ctx.run_id, item.finding_id):
            if row.derived_kind == derived.DERIVED_KIND_WITHDRAWN:
                continue
            if decided_since(session, row.id, item.applied_at):
                reversed_all = False
                continue
            entries, _wrong = derived.withdraw(
                session, row, actor=ctx.actor, actor_email=derived.SYSTEM_ACTOR_EMAIL,
                actor_name=derived.SYSTEM_ACTOR_NAME,
                reason=f'Retroactive run #{ctx.run_id} undone by {ctx.admin_email}.')
            for entry in entries:
                ctx.stage(entry)
        return reversed_all

    def after_commit(self, finding_ids):
        """The wrong findings' verdicts follow the derived findings at once, and the issue sync runs for what
        changed (a thread only for findings with a linked issue)."""
        from models import db
        from models.native import NativeFinding, NativeTest
        from utils.async_sync import trigger_finding_sync
        environments = {env for (env,) in db.session.query(NativeTest.environment_id)
                        .join(NativeFinding, NativeFinding.test_id == NativeTest.id)
                        .filter(NativeFinding.id.in_(sorted(set(finding_ids))))} if finding_ids else set()
        derived.refresh_after_change(db.session, finding_ids, environments)
        for finding_id in sorted(set(finding_ids) | derived.derived_ids_from(db.session, finding_ids)):
            trigger_finding_sync(finding_id)
