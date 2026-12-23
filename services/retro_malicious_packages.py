"""MAL-01: the malicious package findings as a RETRO-01 kind; the owner sees the count before turning the switch on.

The items are not findings: a malicious package has no finding until this kind (or the switch) opens one. An item is
a component row (`n_scan_component`) of an environment's current inventory that a malicious-package record matches
(`malicious_package_service.evaluate`); the run item's `finding_id` holds that row's id (`load_items`, `lock_items`).
An item is eligible when at least one finding it calls for does not exist yet (open, closed or withdrawn: an existing
uid is never a second row). The preview's own figures are the findings themselves, per project and ecosystem.

Apply opens them through `malicious_package_service.open_target`, the path the nightly step and the import check use,
and only while `MALICIOUS_PACKAGE_FINDINGS_ENABLED` is on (`preview_only` follows the switch, and the switch is in the
settings fingerprint). After each batch's commit the projects of the findings it opened get their notification
(`after_commit`; the per-finding claim makes it once). A component row an import replaced since the preview is
skipped as gone.

Undo is `malicious_package_service.withdraw` for the findings this run opened for the item, unless a person decided
about one since.
"""
from flask_babel import gettext, lazy_gettext, ngettext

from services import malicious_package_service as mal

KIND_KEY = 'malicious_packages'


class MaliciousPackageKind:
    key = KIND_KEY
    settings_keys = (mal.SETTING_KEY,)
    system_actor_name = mal.SYSTEM_ACTOR_NAME
    uses_memo = True

    @property
    def preview_only(self):
        """While the switch is off the kind previews and never applies (`retro_service.start_apply`)."""
        return not mal.enabled()

    def preview_only_text(self):
        return lazy_gettext('Preview only: malicious package findings are switched off (Settings → Advisory). Turn '
                            'them on, preview again, then apply.')

    def title(self):
        return lazy_gettext('Critical findings for known malicious packages')

    def live_mode(self):
        if mal.enabled():
            return lazy_gettext('On: the nightly run and every import open them')
        return lazy_gettext('Off: nothing is opened')

    def count_label(self, count):
        return ngettext('package in a scan would get a malicious package finding',
                        'packages in scans would get a malicious package finding', count)

    def reason_label(self, code):
        return mal.reason_label(code)

    def fingerprint_extra(self, session):
        return None

    # -- the items ------------------------------------------------------------------------------------------------

    def load_items(self, session, ids):
        from models.native import NativeScanComponent
        if not ids:
            return {}
        return {row.id: row for row in session.query(NativeScanComponent).filter(NativeScanComponent.id.in_(ids))}

    def lock_items(self, session, ids):
        from models.native import NativeScanComponent
        if not ids:
            return {}
        rows = (session.query(NativeScanComponent).filter(NativeScanComponent.id.in_(sorted(ids)))
                .order_by(NativeScanComponent.id).with_for_update().all())
        return {row.id: row for row in rows}

    def _evaluation(self, session, memo):
        """The targets, and {component id: [target]}, read once per preview or apply."""
        memo = memo if memo is not None else {}
        if 'targets' not in memo:
            memo['targets'] = mal.evaluate(session)
            by_component = {}
            for target in memo['targets'].values():
                # One item per target: its first component row (the same package can be listed by two streams of
                # the environment), so the typed count and the findings opened stay close.
                if target['component_ids']:
                    by_component.setdefault(target['component_ids'][0], []).append(target)
            memo['by_component'] = by_component
        return memo

    def candidates(self, session, snapshot):
        memo = self._evaluation(session, None)
        return sorted(memo['by_component'])

    def decide(self, session, item, snapshot, memo=None):
        memo = self._evaluation(session, memo)
        targets = memo['by_component'].get(item.id)
        if not targets:
            return False, mal.REASON_NOT_MATCHED
        if all(target['existing_id'] for target in targets):
            return False, mal.REASON_EXISTS
        return True, None

    def sample_row(self, item, memo=None):
        targets = (memo or {}).get('by_component', {}).get(item.id, [])
        new = [t for t in targets if not t['existing_id']]
        first = new[0] if new else None
        return {'id': item.id, 'no_finding': True, 'severity': 'Critical',
                'title': (f"{first['name']} {first['version']} ({first['advisory_id']})" if first
                          else f'{item.name} {item.version}'),
                'malicious': [t['advisory_id'] for t in new]}

    def preview_metrics(self, session, eligible_ids, snapshot, memo):
        memo = self._evaluation(session, memo)
        new = [t for t in memo['targets'].values() if not t['existing_id']]
        by_ecosystem = {}
        for target in new:
            by_ecosystem[target['ecosystem']] = by_ecosystem.get(target['ecosystem'], 0) + 1
        sample = [{'package': t['name'], 'version': t['version'], 'record': t['advisory_id'],
                   'ecosystem': t['ecosystem'], 'project_id': t['project_id'], 'environment_id': t['environment_id']}
                  for t in sorted(new, key=lambda t: (t['project_id'] or 0, t['name'], t['version']))[:20]]
        return {'findings_new': len(new),
                'findings_existing': sum(1 for t in memo['targets'].values() if t['existing_id']),
                'projects': len({t['project_id'] for t in new}),
                'environments': len({t['environment_id'] for t in new}),
                'by_ecosystem': by_ecosystem, 'sample': sample}

    def metric_lines(self, metrics):
        lines = [
            ngettext('%(num)s Critical finding would be opened', '%(num)s Critical findings would be opened',
                     metrics.get('findings_new', 0)),
            ngettext('%(num)s exists already', '%(num)s exist already', metrics.get('findings_existing', 0)),
            gettext('In %(projects)s projects and %(environments)s environments; each project gets one e-mail and one '
                    'chat message', projects=metrics.get('projects', 0), environments=metrics.get('environments', 0)),
        ]
        for ecosystem, count in sorted((metrics.get('by_ecosystem') or {}).items()):
            lines.append(gettext('%(ecosystem)s: %(num)s', ecosystem=ecosystem, num=count))
        for row in metrics.get('sample', []):
            lines.append(gettext('%(package)s %(version)s (%(ecosystem)s) · %(record)s', package=row['package'],
                                 version=row['version'], ecosystem=row['ecosystem'], record=row['record']))
        return lines

    # -- apply and undo -------------------------------------------------------------------------------------------

    def apply(self, session, item, snapshot, ctx):
        """Open the findings this component row calls for (`open_target`: one already there is reused). Refuses while
        the switch is off."""
        if not mal.enabled():
            raise RuntimeError('MALICIOUS_PACKAGE_FINDINGS_ENABLED is off')
        memo = self._evaluation(session, ctx.memo)
        suffix = f' Applied by retroactive run #{ctx.run_id}, started by {ctx.admin_email}.'
        for target in memo['by_component'].get(item.id, []):
            if target['existing_id'] or not target.get('project_id'):
                continue
            finding, created, audit = mal.open_target(session, dict(target, component_ids=[item.id]),
                                                      actor=ctx.actor, retro_run_id=ctx.run_id, detail_suffix=suffix)
            target['existing_id'] = finding.id
            if created:
                ctx.stage(audit)
        return f'malicious-run:{ctx.run_id}'

    def undo(self, session, item, run_item, ctx):
        """Withdraw the findings this run opened for the component row, unless a person decided about one since (then
        it is theirs, and the item is skipped). One withdrawn already counts as reversed."""
        from services.retro_service import decided_since
        reversed_all = True
        for row in mal.findings_opened_by_run(session, ctx.run_id, run_item.finding_id):
            if row.derived_kind == mal.KIND_WITHDRAWN:
                continue
            if decided_since(session, row.id, run_item.applied_at):
                reversed_all = False
                continue
            for entry in mal.withdraw(session, row, actor=ctx.actor, actor_email=mal.SYSTEM_ACTOR_EMAIL,
                                      actor_name=mal.SYSTEM_ACTOR_NAME,
                                      reason=f'Retroactive run #{ctx.run_id} undone by {ctx.admin_email}.'):
                ctx.stage(entry)
        return reversed_all

    def after_commit(self, component_ids):
        """The projects of the findings a batch opened get their e-mail and chat message (once per finding and day),
        and the issue sync runs for them."""
        from flask import current_app
        from models import db
        from utils.async_sync import trigger_finding_sync
        finding_ids = mal.findings_opened_today_for(db.session, component_ids)
        if finding_ids:
            mal.notify(db.session, finding_ids, dojo_service=current_app.config.get('DOJO_SERVICE'))
        for finding_id in finding_ids:
            trigger_finding_sync(finding_id)
