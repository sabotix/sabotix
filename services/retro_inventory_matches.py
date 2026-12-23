"""SBOM-01 (Inventory Watch): the findings the kept component inventories call for, as a RETRO-01 kind.

The items are not findings: an item is a component row (`n_scan_component`) of an environment's current inventory
that an advisory with a CVE affects (`inventory_match_service.evaluate`); the run item's `finding_id` holds that row's
id (`load_items`, `lock_items`), exactly as `retro_malicious_packages` does. An item is eligible when at least one
target of the row has no reason against it (`evaluate`'s `reason` is None).

The preview works whatever the switch says. Apply (phase 2) opens the targets through
`inventory_match_service.open_target`, the path the nightly step and the import check use. While
`INVENTORY_MATCH_FINDINGS_ENABLED` is on any run applies; the switch is in the settings fingerprint, so turning it on
(its confirmation gives the dry-run count) and previewing again come first. While it is off, only a run previewed
with a scope (one Project or Environment) applies: the owner's pilot (K13, 2026-10-23). `preview_only` is "an
installation-wide apply is refused" (the switch is off); `preview_only_for(run)` is the per-run answer
`retro_service` asks (`start_apply`, the page): off and no scope on the run. `open_target` itself reads no switch; the
nightly step (`create_findings`) and the import check read it, so a pilot opens nothing for them. The pilot's audit
rows say the switch was off (`apply_note`, the findings' detail suffix). No notification at creation (K2). Undo is `inventory_match_service.withdraw` for the findings this run opened for the
item, unless a person decided about one since.

The preview's figures are the targets themselves (`preview_metrics`): per scanner and ecosystem, how many are held
back and why (stale list, a package only a lock file lists and the installed package list lacks, a scanner that
already reports it, a person's decision, an existing derived finding), how many rows say "all versions" (K4), how many
advisory rows have no CVE (K7), how many versions could not be read, how many were scanned after the advisory
arrived (K12) or were dropped by a scanner (K5 c).

Staged first apply: the preview and the apply take an optional scope, Project ids and/or Environment ids
(`normalize_scope`). Projects give their environments and Environments given are added to them (a union: the ticks add up); the preview then
reads only those environments' lists (`inv.evaluate(environment_ids=...)`), the run's items are only theirs, and the
scope is kept on the run (`metrics_json['scope']`, read again by `before_run` for the apply and by `run_scope`), in the
audit row and in the findings' own audit detail. The apply opens no target outside the scope even if the evaluation
returned one. Nothing selected is "everywhere". The nightly run and the import check have no scope.
"""
from flask_babel import gettext, lazy_gettext, ngettext

from services import inventory_match_service as inv

KIND_KEY = 'inventory_matches'
SAMPLE_SIZE = 20
#: Names a run keeps on its record; the ids are always kept in full.
SCOPE_NAMES_SHOWN = 20


class InventoryMatchKind:
    key = KIND_KEY
    settings_keys = (inv.SETTING_KEY,)
    system_actor_name = inv.SYSTEM_ACTOR_NAME
    uses_memo = True
    #: `retro_service.preview` passes this kind a scope (the staged first apply); other kinds ignore one.
    supports_scope = True

    @property
    def preview_only(self):
        """While the switch is off an installation-wide run only previews (K13: a scoped run may apply, see
        `preview_only_for`)."""
        return not inv.enabled()

    def preview_only_for(self, run):
        """Whether `run` may not be applied: the switch is off and the run was previewed without a scope (K13)."""
        if inv.enabled():
            return False
        from services.retro_service import run_scope
        return not run_scope(run)

    def apply_note(self, run):
        """Plain text for the run's "started" audit row: a pilot run says the switch was off (K13)."""
        if inv.enabled():
            return ''
        return f'{inv.SETTING_KEY} was off: pilot apply for one Project or Environment'

    def switch_off_note(self):
        """The page's line next to the scope picker while the switch is off (empty while it is on)."""
        if inv.enabled():
            return ''
        return gettext('Switch off: apply works for one Project or Environment at a time (pilot)')

    def preview_only_text(self):
        return lazy_gettext('Preview only: Inventory Watch is switched off (Settings → Advisory). Choose a Project or '
                            'an Environment above and preview again to apply to it as a pilot, or turn the switch on '
                            'to apply everywhere.')

    def title(self):
        return lazy_gettext('Inventory Watch: findings from the kept component lists')

    def live_mode(self):
        if inv.enabled():
            return lazy_gettext('On: the nightly run and every import with a component list open them')
        return lazy_gettext('Switch off: nothing is opened, except a pilot apply for one Project or Environment')

    def count_label(self, count):
        return ngettext('package in a component list would get a finding',
                        'packages in component lists would get a finding', count)

    def reason_label(self, code):
        return inv.reason_label(code)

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
        from models.native import NativeTest
        from services import derived_finding_service as derived
        rows = (session.query(NativeScanComponent).filter(NativeScanComponent.id.in_(sorted(ids)))
                .order_by(NativeScanComponent.id).with_for_update().all())
        # The batch's environments' derived stream locks, taken here in environment id order: the items come in
        # component id order, and taking each environment's lock as its first item opens would take them in any order
        # while the batch holds them all until its commit. `open_target` takes them again (re-entrant in one
        # transaction). The nightly creation holds one environment's lock at a time, in the same order.
        environments = sorted({env for (env,) in session.query(NativeTest.environment_id).filter(
            NativeTest.id.in_(sorted({row.test_id for row in rows}))).distinct() if env is not None})
        for environment_id in environments:
            derived._lock_environment(session, environment_id)
        return {row.id: row for row in rows}

    # -- the scope (staged first apply) ---------------------------------------------------------------------------

    @staticmethod
    def normalize_scope(raw):
        """{'project_ids': [...], 'environment_ids': [...]} of sorted unique ints, or None when neither list holds an
        id (no scope: everywhere). Values that are not whole numbers are dropped."""
        def ids(values):
            found = set()
            for value in (values or []):
                try:
                    number = int(value)
                except (TypeError, ValueError):
                    continue
                if number > 0:
                    found.add(number)
            return sorted(found)
        raw = raw or {}
        project_ids, environment_ids = ids(raw.get('project_ids')), ids(raw.get('environment_ids'))
        if not project_ids and not environment_ids:
            return None
        return {'project_ids': project_ids, 'environment_ids': environment_ids}

    @staticmethod
    def scope_environment_ids(session, scope):
        """The environments a scope names: every environment of the chosen Projects plus every chosen Environment (the
        ticks add up, as in the scope control). Sorted; empty when the ids match nothing (then nothing is previewed)."""
        from sqlalchemy import or_
        from models.native import NativeEnvironment
        conditions = []
        if scope.get('project_ids'):
            conditions.append(NativeEnvironment.product_id.in_(scope['project_ids']))
        if scope.get('environment_ids'):
            conditions.append(NativeEnvironment.id.in_(scope['environment_ids']))
        if not conditions:
            return []
        return sorted(env_id for (env_id,) in session.query(NativeEnvironment.id).filter(or_(*conditions)))

    def scope_label(self, scope):
        parts = []
        if scope.get('project_ids'):
            parts.append(ngettext('%(num)s project', '%(num)s projects', len(scope['project_ids'])))
        if scope.get('environment_ids'):
            parts.append(ngettext('%(num)s environment', '%(num)s environments', len(scope['environment_ids'])))
        return ' · '.join(parts)

    def scope_detail(self, scope):
        """The scope as plain text for an audit row (not translated): the ids, and how many environments they resolved
        to."""
        def shown(ids):
            head = ', '.join(str(i) for i in ids[:50])
            return head + (f' (+{len(ids) - 50} more)' if len(ids) > 50 else '')
        text = (f"projects [{shown(scope.get('project_ids') or [])}], "
                f"environments [{shown(scope.get('environment_ids') or [])}]")
        if 'resolved_environments' in scope:
            text += f", resolved to {scope['resolved_environments']} environment(s)"
        return text

    def offerable_environment_ids(self, session):
        """The Environments the page's scope control may offer: the ones that hold a current component list (sorted).
        The Projects offered are the Projects of these. `retro_service.scope_options_for` narrows the
        `options_for` set to them, so the control and the preview's POST check read one object."""
        from services.scan_component_service import current_list_tests
        return sorted(current_list_tests(session))

    def before_run(self, session, ctx):
        """An apply reads the scope the preview recorded on the run, into the memo its `decide` and `apply` share."""
        from models.retro import RetroRun
        from services.retro_service import run_scope
        run = session.get(RetroRun, ctx.run_id)
        scope = run_scope(run) if run is not None else None
        if scope:
            ctx.memo['scope'] = scope

    @classmethod
    def _scope_environments(cls, session, memo):
        """The environment ids of the memo's scope (resolved once), or None when the run has no scope."""
        scope = memo.get('scope')
        if not scope:
            return None
        if 'scope_environments' not in memo:
            memo['scope_environments'] = cls.scope_environment_ids(session, scope)
        return memo['scope_environments']

    def _evaluation(self, session, memo):
        """The evaluation, and {component id: [target]}, read once per preview (or run), for the scope's environments
        when there is one."""
        memo = memo if memo is not None else {}
        if 'result' not in memo:
            memo['result'] = inv.evaluate(session, environment_ids=self._scope_environments(session, memo))
            by_component = {}
            for target in memo['result']['targets'].values():
                # One item per target: its first component row (the same package can be listed by two streams).
                if target['component_ids']:
                    by_component.setdefault(target['component_ids'][0], []).append(target)
            memo['by_component'] = by_component
        return memo

    def candidates(self, session, snapshot, scope=None):
        return sorted(self._evaluation(session, {'scope': scope} if scope else None)['by_component'])

    def decide(self, session, item, snapshot, memo=None):
        memo = self._evaluation(session, memo)
        targets = memo['by_component'].get(item.id)
        if not targets:
            return False, inv.REASON_NOT_MATCHED
        if any(target['reason'] is None for target in targets):
            return True, None
        reasons = {target['reason'] for target in targets}
        return False, next(code for code in inv.REASONS if code in reasons)

    def sample_row(self, item, memo=None):
        from sqlalchemy.orm import object_session
        memo = memo if memo is not None else {}
        targets = memo.get('by_component', {}).get(item.id, [])
        open_ones = [t for t in targets if t['reason'] is None]
        first = open_ones[0] if open_ones else None
        severity, unrated = None, False
        if first:
            # The opening path's own precedence, including internal advisories. One cache for the whole preview.
            severity, _score, unrated = inv.severity_for(
                object_session(item), first['cve'], memo.setdefault('severity_cache', {}),
                first.get('advisory_ids') or ())
        return {'id': item.id, 'no_finding': True, 'severity': severity, 'severity_unrated': unrated,
                'title': (f"{first['name']} {first['version']} ({first['cve']})" if first
                          else f'{item.name} {item.version}'),
                'cves': [t['cve'] for t in open_ones],
                'inventory_date': first['scan_date'].isoformat() if first and first['scan_date'] else None}

    def preview_metrics(self, session, eligible_ids, snapshot, memo):
        from models.native import NativeVulnIntel
        memo = self._evaluation(session, memo)
        targets = list(memo['result']['targets'].values())
        counts = memo['result']['counts']
        new = [t for t in targets if t['reason'] is None]
        by_ecosystem, by_scanner, by_pair, reasons = {}, {}, {}, {}
        for target in new:
            by_ecosystem[target['ecosystem']] = by_ecosystem.get(target['ecosystem'], 0) + 1
            by_scanner[target['scanner']] = by_scanner.get(target['scanner'], 0) + 1
            pair = f"{target['scanner']} | {target['ecosystem']}"
            by_pair[pair] = by_pair.get(pair, 0) + 1
        for target in targets:
            if target['reason']:
                reasons[target['reason']] = reasons.get(target['reason'], 0) + 1
        cves = sorted({t['cve'] for t in new})
        kev = set()
        for start in range(0, len(cves), inv.CHUNK):
            kev.update(cve for (cve,) in session.query(NativeVulnIntel.cve).filter(
                NativeVulnIntel.cve.in_(cves[start:start + inv.CHUNK]), NativeVulnIntel.kev_listed.is_(True)))
        sample = [{'package': t['name'], 'version': t['version'], 'cve': t['cve'], 'ecosystem': t['ecosystem'],
                   'scanner': t['scanner'], 'inventory_date': t['scan_date'].isoformat() if t['scan_date'] else None,
                   'project_id': t['project_id'], 'environment_id': t['environment_id']}
                  for t in sorted(new, key=lambda t: (t['project_id'] or 0, t['name'], t['version'], t['cve']))
                  [:SAMPLE_SIZE]]
        return {
            'scope': self._scope_record(session, memo),
            'eligible': len(new), 'matched': len(targets), 'lists': counts['lists'],
            'projects': len({t['project_id'] for t in new}), 'environments': len({t['environment_id'] for t in new}),
            'by_ecosystem': by_ecosystem, 'by_scanner': by_scanner, 'by_scanner_ecosystem': by_pair,
            'reasons': reasons,
            'stale': reasons.get(inv.REASON_STALE, 0),
            'not_installed': reasons.get(inv.REASON_NOT_INSTALLED, 0),
            'already_reported': reasons.get(inv.REASON_SCANNER_REPORTS, 0),
            'person_decided': reasons.get(inv.REASON_PERSON_DECIDED, 0),
            'already_derived': reasons.get(inv.REASON_EXISTS, 0),
            # SBOM-01-F2 (K4 revised): matches only a row naming no versions would make, and malicious-package
            # records (MAL-01's): counted, never opened.
            'all_versions_row': counts.get('all_versions_row', 0),
            'malicious_package': counts.get('malicious_package', 0),
            'scanner_dropped': sum(1 for t in new if t['scanner_state'] == inv.SCANNER_DROPPED),
            'scanner_ran_after_advisory': sum(1 for t in new if t['scanner_ran_after_advisory']),
            'no_cve': counts['no_cve'], 'version_unreadable': counts['version_unreadable'],
            'kev': sum(1 for t in new if t['cve'] in kev),
            'sample': sample,
        }

    def _scope_record(self, session, memo):
        """What the run keeps of its scope (`metrics_json['scope']`): the ids, how many environments they resolved to,
        and a few names for the page. None for a run without scope."""
        from models.native import NativeEnvironment, NativeProject
        scope = memo.get('scope')
        if not scope:
            return None
        environments = self._scope_environments(session, memo)
        names = {'project_names': [], 'environment_names': []}
        if scope['project_ids']:
            names['project_names'] = [name for (name,) in session.query(NativeProject.name).filter(
                NativeProject.id.in_(scope['project_ids'])).order_by(NativeProject.name).limit(SCOPE_NAMES_SHOWN)]
        if scope['environment_ids']:
            names['environment_names'] = [
                f'{project} / {name}' for name, project in
                session.query(NativeEnvironment.name, NativeProject.name)
                .join(NativeProject, NativeProject.id == NativeEnvironment.product_id)
                .filter(NativeEnvironment.id.in_(scope['environment_ids']))
                .order_by(NativeProject.name, NativeEnvironment.name).limit(SCOPE_NAMES_SHOWN)]
        return dict(scope, resolved_environments=len(environments), **names)

    def metric_lines(self, metrics):
        lines = [
            ngettext('%(num)s finding would be opened', '%(num)s findings would be opened', metrics.get('eligible', 0)),
            gettext('In %(projects)s projects and %(environments)s environments; no notification at creation',
                    projects=metrics.get('projects', 0), environments=metrics.get('environments', 0)),
            gettext('%(num)s of them are in the CISA KEV catalogue', num=metrics.get('kev', 0)),
            gettext('Held back: %(stale)s from a list older than 30 days, %(reported)s already reported by the '
                    "environment's own scan, %(decided)s decided by a person, %(derived)s already derived",
                    stale=metrics.get('stale', 0), reported=metrics.get('already_reported', 0),
                    decided=metrics.get('person_decided', 0), derived=metrics.get('already_derived', 0)),
            gettext('Held back as not installed (only a lock or requirements file lists it): %(num)s',
                    num=metrics.get('not_installed', 0)),
            gettext('Of those that would open: %(dropped)s dropped by a scanner, %(after)s scanned after the advisory '
                    'arrived without confirming it',
                    dropped=metrics.get('scanner_dropped', 0), after=metrics.get('scanner_ran_after_advisory', 0)),
            gettext('Not matched: %(nocve)s advisory matches without a CVE, %(unreadable)s versions that could not be '
                    'read', nocve=metrics.get('no_cve', 0), unreadable=metrics.get('version_unreadable', 0)),
            gettext('Never opened: %(all)s matches only by an advisory row that names no versions, %(mal)s '
                    'malicious-package matches (the malicious package check opens those)',
                    all=metrics.get('all_versions_row', 0), mal=metrics.get('malicious_package', 0)),
        ]
        if metrics.get('scope'):
            lines.insert(0, gettext('Scope: %(scope)s (%(envs)s environments); nothing outside it is opened',
                                    scope=self.scope_label(metrics['scope']),
                                    envs=metrics['scope'].get('resolved_environments', 0)))
        for pair, count in sorted((metrics.get('by_scanner_ecosystem') or {}).items()):
            lines.append(gettext('%(pair)s: %(num)s', pair=pair, num=count))
        for row in metrics.get('sample', []):
            lines.append(gettext('%(package)s %(version)s (%(ecosystem)s) · %(cve)s · list of %(date)s',
                                 package=row['package'], version=row['version'], ecosystem=row['ecosystem'],
                                 cve=row['cve'], date=row.get('inventory_date') or '-'))
        return lines

    def metric_blocks(self, metrics):
        """The preview as small tables for the page (`templates/config/retroactive_actions.html`): what would open, by
        scanner and by ecosystem, what is held back and why, what did not match, and the K4/K5/K12 notes. A block
        is {key, title, rows: [(label, number)]}; empty blocks are left out. `metric_lines` stays the plain-text
        form of the same figures."""
        def pairs(mapping):
            return [(name, count) for name, count in sorted(mapping.items(), key=lambda kv: (-kv[1], kv[0]))]
        m = metrics
        blocks = [
            ('opened', gettext('Would be opened'), [
                (gettext('Findings'), m.get('eligible', 0)),
                (gettext('Projects'), m.get('projects', 0)),
                (gettext('Environments'), m.get('environments', 0)),
                (gettext('In the CISA KEV catalogue'), m.get('kev', 0))]),
            ('scanner', gettext('By scanner'), pairs(m.get('by_scanner') or {})),
            ('ecosystem', gettext('By ecosystem'), pairs(m.get('by_ecosystem') or {})),
            ('held', gettext('Held back'), [
                (inv.reason_label(inv.REASON_STALE), m.get('stale', 0)),
                (gettext('Not installed (lock file only)'), m.get('not_installed', 0)),
                (inv.reason_label(inv.REASON_SCANNER_REPORTS), m.get('already_reported', 0)),
                (inv.reason_label(inv.REASON_PERSON_DECIDED), m.get('person_decided', 0)),
                (inv.reason_label(inv.REASON_EXISTS), m.get('already_derived', 0))]),
            ('flags', gettext('Opened with a note'), [
                (gettext('Dropped by a scanner'), m.get('scanner_dropped', 0)),
                (gettext('Scanned after the advisory arrived, not confirmed'), m.get('scanner_ran_after_advisory', 0))]),
            ('not_matched', gettext('Not matched'), [
                (gettext('Advisory matches without a CVE'), m.get('no_cve', 0)),
                (gettext('Versions that could not be read'), m.get('version_unreadable', 0)),
                (gettext('Advisory row names no versions (never opened)'), m.get('all_versions_row', 0)),
                (gettext('Malicious package records (the malicious package check opens these)'),
                 m.get('malicious_package', 0))]),
        ]
        return [{'key': key, 'title': title, 'rows': rows} for key, title, rows in blocks if rows]

    # -- apply and undo -------------------------------------------------------------------------------------------

    def apply(self, session, item, snapshot, ctx):
        """Open the findings this component row calls for (`open_target`: one already there is reused). Refuses while
        the switch is off and the run has no scope (K13: a scoped run, one Project or Environment, is the pilot)."""
        scope = (getattr(ctx, 'memo', None) or {}).get('scope')
        pilot = not inv.enabled()
        if pilot and not scope:
            raise RuntimeError('INVENTORY_MATCH_FINDINGS_ENABLED is off and the run has no scope')
        memo = self._evaluation(session, ctx.memo)
        suffix = f' Applied by retroactive run #{ctx.run_id}, started by {ctx.admin_email}.'
        if pilot:
            suffix += f' {inv.SETTING_KEY} was off: pilot apply.'
        scope_envs = set(self._scope_environments(session, memo) or [])
        if scope:
            suffix += f' Scope: {self.scope_detail(scope)}.'
        for target in memo['by_component'].get(item.id, []):
            if target['reason'] is not None or target['existing_id'] or not target.get('project_id'):
                continue
            if scope and target['environment_id'] not in scope_envs:
                continue  # a scoped run never opens a finding outside its scope
            finding, created, audit = inv.open_target(session, dict(target, component_ids=[item.id]), actor=ctx.actor,
                                                      retro_run_id=ctx.run_id, detail_suffix=suffix, trigger='retro')
            target['existing_id'] = finding.id
            if created:
                ctx.stage(audit)
        return f'inventory-run:{ctx.run_id}'

    def undo(self, session, item, run_item, ctx):
        """Withdraw the findings this run opened for the component row, unless a person decided about one since (then
        it is theirs, and the item is skipped). One withdrawn already counts as reversed."""
        from services.retro_service import decided_since
        reversed_all = True
        for row in inv.findings_opened_by_run(session, ctx.run_id, run_item.finding_id):
            if row.derived_kind == inv.KIND_WITHDRAWN:
                continue
            if decided_since(session, row.id, run_item.applied_at):
                reversed_all = False
                continue
            for entry in inv.withdraw(session, row, actor=ctx.actor, actor_email=inv.SYSTEM_ACTOR_EMAIL,
                                      actor_name=inv.SYSTEM_ACTOR_NAME,
                                      reason=f'Retroactive run #{ctx.run_id} undone by {ctx.admin_email}.'):
                ctx.stage(entry)
        return reversed_all
