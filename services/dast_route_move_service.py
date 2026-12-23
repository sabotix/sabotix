"""DAST-02 part 3: move the findings a rule covers now, with their history, and undo it (internal plan DAST-02).

A rule routes the uploads after it (DAST-01). Moving brings the findings already uploaded to where the rule says:

- **Which** (K4a): every DAST finding of the Product whose URL's longest matching rule is this rule and that is not
  in its target yet, open and closed: the unrouted ones, and those a shorter rule sent elsewhere. The same `match_key`
  the import uses, so the first import after a move leaves them where they are. A finding without a URL never moves.
- **How** (K3a): the rows move, never copied, so the id and everything hanging off it (notes, triage, risk acceptance,
  issue links, AI reviews, SLA dates) go along. Each source test gets a **twin** in the target Project's environment of
  the same name: the same stream identity and run position (scanner, title, service, branch, scan date, build,
  commit, created), plus an import row that carries the source run's position (the one DAST-01 would have written
  for a routed run), so the importer's run ordering reads the twin as that run and not as a newer one.
- **Collisions** (K5a): an identity already open (the robust definition) in the target stream moves too and is
  counted; the next import keeps one and closes the other, as stream adoption does.
- Priorities are recomputed for the target Project (its business context may differ); SLA dates stay; no
  notification and no AI review. Each moved finding gets a timeline row (K7a); the move gets an audit row.
- **Locks** (`lock_move`), in the import's order (rule rows, environment names, streams): an existing rule's row; the
  name lock of every target environment the move may create; then the Product's DAST streams and the twin streams,
  in `hold_stream_locks`' fixed order. All of them before the rule is written (`save_rule`), because writing it
  takes a key-share lock on the target Project's row, which an import's commit barrier waits for. The rule, the move
  and the audit rows commit once.
- A twin's import row is bookkeeping for run ordering, not a scan: readers of scan events leave it out
  (`NativeTestImport.is_scan`).
- **Undo** (K6a): the findings go back to their tests with their marks, the twins go, the rule is disabled. Refused
  once the target stream has had an import since the move (that scan's decisions stand on the move), once a stream
  the findings came from has (its newer run decided on those identities without them, and may hold fresh copies),
  once a finding has moved again, or once a test it came from was deleted.
- **A scan, by hand (DAST-07)**, further down: every finding of one scan stream moves to another Project of the SAME
  Product, with no rule (`kind` 'scan', `route_id` NULL). Same twins, locks, timeline, audit and undo.
"""
from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Optional

from flask_babel import gettext

from services import dast_route_service as routing
from services.dast_route_service import DastRouteError

#: `n_dast_route_move.kind` (migration 264).
KIND_RULE = 'rule'
KIND_SCAN = 'scan'
#: What a scan move's `rule_label` starts with (the stream follows); stored text, English like the timeline notes.
SCAN_MOVE_LABEL = 'scan moved by hand'
#: The findings a preview lists by name; the rest are counted.
PREVIEW_SAMPLE = 5
_SEVERITY_ORDER = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4, 'informational': 4}
#: Why an import row of a twin closed nothing: it carries a run position, it is not a scan (500 characters at most).
TWIN_IMPORT_REASON = 'dast_route_move: this row carries the moved run\'s position; no scan was imported'


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


@dataclass
class Candidate:
    finding_id: int
    test_id: int
    project_id: int
    project: str
    environment: str
    stream: str
    tool_id: Optional[int]
    title: str
    severity: str
    path: str
    hash_code: Optional[str]
    open: bool
    state: Optional[str]
    route_id: Optional[int]
    reason: Optional[str]


@dataclass
class MovePlan:
    """What moving a rule's findings would do; `candidates` is the set the move writes."""
    rule: object
    target_project_id: int
    target: str
    target_excluded: bool
    candidates: list = field(default_factory=list)
    collisions: int = 0
    no_url: int = 0
    longer_rules: list = field(default_factory=list)
    #: DAST-07: a whole scan moved by hand (`plan_scan_move`): `rule` is None and these describe it.
    kind: str = 'rule'
    stream: str = ''
    source_project: str = ''
    source_environment: str = ''
    source_environment_id: Optional[int] = None
    target_environment: str = ''
    test_count: int = 0
    hosts: list = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.candidates)

    def sources(self) -> list:
        """Rows for the preview: where the findings are now and why, with open and closed counts."""
        rows = {}
        for c in self.candidates:
            row = rows.setdefault((c.project, c.environment, c.stream, _why_key(c)),
                                  {'project': c.project, 'environment': c.environment, 'stream': c.stream,
                                   'why': _why_key(c), 'open': 0, 'closed': 0})
            row['open' if c.open else 'closed'] += 1
        return sorted(rows.values(), key=lambda r: (r['project'], r['environment'], r['stream'], str(r['why'])))

    def sample(self) -> list:
        ordered = sorted(self.candidates, key=lambda c: (not c.open, _SEVERITY_ORDER.get((c.severity or '').lower(), 9),
                                                         c.finding_id))
        return ordered[:PREVIEW_SAMPLE]


def _why_key(c: Candidate):
    """('unrouted', reason) / ('routed', rule label or None) / ('unmarked', None): the preview words it."""
    if c.state == 'unrouted':
        return ('unrouted', c.reason)
    if c.state == 'routed':
        return ('routed', c.route_id)
    return ('unmarked', None)


def _is_open(row) -> bool:
    return bool(row.active and row.mitigated is None and not row.false_p and not row.duplicate
                and not row.out_of_scope and not row.risk_accepted)


def draft_rule(host, path_prefix, target_project_id, route_id=None):
    """A rule as the form holds it, for the preview: the shape `match_key` reads."""
    return SimpleNamespace(id=route_id, host=host, path_prefix=path_prefix, target_project_id=target_project_id,
                           enabled=True)


def _dast_tools(session, product_id) -> list:
    """The routed scanners (`is_routed_scanner`) that have a test in the Product."""
    from models.native import NativeEnvironment, NativeProject, NativeScanTool, NativeTest
    tool_ids = (session.query(NativeTest.scan_tool_id)
                .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                .join(NativeProject, NativeEnvironment.product_id == NativeProject.id)
                .filter(NativeProject.prod_type_id == product_id, NativeTest.scan_tool_id.isnot(None)).distinct())
    tools = session.query(NativeScanTool).filter(NativeScanTool.id.in_(tool_ids.scalar_subquery())).all()
    return sorted((tool for tool in tools if routing.is_routed_scanner(tool)), key=lambda tool: tool.id)


def _dast_tool_ids(session, product_id) -> list:
    return [tool.id for tool in _dast_tools(session, product_id)]


def plan_move(session, product_id, rule, *, streams=None) -> MovePlan:
    """The findings moving `rule` would move now. `rule` is saved (the move) or a `draft_rule` (the preview); the
    Product's other enabled rules compete with it by the longest prefix, as in an import.

    `streams`: the stream lock names (`stream_lock_name`) the move holds; only findings of those streams are taken.
    A stream that appeared after the move listed them is left for the next move. None (the preview): every stream.
    """
    from sqlalchemy import String, cast, or_
    from models.native import NativeEnvironment, NativeFinding, NativeProject, NativeTest
    from services.project_policy_service import ProjectPolicyService
    from services.scan_stream_service import StreamKey, stream_lock_name

    target = session.get(NativeProject, rule.target_project_id)
    plan = MovePlan(rule=rule, target_project_id=rule.target_project_id, target=target.name if target else '',
                    target_excluded=bool(ProjectPolicyService.evaluate_project_id(
                        session, rule.target_project_id).is_excluded))
    others = [r for r in routing.routes_for_product(session, product_id) if r.id != rule.id]
    rules = others + [rule]
    plan.longer_rules = sorted(f'{r.path_prefix}' for r in others if r.host == rule.host
                               and len(r.path_prefix) > len(rule.path_prefix)
                               and routing.prefix_covers(rule.path_prefix, r.path_prefix))
    plan.no_url = routing.unrouted_overview(session, product_id, with_closed=False)['reasons']['no_url']
    tools = _dast_tools(session, product_id)
    tool_ids = [tool.id for tool in tools]
    if not tool_ids:
        return plan
    host_only_ids = {tool.id for tool in tools if routing.is_host_only_scanner(tool)}   # DAST-18
    bare = rule.host.split(':')[0]
    rows = (session.query(NativeFinding.id, NativeFinding.test_id, NativeFinding.file_path, NativeFinding.dast_evidence,
                          NativeFinding.title, NativeFinding.severity, NativeFinding.hash_code, NativeFinding.active,
                          NativeFinding.mitigated, NativeFinding.false_p, NativeFinding.duplicate,
                          NativeFinding.out_of_scope, NativeFinding.risk_accepted, NativeFinding.dast_route_state,
                          NativeFinding.dast_route_id, NativeFinding.dast_unrouted_reason,
                          NativeProject.id.label('project_id'), NativeProject.name.label('project'),
                          NativeEnvironment.name.label('environment'), NativeTest.environment_id,
                          NativeTest.scan_tool_id, NativeTest.title.label('test_title'), NativeTest.service)
            .join(NativeTest, NativeFinding.test_id == NativeTest.id)
            .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
            .join(NativeProject, NativeEnvironment.product_id == NativeProject.id)
            .filter(NativeProject.prod_type_id == product_id, NativeTest.scan_tool_id.in_(tool_ids),
                    NativeProject.id != rule.target_project_id,
                    or_(NativeFinding.file_path.icontains(bare, autoescape=True),
                        cast(NativeFinding.dast_evidence, String).icontains(bare, autoescape=True)))
            .order_by(NativeFinding.id).all())
    for row in rows:
        if row.scan_tool_id in host_only_ids:
            # DAST-18: Nessus and OpenVAS findings have a host, no path: only a host-wide rule on it takes them.
            key = routing.host_only_key(routing._UrlFields(row.dast_evidence, row.file_path))
            if key is None or routing.match_host(rules, key[0]) is not rule:
                continue
            key = (key[0], row.file_path or '')
        else:
            url = routing.finding_url(routing._UrlFields(row.dast_evidence, row.file_path))
            key = routing.url_parts(url) if url else None
            if key is None or routing.match_key(rules, key) is not rule:
                continue
        if streams is not None and stream_lock_name(StreamKey(row.environment_id, row.scan_tool_id, row.test_title,
                                                              row.service, None)) not in streams:
            continue
        plan.candidates.append(Candidate(
            finding_id=row.id, test_id=row.test_id, project_id=row.project_id, project=row.project,
            environment=row.environment, stream=' / '.join(p for p in (row.test_title, row.service) if p) or '—',
            tool_id=row.scan_tool_id, title=row.title or '', severity=row.severity or '', path=key[1],
            hash_code=row.hash_code, open=_is_open(row), state=row.dast_route_state, route_id=row.dast_route_id,
            reason=row.dast_unrouted_reason))
    plan.collisions = count_collisions(session, plan.candidates, rule.target_project_id)
    return plan


def count_collisions(session, candidates, target_project_id, *, target_environment_id=None) -> int:
    """K5: identities open both in what moves and in the target stream it lands in (the live stream: branch is not
    part of it). Open is the robust definition on both sides: a risk-accepted or false-positive copy in the target is
    not a second open finding. The target environment is the one of the same name in `target_project_id`, or
    `target_environment_id` (DAST-07: a chosen one)."""
    from models.native import NativeEnvironment, NativeFinding, NativeTest
    from services.findings_service import FindingsService
    from services.scan_stream_service import StreamKey

    collisions = 0
    moving = {}
    for c in candidates:
        if c.open and c.hash_code:
            moving.setdefault((c.environment, c.test_id), set()).add(c.hash_code)
    streams = {}
    for (environment, test_id), hashes in moving.items():
        test = session.get(NativeTest, test_id)
        streams.setdefault((environment, test.scan_tool_id, test.title, test.service), set()).update(hashes)
    for (environment, tool_id, title, service), hashes in streams.items():
        if target_environment_id is not None:
            env = session.get(NativeEnvironment, target_environment_id)
        else:
            env = (session.query(NativeEnvironment).filter(NativeEnvironment.product_id == target_project_id,
                                                           NativeEnvironment.name == environment).first())
        if env is None:
            continue
        there = {h for (h,) in session.query(NativeFinding.hash_code)
                 .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                 .filter(*StreamKey(env.id, tool_id, title, service, None).filters(include_branch=False),
                         FindingsService._robust_active_filter(), NativeFinding.hash_code.in_(hashes)).distinct()}
        collisions += len(there)
    return collisions


def rule_label(route) -> str:
    return f'{route.host}{route.path_prefix or "/"}'


def _product_stream_keys(session, product_id, tool_ids) -> list:
    from models.native import NativeEnvironment, NativeProject, NativeTest
    from services.scan_stream_service import StreamKey
    rows = (session.query(NativeTest.environment_id, NativeTest.scan_tool_id, NativeTest.title, NativeTest.service,
                          NativeTest.branch_tag)
            .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
            .join(NativeProject, NativeEnvironment.product_id == NativeProject.id)
            .filter(NativeProject.prod_type_id == product_id, NativeTest.scan_tool_id.in_(tool_ids or [-1]))
            .distinct().all())
    return [StreamKey(*row) for row in rows]


@dataclass
class MoveLocks:
    """What `lock_move` holds for a move into `target_project_id`: the Product's DAST streams, their twins, and the
    target's environments of the source names as read under the name locks."""
    target_project_id: int
    keys: list = field(default_factory=list)
    twin_keys: list = field(default_factory=list)
    target_envs: dict = field(default_factory=dict)

    @property
    def streams(self) -> set:
        from services.scan_stream_service import stream_lock_name
        return {stream_lock_name(key) for key in self.keys}


def lock_move(session, product_id, target_project_id, *, route_id=None) -> MoveLocks:
    """Take every lock a move into `target_project_id` needs, in the order a routed import takes its own: the rule row
    (when saving the existing rule `route_id`; the import reads the rules FOR SHARE first), the name lock of each
    target environment the move may create (`lock_environment_names`, sorted), then the Product's DAST streams and
    their twins (`hold_stream_locks`' order). Transaction-scoped: held until the caller commits.

    Taken before the rule is written (`save_rule`): writing it checks its foreign key, which takes a key-share lock on
    the target Project's row, and an import takes FOR UPDATE on that row at its commit barrier, after its stream locks
    (`ProjectPolicyService.lock_and_evaluate_project`). A move holding that key share while it waited for the name or
    stream locks the import holds would deadlock with it (DAST-02 review).
    """
    from models.native import NativeDastRoute, NativeEnvironment
    from services.scan_stream_service import StreamKey, hold_stream_locks, lock_environment_names

    if route_id is not None:
        (session.query(NativeDastRoute).filter(NativeDastRoute.id == route_id).with_for_update()
         .populate_existing().first())
    keys = _product_stream_keys(session, product_id, _dast_tool_ids(session, product_id))
    if not keys:
        return MoveLocks(target_project_id)
    # The twins' streams: the target's environments of the source names. A missing one is created by the move, and
    # only under its name lock, so every such name is locked now, before the stream locks; the target is read again
    # under those locks, since an import may have created one meanwhile.
    env_names = dict(session.query(NativeEnvironment.id, NativeEnvironment.name).filter(
        NativeEnvironment.id.in_({key.environment_id for key in keys})).all())
    names = set(env_names.values())

    def target_environments():
        found = {}
        for env in (session.query(NativeEnvironment)
                    .filter(NativeEnvironment.product_id == target_project_id, NativeEnvironment.name.in_(names))
                    .order_by(NativeEnvironment.id)):
            found.setdefault(env.name, env)
        return found

    lock_environment_names(session, [(target_project_id, name) for name in names - set(target_environments())])
    target_envs = target_environments()
    twin_keys = [StreamKey(target_envs[env_names[key.environment_id]].id, key.scan_tool_id, key.test_title,
                           key.service, key.branch_tag)
                 for key in keys if env_names.get(key.environment_id) in target_envs]
    with hold_stream_locks(session, *keys, *twin_keys):
        pass        # pg_advisory_xact_lock: the transaction keeps them; execute_move takes them again at once
    return MoveLocks(target_project_id, keys, twin_keys, target_envs)


def save_rule(session, product_id, *, host, path_prefix, target_project_id, enabled=True, route_id=None, move=False,
              actor=None, via=None):
    """Save a rule from the routing page and, with `move`, move the findings it covers now: (route, the
    NativeDastRouteMove or None). With `move` the move's locks come first (`lock_move`), then the rule row, then the
    findings. Flushes, commits nothing: the caller commits once. `via`: the suggestion the form came from (DAST-04),
    for the audit detail."""
    locks = lock_move(session, product_id, target_project_id, route_id=route_id) if move else None
    route = routing.save_route(session, product_id=product_id, host=host, path_prefix=path_prefix,
                               target_project_id=target_project_id, enabled=enabled, route_id=route_id, actor=actor,
                               via=via)
    return route, (execute_move(session, product_id, route, actor=actor, locks=locks) if move else None)


def execute_move(session, product_id, route, *, actor=None, locks=None):
    """Move what `plan_move` finds for the saved, enabled `route`; returns the NativeDastRouteMove, or None when
    nothing moves. Flushes, commits nothing: the caller commits the rule and the move together.

    `locks`: what `lock_move` took for this move before the rule row was written (`save_rule`); None takes them now,
    for a caller that wrote nothing referencing the target Project first. A routed import creates a target environment
    under the same name lock (`scan_stream_service.get_or_create_environment`) before its stream locks, so the two
    never create one each. Only findings of the locked streams move (`plan_move(streams=)`).
    """
    from models.native import NativeProject
    from services.scan_stream_service import hold_stream_locks

    if not route.enabled:
        raise DastRouteError(gettext('A disabled rule moves nothing. Enable it to move its findings.'))
    target = session.get(NativeProject, route.target_project_id)
    if locks is None or locks.target_project_id != target.id:
        locks = lock_move(session, product_id, target.id)
    if not locks.keys:
        return None
    target_envs = dict(locks.target_envs)
    with hold_stream_locks(session, *locks.keys, *locks.twin_keys):
        plan = plan_move(session, product_id, route, streams=locks.streams)
        if plan.target_excluded:
            raise DastRouteError(gettext('%(project)s is excluded from scans, so nothing can be moved into it.',
                                         project=target.name))
        if not plan.candidates:
            return None
        move = _apply_move(session, product_id, target, plan, target_envs, rule=route, actor=actor)
    return move


def _apply_move(session, product_id, target, plan, target_envs, *, rule=None, actor=None,
                target_environment=None, label_text=None):
    """Write a move of `plan.candidates` into `target`: the move row, a twin test per source test (in the target's
    environment of the source's name, or in `target_environment`), an import row carrying the source run's position,
    the items, a timeline note per finding, the findings' new test, the priorities and the audit row. The caller holds
    the locks and commits. `rule`: the routing rule (DAST-02: the findings are marked routed by it); None for a scan
    moved by hand (DAST-07: the findings keep their routing marks, `route_id` stays NULL)."""
    from models.native import (NativeDastRouteMove, NativeDastRouteMoveItem, NativeFinding, NativeNote, NativeTest,
                               NativeTestImport)
    from services.scan_stream_service import get_or_create_environment
    from utils.audit import log_action, principal_label

    by_hand = rule is None
    label = principal_label(actor)[:255] if actor is not None else None
    move = NativeDastRouteMove(product_id=product_id, route_id=None if by_hand else rule.id,
                               rule_label=(label_text if by_hand else rule_label(rule))[:1300],
                               target_project_id=target.id, finding_count=plan.count,
                               collisions=plan.collisions, created_by=label, created_at=_now(),
                               kind=KIND_SCAN if by_hand else KIND_RULE)
    session.add(move)
    session.flush()
    by_test = {}
    for c in plan.candidates:
        by_test.setdefault(c.test_id, []).append(c)
    sources = Counter()
    twins = {}
    for test_id in sorted(by_test):
        source = session.get(NativeTest, test_id)
        env_name = source.environment.name
        env = target_environment or target_envs.get(env_name)
        if env is None:
            # Its name lock is held since before the stream locks (a locked stream's environment name).
            env, _created = get_or_create_environment(session, target.id, env_name)
            target_envs[env_name] = env
        twin = NativeTest(environment_id=env.id, scan_tool_id=source.scan_tool_id, title=source.title,
                          version=source.version, service=source.service, branch_tag=source.branch_tag,
                          commit_hash=source.commit_hash, build_id=source.build_id, scan_date=source.scan_date,
                          tags=list(source.tags or []), created=source.created)
        session.add(twin)
        session.flush()
        twins[test_id] = twin.id
        last = (session.query(NativeTestImport).filter(NativeTestImport.test_id == source.id)
                .order_by(NativeTestImport.created.desc(), NativeTestImport.id.desc()).first())
        if last is not None:
            session.add(NativeTestImport(
                test_id=twin.id, created=last.created, status=last.status, findings_new=0, findings_closed=0,
                findings_reactivated=0, findings_untouched=0, close_skip_reason=TWIN_IMPORT_REASON,
                import_channel=last.import_channel, initiator_type=last.initiator_type,
                initiator_user_id=last.initiator_user_id, initiator_name=last.initiator_name,
                initiator_email=last.initiator_email, executor_name=last.executor_name,
                parent_import_id=last.id, routing={'dast_route_move': move.id}))
        moved_ids = [c.finding_id for c in by_test[test_id]]
        by = f', by {label}' if label else ''
        how = (f'with its scan {plan.stream}, by hand' if by_hand
               else f'by the DAST routing rule {rule_label(rule)}')
        for c in by_test[test_id]:
            session.add(NativeDastRouteMoveItem(move_id=move.id, finding_id=c.finding_id, source_test_id=test_id,
                                                twin_test_id=twin.id, prev_state=c.state,
                                                prev_route_id=c.route_id, prev_reason=c.reason))
            session.add(NativeNote(
                finding_id=c.finding_id, author_id=None, private=False, date=_now(),
                entry=(f'Moved from {c.project} › {env_name} to {target.name} › {env.name} {how} '
                       f'(move {move.id}{by}).')))
            sources[c.project_id] += 1
        values = {NativeFinding.test_id: twin.id}
        if not by_hand:
            values.update({NativeFinding.dast_route_state: 'routed', NativeFinding.dast_route_id: rule.id,
                           NativeFinding.dast_unrouted_reason: None})
        session.query(NativeFinding).filter(NativeFinding.id.in_(moved_ids)).update(
            values, synchronize_session=False)
    session.flush()
    _recompute(session, target, [c.finding_id for c in plan.candidates])
    detail = {'move_id': move.id, 'target_project_id': target.id, 'findings': plan.count,
              'collisions': plan.collisions, 'from_projects': {str(k): v for k, v in sorted(sources.items())},
              'twin_tests': {str(k): v for k, v in sorted(twins.items())}}
    if by_hand:
        log_action('dast_scan_move', target_type='scan_stream', target_id=f'env:{plan.source_environment_id}',
                   detail=json.dumps(dict(detail, stream=plan.stream, kind=KIND_SCAN), sort_keys=True),
                   session=session, commit=False, actor=actor)
    else:
        log_action('dast_route_move', target_type='dast_route', target_id=str(rule.id),
                   detail=json.dumps(dict(detail, rule=rule_label(rule)), sort_keys=True),
                   session=session, commit=False, actor=actor)
    return move


def _recompute(session, project, finding_ids):
    """Priorities for the findings' new Project; their SLA dates stay as they were (the plan's rule)."""
    from models.native import NativeFinding
    from services.priority_service import (PriorityService, _env_score, bulk_lookup_vuln_intel,
                                           recompute_finding_priority)
    from services.advisory_identity import effective_cve
    if not finding_ids:
        return
    engine = PriorityService(session=session).get_engine_for_product(project.id)
    env_score = _env_score(project)
    sla_cache = {}
    for start in range(0, len(finding_ids), 500):
        batch = session.query(NativeFinding).filter(NativeFinding.id.in_(finding_ids[start:start + 500])).all()
        intel = bulk_lookup_vuln_intel(effective_cve(f) for f in batch)
        for finding in batch:
            sla = finding.sla_expiration_date
            recompute_finding_priority(finding, project, session, vuln_intel_map=intel, env_score=env_score,
                                       engine=engine, sla_cache=sla_cache)
            finding.sla_expiration_date = sla
        session.flush()


# -- undo ---------------------------------------------------------------------------------------------------------------

def moves_for_route(session, route_id, limit=5) -> list:
    from models.native import NativeDastRouteMove
    return (session.query(NativeDastRouteMove).filter(NativeDastRouteMove.route_id == route_id)
            .order_by(NativeDastRouteMove.created_at.desc(), NativeDastRouteMove.id.desc()).limit(limit).all())


def undo_blocker(session, move) -> Optional[str]:
    """Why `move` cannot be undone, in the reader's language; None when it can."""
    from models.native import NativeDastRouteMoveItem, NativeFinding, NativeTest, NativeTestImport
    from services.scan_stream_service import stream_key_of, stream_lock_name
    if move.undone_at is not None:
        return gettext('This move was undone.')
    items = session.query(NativeDastRouteMoveItem).filter(NativeDastRouteMoveItem.move_id == move.id).all()
    if not items:
        return gettext('The findings of this move were deleted.')
    if any(item.source_test_id is None or item.twin_test_id is None for item in items):
        return gettext('A scan these findings came from was deleted, so there is nowhere to return them.')
    here = dict(session.query(NativeFinding.id, NativeFinding.test_id)
                .filter(NativeFinding.id.in_([item.finding_id for item in items])).all())
    if any(here.get(item.finding_id) != item.twin_test_id for item in items):
        return gettext('Some of these findings have moved again since. Undo that move first.')

    def scanned_since(test):
        """A scan (not a move's twin row) in `test`'s live stream after the move."""
        return (session.query(NativeTestImport.id).join(NativeTest, NativeTestImport.test_id == NativeTest.id)
                .filter(*stream_key_of(test).filters(include_branch=False),
                        NativeTestImport.created > move.created_at, NativeTestImport.is_scan()).first()) is not None

    for twin in session.query(NativeTest).filter(NativeTest.id.in_({item.twin_test_id for item in items})):
        if scanned_since(twin):
            return gettext('%(project)s has been scanned since the move, and that scan built on it. The move can '
                           'no longer be undone.', project=move.target_project.name)
    # A stream the findings came from, scanned again since (its rule disabled, say): that run decided on these
    # identities without them and may hold fresh copies, so they cannot go back beside it.
    streams_seen = set()
    for source in (session.query(NativeTest).filter(NativeTest.id.in_({item.source_test_id for item in items}))
                   .order_by(NativeTest.id)):
        stream = stream_lock_name(stream_key_of(source))
        if stream in streams_seen:
            continue
        streams_seen.add(stream)
        if scanned_since(source):
            return gettext('%(project)s, where these findings came from, has been scanned since the move. The move '
                           'can no longer be undone.', project=source.environment.product.name)
    return None


def undo_move(session, product_id, move_id, *, actor=None, kind=KIND_RULE):
    """Return a move's findings to their tests with their marks, remove its twins and disable its rule (a scan move has
    none). Refused with the reason (`undo_blocker`) under the same locks as the move. Commits nothing. `kind`: the
    kind of move the caller may undo; a move of the other kind does not exist for it (a rule's page never undoes a
    scan moved by hand, whose right is the two Projects')."""
    from models.native import (NativeDastRoute, NativeDastRouteMove, NativeDastRouteMoveItem, NativeFinding,
                               NativeNote, NativeProject, NativeTest, NativeTestImport)
    from services.scan_stream_service import hold_stream_locks, stream_key_of
    from utils.audit import log_action, principal_label

    move = session.get(NativeDastRouteMove, move_id)
    if move is None or move.product_id != product_id or move.kind != kind:
        raise DastRouteError(gettext('The move does not exist.'))
    # The rule row first, as the import takes it (DAST-02 part 2), then the streams.
    route = (session.query(NativeDastRoute).filter(NativeDastRoute.id == move.route_id).with_for_update().first()
             if move.route_id is not None else None)
    items = session.query(NativeDastRouteMoveItem).filter(NativeDastRouteMoveItem.move_id == move.id).all()
    test_ids = {item.source_test_id for item in items} | {item.twin_test_id for item in items}
    keys = [stream_key_of(test) for test in session.query(NativeTest).filter(NativeTest.id.in_(test_ids - {None}))]
    with hold_stream_locks(session, *keys):
        blocker = undo_blocker(session, move)
        if blocker is not None:
            raise DastRouteError(blocker)
        existing_routes = {rid for (rid,) in session.query(NativeDastRoute.id).filter(
            NativeDastRoute.id.in_({item.prev_route_id for item in items} - {None}))}
        label = principal_label(actor)[:255] if actor is not None else None
        by_source = {}
        for item in items:
            finding = session.get(NativeFinding, item.finding_id)
            finding.test_id = item.source_test_id
            finding.dast_route_state = item.prev_state
            finding.dast_route_id = item.prev_route_id if item.prev_route_id in existing_routes else None
            finding.dast_unrouted_reason = item.prev_reason
            by_source.setdefault(item.source_test_id, []).append(item.finding_id)
            what = (f'Move {move.id} ({move.rule_label})' if move.kind == KIND_SCAN
                    else f'Move {move.id} by the DAST routing rule {move.rule_label}')
            session.add(NativeNote(finding_id=item.finding_id, author_id=None, private=False, date=_now(),
                                   entry=(f'{what} was undone; the finding is back where it was'
                                          + (f' (by {label})' if label else '') + '.')))
        session.flush()
        twins = {item.twin_test_id for item in items}
        session.query(NativeTestImport).filter(NativeTestImport.test_id.in_(twins)).delete(synchronize_session=False)
        for twin in session.query(NativeTest).filter(NativeTest.id.in_(twins)).all():
            session.delete(twin)
        move.undone_at, move.undone_by = _now(), label
        session.flush()
        for test_id, finding_ids in by_source.items():
            project = session.get(NativeTest, test_id).environment.product
            _recompute(session, project, finding_ids)
        log_action('dast_scan_move_undo' if move.kind == KIND_SCAN else 'dast_route_move_undo',
                   target_type='scan_stream' if move.kind == KIND_SCAN else 'dast_route',
                   target_id=f'move:{move.id}' if move.kind == KIND_SCAN else str(move.route_id or ''),
                   detail=json.dumps({'move_id': move.id, 'rule': move.rule_label, 'findings': len(items)},
                                     sort_keys=True),
                   session=session, commit=False, actor=actor)
    if route is not None and route.enabled:
        routing.save_route(session, product_id=product_id, host=route.host, path_prefix=route.path_prefix,
                           target_project_id=route.target_project_id, enabled=False, route_id=route.id, actor=actor)
    return move


# -- DAST-07: a whole scan, by hand, to another Project of the same Product ----------------------------------------------
#
# A scan is one live stream: the environment, scanner, title and service every upload of it shares (the branch is
# provenance, not identity; `DedupService.scan_stream_filters`). Native imports make a test per upload and leave each
# finding on the test it first appeared in, so the scan's findings are spread over all of the stream's tests: the move
# takes every finding of every test of the stream, whatever its state or its scanner. Without a rule (`route_id` NULL)
# it is the DAST-02 move otherwise: twins, run position, timeline notes, audit, priorities, the move lock, undo until
# the next scan of either side.

def stream_tests(session, test) -> list:
    """Every test of `test`'s live stream, oldest first."""
    from models.native import NativeTest
    from services.scan_stream_service import stream_key_of
    return (session.query(NativeTest).filter(*stream_key_of(test).filters(include_branch=False))
            .order_by(NativeTest.id).all())


def stream_label(test) -> str:
    return ' / '.join(p for p in (test.title, test.service) if p) or '—'


def scan_move_targets(session, source_project) -> list:
    """The Projects a scan of `source_project` may move to: the others of its Product, by name. None for a Project in
    no Product (nothing is "the same Product" then)."""
    from models.native import NativeProject
    if source_project is None or source_project.prod_type_id is None:
        return []
    return (session.query(NativeProject)
            .filter(NativeProject.prod_type_id == source_project.prod_type_id, NativeProject.id != source_project.id)
            .order_by(NativeProject.name).all())


def check_scan_move_target(source_project, target_project):
    """The same-Product rule, enforced here for every caller: raises `DastRouteError` unless `target_project` is
    another Project of `source_project`'s Product. A Project in no Product has no sibling."""
    if source_project is None or target_project is None:
        raise DastRouteError(gettext('The Project does not exist.'))
    if source_project.prod_type_id is None:
        raise DastRouteError(gettext('%(project)s belongs to no Product, so its scans cannot be moved.',
                                     project=source_project.name))
    if target_project.id == source_project.id:
        raise DastRouteError(gettext('Choose another Project: the scan is already in %(project)s.',
                                     project=source_project.name))
    if target_project.prod_type_id != source_project.prod_type_id:
        raise DastRouteError(gettext('A scan moves only between Projects of the same Product. %(project)s is in '
                                     'another Product.', project=target_project.name))


def _chosen_environment(session, target, target_environment_id):
    """The Environment the person chose in `target`, or None for "the one of the same name"."""
    from models.native import NativeEnvironment
    if target_environment_id is None:
        return None
    chosen = session.get(NativeEnvironment, target_environment_id)
    if chosen is None or chosen.product_id != target.id:
        raise DastRouteError(gettext('The Environment does not belong to %(project)s.', project=target.name))
    return chosen


def plan_scan_move(session, source_test, target_project_id, *, target_environment_id=None) -> MovePlan:
    """What moving `source_test`'s whole scan to `target_project_id` would move now; reads only. The preview and the
    move run this same function. `target_environment_id`: an Environment of the target Project to put the scan in;
    None means the one of the same name (created by the move when it is missing)."""
    from models.native import NativeFinding, NativeProject, NativeScanTool
    from services.project_policy_service import ProjectPolicyService

    source_env = source_test.environment
    source_project = source_env.product
    target = session.get(NativeProject, target_project_id)
    check_scan_move_target(source_project, target)
    chosen = _chosen_environment(session, target, target_environment_id)
    tests = stream_tests(session, source_test)
    plan = MovePlan(rule=None, target_project_id=target.id, target=target.name,
                    target_excluded=bool(ProjectPolicyService.evaluate_project_id(session, target.id).is_excluded),
                    kind=KIND_SCAN, stream=stream_label(source_test), source_project=source_project.name,
                    source_environment=source_env.name, source_environment_id=source_env.id,
                    target_environment=chosen.name if chosen is not None else source_env.name,
                    test_count=len(tests))
    tool = session.get(NativeScanTool, source_test.scan_tool_id) if source_test.scan_tool_id else None
    is_url_scan = routing.is_routed_scanner(tool)
    host_only = routing.is_host_only_scanner(tool)   # DAST-18: its host counts for the preview, its path stays the text
    rows = (session.query(NativeFinding.id, NativeFinding.test_id, NativeFinding.file_path, NativeFinding.dast_evidence,
                          NativeFinding.title, NativeFinding.severity, NativeFinding.hash_code, NativeFinding.active,
                          NativeFinding.mitigated, NativeFinding.false_p, NativeFinding.duplicate,
                          NativeFinding.out_of_scope, NativeFinding.risk_accepted, NativeFinding.dast_route_state,
                          NativeFinding.dast_route_id, NativeFinding.dast_unrouted_reason)
            .filter(NativeFinding.test_id.in_([t.id for t in tests] or [-1])).order_by(NativeFinding.id).all())
    hosts = Counter()
    for row in rows:
        path = row.file_path or ''
        if host_only:
            key = routing.host_only_key(routing._UrlFields(row.dast_evidence, row.file_path))
            if key is not None:
                hosts[key[0]] += 1
        elif is_url_scan:
            url = routing.finding_url(routing._UrlFields(row.dast_evidence, row.file_path))
            key = routing.url_parts(url) if url else None
            if key is not None:
                hosts[key[0]] += 1
                path = key[1]
        plan.candidates.append(Candidate(
            finding_id=row.id, test_id=row.test_id, project_id=source_project.id, project=source_project.name,
            environment=source_env.name, stream=plan.stream, tool_id=source_test.scan_tool_id, title=row.title or '',
            severity=row.severity or '', path=path, hash_code=row.hash_code, open=_is_open(row),
            state=row.dast_route_state, route_id=row.dast_route_id, reason=row.dast_unrouted_reason))
    plan.hosts = [host for host, _n in hosts.most_common(3)]
    plan.collisions = count_collisions(session, plan.candidates, target.id,
                                       target_environment_id=chosen.id if chosen is not None else None)
    return plan


def scan_move_locks(session, source_test, target_project_id, *, target_environment_id=None) -> MoveLocks:
    """The locks a scan move needs, in the import's order: the name lock of the target environment the move may create
    (taken before the stream locks, like `lock_move`), then the scan's stream and its twin stream
    (`hold_stream_locks`, which sorts them). Transaction-scoped."""
    from models.native import NativeEnvironment
    from services.scan_stream_service import StreamKey, hold_stream_locks, lock_environment_names, stream_key_of

    key = stream_key_of(source_test)
    name = source_test.environment.name
    if target_environment_id is None:
        def same_name():
            return (session.query(NativeEnvironment).filter(NativeEnvironment.product_id == target_project_id,
                                                            NativeEnvironment.name == name)
                    .order_by(NativeEnvironment.id).first())
        if same_name() is None:
            lock_environment_names(session, [(target_project_id, name)])
        env = same_name()         # read again under the name lock: an import may have created it meanwhile
        envs = {name: env} if env is not None else {}
    else:
        env = session.get(NativeEnvironment, target_environment_id)
        envs = {}
    twin_keys = [StreamKey(env.id, key.scan_tool_id, key.test_title, key.service, key.branch_tag)] if env else []
    with hold_stream_locks(session, key, *twin_keys):
        pass        # the transaction keeps them; execute_scan_move takes them again at once
    return MoveLocks(target_project_id, [key], twin_keys, envs)


def execute_scan_move(session, source_test_id, target_project_id, *, target_environment_id=None, actor=None):
    """Move the whole scan `source_test_id` belongs to into `target_project_id` (same Product, enforced here), with
    every finding's history; returns the NativeDastRouteMove. Raises `DastRouteError` with the reason when it may not,
    or there is nothing to move. Flushes, commits nothing: the caller commits the move and its audit row together, and
    has checked the person's right on both Projects before it calls."""
    from models.native import NativeProject, NativeTest
    from services.scan_stream_service import hold_stream_locks

    test = session.get(NativeTest, source_test_id)
    if test is None:
        raise DastRouteError(gettext('The scan does not exist.'))
    source_project = test.environment.product
    target = session.get(NativeProject, target_project_id)
    check_scan_move_target(source_project, target)
    chosen = _chosen_environment(session, target, target_environment_id)
    locks = scan_move_locks(session, test, target.id, target_environment_id=target_environment_id)
    with hold_stream_locks(session, *locks.keys, *locks.twin_keys):
        plan = plan_scan_move(session, test, target.id, target_environment_id=target_environment_id)
        if plan.target_excluded:
            raise DastRouteError(gettext('%(project)s is excluded from scans, so nothing can be moved into it.',
                                         project=target.name))
        if not plan.candidates:
            raise DastRouteError(gettext('This scan has no findings to move.'))
        return _apply_move(session, source_project.prod_type_id, target, plan, dict(locks.target_envs), actor=actor,
                           target_environment=chosen, label_text=f'{SCAN_MOVE_LABEL}: {plan.stream}')


def scan_moves_for_product(session, product_id, limit=20) -> list:
    from models.native import NativeDastRouteMove
    return (session.query(NativeDastRouteMove)
            .filter(NativeDastRouteMove.product_id == product_id, NativeDastRouteMove.kind == KIND_SCAN)
            .order_by(NativeDastRouteMove.created_at.desc(), NativeDastRouteMove.id.desc()).limit(limit).all())


def move_project_ids(session, move) -> set:
    """The Projects a move touched: its target and, while the source tests exist, the ones the findings left."""
    from models.native import NativeDastRouteMoveItem, NativeEnvironment, NativeTest
    ids = {move.target_project_id}
    rows = (session.query(NativeEnvironment.product_id).distinct()
            .join(NativeTest, NativeTest.environment_id == NativeEnvironment.id)
            .join(NativeDastRouteMoveItem, NativeDastRouteMoveItem.source_test_id == NativeTest.id)
            .filter(NativeDastRouteMoveItem.move_id == move.id).all())
    return ids | {pid for (pid,) in rows if pid is not None}
