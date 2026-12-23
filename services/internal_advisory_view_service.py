"""INV-03 part 2: what the internal advisory pages read (list, detail, form, preview). Read only.

Plan: internal plan INV-03. The writes are `internal_advisory_service`'s.

**Who sees what.** Staff (`utils.roles.STAFF_ROLES`: admin, sec_admin) write and see every advisory in every state.
A manager (`READ_ALL_ROLES`) reads every advisory. Anyone else sees a **published** advisory only when it affects a
project they hold an explicit grant on (`access_service.granted_project_scope`, the CVP-10 rule for installation-wide
pages: the baseline viewer access is not a grant): a project with an Inventory Watch finding (any state) keyed by the
advisory's `INT-<id>` or its CVE. A draft or a withdrawn advisory is staff and manager only; anything else is a 404.

**Findings of an advisory.** Inventory Watch findings (`derived_kind` `inventory_match`, and `inventory_match_withdrawn`:
the ones an administrator's withdrawal or a RETRO undo took back, which stay the advisory's record) whose uid key (the
CVE slot of `derived:advisory|<key>|...`) is the advisory's id or its CVE, as
`internal_advisory_service._affected_environments` reads them. A CVE an internal advisory shares with a feed record counts that record's findings too: they are the
same vulnerability.

**What closed them** (INV-10). A finding is closed when it is not robust-active. Why: the finding's latest lifecycle
event that is not one of Inventory Watch's information events (`inventory_match_service._INFO_EVENTS`), read in one
window query for the whole advisory (`closure_summary`), inside the same project scope as the counts. An Inventory
Watch closure is told by its actor (`SYSTEM_ACTOR_EMAIL`) and `decision_ref` (`closure_reason`); another automation's
actor, a closure with no event and any event this module does not know are "other"; anyone else's close is a
person's decision, split by what they decided. A withdrawn-kind finding is told by its kind, first: `withdraw` closes an
open one as out of scope under the withdrawing administrator's own actor (the system actor for a RETRO undo) with no
`decision_ref`, and a closed one gets a note only, so no event says "withdrawn"; the kind is the one thing always written.

**Pending matches** (`pending_matches`): the targets `evaluate` would open and has not. It runs the matcher, so the
page does not call it: staff fetch it from a JSON endpoint after the page is drawn.

**Preview.** `preview` runs Inventory Watch's `evaluate` for this advisory's rows only (`advisory_ids`). A draft has no
rows in `n_advisory_intel` yet: they are added in a savepoint, evaluated and rolled back, so nothing is written and no
other session ever sees them. The caller rolls its transaction back after reading.
"""
import logging

from sqlalchemy import func

logger = logging.getLogger(__name__)

#: The list shows at most this many advisories (newest first); an installation has tens.
LIST_LIMIT = 500
#: The preview names at most this many projects; the rest are counted.
PREVIEW_PROJECTS_MAX = 100


def may_write(user):
    from utils.roles import STAFF_ROLES, role_of
    return bool(getattr(user, 'is_authenticated', False)) and role_of(user) in STAFF_ROLES


def reads_all(user):
    from utils.roles import reads_everything
    return bool(getattr(user, 'is_authenticated', False)) and reads_everything(user)


def viewer_scope(session, user):
    """None (every project) for admin, sec_admin and manager; else the projects the user holds a grant on, failing
    closed to [] when the scope cannot be read."""
    from services.access_service import granted_project_scope
    try:
        return granted_project_scope(user)
    except Exception:
        logger.warning('internal advisories: could not resolve the viewer\'s scope', exc_info=True)
        session.rollback()
        return []


def keys_of(advisory):
    """The uid keys an advisory's findings carry: its `INT-<id>` and its CVE."""
    return [k.upper() for k in (advisory.advisory_id, advisory.cve) if k]


def _uid_key():
    from models.native import NativeFinding
    return func.split_part(NativeFinding.unique_id_from_tool, '|', 2)


def _findings_query(session, keys, product_ids):
    """Inventory Watch findings, withdrawn ones included, whose uid key is in `keys`, narrowed to `product_ids`
    (None: every project)."""
    from models.native import NativeEnvironment, NativeFinding, NativeTest
    from services.inventory_match_service import KIND, KIND_WITHDRAWN
    query = (session.query(NativeFinding)
             .join(NativeTest, NativeTest.id == NativeFinding.test_id)
             .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
             .filter(NativeFinding.derived_kind.in_((KIND, KIND_WITHDRAWN)), _uid_key().in_(sorted(set(keys)))))
    if product_ids is not None:
        query = query.filter(NativeEnvironment.product_id.in_(product_ids))
    return query


def _counts_by_key(session, keys, product_ids):
    """{uid key: (open findings, all findings)} in one GROUP BY."""
    from models.native import NativeFinding
    from services.findings_service import FindingsService
    if not keys or product_ids == []:
        return {}
    key = _uid_key()
    is_open = func.count().filter(FindingsService._robust_active_filter())
    rows = (_findings_query(session, keys, product_ids)
            .with_entities(key, is_open, func.count(NativeFinding.id)).group_by(key).all())
    return {k: (int(o or 0), int(n or 0)) for k, o, n in rows}


#: The reasons a finding is closed, in the order the page lists them. Codes only; the page words them.
REASON_PACKAGE_GONE = 'package_gone'
REASON_SCANNER_VERIFIED = 'scanner_verified'
REASON_RECORD_CHANGED = 'record_changed'
REASON_NOT_CONFIRMED = 'not_confirmed'
REASON_PERSON_FALSE_POSITIVE = 'person_false_positive'
REASON_PERSON_RISK_ACCEPTED = 'person_risk_accepted'
REASON_PERSON_OUT_OF_SCOPE = 'person_out_of_scope'
REASON_PERSON_MITIGATED = 'person_mitigated'
REASON_PERSON_DUPLICATE = 'person_duplicate'
REASON_WITHDRAWN = 'withdrawn'
REASON_OTHER = 'other'
CLOSE_REASONS = (REASON_PACKAGE_GONE, REASON_SCANNER_VERIFIED, REASON_RECORD_CHANGED, REASON_NOT_CONFIRMED,
                 REASON_PERSON_FALSE_POSITIVE, REASON_PERSON_RISK_ACCEPTED, REASON_PERSON_OUT_OF_SCOPE,
                 REASON_PERSON_MITIGATED, REASON_PERSON_DUPLICATE, REASON_WITHDRAWN, REASON_OTHER)
_SYSTEM_DECISIONS = {
    'package_gone': REASON_PACKAGE_GONE,
    'scanner_verified': REASON_SCANNER_VERIFIED,
    'record_withdrawn': REASON_RECORD_CHANGED,
    'record_narrowed': REASON_RECORD_CHANGED,
    'not_confirmed': REASON_NOT_CONFIRMED,
}
_PERSON_EVENTS = {
    'false_positive': REASON_PERSON_FALSE_POSITIVE,
    'risk_accepted': REASON_PERSON_RISK_ACCEPTED,
    'out_of_scope': REASON_PERSON_OUT_OF_SCOPE,
    'mitigated': REASON_PERSON_MITIGATED,
    'duplicate': REASON_PERSON_DUPLICATE,
}
_AUTOMATION_DOMAIN = '@secops.local'


def closure_reason(actor_email, decision_ref, event_type, derived_kind=None):
    """The reason code of a closed finding from its latest non-information event (`actor_email`, `decision_ref`,
    `event_type`; any may be None) and its `derived_kind`. A withdrawn finding is `withdrawn` whatever its events say
    (see the module docstring). Inventory Watch's own closure is read by its `decision_ref`; another automation
    (a `@secops.local` actor) or a missing event is `other`; anyone else closed it as a person, by `event_type`."""
    from services.inventory_match_service import KIND_WITHDRAWN, SYSTEM_ACTOR_EMAIL
    if derived_kind == KIND_WITHDRAWN:
        return REASON_WITHDRAWN
    if not event_type:
        return REASON_OTHER
    email = (actor_email or '').strip().lower()
    if email == SYSTEM_ACTOR_EMAIL:
        ref = decision_ref or ''
        prefix = 'inventory_match:'
        return _SYSTEM_DECISIONS.get(ref[len(prefix):] if ref.startswith(prefix) else '', REASON_OTHER)
    if not email or email.endswith(_AUTOMATION_DOMAIN):
        return REASON_OTHER
    return _PERSON_EVENTS.get(event_type, REASON_OTHER)


def closure_summary(session, keys, product_ids):
    """{'reasons': {reason code: closed findings}, 'last_change': {environment id: datetime or None}} of the
    advisory's findings in `product_ids` (None: every project). One SELECT: the latest non-information event of each
    finding by a window function, and the latest event of any kind, both restricted to this advisory's findings."""
    from sqlalchemy import and_
    from models.native import NativeEnvironment, NativeFinding, NativeFindingLifecycleEvent as Event
    from services.findings_service import FindingsService
    from services.inventory_match_service import _INFO_EVENTS
    if not keys or product_ids == []:
        return {'reasons': {}, 'last_change': {}}
    ids = _findings_query(session, keys, product_ids).with_entities(NativeFinding.id).scalar_subquery()
    ranked = (session.query(Event.finding_id.label('finding_id'), Event.actor_email.label('actor_email'),
                            Event.decision_ref.label('decision_ref'), Event.event_type.label('event_type'),
                            func.row_number().over(partition_by=Event.finding_id,
                                                   order_by=(Event.created_at.desc(), Event.id.desc())).label('rn'))
              .filter(Event.finding_id.in_(ids), Event.event_type.notin_(sorted(_INFO_EVENTS))).subquery())
    newest = (session.query(Event.finding_id.label('finding_id'), func.max(Event.created_at).label('at'))
              .filter(Event.finding_id.in_(ids)).group_by(Event.finding_id).subquery())
    is_open = FindingsService._robust_active_filter().label('is_open')
    rows = (_findings_query(session, keys, product_ids)
            .outerjoin(ranked, and_(ranked.c.finding_id == NativeFinding.id, ranked.c.rn == 1))
            .outerjoin(newest, newest.c.finding_id == NativeFinding.id)
            .with_entities(NativeEnvironment.id, is_open, ranked.c.actor_email, ranked.c.decision_ref,
                           ranked.c.event_type, NativeFinding.derived_kind, func.count(NativeFinding.id),
                           func.max(newest.c.at))
            .group_by(NativeEnvironment.id, is_open, ranked.c.actor_email, ranked.c.decision_ref,
                      ranked.c.event_type, NativeFinding.derived_kind).all())
    reasons, last_change = {}, {}
    for environment_id, opened, actor_email, decision_ref, event_type, derived_kind, count, at in rows:
        last_change.setdefault(environment_id, None)
        if at is not None and (last_change[environment_id] is None or at > last_change[environment_id]):
            last_change[environment_id] = at
        if not opened:
            code = closure_reason(actor_email, decision_ref, event_type, derived_kind)
            reasons[code] = reasons.get(code, 0) + int(count or 0)
    return {'reasons': reasons, 'last_change': last_change}


def _names(session, user_ids):
    from models.dashboard import User
    ids = sorted({u for u in user_ids if u})
    if not ids:
        return {}
    return {uid: (name or (email or '').split('@')[0] or uid)
            for uid, name, email in session.query(User.id, User.name, User.email).filter(User.id.in_(ids))}


def list_advisories(session, user):
    """The rows of the list page, newest first: [{'advisory', 'affected_count', 'open', 'closed', 'findings'}]. For a viewer
    without read-all, only published advisories with a finding in a granted project."""
    from models.native import NativeInternalAdvisory, NativeInternalAdvisoryAffected
    from services.internal_advisory_service import STATUS_PUBLISHED
    every = reads_all(user)
    scope = None if every else viewer_scope(session, user)
    if scope == []:
        return []
    query = session.query(NativeInternalAdvisory)
    if not every:
        query = query.filter(NativeInternalAdvisory.status == STATUS_PUBLISHED)
    advisories = query.order_by(NativeInternalAdvisory.id.desc()).limit(LIST_LIMIT).all()
    if not advisories:
        return []
    ids = [a.id for a in advisories]
    affected = dict(session.query(NativeInternalAdvisoryAffected.advisory_id, func.count())
                    .filter(NativeInternalAdvisoryAffected.advisory_id.in_(ids))
                    .group_by(NativeInternalAdvisoryAffected.advisory_id).all())
    counts = _counts_by_key(session, {k for a in advisories for k in keys_of(a)}, scope)
    rows = []
    for advisory in advisories:
        hits = [counts.get(k, (0, 0)) for k in keys_of(advisory)]
        total = sum(n for _o, n in hits)
        if not every and not total:
            continue
        opened = sum(o for o, _n in hits)
        rows.append({'advisory': advisory, 'affected_count': int(affected.get(advisory.id, 0)),
                     'open': opened, 'closed': total - opened, 'findings': total})
    return rows


def _projects_of_findings(session, keys, product_ids):
    """[{'project_id', 'project', 'environments': [{'environment_id', 'environment', 'open', 'findings'}]}] (`detail` adds `closed` and `last_change`) of the
    advisory's findings in `product_ids`, by name. One SELECT."""
    from models.native import NativeEnvironment, NativeFinding, NativeProject
    from services.findings_service import FindingsService
    if not keys or product_ids == []:
        return []
    is_open = func.count().filter(FindingsService._robust_active_filter())
    rows = (_findings_query(session, keys, product_ids)
            .join(NativeProject, NativeProject.id == NativeEnvironment.product_id)
            .with_entities(NativeProject.id, NativeProject.name, NativeEnvironment.id, NativeEnvironment.name,
                           is_open, func.count(NativeFinding.id))
            .group_by(NativeProject.id, NativeProject.name, NativeEnvironment.id, NativeEnvironment.name)
            .order_by(NativeProject.name, NativeEnvironment.name).all())
    projects = {}
    for project_id, project, environment_id, environment, open_count, count in rows:
        entry = projects.setdefault(project_id, {'project_id': project_id, 'project': project, 'environments': []})
        entry['environments'].append({'environment_id': environment_id, 'environment': environment,
                                      'open': int(open_count or 0), 'findings': int(count or 0)})
    return list(projects.values())


def detail(session, internal_id, user):
    """The detail page's data, or None when the advisory does not exist or the user may not read it."""
    from models.native import NativeInternalAdvisory
    from services.internal_advisory_service import STATUS_PUBLISHED, references_of
    advisory = session.get(NativeInternalAdvisory, internal_id)
    if advisory is None:
        return None
    every = reads_all(user)
    scope = None if every else viewer_scope(session, user)
    if not every and (advisory.status != STATUS_PUBLISHED or scope == []):
        return None
    projects = _projects_of_findings(session, keys_of(advisory), scope)
    if not every and not projects:
        return None
    people = (_names(session, [advisory.created_by_id, advisory.published_by_id, advisory.withdrawn_by_id])
              if every else {})
    summary = closure_summary(session, keys_of(advisory), scope) if projects else {'reasons': {}, 'last_change': {}}
    for project in projects:
        for environment in project['environments']:
            environment['closed'] = environment['findings'] - environment['open']
            environment['last_change'] = summary['last_change'].get(environment['environment_id'])
    opened = sum(e['open'] for p in projects for e in p['environments'])
    total = sum(e['findings'] for p in projects for e in p['environments'])
    return {
        'advisory': advisory,
        'affected': list(advisory.affected),
        'references': references_of(advisory),
        'projects': projects,
        'open': opened,
        'findings': total,
        'closed': total - opened,
        'closed_reasons': [(code, summary['reasons'][code]) for code in CLOSE_REASONS if summary['reasons'].get(code)],
        'created_by': people.get(advisory.created_by_id),
        'published_by': people.get(advisory.published_by_id),
        'withdrawn_by': people.get(advisory.withdrawn_by_id),
        'can_write': may_write(user),
        'reads_all': every,
    }


def form_rows(advisory=None, submitted=None, blank=3):
    """The affected-package rows the form draws: what was submitted (after a refusal), else the advisory's, plus
    `blank` empty rows for new ones (the form has no script; save to get more)."""
    from services.internal_advisory_service import AFFECTED_MAX
    if submitted is not None:
        rows = list(submitted)
    elif advisory is not None:
        rows = [{'ecosystem': r.ecosystem, 'package': r.name_as_typed or r.package_name,
                 'vulnerable_version_range': r.vulnerable_version_range or '',
                 'first_patched_version': r.first_patched_version or ''} for r in advisory.affected]
    else:
        rows = []
    rows = [r for r in rows if any((r.get(k) or '').strip() for k in ('package', 'vulnerable_version_range',
                                                                       'first_patched_version'))]
    empty = {'ecosystem': '', 'package': '', 'vulnerable_version_range': '', 'first_patched_version': ''}
    return (rows + [dict(empty) for _ in range(blank)])[:AFFECTED_MAX]


def ecosystems(session=None, extra=()):
    """The ecosystems the form offers: the language registries, `jdk`, then the OS distribution keys the inventory
    holds today (INV-06 part 3: one `SELECT DISTINCT`, not cached; an OS key no list carries would match nothing), and
    any matchable ecosystem of `extra` (the rows on the form, so an edited row keeps its key)."""
    from models.native import NativeScanComponent
    from services.advisory_ecosystems import JDK, OS, canonical_ecosystem, is_os_ecosystem
    from services.inventory_match_common import MATCH_ECOSYSTEMS, matchable_ecosystem
    os_keys = set()
    if session is not None:
        os_keys = {eco for (eco,) in session.query(NativeScanComponent.ecosystem).filter(
            ~NativeScanComponent.ecosystem.in_(sorted(MATCH_ECOSYSTEMS | {JDK, OS}))).distinct()
            if is_os_ecosystem(eco)}
    for value in extra or ():
        name = canonical_ecosystem(value)
        if name and name not in MATCH_ECOSYSTEMS and name != JDK and matchable_ecosystem(name):
            os_keys.add(name)
    return sorted(MATCH_ECOSYSTEMS) + [JDK] + sorted(os_keys)


def preview(session, advisory, *, settings=None):
    """What publishing `advisory` would do now, without writing: {'counts', 'reasons', 'projects', 'more_projects',
    'switch_on', 'lists'}.

    `counts`: `environments`, `components`, `targets`, `would_open` (no reason against them), `version_unreadable`.
    `reasons`: {reason code: targets} for the ones that would not open (`already_derived`, `scanner_reports`,
    `person_decided`, `inventory_stale`, `not_installed`). `projects`: [{'project_id', 'project', 'owner',
    'environments': [{'name', 'targets', 'would_open'}]}] by name. `switch_on`: whether publishing opens the findings at once (K2)."""
    from models.native import NativeAdvisoryIntel, NativeEnvironment, NativeProject
    from services import inventory_match_service as inv
    from services.internal_advisory_service import STATUS_DRAFT, rows_for_intel
    if advisory.status == STATUS_DRAFT:
        nested = session.begin_nested()
        try:
            from datetime import datetime, timezone
            now = datetime.now(timezone.utc).replace(tzinfo=None)
            for row in rows_for_intel(advisory):
                row['published_at'] = now
                session.add(NativeAdvisoryIntel(**row))
            session.flush()
            result = inv.evaluate(session, advisory_ids=[advisory.advisory_id], count_no_cve=False)
        finally:
            nested.rollback()
    else:
        result = inv.evaluate(session, advisory_ids=[advisory.advisory_id], count_no_cve=False)
    targets = list(result['targets'].values())
    reasons = {}
    for target in targets:
        if target['reason']:
            reasons[target['reason']] = reasons.get(target['reason'], 0) + 1
    by_env = {}
    for target in targets:
        entry = by_env.setdefault(target['environment_id'], {'targets': 0, 'would_open': 0,
                                                              'project_id': target['project_id']})
        entry['targets'] += 1
        entry['would_open'] += 1 if target['reason'] is None else 0
    projects = []
    if by_env:
        rows = (session.query(NativeEnvironment.id, NativeEnvironment.name, NativeProject.id, NativeProject.name)
                .join(NativeProject, NativeProject.id == NativeEnvironment.product_id)
                .filter(NativeEnvironment.id.in_(sorted(by_env))).all())
        grouped = {}
        for env_id, env_name, project_id, project_name in rows:
            entry = grouped.setdefault(project_id, {'project_id': project_id, 'project': project_name,
                                                    'owner': None, 'environments': []})
            entry['environments'].append({'name': env_name, **{k: by_env[env_id][k] for k in ('targets',
                                                                                              'would_open')}})
        projects = sorted(grouped.values(), key=lambda p: (p['project'] or '').lower())
        for project in projects:
            project['environments'].sort(key=lambda e: (e['name'] or '').lower())
        shown = projects[:PREVIEW_PROJECTS_MAX]
        owners = _owners(session, [p['project_id'] for p in shown])
        for project in shown:
            project['owner'] = owners.get(project['project_id'])
    return {
        'counts': {'environments': len(by_env),
                   'components': len({c for t in targets for c in t.get('component_ids') or ()}),
                   'targets': len(targets), 'would_open': sum(1 for t in targets if t['reason'] is None),
                   'version_unreadable': result['counts'].get('version_unreadable', 0)},
        'reasons': reasons,
        'projects': projects[:PREVIEW_PROJECTS_MAX],
        'more_projects': max(0, len(projects) - PREVIEW_PROJECTS_MAX),
        'switch_on': inv.enabled(settings),
        'lists': result['counts'].get('lists', 0),
    }


def pending_matches(session, advisory, *, settings=None):
    """{'pending', 'switch_on'}: the targets Inventory Watch would open for this advisory and has not (`evaluate`
    with no reason against them). Only a published advisory has rows to match; any other has none. Runs the matcher,
    so the caller reads it once and rolls back (nothing is written)."""
    from services import inventory_match_service as inv
    from services.internal_advisory_service import STATUS_PUBLISHED
    pending = 0
    if advisory.status == STATUS_PUBLISHED:
        result = inv.evaluate(session, advisory_ids=[advisory.advisory_id], count_no_cve=False)
        pending = sum(1 for target in result['targets'].values() if target['reason'] is None)
    return {'pending': pending, 'switch_on': inv.enabled(settings)}


#: The preview names at most this many owners per project.
OWNERS_SHOWN = 3


def _owners(session, project_ids):
    """{project id: 'Name, Name'} of the people who own each project by a direct grant (K4 a: the team tells them by
    hand; no notification). One SELECT, in a savepoint so a failure does not abort the page's transaction; inherited
    owners (a Product's, a team's) are not listed."""
    if not project_ids:
        return {}
    from models.dashboard import User
    from models.native import NativeProjectMember
    names = {}
    try:
        with session.begin_nested():
            rows = (session.query(NativeProjectMember.product_id, User.name, User.email)
                    .join(User, User.id == NativeProjectMember.user_id)
                    .filter(NativeProjectMember.product_id.in_(sorted(set(project_ids))),
                            NativeProjectMember.access_level == 'owner')
                    .order_by(NativeProjectMember.product_id, User.name).all())
    except Exception:
        logger.warning('internal advisory preview: could not read the project owners', exc_info=True)
        return {}
    for project_id, name, email in rows:
        shown = names.setdefault(project_id, [])
        if len(shown) < OWNERS_SHOWN:
            shown.append(name or (email or '').split('@')[0])
    return {pid: ', '.join(n for n in shown if n) for pid, shown in names.items()}
