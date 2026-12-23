"""services/issue_rule_view_service.py -- what the INTG-12 part B pages read (rule list, detail, preview, finding card).

Everything here **reads**. The writes of a rule are `services/issue_rule_service.py` (each one commits with its audit
row); this module only turns what that service keeps into what a page shows:

- `rule_access`: who may open a rule and who may change it (K59 a; a viewer outside the Project's scope sees nothing,
  and `[]` is "sees nothing", never "no restriction").
- `reason_sentence`: a stored reason code becomes one sentence, in the reader's language (the stored value stays the
  code; plan §3.7, `issue_binding_service.REASON_TEXT`'s counterpart).
- `rule_rows` / `rule_card_data`: the list and the detail page's numbers.
- `preview`: "what would this rule do now", for the values in the form. It writes nothing: no decision, no
  classification, no outbox row, no audit row. It runs the engine's own candidate query (`criteria_only`) and the
  engine's own checks (`blocker_of`'s tests, in bulk), so the answer is the run's answer.
- `finding_card`: the finding page's "Automatic issues" card.

The preview and the detail page's "checked again" numbers are bounded like a run: `RULE_CANDIDATE_LIMIT` findings.
"""
from collections import Counter, namedtuple
from datetime import datetime, timedelta, timezone

from flask_babel import gettext
from sqlalchemy import func, or_

from services import issue_rule_service as engine
from services.finding_state_service import describe_finding_state, _STATE_DISPLAY

PREVIEW_ROWS = 50
DECISIONS_PAGE_SIZE = 25
#: The deepest page a decision list is asked for: past it the page is this one, an empty page. A `page` far beyond the
#: list otherwise reached PostgreSQL as an OFFSET larger than a bigint (review F2).
MAX_DECISIONS_PAGE = 100000
#: The rows of the decision list's tabs, in the order the page shows them.
DECISION_FILTERS = ('all', 'opened', 'skipped', 'failed')

#: The sprite name of each tracker, as the finding page draws it.
TRACKER_ICON = {'gitlab': 'gitlab', 'github': 'github', 'jira': 'circle-dot', 'azure_devops': 'cloud',
                'bitbucket': 'git-fork'}

#: The reasons that mean "not decided, looked at again at the next run" (the engine writes no row for them).
WAITING_REASONS = (engine.REASON_PERSON_EXCLUDED, engine.REASON_PENDING_RA, engine.REASON_CONNECTION_PAUSED,
                   engine.REASON_NO_BINDING, engine.REASON_BINDING_DISABLED, engine.REASON_IN_PROGRESS,
                   engine.REASON_TOO_YOUNG, engine.REASON_DAILY_CAP, engine.REASON_RUN_CAP,
                   *engine.AUTO_TARGET_REASONS)


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


# -- the sentences ------------------------------------------------------------------------------------------------------

def reason_sentence(code, *, num=None, who=None, cap=None, date=None, stopped=False):
    """One sentence for a reason code (`issue_rule_service.REASONS`, or `would_create` / `created`). `num` is the
    issue's number, `who` the person, `cap` the daily limit, `date` the day a young finding becomes eligible.
    `stopped`: the reason is a stored `skipped` decision, which the delivery may have written when it settled a queued
    creation without an issue (review F4); such a decision is final until "Evaluate again", so its sentence does not
    promise another look. Fixed text only: nothing a tracker or an exception said ever reaches here (SEC-07). An
    unknown code says nothing."""
    if code == engine.OUTCOME_WOULD_CREATE:
        return gettext('Matches this rule. It would be opened at the next run if the rule were live.')
    if code == engine.OUTCOME_CREATED:
        return gettext('Opened by this rule.')
    if code == engine.OUTCOME_STAGED:
        return gettext('Queued for the tracker. The issue is opened at the next delivery.')
    if code == engine.REASON_ALREADY_LINKED:
        if num:
            return gettext('Already has issue %(num)s, so no second issue is opened.', num=num)
        return gettext('Already has an issue, so no second issue is opened.')
    if code == engine.REASON_PERSON_EXCLUDED:
        if who:
            return gettext('%(who)s turned off automatic issues for this finding.', who=who)
        return gettext('Someone turned off automatic issues for this finding.')
    if code == engine.REASON_PENDING_RA:
        if stopped:
            return gettext('A risk acceptance request was waiting when the issue was due, so it was not opened. '
                           'Evaluate again to look at this finding once more.')
        return gettext('A risk acceptance request is waiting for approval. Checked again after the decision.')
    if code == engine.REASON_ORPHANED:
        if num:
            return gettext('Issue %(num)s is gone from the tracker. Restore or replace it on the finding page.',
                           num=num)
        return gettext('Its issue is gone from the tracker. Restore or replace it on the finding page.')
    if code == engine.REASON_NO_BINDING:
        return gettext('This project has no issue tracker target. Bind one in Project Settings.')
    if code in engine.AUTO_TARGET_REASONS:
        # ISSUE-AUTOBIND-01: the automatic target's problems; the sentence is the Project page's (one table).
        from services.issue_target_service import problem_sentence
        return problem_sentence(code)
    if code == engine.REASON_BINDING_DISABLED:
        return gettext("This project's issue tracker target is switched off, or Issues are off for its connection.")
    if code == engine.REASON_CONNECTION_PAUSED:
        return gettext('The tracker connection is paused after an error. Tried again at the next run.')
    if code == engine.REASON_IN_PROGRESS:
        return gettext('An issue is being created for this finding right now.')
    if code == engine.REASON_DAILY_CAP:
        if cap is None:
            return gettext('A rule reached its daily limit of issues. Checked again tomorrow.')
        return gettext('This rule reached its daily limit of %(cap)s issues. Checked again tomorrow.', cap=cap)
    if code == engine.REASON_RUN_CAP:
        return gettext('Held for the next run: at most %(cap)s issues wait in the queue for one connection.',
                       cap=cap)
    if code == engine.REASON_TOO_YOUNG:
        if date:
            return gettext('Younger than the rule minimum age. Eligible from %(date)s.', date=date)
        return gettext('Younger than the rule minimum age. Checked again once they are old enough.')
    if code == engine.REASON_NOT_ACTIVE:
        return gettext('The finding is closed, risk accepted, or marked false positive, duplicate or out of scope.')
    if code == engine.REASON_DERIVED:
        return gettext('A derived finding. The finding it comes from is the one that gets an issue.')
    if code == engine.REASON_INVENTORY_ISSUE:
        return gettext('Inventory Watch found this risk first and its finding already has an issue, so no second '
                       'issue is opened.')
    if code == engine.REASON_SWITCHED_OFF:
        return gettext('Automatic issues were switched off before the issue was opened, so it was not opened. '
                       'Evaluate again to look at this finding once more.')
    if code == engine.REASON_RULE_DISABLED:
        return gettext('The rule was disabled before the issue was opened, so it was not opened. '
                       'Evaluate again to look at this finding once more.')
    if code == engine.REASON_RULE_DRY_RUN:
        return gettext('The rule went back to dry run before the issue was opened, so it was not opened. '
                       'Evaluate again to look at this finding once more.')
    if code == engine.REASON_COVERED_BY_GROUP:
        return gettext('It is in the issue of its component and version, which tracks it, so it gets no issue of its '
                       'own.')
    if code == engine.REASON_TARGET_CHANGED:
        return gettext("This project's issue tracker target changed before the issue was opened, so it was not "
                       "opened. Evaluate again to look at this finding once more.")
    if code == engine.REASON_CREATION_FAILED:
        return gettext("The tracker did not take the issue after repeated tries, so it was given up. Evaluate again "
                       "to try this finding once more.")
    return ''


def sentence_of(reason, params=None):
    """`reason_sentence` for the (reason, params) pairs the preview and the card carry: a `date` that is a datetime is
    written in the reader's language."""
    params = dict(params or {})
    moment = params.get('date')
    if isinstance(moment, datetime):
        from services.locale_service import format_ldate
        params['date'] = format_ldate(moment, 'yMMMd')
    return reason_sentence(reason, **params)


def reason_name(code):
    """The short name of a reason, where only a count is shown (the detail page's "checked again" list)."""
    names = {
        engine.REASON_ALREADY_LINKED: gettext('Already linked'),
        engine.REASON_ORPHANED: gettext('Linked issue gone'),
        engine.REASON_INVENTORY_ISSUE: gettext('Issue from Inventory Watch'),
        engine.REASON_PERSON_EXCLUDED: gettext('Excluded by a person'),
        engine.REASON_PENDING_RA: gettext('Risk acceptance pending'),
        engine.REASON_CONNECTION_PAUSED: gettext('Connection paused'),
        engine.REASON_NO_BINDING: gettext('No issue tracker target'),
        engine.REASON_NO_REPOSITORY_ADDRESS: gettext('No repository address'),
        engine.REASON_HOST_WITHOUT_CONNECTION: gettext('Host without a connection'),
        engine.REASON_CONNECTION_DISABLED: gettext('Connection disabled'),
        engine.REASON_CONNECTION_ISSUES_OFF: gettext('Issues off for the connection'),
        engine.REASON_PROVIDER_NOT_AUTOMATIC: gettext('Provider not automatic yet'),
        engine.REASON_ADDRESS_NOT_A_TARGET: gettext('Address is not a project path'),
        engine.REASON_AMBIGUOUS_ADDRESSES: gettext('Several repositories'),
        engine.REASON_BINDING_DISABLED: gettext('Issue tracker target switched off'),
        engine.REASON_IN_PROGRESS: gettext('Being created'),
        engine.REASON_TOO_YOUNG: gettext('Too young'),
        engine.REASON_DAILY_CAP: gettext('Daily limit reached'),
        engine.REASON_RUN_CAP: gettext('Held for the next run'),
        engine.REASON_COVERED_BY_GROUP: gettext('In a component issue'),
    }
    return names.get(code, '')


# -- who may see and change a rule -------------------------------------------------------------------------------------

def _project_in_scope(user, project_id):
    """Whether `user`'s grants reach the Project: None (admin, sec_admin) is everything, `[]` is nothing."""
    from routes.dashboard import reader_product_scope
    scope = reader_product_scope(user)
    return scope is None or project_id in scope


def rule_access(user, rule):
    """'write' (change it), 'read' (see it) or None. Administrators and the security team: every rule. Anyone else:
    a Project's rule where they may bind the Project (write) or their grants reach it (read); never a portfolio's or the
    installation's."""
    if user is None or not getattr(user, 'is_authenticated', False):
        return None
    if getattr(user, 'role', None) in engine.PORTFOLIO_ROLES:
        return 'write'
    if rule.scope_type != engine.SCOPE_PROJECT:
        return None
    if engine.may_write(user, engine.SCOPE_PROJECT, rule.scope_id):
        return 'write'
    return 'read' if _project_in_scope(user, rule.scope_id) else None


#: What `rule_access` needs of a rule: where it applies. A scope that has no rule yet (the form, the preview) is one.
ScopeRef = namedtuple('ScopeRef', 'scope_type scope_id')


def may_read_scope(user, scope_type, scope_id):
    """Whether `user` may preview rules of this scope: they could read such a rule."""
    return rule_access(user, ScopeRef(scope_type, scope_id)) is not None


# -- naming things ------------------------------------------------------------------------------------------------------

def scope_names(session, rules, *, prefetched=None):
    """{(scope type, id): (name, project count or None)} for the scopes `rules` name."""
    from models.native import NativeProduct, NativeProject
    if prefetched is not None:
        names = dict(prefetched)
        if any(r.scope_type == engine.SCOPE_INSTALLATION for r in rules):
            names[(engine.SCOPE_INSTALLATION, None)] = (gettext('All projects'), None)
        return names
    project_ids = {r.scope_id for r in rules if r.scope_type == engine.SCOPE_PROJECT}
    portfolio_ids = {r.scope_id for r in rules if r.scope_type == engine.SCOPE_PORTFOLIO}
    names = {}
    if any(r.scope_type == engine.SCOPE_INSTALLATION for r in rules):
        names[(engine.SCOPE_INSTALLATION, None)] = (gettext('All projects'), None)
    if project_ids:
        for pid, name in session.query(NativeProject.id, NativeProject.name).filter(NativeProject.id.in_(project_ids)):
            names[(engine.SCOPE_PROJECT, pid)] = (name, None)
    if portfolio_ids:
        counts = dict(session.query(NativeProject.prod_type_id, func.count(NativeProject.id))
                      .filter(NativeProject.prod_type_id.in_(portfolio_ids)).group_by(NativeProject.prod_type_id))
        for pid, name in session.query(NativeProduct.id, NativeProduct.name).filter(NativeProduct.id.in_(portfolio_ids)):
            names[(engine.SCOPE_PORTFOLIO, pid)] = (name, counts.get(pid, 0))
    return names


def identifier_prefill(args):
    """Only canonical single identifiers may seed a new form; its name never comes from a link."""
    from services.cve_page_service import normalize_cve_id
    from services.cwe_page_service import normalize_cwe_id
    values = {}
    cve = args.get('cves', '')
    if cve and normalize_cve_id(cve) == cve:
        values.update(cves=cve, name=cve)
    cwe = args.get('cwes', '')
    number = normalize_cwe_id(cwe)
    if number is not None and cwe == f'CWE-{number}':
        values['cwes'] = cwe
        values.setdefault('name', cwe)
    return values


def identifier_rules(session, user, identifier):
    """Five rules naming this CVE/CWE and the remainder, in one SELECT, including scope names.

    No rule read at all for other roles. Window count and joined scope names keep the statement count the same
    for an unknown identifier, any scope and any number of rules or findings.
    """
    if not getattr(user, 'is_authenticated', False) or getattr(user, 'role', None) not in engine.PORTFOLIO_ROLES:
        return None
    from models.native import NativeIssueRule, NativeProduct, NativeProject
    from sqlalchemy import and_
    R = NativeIssueRule
    field = R.cves if identifier.startswith('CVE-') else R.cwes
    found = (session.query(R, NativeProject.name, NativeProduct.name, func.count().over())
             .outerjoin(NativeProject, and_(R.scope_type == engine.SCOPE_PROJECT, R.scope_id == NativeProject.id))
             .outerjoin(NativeProduct, and_(R.scope_type == engine.SCOPE_PORTFOLIO, R.scope_id == NativeProduct.id))
             .filter(field.contains([identifier])).order_by(R.id).limit(5).all())
    rules = [row[0] for row in found]
    names = scope_names(session, rules, prefetched={
        (r.scope_type, r.scope_id): (project if r.scope_type == engine.SCOPE_PROJECT else product, None)
        for r, project, product, total in found})
    return {'rows': [dict(id=r.id, name=r.name, mode=r.mode, enabled=r.enabled, scope_type=r.scope_type,
                          scope_name=names[(r.scope_type, r.scope_id)][0] or gettext('(deleted)')) for r in rules],
            'more': max(0, found[0][3] - len(found)) if found else 0}


def person_names(session, identifiers):
    """{e-mail or id: display name} for `created_by` and exclusion authors; the identifier itself when unknown."""
    from models import User
    wanted = {i for i in identifiers if i}
    if not wanted:
        return {}
    found = {}
    for row in session.query(User.id, User.email, User.name).filter((User.id.in_(wanted)) | (User.email.in_(wanted))):
        shown = row.name or row.email
        found[row.id] = shown
        found[row.email] = shown
    return {i: found.get(i, i) for i in wanted}


def tracker_label(tracker_type):
    from services.integrations import providers
    try:
        return str(providers.label_of(tracker_type))
    except Exception:
        return str(tracker_type)


# -- the rule list and the detail page ---------------------------------------------------------------------------------

def _summary(rule):
    summary = rule.last_run_summary if isinstance(rule.last_run_summary, dict) else {}
    return summary


def last_run(rule):
    """The last run as the pages show it, or None when the rule never ran: when, how many matched, how many were
    written (opened or would open), how many were skipped for a reason and how many held back (daily or run limit)."""
    if rule.last_run_at is None:
        return None
    summary = _summary(rule)
    skipped = sum((summary.get('skipped') or {}).values())
    deferred = sum((summary.get('deferred') or {}).values())
    return {
        'at': rule.last_run_at, 'problem': summary.get('problem'),
        'matched': summary.get('matched', 0),
        'written': summary.get('staged', 0) + summary.get('would_create', 0),
        'skipped': skipped, 'deferred': deferred, 'skipped_total': skipped + deferred,
    }


def used_today(session, rule_ids, now=None):
    """{rule id: decisions counted against its daily limit since 00:00 UTC}, one query. One per issue: a finding that
    joined a group costs none, as in a run (`decided_today`)."""
    from models.native import NativeIssueRuleDecision as D
    if not rule_ids:
        return {}
    now = now or _now()
    start = datetime(now.year, now.month, now.day)
    rows = (session.query(D.rule_id, func.count(D.id))
            .filter(D.rule_id.in_(list(rule_ids)), D.outcome.in_(engine.CAP_OUTCOMES), D.decided_at >= start,
                    engine.costs_an_issue(D))
            .group_by(D.rule_id))
    return dict(rows)


def rule_rows(session, rules, user, now=None):
    """One dict per rule for the list: the rule, its scope, the last run and today's use, and what `user` may do."""
    now = now or _now()
    names = scope_names(session, rules)
    used = used_today(session, [r.id for r in rules], now)
    authors = person_names(session, [r.created_by for r in rules])
    environments = environment_names(session, rules)
    rows = []
    for rule in rules:
        name, projects = names.get((rule.scope_type, rule.scope_id), (None, None))
        rows.append({
            'rule': rule, 'id': rule.id, 'name': rule.name, 'scope_type': rule.scope_type,
            'scope_name': name or gettext('(deleted)'), 'scope_projects': projects,
            'mode': rule.mode, 'enabled': bool(rule.enabled), 'daily_cap': rule.daily_cap,
            'grouping': rule.grouping, 'last_run': last_run(rule), 'used_today': used.get(rule.id, 0),
            'author': authors.get(rule.created_by) or rule.created_by or '', 'access': rule_access(user, rule),
            'criteria': criteria_of(rule, environments),
        })
    return rows


def criteria_of(rule, environments=None):
    """The rule's criteria as the chip row needs them: plain values (the environments by name), empty ones left out."""
    environments = environments or {}
    return {
        'severities': list(rule.severities or []), 'risk_levels': list(rule.risk_levels or []),
        'kev_only': bool(rule.kev_only), 'epss_min': rule.epss_min,
        'epss_percent': engine.epss_percent_text(rule.epss_min),
        'categories': list(rule.categories or []), 'scanners': list(rule.scanners or []),
        'cwes': list(rule.cwes or []), 'cves': list(rule.cves or []), 'cves_text': _cves_text(rule.cves),
        'component_pattern': rule.component_pattern or '',
        'environments': [environments.get(i, f'#{i}') for i in (rule.environments or [])],
        'min_age_days': rule.min_age_days or 0, 'grouping': rule.grouping,
    }


CVES_SHOWN = 3


def _cves_text(cves):
    """The CVE list as a chip's text: the first few, then how many more."""
    cves = list(cves or [])
    text = ', '.join(cves[:CVES_SHOWN])
    return f'{text} +{len(cves) - CVES_SHOWN}' if len(cves) > CVES_SHOWN else text


def environment_names(session, rules):
    """{environment id: name} for the environments the rules name (the chips say the name, a rule stores ids)."""
    from models.native import NativeEnvironment
    rules = rules if isinstance(rules, (list, tuple)) else [rules]
    ids = sorted({int(i) for rule in rules for i in (rule.environments or [])})
    if not ids:
        return {}
    return dict(session.query(NativeEnvironment.id, NativeEnvironment.name).filter(NativeEnvironment.id.in_(ids)))


def run_history(session, rule_id, limit=8):
    """The last runs that wrote something: [(decided_at, written, skipped)], newest first. A run stamps every decision
    it makes with its own time, so the decisions are the history; a run that decided nothing is not listed."""
    from models.native import NativeIssueRuleDecision as D
    written = func.count(D.id).filter(D.outcome.in_(engine.CAP_OUTCOMES))
    skipped = func.count(D.id).filter(D.outcome == engine.OUTCOME_SKIPPED)
    rows = (session.query(D.decided_at, written, skipped).filter(D.rule_id == rule_id)
            .group_by(D.decided_at).order_by(D.decided_at.desc()).limit(limit).all())
    return [{'at': at, 'written': w, 'skipped': s} for at, w, s in rows]


def failed_finding_ids(session, rule_id):
    """The findings whose creation this rule staged and the delivery gave up on (a dead letter in the outbox)."""
    from models.native import NativeLifecycleOutbox as O
    from services.issue_delivery_service import DESTINATION, EVENT_CREATE
    prefix = f'issue_create:rule:{int(rule_id)}:'
    return [row[0] for row in session.query(O.aggregate_id).filter(
        O.destination == DESTINATION, O.event_type == EVENT_CREATE, O.status == O.STATUS_DEAD_LETTER,
        O.event_key.like(prefix + '%'))]


def decision_counts(session, rule_id, scope):
    """{'all', 'opened', 'skipped', 'failed'} counts of a rule's decisions, narrowed to the Projects in `scope`."""
    query = _decision_query(session, rule_id, scope)
    counts = Counter()
    for outcome, number in query.with_entities(_D().outcome, func.count(_D().id)).group_by(_D().outcome):
        counts['all'] += number
        counts['skipped' if outcome == engine.OUTCOME_SKIPPED else 'opened'] += number
    counts['failed'] = len(_scoped(session, failed_finding_ids(session, rule_id), scope))
    return {key: counts.get(key, 0) for key in DECISION_FILTERS}


def decision_totals(session, rule_id, scope):
    """{'opened', 'fixed', 'still_open'} of a live rule's header: every opened decision of the rule on findings of the
    Projects in `scope` (the Opened tab's number), of those the findings fixed now and the findings open now. The state
    conditions are the ledger's (`finding_ledger_service.state_condition`), the same definition the Fixed chip of a
    decision row reads (`describe_finding_state`: mitigated and no human flag); one aggregate statement, scoped as
    `decision_counts` is."""
    from services.finding_ledger_service import state_condition
    D = _D()
    query = _decision_query(session, rule_id, scope).filter(D.outcome != engine.OUTCOME_SKIPPED)
    opened, fixed, still_open = query.with_entities(
        func.count(D.id),
        func.count(D.id).filter(state_condition('mitigated')),
        func.count(D.id).filter(state_condition('open'))).one()
    return {'opened': opened or 0, 'fixed': fixed or 0, 'still_open': still_open or 0}


def _D():
    from models.native import NativeIssueRuleDecision
    return NativeIssueRuleDecision


def _decision_query(session, rule_id, scope):
    """The rule's decisions on findings of the Projects in `scope` (None: every Project; [] : none)."""
    from models.native import NativeEnvironment, NativeFinding, NativeTest
    D = _D()
    query = (session.query(D).join(NativeFinding, NativeFinding.id == D.finding_id)
             .join(NativeTest, NativeTest.id == NativeFinding.test_id)
             .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
             .filter(D.rule_id == rule_id))
    if scope is not None:
        query = query.filter(NativeEnvironment.product_id.in_(list(scope) or [-1]))
    return query


def _scoped(session, finding_ids, scope):
    """The finding ids of `finding_ids` that sit in the Projects of `scope`."""
    from models.native import NativeEnvironment, NativeFinding, NativeTest
    if not finding_ids:
        return []
    query = (session.query(NativeFinding.id).join(NativeTest, NativeTest.id == NativeFinding.test_id)
             .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
             .filter(NativeFinding.id.in_(list(finding_ids))))
    if scope is not None:
        query = query.filter(NativeEnvironment.product_id.in_(list(scope) or [-1]))
    return [row[0] for row in query]


def is_issue_closed(link) -> bool:
    """Whether the issue is closed in Sabotix or on the tracker.
    An orphaned link is gone from the tracker, not closed."""
    if link is None or getattr(link, 'is_orphaned', False):
        return False
    tracker_state = getattr(link, 'tracker_state', None)
    if tracker_state in ('opened', 'closed'):
        return tracker_state == 'closed'
    return (getattr(link, 'status', None) or 'opened') == 'closed'


def decision_rows(session, rule, scope, which, page):
    """(rows, total) of the decision list: one page of the rule's decisions, narrowed to `scope`, newest first, each
    row with the finding's title, severity and Project, the chip's outcome and the reason sentence. The `failed` tab
    lists the dead-lettered creations instead (a fixed sentence, never the tracker's text)."""
    from models.dashboard import IssueLink
    from models.native import NativeEnvironment, NativeFinding, NativeProject, NativeTest
    D = _D()
    page = min(max(1, page), MAX_DECISIONS_PAGE)
    offset = (page - 1) * DECISIONS_PAGE_SIZE
    if which == 'failed':
        ids = _scoped(session, failed_finding_ids(session, rule.id), scope)
        total = len(ids)
        chosen = sorted(ids, reverse=True)[offset:offset + DECISIONS_PAGE_SIZE]
        decisions = {fid: None for fid in chosen}
    else:
        query = _decision_query(session, rule.id, scope)
        if which == 'opened':
            query = query.filter(D.outcome.in_(engine.CAP_OUTCOMES))
        elif which == 'skipped':
            query = query.filter(D.outcome == engine.OUTCOME_SKIPPED)
        total = query.count()
        page_rows = query.order_by(D.decided_at.desc(), D.id.desc()).offset(offset).limit(DECISIONS_PAGE_SIZE).all()
        decisions = {row.finding_id: row for row in page_rows}
        chosen = [row.finding_id for row in page_rows]
    if not chosen:
        return [], total
    found = {row.id: row for row in session.query(
        NativeFinding.id, NativeFinding.title, NativeFinding.severity,
        NativeFinding.active, NativeFinding.mitigated, NativeFinding.false_p,
        NativeFinding.risk_accepted, NativeFinding.duplicate, NativeFinding.out_of_scope,
        NativeProject.id.label('project_id'),
        NativeProject.name.label('project_name'))
        .join(NativeTest, NativeTest.id == NativeFinding.test_id)
        .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
        .join(NativeProject, NativeProject.id == NativeEnvironment.product_id)
        .filter(NativeFinding.id.in_(chosen))}
    link_ids = [d.issue_link_id for d in decisions.values() if d is not None and d.issue_link_id]
    links = {link.id: link for link in session.query(IssueLink).filter(IssueLink.id.in_(link_ids))} if link_ids else {}
    rows = []
    for finding_id in chosen:
        finding, decision = found.get(finding_id), decisions.get(finding_id)
        if finding is None:
            continue
        link = links.get(decision.issue_link_id) if decision is not None and decision.issue_link_id else None
        outcome = 'failed' if decision is None else decision.outcome
        number = link.display_issue_number if link is not None else None
        reason = decision.reason if decision is not None else None
        if outcome == 'failed':
            sentence = gettext('The tracker did not take the issue and the creation was given up. '
                               'The reason is in Job Health.')
        elif outcome == engine.OUTCOME_SKIPPED:
            sentence = reason_sentence(reason, num=f'#{number}' if number else None, stopped=True)
        else:
            sentence = reason_sentence(outcome)
        finding_dict = {
            'active': finding.active,
            'mitigated_date': finding.mitigated,
            'false_p': finding.false_p,
            'risk_accepted': finding.risk_accepted,
            'duplicate': finding.duplicate,
            'out_of_scope': finding.out_of_scope,
        }
        st = describe_finding_state(finding_dict)
        if st['key'] in {item[1] for item in _STATE_DISPLAY}:
            finding_state = {
                'key': st['key'],
                'label': st['label'],
                'dot': 'var(--ok)' if st['key'] == 'fixed' else 'var(--ink-3)',
            }
        else:
            finding_state = None
        issue_closed = is_issue_closed(link)
        rows.append({
            'finding_id': finding.id, 'title': finding.title, 'severity': finding.severity,
            'project_id': finding.project_id, 'project': finding.project_name, 'outcome': outcome,
            'sentence': sentence, 'at': decision.decided_at if decision is not None else None,
            'link': link, 'number': number,
            'finding_state': finding_state, 'issue_closed': issue_closed,
        })
    return rows, total


# -- what a rule would do now (the preview and the detail page's "checked again") ----------------------------------------

def _first_name_of_project(session, project_ids):
    from models.native import NativeProject
    return dict(session.query(NativeProject.id, NativeProject.name).filter(NativeProject.id.in_(list(project_ids)))) \
        if project_ids else {}


def _candidates(session, spec, rule_id, project_ids, now):
    """The findings the rule's criteria select among `project_ids`: [(finding id, project id)], priority first, at most
    `RULE_CANDIDATE_LIMIT`, and whether the list was cut. The engine's own read (`matching_findings`), so the category
    criterion is applied exactly as a run applies it, in memory, from the top of the list."""
    candidates, truncated, _resume = engine.matching_findings(
        session, spec, rule_id, project_ids, now, limit=engine.RULE_CANDIDATE_LIMIT, criteria_only=True,
        exclude_decided=True)
    return candidates, truncated


def _blockers(session, candidates, rule_id, spec, refused, now):
    """{finding id: (reason code, params)} for the candidates a run would not open now, by the tests `blocker_of` and
    the engine apply, read in bulk (a handful of queries, not one per finding)."""
    from models.dashboard import IssueLink, LINK_CREATING, LINK_ORPHANED
    from models.native import NativeFinding, NativeIssueRuleExclusion
    ids = [fid for fid, _pid in candidates]
    project_of = dict(candidates)
    blocked = {}
    if not ids:
        return blocked
    links = {}
    for link in session.query(IssueLink).filter(IssueLink.finding_id.in_(ids)):
        links[link.finding_id] = link
    excluded = {row[0]: row[1] for row in session.query(NativeIssueRuleExclusion.finding_id,
                                                         NativeIssueRuleExclusion.user_id)
                .filter(NativeIssueRuleExclusion.finding_id.in_(ids))}
    pending = engine.pending_risk_acceptance_ids(session, ids)
    from models.native import NativeIssueGroupMember
    grouped = {row[0] for row in session.query(NativeIssueGroupMember.finding_id)
               .filter(NativeIssueGroupMember.finding_id.in_(ids), NativeIssueGroupMember.removed_at.is_(None))}
    created = dict(session.query(NativeFinding.id, NativeFinding.created).filter(NativeFinding.id.in_(ids)))
    owed = engine.owed_elsewhere(session, rule_id or 0, ids)
    inventory_issue = engine.covered_by_inventory_issue(session, ids)
    who = person_names(session, [u for u in excluded.values() if u])
    floor = max(timedelta(seconds=engine.MIN_AGE_SECONDS), timedelta(days=spec.min_age_days))
    for fid in ids:
        link = links.get(fid)
        if link is not None:
            if link.link_state == LINK_CREATING:
                blocked[fid] = (engine.REASON_IN_PROGRESS, {})
            elif link.link_state == LINK_ORPHANED:
                blocked[fid] = (engine.REASON_ORPHANED, {'num': _number_text(link)})
            else:
                blocked[fid] = (engine.REASON_ALREADY_LINKED, {'num': _number_text(link)})
        elif fid in grouped:
            # INTG-12 part C: an SCA group's issue tracks it (K55 a).
            blocked[fid] = (engine.REASON_COVERED_BY_GROUP, {})
        elif fid in inventory_issue:
            # ISSUE-RULES-06 (K2): the Inventory Watch finding this one verified carries an issue.
            blocked[fid] = (engine.REASON_INVENTORY_ISSUE, {})
        elif fid in owed:
            blocked[fid] = (engine.REASON_ALREADY_LINKED, {})
        elif fid in excluded:
            blocked[fid] = (engine.REASON_PERSON_EXCLUDED, {'who': who.get(excluded[fid])})
        elif fid in pending:
            blocked[fid] = (engine.REASON_PENDING_RA, {})
        elif created.get(fid) is not None and _naive(created[fid]) > now - floor:
            eligible = _naive(created[fid]) + floor
            blocked[fid] = (engine.REASON_TOO_YOUNG, {'date': eligible})
        elif project_of[fid] in refused:
            blocked[fid] = (refused[project_of[fid]], {})
    return blocked


def _number_text(link):
    number = link.display_issue_number
    return f'#{number}' if number else None


def _naive(moment):
    return moment.astimezone(timezone.utc).replace(tzinfo=None) if moment.tzinfo else moment


def evaluate_now(session, spec, rule_id, now=None, used=0):
    """What a run would do with `spec` right now, without doing it: {'candidates', 'truncated', 'open' [(fid, pid)],
    'held' {fid: (reason, params)}, 'destinations', 'refused'}. The daily limit (less `used` already decided today)
    and, for a live spec, the per-connection run cap hold findings back after the others' tests, in priority order."""
    now = now or _now()
    project_ids = engine.project_ids_of(session, spec)
    destinations, refused = engine.destinations_for(session, project_ids, now)
    candidates, truncated = _candidates(session, spec, rule_id, project_ids, now)
    held = _blockers(session, candidates, rule_id, spec, refused, now)
    remaining = max(0, spec.daily_cap - used)
    # A run counts the creations still waiting in the queue against its per-connection cap (review F7).
    per_connection = Counter(engine.waiting_creations_per_connection(session)
                             if spec.mode == engine.MODE_LIVE and candidates else {})
    # A grouping rule opens one issue for a group, whatever its number of members (part C): the first finding of a
    # component and version opens it and costs one, the others join it for nothing, as do findings that meet a group
    # that is already open. `identities` are read like a run reads them (the stored category, else in memory).
    identities = _group_identities(session, spec, [fid for fid, _pid in candidates if fid not in held])
    meeting = set()                 # (Project, group key) of the groups this evaluation opens or joins
    opened, issue_openers = [], set()
    for fid, pid in candidates:
        if fid in held:
            continue
        identity = identities.get(fid)
        if identity is not None:
            key = (pid, identity.key)
            if key in meeting or _open_group_takes(session, pid, identity.key):
                meeting.add(key)
                opened.append((fid, pid))
                continue
        connection = destinations[pid].connection_id
        if remaining <= 0:
            held[fid] = (engine.REASON_DAILY_CAP, {'cap': spec.daily_cap})
        elif spec.mode == engine.MODE_LIVE and per_connection[connection] >= engine.RUN_STAGE_CAP:
            held[fid] = (engine.REASON_RUN_CAP, {'cap': engine.RUN_STAGE_CAP})
        else:
            remaining -= 1
            per_connection[connection] += 1
            opened.append((fid, pid))
            issue_openers.add(fid)
            if identity is not None:
                meeting.add((pid, identity.key))
    return {'candidates': candidates, 'truncated': truncated, 'open': opened, 'held': held,
            'destinations': destinations, 'refused': refused, 'issue_openers': issue_openers}


def _group_identities(session, spec, finding_ids):
    """{finding id: component identity} of the findings a grouping rule would put in a group; {} for any other rule."""
    if spec.grouping != engine.GROUPING_COMPONENT or not finding_ids:
        return {}
    from services import issue_group_service as groups
    sources = engine.source_types_of(session, finding_ids)
    return groups.identities_of(session, [fid for fid in finding_ids if sources.get(fid) in groups.GROUPABLE_CATEGORIES])


def _open_group_takes(session, project_id, key):
    """Whether the Project has an open group for `key` that takes a member (it has its issue or one is owed). Read
    only: a run would dissolve a group that has neither, a preview only does not count it."""
    from services import issue_group_service as groups
    group = groups.open_group(session, project_id, key)
    return group is not None and groups.issue_owed_or_present(session, group.id)


def _finding_rows(session, ids):
    from models.native import NativeFinding
    if not ids:
        return {}
    return {row.id: row for row in session.query(NativeFinding.id, NativeFinding.title, NativeFinding.severity,
                                                  NativeFinding.component_name, NativeFinding.component_version)
            .filter(NativeFinding.id.in_(list(ids)))}


def preview(session, user, values, *, rule=None, now=None):
    """The preview for the form's `values` (a dict as `clean_rule` takes it). A result dict, or {'error': message} when
    the values do not pass validation (the same refusal Save gives) or the person may not look at this scope.
    Writes nothing: not a decision, a classification, an outbox row or an audit row.

    `rule` is the saved rule being edited, if any: today's decisions of it count against its daily limit and its
    mode is kept (a preview never changes it)."""
    now = now or _now()
    try:
        scope_type = str(values.get('scope_type') or '')
        scope_id = int(str(values.get('scope_id') or '0'))
    except ValueError:
        return {'error': gettext('A rule applies to a Project, to a Product or to all projects.')}
    if not may_read_scope(user, scope_type, scope_id):
        return {'error': gettext('You may not preview rules here.'), 'forbidden': True}
    # The form's name is not what a preview asks about: a rule without one still previews.
    data = dict(values, mode=rule.mode if rule is not None else engine.MODE_DRY_RUN,
                name=values.get('name') or (rule.name if rule is not None else 'Preview'))
    try:
        cleaned = engine.clean_rule(data, session=session)
    except engine.RuleInputError as exc:
        return {'error': exc.user_message()}
    spec = engine.RuleSpec.of(cleaned)
    rule_id = rule.id if rule is not None else None
    used = engine.decided_today(session, rule.id, now) if rule is not None else 0
    state = evaluate_now(session, spec, rule_id, now, used)
    scope = _scope_of(user)
    visible = lambda pid: scope is None or pid in scope        # noqa: E731
    open_ids = [fid for fid, pid in state['open'] if visible(pid)]
    held = {fid: why for fid, why in state['held'].items()}
    held_ids = [fid for fid, pid in state['candidates'] if fid in held and visible(pid)]
    project_of = dict(state['candidates'])
    findings = _finding_rows(session, open_ids[:PREVIEW_ROWS] + held_ids[:PREVIEW_ROWS])
    names = _first_name_of_project(session, set(project_of.values()))
    destinations = state['destinations']

    def row(fid, outcome):
        finding = findings.get(fid)
        if finding is None:
            return None
        reason, params = held.get(fid, (None, {}))
        destination = destinations.get(project_of[fid])
        return {'id': fid, 'title': finding.title, 'severity': finding.severity,
                'component': ' '.join(x for x in (finding.component_name, finding.component_version) if x),
                'project': names.get(project_of[fid], ''), 'project_id': project_of[fid], 'outcome': outcome,
                'reason': reason, 'params': params,
                'target': (tracker_label(destination.tracker_type), destination.project_ref) if destination else None}

    open_rows = [r for r in (row(fid, 'would_open') for fid in open_ids[:PREVIEW_ROWS]) if r]
    skipped_rows = [r for r in (row(fid, 'skipped') for fid in held_ids[:PREVIEW_ROWS]) if r]
    matched = len([1 for _fid, pid in state['candidates'] if visible(pid)])
    return {
        'matched': matched, 'truncated': state['truncated'], 'limit': engine.RULE_CANDIDATE_LIMIT,
        'issues': len([fid for fid in open_ids if fid in state['issue_openers']]), 'covered': len(open_ids),
        'skipped': len(held_ids),
        'open_rows': open_rows, 'skipped_rows': skipped_rows,
        'shown': len(open_rows) + len(skipped_rows), 'total': len(open_ids) + len(held_ids),
        'row_cap': PREVIEW_ROWS, 'waiting': Counter(why[0] for why in held.values()),
        'projects_without_destination': Counter(state['refused'].values()),
        'mode': spec.mode,
    }


def _scope_of(user):
    from routes.dashboard import reader_product_scope
    return reader_product_scope(user)


def waiting_now(session, rule, now=None):
    """The detail page's "checked again at the next run": {reason: findings} for the findings that match the rule now
    and that a run would hold back, plus the Projects it cannot reach. Read-only; bounded like a run."""
    now = now or _now()
    try:
        spec = engine.spec_of(rule, session=session)
    except engine.RuleInputError:
        return None
    state = evaluate_now(session, spec, rule.id, now, engine.decided_today(session, rule.id, now))
    counts = Counter(why[0] for why in state['held'].values())
    return {'findings': {reason: counts[reason] for reason in WAITING_REASONS if counts.get(reason)},
            'projects': dict(Counter(state['refused'].values())), 'truncated': state['truncated']}


# -- the connection list -----------------------------------------------------------------------------------------------

def automatic_issues_today(session, now=None):
    """{connection id: issues rules queued or opened since 00:00 UTC}, for the Integrations list. One grouped query:
    the decisions of today, to the Project of their finding, to that Project's binding."""
    from models.native import (NativeEnvironment, NativeFinding, NativeIssueTrackerBinding, NativeTest)
    D = _D()
    now = now or _now()
    start = datetime(now.year, now.month, now.day)
    rows = (session.query(NativeIssueTrackerBinding.connection_id, func.count(D.id))
            .select_from(D)
            .join(NativeFinding, NativeFinding.id == D.finding_id)
            .join(NativeTest, NativeTest.id == NativeFinding.test_id)
            .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
            .join(NativeIssueTrackerBinding, NativeIssueTrackerBinding.project_id == NativeEnvironment.product_id)
            .filter(NativeIssueTrackerBinding.scope_type == 'project',   # a Project's own row (migration 260)
                    D.outcome.in_(engine.OWED_OUTCOMES), D.decided_at >= start, engine.costs_an_issue(D))
            .group_by(NativeIssueTrackerBinding.connection_id))
    return dict(rows)


# -- the Project Settings section --------------------------------------------------------------------------------------

def project_section(session, user, project_id, now=None):
    """What the Project Settings window's "Automatic issues" section lists: the Project's own rules (changeable by
    whoever may bind the Project), the portfolio rules that cover it (read only; named, never opened), whether the
    Project has a usable target, and who may write."""
    from models.native import NativeIssueRule, NativeProject
    now = now or _now()
    project = session.get(NativeProject, project_id)
    own = (session.query(NativeIssueRule).filter(NativeIssueRule.scope_type == engine.SCOPE_PROJECT,
                                                 NativeIssueRule.scope_id == project_id)
           .order_by(NativeIssueRule.id).all())
    covering = [NativeIssueRule.scope_type == engine.SCOPE_INSTALLATION]
    if project is not None and project.prod_type_id:
        covering.append((NativeIssueRule.scope_type == engine.SCOPE_PORTFOLIO)
                        & (NativeIssueRule.scope_id == project.prod_type_id))
    inherited = (session.query(NativeIssueRule).filter(or_(*covering)).order_by(NativeIssueRule.id).all())
    destinations, refused = engine.destinations_for(session, [project_id], now)
    names = scope_names(session, own + inherited)
    authors = person_names(session, [r.created_by for r in own + inherited])
    return {
        'project': project, 'own': own, 'inherited': inherited, 'bound': project_id in destinations,
        'refused': refused.get(project_id), 'may_write': engine.may_write(user, engine.SCOPE_PROJECT, project_id),
        'scope_names': names, 'authors': authors, 'switch_on': engine.engine_enabled(),
    }


# -- the finding page's card --------------------------------------------------------------------------------------------

def _next_run_local(now):
    """The next time the rules job fires, in the scheduler's zone (a timezone-aware datetime), or None."""
    from services import schedule
    start = now.replace(tzinfo=timezone.utc)
    upcoming = schedule.fire_times('issue_rules_job', start, start + timedelta(hours=2))
    return upcoming[0] if upcoming else None


def _covering_rules(session, project_id):
    from models.native import NativeIssueRule, NativeProject
    portfolio_id = session.query(NativeProject.prod_type_id).filter(NativeProject.id == project_id).scalar()
    clauses = [(NativeIssueRule.scope_type == engine.SCOPE_PROJECT) & (NativeIssueRule.scope_id == project_id),
               NativeIssueRule.scope_type == engine.SCOPE_INSTALLATION]
    if portfolio_id:
        clauses.append((NativeIssueRule.scope_type == engine.SCOPE_PORTFOLIO)
                       & (NativeIssueRule.scope_id == portfolio_id))
    return session.query(NativeIssueRule).filter(or_(*clauses)).order_by(NativeIssueRule.id).all()


def _matches_finding(session, rule, finding_id, now):
    """Whether the rule's criteria select the finding (a rule that no longer validates matches nothing)."""
    from models.native import NativeFinding
    try:
        spec = engine.spec_of(rule, session=session)
    except engine.RuleInputError:
        return False
    project_ids = engine.project_ids_of(session, spec)
    query = engine.candidate_query(session, spec, rule.id, project_ids, now, criteria_only=True) \
        .filter(NativeFinding.id == finding_id)
    row = query.first()
    if row is None:
        return False
    if spec.categories:
        source = row[2] or engine.classify_findings(session, [finding_id]).get(finding_id)
        return source in spec.categories
    return True


def may_exclude(user, project_id):
    """Who may switch automatic issues off for a finding (or on again) (ISSUE-EXCLUDE-ROLE-01): whoever may write the
    Project's issue rules (`issue_rule_service.may_write`: admin, sec_admin, the Project's owners). A developer sees the
    card and its state, not the button."""
    if user is None or not getattr(user, 'is_authenticated', False) or not project_id:
        return False
    return bool(engine.may_write(user, engine.SCOPE_PROJECT, project_id))


def finding_card(session, user, finding, link, now=None):
    """`_finding_card` as `user` may read it, and whether they may open the rule it names (the card links to it only
    then). The finding page opens for everyone signed in (baseline viewer), so the card is cut to what the rule pages
    would show the same person (review F1):

    - a person with no grant on the finding's Project is told the state only: no rule name or id, no target, no usage,
      no person, no number that is a rule setting;
    - a person with a grant but no access to the rule (a developer facing a product rule) keeps the name, as the
      Project's section names inherited rules to them, but the usage is this Project's share, not the rule's count
      across Projects."""
    card = _finding_card(session, user, finding, link, now)
    if card is None:
        return None
    rule = card.get('rule')
    readable = rule is not None and rule_access(user, rule) is not None
    card['rule_readable'] = readable
    project_id = card.get('project_id')
    granted = bool(project_id) and _project_in_scope(user, project_id)
    if not granted:
        card.update(rule=None, other=None, target=None, used=None, who=None, redacted=True)
        if card.get('params'):
            card['params'] = {key: value for key, value in card['params'].items() if key not in ('cap', 'date')}
    elif rule is not None and not readable and card.get('used') is not None:
        card['used'] = engine.decided_today(session, rule.id, now or _now(), project_id=project_id)
    if card.get('rule') is not None and card['rule'].scope_type == engine.SCOPE_INSTALLATION:
        card['scope_label'] = gettext('All projects')       # the card says which kind of rule it is
    return card


def _finding_card(session, user, finding, link, now=None):
    """The "Automatic issues" card for the finding page, or None when there is nothing to say: no rule exists in the
    installation, the finding has no decision and no exclusion, and it is not linked by a rule. The dict has a `state`
    (one of the card's states), the rule(s) concerned and the sentence parts; `may_write` says who gets the buttons."""
    from models.native import NativeIssueRule, NativeIssueRuleExclusion
    now = now or _now()
    finding_id = finding.id
    D = _D()
    decisions = (session.query(D, NativeIssueRule).join(NativeIssueRule, NativeIssueRule.id == D.rule_id)
                 .filter(D.finding_id == finding_id).order_by(D.decided_at.desc()).all())
    exclusion = session.query(NativeIssueRuleExclusion).filter_by(finding_id=finding_id).first()
    any_rule = session.query(NativeIssueRule.id).first() is not None
    if not (any_rule or decisions or exclusion):
        return None
    project_id = _project_of(session, finding)
    card = {'state': 'none', 'finding_id': finding_id, 'project_id': project_id, 'switch_on': engine.engine_enabled(),
            'may_exclude': may_exclude(user, project_id),
            'may_add_rule': bool(project_id) and engine.may_write(user, engine.SCOPE_PROJECT, project_id),
            'excluded': exclusion is not None, 'rule': None, 'other': None}

    created = next(((d, r) for d, r in decisions if link is not None and d.issue_link_id == link.id), None)
    if exclusion is not None:
        who = person_names(session, [exclusion.user_id]).get(exclusion.user_id) if exclusion.user_id else None
        card.update(state='excluded', who=who, since=exclusion.created_at)
        return card
    from services.issue_group_service import group_of_finding
    group_id = group_of_finding(session, finding_id) if link is None else None
    if group_id is not None:
        # INTG-12 part C: an SCA group's issue tracks it (K55 a); the group card above names that issue.
        grouped = next(((d, r) for d, r in decisions if d.group_id == group_id), None)
        card.update(state='grouped', rule=grouped[1] if grouped else None,
                    at=grouped[0].decided_at if grouped else None)
        return card
    if created is not None:
        decision, rule = created
        card.update(state='opened', rule=rule, at=decision.decided_at)
        return card
    if link is not None:
        # A person's issue (or another route's): rules never open a second one.
        matching = [r for r in _covering_rules(session, project_id) if r.enabled
                    and _matches_finding(session, r, finding_id, now)] if project_id else []
        if matching:
            card.update(state='decided', rule=matching[0], reason=engine.REASON_ALREADY_LINKED,
                        num=_number_text(link))
            return card
        return card

    # An obligation a rule staged and the delivery has not settled (queued) or gave up on (failed).
    staged = next(((d, r) for d, r in decisions if d.outcome == engine.OUTCOME_STAGED), None)
    if staged is not None:
        decision, rule = staged
        given_up = finding_id in failed_finding_ids(session, rule.id)
        card.update(state='failed' if given_up else 'queued', rule=rule, at=decision.decided_at)
        return card

    matching = []
    if project_id:
        matching = [r for r in _covering_rules(session, project_id) if r.enabled
                    and _matches_finding(session, r, finding_id, now)]
    live = [r for r in matching if r.mode == engine.MODE_LIVE]
    dry = [r for r in matching if r.mode != engine.MODE_LIVE]
    if matching and not card['switch_on']:
        card.update(state='switch_off', rule=live[0] if live else matching[0])
        return card
    skipped_by = {r.id: d for d, r in decisions if d.outcome == engine.OUTCOME_SKIPPED}
    if live and all(r.id in skipped_by for r in live):
        # Every live rule that matches already decided to skip it (another rule's issue, or a queued creation the
        # delivery settled without one, review F4): none of them looks again until "Evaluate again".
        decision = skipped_by[live[0].id]
        card.update(state='decided', rule=live[0], reason=decision.reason, at=decision.decided_at,
                    params={'stopped': True})
        return card
    live = [r for r in live if r.id not in skipped_by]
    if live:
        rule = live[0]
        blocker = engine.blocker_of(session, finding_id, now=now, min_age_days=rule.min_age_days or 0)
        used = engine.decided_today(session, rule.id, now)
        if blocker is None and used >= (rule.daily_cap or 0):
            blocker = engine.REASON_DAILY_CAP
        if blocker is not None:
            params = {}
            if blocker == engine.REASON_DAILY_CAP:
                params['cap'] = rule.daily_cap
            elif blocker == engine.REASON_TOO_YOUNG:
                params['date'] = _eligible_from(finding, rule, now)
            elif blocker == engine.REASON_ALREADY_LINKED:
                params['num'] = None
            card.update(state='waiting', rule=rule, reason=blocker, params=params)
            return card
        destination = _destination_for(session, project_id, now)
        card.update(state='will_open', rule=rule, used=used, next_run=_next_run_local(now), target=destination,
                    other=dry[0] if dry else None)
        return card
    if dry:
        card.update(state='dry_run', rule=dry[0])
        return card
    skipped = next(((d, r) for d, r in decisions if d.outcome == engine.OUTCOME_SKIPPED), None)
    if skipped is not None:
        decision, rule = skipped
        card.update(state='decided', rule=rule, reason=decision.reason, at=decision.decided_at,
                    params={'stopped': True})
        return card
    return card


def _eligible_from(finding, rule, now):
    created = finding.created
    if created is None:
        return None
    floor = max(timedelta(seconds=engine.MIN_AGE_SECONDS), timedelta(days=rule.min_age_days or 0))
    return _naive(created) + floor


def _destination_for(session, project_id, now):
    destinations, _refused = engine.destinations_for(session, [project_id], now)
    destination = destinations.get(project_id)
    return (tracker_label(destination.tracker_type), destination.project_ref) if destination else None


def _project_of(session, finding):
    from models.native import NativeEnvironment, NativeTest
    return (session.query(NativeEnvironment.product_id).join(NativeTest, NativeTest.environment_id == NativeEnvironment.id)
            .filter(NativeTest.id == finding.test_id).scalar())
