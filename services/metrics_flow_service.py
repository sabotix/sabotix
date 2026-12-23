"""Backlog flow over a window: one definition for every "Hareket" number.

MCON-01/03 (internal plan). Three views used to answer
"is the backlog moving the right way" with three definitions — the Executive
trend, the Remediation "Period Movement" card and Tools' volume history — and
the most visible of them counted a scan stream's *first* import as new
vulnerabilities. Production, 2026-09-25: 67-75% of the org's 30-day "new" was
such baseline imports (portal: 19,061 in three days against a 6,359 backlog).
See internal review evidence MCON-00.

Definitions (MCON-00 decisions, user-approved 2026-09-25):

* ``onboarding`` — a finding created by the first import of its stream. The
  stream key is (environment, scan tool, test title, service), *without* the
  branch/tag: the same key close-old uses, so a new release tag of an existing
  stream is not an onboarding. Every import creates its own ``n_test`` row, so
  "first test of the stream" is "first import of the stream".
* ``new`` — every other finding created in the window. Duplicates are neither.
* ``technical_fix`` — closed in the window (``mitigated``) and still closed as
  a plain mitigation (not FP / RA / duplicate / out of scope), except…
* ``orphan_closed`` — …closures by the orphan-stream sweep: the stream stopped
  being imported, the finding was not fixed.
* ``reopened`` / ``risk_accepted`` / ``false_positive`` — lifecycle events in
  the window, one per finding per bucket (or per group).
* ``net`` — new + reopened − technical_fix − risk_accepted − false_positive.
  Onboarding and orphan closures are left out on purpose: both change what the
  dashboard can *see*, not the risk. They are reported beside it, not in it.

The same three counting queries serve the chart (grouped by day/week) and the
project table (grouped by project or environment), so ``totals[k] ==
sum(series[k]) == sum(row[k])`` for every series.

MTTR and SLA outcomes use the same ``technical_fix`` definition, so an orphan
closure neither shortens MTTR nor counts as meeting an SLA.
"""
from __future__ import annotations

from datetime import date, datetime, time, timedelta
from typing import Iterable, Optional, Sequence, Union

from sqlalchemy import and_, case, exists, func, or_, select, DateTime
from sqlalchemy.orm import aliased

from models.native import (
    NativeEnvironment, NativeFinding, NativeFindingLifecycleEvent, NativeProject, NativeTest,
    NativeSlaOutcome, NativeSlaOutcomeWatermark,
)
from services.scan_stream_service import ORPHAN_CLOSE_REASON_PREFIX

SERIES = ('new', 'onboarding', 'technical_fix', 'orphan_closed',
          'reopened', 'risk_accepted', 'false_positive')
SEVERITIES = ('critical', 'high', 'medium', 'low', 'info')

# Above this span a daily axis stops being readable; switch to ISO weeks.
DAILY_MAX_DAYS = 31

_LIFECYCLE_SERIES = {
    'reopened': ('reopened', 'ra_expired_reopened'),
    'risk_accepted': ('risk_accepted',),
    'false_positive': ('false_positive',),
}

Severity = Union[None, str, Sequence[str]]


# -- shared pieces ----------------------------------------------------------

def _buckets(start: date, end: date, granularity: str):
    """Ordered (key, label) pairs covering [start, end], keys matching the
    ``to_char`` format used in SQL so every result row lands in a slot.

    Labels are in the viewer's language (I18N-06), the same wording as the trend chart
    (findings_service._with_trend_labels). Nothing here is cached."""
    from flask_babel import gettext
    from services.locale_service import format_ldate
    out = []
    if granularity == 'day':
        d = start
        while d <= end:
            out.append((d.strftime('%Y-%m-%d'), format_ldate(d, 'MMMd')))
            d += timedelta(days=1)
    else:
        d = start - timedelta(days=start.weekday())
        while d <= end:
            year, week, _ = d.isocalendar()
            out.append((f'{year}-{week:02d}', gettext('W%(week)s %(month)s', week=week, month=format_ldate(d, 'MMM'))))
            d += timedelta(days=7)
    return out


def _severity_filter(severity: Severity):
    if not severity:
        return None
    if isinstance(severity, str):
        return NativeFinding.severity.ilike(severity)
    return or_(*[NativeFinding.severity.ilike(s) for s in severity])


def _scoped(query, project_ids, environment_id, severity):
    """Scope a query that has NativeFinding joined to NativeTest.

    Always joins NativeEnvironment (grouping by project needs it). ``None``
    means no restriction and ``[]`` means nothing is visible — the two must
    not collapse, or an unassigned user would see everything.

    Licence findings are excluded from every series here: Flow measures
    vulnerability flow, and a licence is an obligation rather than a
    vulnerability (FDI-00 Decision 7). This is the one place the class contract
    belongs for Flow — adding it to individual series is how Posture ended up
    fixed while Flow still counted licences as onboarding. FDI-R1.
    """
    from services.findings_service import FindingsService
    query = query.join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
    query = query.filter(FindingsService._not_license_filter())
    if environment_id is not None:
        query = query.filter(NativeEnvironment.id == environment_id)
    elif project_ids is not None:
        query = query.filter(NativeEnvironment.product_id.in_(sorted(project_ids)))
    sev = _severity_filter(severity)
    if sev is not None:
        query = query.filter(sev)
    return query


def _nothing_visible(project_ids, environment_id):
    return project_ids is not None and not list(project_ids) and environment_id is None


def _window(start_date, end_date):
    return (datetime.combine(start_date, time.min),
            datetime.combine(end_date + timedelta(days=1), time.min))


def _is_onboarding():
    """True when the finding's test is the first test of its stream.

    "First" is the lowest ``n_test.id`` among the tests sharing the finding's stream (environment, scan tool,
    title, service; NULLs equal). As a correlated ``NOT EXISTS`` it ran once per finding row -- 32,000 probes of
    ``n_test`` per statement on a production-size dump; as a ``GROUP BY`` it is one hashed set built once per
    statement (PERF-02). ``GROUP BY`` treats NULLs as equal, which is what ``IS NOT DISTINCT FROM`` did.
    """
    stream = aliased(NativeTest)
    first_of_each_stream = (select(func.min(stream.id))
                            .group_by(stream.environment_id, stream.scan_tool_id, stream.title, stream.service)
                            .correlate(None))
    return NativeTest.id.in_(first_of_each_stream)


def _is_orphan_closure():
    return exists().where(and_(
        NativeFindingLifecycleEvent.finding_id == NativeFinding.id,
        NativeFindingLifecycleEvent.event_type == 'mitigated',
        NativeFindingLifecycleEvent.reason.like(f'{ORPHAN_CLOSE_REASON_PREFIX}%'),
    ))


def _plain_mitigation():
    """Closed and still closed as a mitigation, not as a human decision."""
    return and_(NativeFinding.mitigated.isnot(None),
                NativeFinding.active.is_(False),
                NativeFinding.false_p.is_(False),
                NativeFinding.duplicate.is_(False),
                NativeFinding.out_of_scope.is_(False),
                NativeFinding.risk_accepted.is_(False))


def _expression_identity(expression):
    """The SQL text of a grouping expression, literals inlined: names the statement for the shared cache."""
    return str(expression.compile(compile_kwargs={'literal_binds': True}))


def _counts(session, start_date, end_date, key, *, project_ids, environment_id, severity):
    """(group_key, series_name, count) rows for every series, from one statement.

    ``key(date_column)`` returns the grouping expression: a day/week bucket of
    that column for the chart, or a project / environment id for the table.

    On the Flow page the rows come from the shared cache for a few minutes (services/flow_cache.py): the key is
    the grouping expression, the window and the viewer's scope.
    """
    from services import flow_cache
    parts = ['counts', _expression_identity(key(NativeFinding.date)), start_date, end_date,
             flow_cache.scope_token(project_ids, environment_id, severity)]
    return flow_cache.shared_rows(
        session, 'counts', parts,
        lambda: _count_rows(session, start_date, end_date, key, project_ids=project_ids,
                            environment_id=environment_id, severity=severity))


def _count_rows(session, start_date, end_date, key, *, project_ids, environment_id, severity):
    window_start, window_end = _window(start_date, end_date)

    # 1. Created in the window: new vs onboarding.
    k = key(NativeFinding.date)
    kind = case((_is_onboarding(), 'onboarding'), else_='new')
    q = (session.query(k, kind, func.count(NativeFinding.id))
         .join(NativeTest, NativeTest.id == NativeFinding.test_id)
         .filter(NativeFinding.date >= start_date, NativeFinding.date <= end_date,
                 NativeFinding.duplicate.is_(False)))
    queries = [_scoped(q, project_ids, environment_id, severity).group_by(k, kind)]

    # 2. Closed in the window: fix vs orphan.
    # Checks lifecycle events for mitigations in the window, falling back to finding.mitigated
    # when no lifecycle events exist. A later reopen or RA/FP decision outside this window
    # does NOT mutate historical technical fix records (MTQ-06).
    # Subquery over all lifecycle events with lag(event_type) to preserve intervening reopens (F01).
    all_evt_subq = (
        session.query(
            NativeFindingLifecycleEvent.id.label('event_id'),
            NativeFindingLifecycleEvent.finding_id.label('finding_id'),
            NativeFindingLifecycleEvent.event_type.label('event_type'),
            NativeFindingLifecycleEvent.created_at.label('created_at'),
            NativeFindingLifecycleEvent.reason.label('reason'),
            func.lag(NativeFindingLifecycleEvent.event_type).over(
                partition_by=NativeFindingLifecycleEvent.finding_id,
                order_by=[NativeFindingLifecycleEvent.created_at, NativeFindingLifecycleEvent.id]
            ).label('prev_type')
        )
    ).subquery('all_evt_subq')

    is_repeat_mitig = all_evt_subq.c.prev_type == 'mitigated'

    k_evt = key(all_evt_subq.c.created_at)
    kind_evt = case(
        (all_evt_subq.c.reason.like(f'{ORPHAN_CLOSE_REASON_PREFIX}%'), 'orphan_closed'),
        else_='technical_fix'
    )
    q_evt = (
        session.query(k_evt, kind_evt, func.count(all_evt_subq.c.event_id))
        .join(NativeFinding, NativeFinding.id == all_evt_subq.c.finding_id)
        .join(NativeTest, NativeTest.id == NativeFinding.test_id)
        .filter(
            all_evt_subq.c.event_type == 'mitigated',
            all_evt_subq.c.created_at >= window_start,
            all_evt_subq.c.created_at < window_end,
            NativeFinding.duplicate.is_(False),
            NativeFinding.out_of_scope.is_(False),
            func.coalesce(is_repeat_mitig, False).is_(False)
        )
    )
    queries.append(_scoped(q_evt, project_ids, environment_id, severity).group_by(k_evt, kind_evt))

    # Findings with finding.mitigated in window but no lifecycle event in window (legacy / direct fixtures)
    has_mitig_evt_in_window = exists().where(and_(
        NativeFindingLifecycleEvent.finding_id == NativeFinding.id,
        NativeFindingLifecycleEvent.event_type == 'mitigated',
        NativeFindingLifecycleEvent.created_at >= window_start,
        NativeFindingLifecycleEvent.created_at < window_end
    ))

    k_leg = key(NativeFinding.mitigated)
    kind_leg = case((_is_orphan_closure(), 'orphan_closed'), else_='technical_fix')
    q_leg = (
        session.query(k_leg, kind_leg, func.count(NativeFinding.id))
        .join(NativeTest, NativeTest.id == NativeFinding.test_id)
        .filter(
            NativeFinding.mitigated >= window_start,
            NativeFinding.mitigated < window_end,
            NativeFinding.duplicate.is_(False),
            NativeFinding.out_of_scope.is_(False),
            NativeFinding.false_p.is_(False),
            NativeFinding.risk_accepted.is_(False),
            ~has_mitig_evt_in_window
        )
    )
    queries.append(_scoped(q_leg, project_ids, environment_id, severity).group_by(k_leg, kind_leg))

    # 3. Human decisions and reopenings: distinct state transitions in the window.
    # An idempotent repeat (same state without intervening change, or old_state == new_state)
    # is ignored so chart totals == group table totals regardless of bucket size.
    all_types = [t for types in _LIFECYCLE_SERIES.values() for t in types]
    reopen_types = _LIFECYCLE_SERIES['reopened']

    lag_type = func.lag(NativeFindingLifecycleEvent.event_type).over(
        partition_by=NativeFindingLifecycleEvent.finding_id,
        order_by=[NativeFindingLifecycleEvent.created_at, NativeFindingLifecycleEvent.id]
    ).label('prev_type')

    evt_subq = (
        session.query(
            NativeFindingLifecycleEvent.id.label('event_id'),
            NativeFindingLifecycleEvent.finding_id.label('finding_id'),
            NativeFindingLifecycleEvent.event_type.label('event_type'),
            NativeFindingLifecycleEvent.old_state.label('old_state'),
            NativeFindingLifecycleEvent.new_state.label('new_state'),
            NativeFindingLifecycleEvent.created_at.label('created_at'),
            lag_type
        )
    ).subquery('lifecycle_events_lagged')

    is_idempotent_repeat = or_(
        and_(evt_subq.c.old_state.isnot(None), evt_subq.c.new_state.isnot(None),
             evt_subq.c.old_state == evt_subq.c.new_state),
        and_(evt_subq.c.event_type.in_(reopen_types),
             evt_subq.c.prev_type.isnot(None),
             evt_subq.c.prev_type.in_(reopen_types)),
        and_(evt_subq.c.event_type == 'risk_accepted',
             evt_subq.c.prev_type.isnot(None),
             evt_subq.c.prev_type == 'risk_accepted'),
        and_(evt_subq.c.event_type == 'false_positive',
             evt_subq.c.prev_type.isnot(None),
             evt_subq.c.prev_type == 'false_positive'),
    )

    k = key(evt_subq.c.created_at)
    kind = case(*[(evt_subq.c.event_type.in_(types), name)
                  for name, types in _LIFECYCLE_SERIES.items()])

    q = (session.query(k, kind, func.count(evt_subq.c.event_id))
         .join(NativeFinding, NativeFinding.id == evt_subq.c.finding_id)
         .join(NativeTest, NativeTest.id == NativeFinding.test_id)
         .filter(evt_subq.c.event_type.in_(all_types),
                 evt_subq.c.created_at >= window_start,
                 evt_subq.c.created_at < window_end,
                 func.coalesce(is_idempotent_repeat, False).is_(False)))
    queries.append(_scoped(q, project_ids, environment_id, severity).group_by(k, kind))

    # One statement (MCON-07): the four grouped queries are the branches of one UNION ALL. Each branch is the query
    # it was, with its own filters and grouping; the callers add the rows up by key, so their order does not matter.
    return queries[0].union_all(*queries[1:]).all()


def _net(values: dict) -> int:
    return (values['new'] + values['reopened'] - values['technical_fix']
            - values['risk_accepted'] - values['false_positive'])


def _group_key(group_by):
    if group_by == 'project':
        return NativeEnvironment.product_id
    if group_by == 'environment':
        return NativeEnvironment.id
    raise ValueError(f'group_by must be project or environment, not {group_by!r}')


# -- the chart and its card ---------------------------------------------------

def compute_flow(session, start_date: date, end_date: date, *,
                 project_ids: Optional[Iterable[int]] = None,
                 environment_id: Optional[int] = None,
                 severity: Severity = None,
                 granularity: Optional[str] = None) -> dict:
    """Flow of the backlog over [start_date, end_date], both days inclusive.

    Returns ``{'granularity', 'labels', 'series': {name: [..]},
    'totals': {name: n, 'net': n}}``. One statement regardless of the window.
    """
    if granularity is None:
        granularity = 'day' if (end_date - start_date).days < DAILY_MAX_DAYS else 'week'
    fmt = 'YYYY-MM-DD' if granularity == 'day' else 'IYYY-IW'
    slots = _buckets(start_date, end_date, granularity)
    index = {key: i for i, (key, _) in enumerate(slots)}
    series = {name: [0] * len(slots) for name in SERIES}
    result = {'granularity': granularity, 'labels': [label for _, label in slots], 'series': series}

    if project_ids is not None:
        project_ids = list(project_ids)
    if not _nothing_visible(project_ids, environment_id):
        for bucket, name, count in _counts(
                session, start_date, end_date, lambda col: func.to_char(col, fmt),
                project_ids=project_ids, environment_id=environment_id, severity=severity):
            slot = index.get(bucket)
            if slot is not None:
                series[name][slot] += count

    totals = {name: sum(values) for name, values in series.items()}
    totals['net'] = _net(totals)
    result['totals'] = totals
    return result


# -- the table ------------------------------------------------------------------

def compute_flow_by_group(session, start_date: date, end_date: date, *,
                          project_ids: Optional[Iterable[int]] = None,
                          environment_id: Optional[int] = None,
                          severity: Severity = None,
                          group_by: str = 'project',
                          with_mttr: bool = True,
                          name_cache: Optional[dict] = None) -> list:
    """One row per project (or environment) with any movement in the window.

    Rows carry every series, ``net`` and ``mttr_median_days``, sorted worst
    first: highest net, then most new.

    ``with_mttr=False`` leaves ``mttr_median_days`` None without asking (a caller that reads only the series).
    ``name_cache`` is a ``{group id: name}`` dict shared by calls of the same ``group_by`` within one request: a name
    already in it is not read again, and the names read are added (MCON-07).
    """
    key_col = _group_key(group_by)
    if project_ids is not None:
        project_ids = list(project_ids)
    if _nothing_visible(project_ids, environment_id):
        return []

    rows = {}

    def row(gid):
        if gid not in rows:
            rows[gid] = {'id': gid, **{name: 0 for name in SERIES}, 'mttr_median_days': None}
        return rows[gid]

    for gid, name, count in _counts(session, start_date, end_date, lambda col: key_col,
                                    project_ids=project_ids, environment_id=environment_id,
                                    severity=severity):
        row(gid)[name] += count

    if with_mttr:
        for gid, median in _mttr_query(session, start_date, end_date, [key_col],
                                       project_ids=project_ids, environment_id=environment_id,
                                       severity=severity, measures='median'):
            row(gid)['mttr_median_days'] = _round(median)

    if rows:
        name_col = NativeProject if group_by == 'project' else NativeEnvironment
        names = name_cache if name_cache is not None else {}
        missing = [gid for gid in rows if gid not in names]
        if missing:
            found = dict(session.query(name_col.id, name_col.name).filter(name_col.id.in_(missing)).all())
            names.update({gid: found.get(gid) for gid in missing})
        for gid, r in rows.items():
            r['name'] = names.get(gid) or f'#{gid}'
            r['net'] = _net(r)
    return sorted(rows.values(), key=lambda r: (-r['net'], -r['new'], r['name'].lower()))


def _new_by_project(session, windows, *, project_ids, severity) -> list:
    """``new`` per project for each ``[start, end]`` window, in one statement: ``_counts``' created-in-window branch
    (the same query, same scope, new against onboarding) over the span of the windows, grouped by project and by
    the window a finding's date falls in. Returns one ``{project id: new}`` per window, in the windows' order.

    On the Flow page the rows come from the shared cache for a few minutes (services/flow_cache.py)."""
    from services import flow_cache
    parts = ['new-by-project', [[s, e] for s, e in windows], flow_cache.scope_token(project_ids, None, severity)]
    out = [{} for _ in windows]
    for w, pid, name, count in flow_cache.shared_rows(
            session, 'new', parts,
            lambda: _new_by_project_rows(session, windows, project_ids=project_ids, severity=severity)):
        if w is not None and name == 'new':
            out[w][pid] = out[w].get(pid, 0) + count
    return out


def _new_by_project_rows(session, windows, *, project_ids, severity) -> list:
    span_start = min(s for s, _ in windows)
    span_end = max(e for _, e in windows)
    window = case(*[(and_(NativeFinding.date >= s, NativeFinding.date <= e), i) for i, (s, e) in enumerate(windows)],
                  else_=None)
    kind = case((_is_onboarding(), 'onboarding'), else_='new')
    q = (session.query(window, NativeEnvironment.product_id, kind, func.count(NativeFinding.id))
         .join(NativeTest, NativeTest.id == NativeFinding.test_id)
         .filter(NativeFinding.date >= span_start, NativeFinding.date <= span_end,
                 NativeFinding.duplicate.is_(False)))
    q = _scoped(q, project_ids, None, severity).group_by(window, NativeEnvironment.product_id, kind)
    return q.all()


def rising_risk(session, start_date: date, end_date: date, *,
                project_ids: Optional[Iterable[int]] = None,
                severity: Severity = None, limit: int = 5,
                current: Optional[list] = None, name_cache: Optional[dict] = None) -> list:
    """Projects whose *new* findings grew against the previous window of the
    same length. Replaces the Program tab's "Rising Risk", which counted every
    finding discovered in the window — so onboarding a scanner read as rising
    risk. Critical + High unless a severity is chosen.

    ``current`` may carry the project rows of `compute_flow_by_group` already computed for this window, these
    projects and the severity this function would use (the flow page has them when a severity is chosen); without
    it both windows are read in one statement (`_new_by_project`, MCON-07 step 6). Only ``new`` and the name of a
    project are read, so neither MTTR nor the other series is asked; ``name_cache`` is ``{project id: name}`` shared
    with the table, and only a name it lacks is read.
    """
    sev = severity or ('Critical', 'High')
    span = (end_date - start_date).days + 1
    prev_end = start_date - timedelta(days=1)
    prev_start = prev_end - timedelta(days=span - 1)
    if project_ids is not None:
        project_ids = list(project_ids)
    if _nothing_visible(project_ids, None):
        return []
    names = name_cache if name_cache is not None else {}
    if current is None:
        current, previous = _new_by_project(session, [(start_date, end_date), (prev_start, prev_end)],
                                            project_ids=project_ids, severity=sev)
    else:
        names.update({r['id']: r['name'] for r in current if r['id'] not in names})
        current = {r['id']: r['new'] for r in current}
        previous, = _new_by_project(session, [(prev_start, prev_end)], project_ids=project_ids, severity=sev)
    rising = {pid: (new, previous.get(pid, 0)) for pid, new in current.items() if new > previous.get(pid, 0)}
    missing = [pid for pid in rising if pid not in names]
    if missing:
        found = dict(session.query(NativeProject.id, NativeProject.name).filter(NativeProject.id.in_(missing)).all())
        names.update({pid: found.get(pid) for pid in missing})
    out = [{'id': pid, 'name': names.get(pid) or f'#{pid}', 'new': new, 'previous': before, 'delta': new - before}
           for pid, (new, before) in rising.items()]
    out.sort(key=lambda r: (-r['delta'], -r['new'], r['name'].lower()))
    return out[:limit]


# -- MTTR -------------------------------------------------------------------------

def _mttr_query(session, start_date, end_date, group_cols, *, project_ids, environment_id,
                severity, measures='all', rollup=False):
    """MTTR measures grouped by `group_cols`. ``rollup=True`` groups by ``ROLLUP(group_cols)`` instead and puts one
    ``GROUPING()`` flag per column first: the grand total (flag 1) and the groups (flag 0) in one statement.

    On the Flow page the rows come from the shared cache for a few minutes (services/flow_cache.py): the key is the
    grouping, the measures, the window and the viewer's scope."""
    from services import flow_cache
    parts = ['mttr', [_expression_identity(c) for c in group_cols], measures, bool(rollup), start_date, end_date,
             flow_cache.scope_token(project_ids, environment_id, severity)]
    return flow_cache.shared_rows(
        session, 'mttr', parts,
        lambda: _mttr_rows(session, start_date, end_date, group_cols, project_ids=project_ids,
                           environment_id=environment_id, severity=severity, measures=measures, rollup=rollup))


def _mttr_rows(session, start_date, end_date, group_cols, *, project_ids, environment_id,
               severity, measures='all', rollup=False):
    window_start, window_end = _window(start_date, end_date)

    # Subquery for finding mitigation events occurring in the window (MTQ-06 / F02)
    mitig_in_window_subq = (
        session.query(
            NativeFindingLifecycleEvent.finding_id.label('mf_id'),
            func.max(NativeFindingLifecycleEvent.created_at).label('mitig_event_at')
        )
        .filter(
            NativeFindingLifecycleEvent.event_type == 'mitigated',
            NativeFindingLifecycleEvent.created_at >= window_start,
            NativeFindingLifecycleEvent.created_at < window_end,
            or_(
                NativeFindingLifecycleEvent.reason.is_(None),
                ~NativeFindingLifecycleEvent.reason.like(f'{ORPHAN_CLOSE_REASON_PREFIX}%')
            )
        )
        .group_by(NativeFindingLifecycleEvent.finding_id)
    ).subquery('mitig_in_window_subq')

    # Reopen subquery to measure remediation from the latest reopen occurring prior to the mitigation event
    reopen_subq = (
        session.query(
            NativeFindingLifecycleEvent.finding_id.label('rf_id'),
            func.max(NativeFindingLifecycleEvent.created_at).label('last_reopen_at')
        )
        .outerjoin(
            mitig_in_window_subq,
            mitig_in_window_subq.c.mf_id == NativeFindingLifecycleEvent.finding_id
        )
        .filter(
            NativeFindingLifecycleEvent.event_type.in_(['reopened', 'ra_expired_reopened']),
            NativeFindingLifecycleEvent.created_at < func.coalesce(
                mitig_in_window_subq.c.mitig_event_at, window_end
            )
        )
        .group_by(NativeFindingLifecycleEvent.finding_id)
    ).subquery('reopen_subq')

    close_time = func.coalesce(mitig_in_window_subq.c.mitig_event_at, NativeFinding.mitigated)
    start_time = func.coalesce(reopen_subq.c.last_reopen_at, func.cast(NativeFinding.date, DateTime))
    days = func.greatest(0.0, func.extract('epoch', close_time - start_time) / 86400)
    median = func.percentile_cont(0.5).within_group(days.asc())
    cols = list(group_cols)
    if rollup:
        cols = [func.grouping(c) for c in group_cols] + cols
    if measures == 'median':
        cols.append(median)
    else:
        cols += [func.avg(days), median, func.percentile_cont(0.9).within_group(days.asc()),
                 func.count(NativeFinding.id)]

    legacy_mitigation = and_(
        NativeFinding.mitigated >= window_start,
        NativeFinding.mitigated < window_end,
        NativeFinding.false_p.is_(False),
        NativeFinding.risk_accepted.is_(False),
        ~exists().where(and_(
            NativeFindingLifecycleEvent.finding_id == NativeFinding.id,
            NativeFindingLifecycleEvent.event_type == 'mitigated',
            NativeFindingLifecycleEvent.created_at >= window_start,
            NativeFindingLifecycleEvent.created_at < window_end,
            NativeFindingLifecycleEvent.reason.like(f'{ORPHAN_CLOSE_REASON_PREFIX}%')
        ))
    )

    has_window_mitigation = or_(
        mitig_in_window_subq.c.mf_id.isnot(None),
        legacy_mitigation
    )

    q = (session.query(*cols)
         .select_from(NativeFinding)
         .join(NativeTest, NativeTest.id == NativeFinding.test_id)
         .outerjoin(mitig_in_window_subq, mitig_in_window_subq.c.mf_id == NativeFinding.id)
         .outerjoin(reopen_subq, reopen_subq.c.rf_id == NativeFinding.id)
         .filter(has_window_mitigation,
                 NativeFinding.date.isnot(None),
                 NativeFinding.duplicate.is_(False),
                 NativeFinding.out_of_scope.is_(False)))
    q = _scoped(q, project_ids, environment_id, severity)
    if rollup:
        q = q.group_by(func.rollup(*group_cols))
    elif group_cols:
        q = q.group_by(*group_cols)
    return q.all()


def _round(v):
    return round(float(v), 1) if v is not None else None


def compute_mttr(session, start_date: date, end_date: date, *,
                 project_ids: Optional[Iterable[int]] = None,
                 environment_id: Optional[int] = None,
                 severity: Severity = None) -> dict:
    """Time to remediate for technical fixes closed in the window.

    ``{'overall': {avg, median, p90, count}, 'by_severity': {sev: {...}}}``,
    in days. Orphan-sweep closures are excluded: a retired stream is not a fix,
    and counting it would report a months-old finding as "remediated".
    """
    empty = {'avg': None, 'median': None, 'p90': None, 'count': 0}
    result = {'overall': dict(empty), 'by_severity': {s: dict(empty) for s in SEVERITIES}}
    if project_ids is not None:
        project_ids = list(project_ids)
    if _nothing_visible(project_ids, environment_id):
        return result
    kw = dict(project_ids=project_ids, environment_id=environment_id, severity=severity)
    # One statement (MCON-07): ROLLUP gives the overall row (grouping flag 1) beside the per-severity rows.
    sev_col = func.lower(NativeFinding.severity)
    for is_total, sev, avg, med, p90, cnt in _mttr_query(session, start_date, end_date, [sev_col], rollup=True, **kw):
        if is_total:
            result['overall'] = {'avg': _round(avg), 'median': _round(med), 'p90': _round(p90), 'count': cnt or 0}
        elif sev in result['by_severity']:
            result['by_severity'][sev] = {'avg': _round(avg), 'median': _round(med),
                                          'p90': _round(p90), 'count': cnt}
    return result


# -- SLA outcomes -------------------------------------------------------------------

SLA_OUTCOME_FREEZE_JOB = 'sla_outcome_freeze'


def _sla_due_rows(session, deadline_from: date, deadline_to: date):
    """Findings whose SLA deadline fell in [deadline_from, deadline_to] and that
    count toward the SLA rate, each with whether it was fixed on time. Unscoped.

    The one definition both the live read and the daily freeze use, so a frozen
    outcome and a live one can never mean different things. Columns:
    ``finding_id, severity`` (lower case) ``, deadline, project_id,
    environment_id, met``.
    """
    from services.sla_service import SLAService
    # The policy is joined, not tested with `IN (subquery)`: see SLAService.enabled_pairs_table().
    pairs = SLAService.enabled_pairs_table()
    mitig_ev = aliased(NativeFindingLifecycleEvent)
    reopen_ev = aliased(NativeFindingLifecycleEvent)

    no_reopen_before_deadline = ~exists().where(and_(
        reopen_ev.finding_id == NativeFinding.id,
        reopen_ev.event_type.in_(['reopened', 'ra_expired_reopened']),
        reopen_ev.created_at > mitig_ev.created_at,
        func.date(reopen_ev.created_at) <= NativeFinding.sla_expiration_date
    ))

    has_timely_lifecycle_mitig = exists().where(and_(
        mitig_ev.finding_id == NativeFinding.id,
        mitig_ev.event_type == 'mitigated',
        or_(mitig_ev.reason.is_(None),
            ~mitig_ev.reason.like(f'{ORPHAN_CLOSE_REASON_PREFIX}%')),
        func.date(mitig_ev.created_at) <= NativeFinding.sla_expiration_date,
        no_reopen_before_deadline
    ))

    legacy_timely_mitig = and_(
        NativeFinding.mitigated.isnot(None),
        func.date(NativeFinding.mitigated) <= NativeFinding.sla_expiration_date,
        NativeFinding.active.is_(False),
        NativeFinding.false_p.is_(False),
        NativeFinding.risk_accepted.is_(False),
        ~exists().where(and_(
            reopen_ev.finding_id == NativeFinding.id,
            reopen_ev.event_type.in_(['reopened', 'ra_expired_reopened']),
            reopen_ev.created_at > NativeFinding.mitigated,
            func.date(reopen_ev.created_at) <= NativeFinding.sla_expiration_date
        ))
    )

    has_orphan_on_deadline = exists().where(and_(
        NativeFindingLifecycleEvent.finding_id == NativeFinding.id,
        NativeFindingLifecycleEvent.event_type == 'mitigated',
        NativeFindingLifecycleEvent.reason.like(f'{ORPHAN_CLOSE_REASON_PREFIX}%'),
        func.date(NativeFindingLifecycleEvent.created_at) <= NativeFinding.sla_expiration_date
    ))
    met = and_(or_(has_timely_lifecycle_mitig, legacy_timely_mitig), ~has_orphan_on_deadline)

    return (session.query(NativeFinding.id.label('finding_id'),
                          func.lower(NativeFinding.severity).label('severity'),
                          NativeFinding.sla_expiration_date.label('deadline'),
                          NativeEnvironment.product_id.label('project_id'),
                          NativeEnvironment.id.label('environment_id'),
                          case((met, True), else_=False).label('met'))
            .join(NativeTest, NativeTest.id == NativeFinding.test_id)
            .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
            .outerjoin(pairs, SLAService.pairs_join_condition(pairs, NativeEnvironment.product_id, NativeFinding.severity))
            .filter(NativeFinding.sla_expiration_date >= deadline_from,
                    NativeFinding.sla_expiration_date <= deadline_to,
                    NativeFinding.false_p.is_(False), NativeFinding.duplicate.is_(False),
                    NativeFinding.out_of_scope.is_(False),
                    ~has_orphan_on_deadline,
                    SLAService.enabled_filter(NativeEnvironment.product_id, NativeFinding.severity, pairs=pairs)))


def _scoped_rows(query, rows, project_ids, environment_id, severity):
    """Apply the page scope to a subquery shaped like ``_sla_due_rows``."""
    if environment_id is not None:
        query = query.filter(rows.c.environment_id == environment_id)
    elif project_ids is not None:
        query = query.filter(rows.c.project_id.in_(sorted(project_ids)))
    if severity:
        wanted = [severity] if isinstance(severity, str) else list(severity)
        query = query.filter(rows.c.severity.in_([s.lower() for s in wanted]))
    return query


def _count_outcomes(session, rows, project_ids, environment_id, severity):
    q = session.query(rows.c.severity, func.count(), func.count(case((rows.c.met.is_(True), 1))))
    return _scoped_rows(q, rows, project_ids, environment_id, severity).group_by(rows.c.severity).all()


#: "Not read yet": `compute_sla_outcomes` reads the watermark itself. A caller computing several windows reads it once
#: with `read_sla_watermark` and passes the row (or None) along (MCON-07 step 6).
UNREAD = object()


def read_sla_watermark(session):
    """The SLA outcome watermark row, or None before the first freeze."""
    return session.get(NativeSlaOutcomeWatermark, 1)


def compute_sla_outcomes(session, start_date: date, end_date: date, *,
                         project_ids: Optional[Iterable[int]] = None,
                         environment_id: Optional[int] = None,
                         severity: Severity = None,
                         today: Optional[date] = None,
                         watermark=UNREAD) -> dict:
    """Of the findings whose SLA deadline fell in the window, how many were
    fixed on time.

    MCON-00 decision #8: the denominator is only deadlines that have passed:
    ``due`` = SLA policy enabled, deadline in [start, min(end, yesterday)], not
    dismissed (FP / duplicate / out of scope) and not closed by the orphan
    sweep. ``met`` = technical fix on or before the deadline day.

    MTQ-06: a passed deadline's outcome is settled, so the daily freeze job
    records it once (``n_sla_outcome``) and deadlines up to the watermark are
    read from there. Recomputing them from today's fields let a later severity
    edit, SLA recalculation or false-positive decision rewrite a closed period.
    Only deadlines after the watermark are computed live. ``history`` says which
    part of the answer is which, so the page can say so.
    """
    today = today or date.today()
    last_due = min(end_date, today - timedelta(days=1))
    empty = {'due': 0, 'met': 0, 'missed': 0, 'rate': None}
    result = {'overall': dict(empty), 'by_severity': {s: dict(empty) for s in SEVERITIES},
              'history': {'frozen_through': None, 'first_frozen_on': None,
                          'provisional_from': None, 'not_frozen_on_deadline': 0}}
    if project_ids is not None:
        project_ids = list(project_ids)
    if _nothing_visible(project_ids, environment_id) or last_due < start_date:
        return result

    if watermark is UNREAD:
        watermark = read_sla_watermark(session)
    frozen_through = watermark.frozen_through if watermark else None
    history = result['history']
    history['frozen_through'] = frozen_through
    history['first_frozen_on'] = watermark.first_frozen_on if watermark else None

    totals = {}

    def add(counts):
        for sev, due, met_n in counts:
            d, m = totals.get(sev, (0, 0))
            totals[sev] = (d + due, m + met_n)

    frozen_end = min(last_due, frozen_through) if frozen_through else None
    if frozen_end is not None and frozen_end >= start_date:
        frozen = (session.query(NativeSlaOutcome.finding_id.label('finding_id'),
                                NativeSlaOutcome.severity.label('severity'),
                                NativeSlaOutcome.deadline.label('deadline'),
                                NativeSlaOutcome.project_id.label('project_id'),
                                NativeSlaOutcome.environment_id.label('environment_id'),
                                NativeSlaOutcome.met.label('met'),
                                NativeSlaOutcome.source.label('source'))
                  .filter(NativeSlaOutcome.deadline >= start_date,
                          NativeSlaOutcome.deadline <= frozen_end)
                  .subquery())
        add(_count_outcomes(session, frozen, project_ids, environment_id, severity))
        late_q = session.query(func.count()).select_from(frozen).filter(frozen.c.source != 'frozen')
        history['not_frozen_on_deadline'] = _scoped_rows(
            late_q, frozen, project_ids, environment_id, severity).scalar() or 0

    live_from = max(start_date, frozen_through + timedelta(days=1)) if frozen_through else start_date
    if live_from <= last_due:
        live = _sla_due_rows(session, live_from, last_due).subquery()
        add(_count_outcomes(session, live, project_ids, environment_id, severity))
        # A one-day lag is the freeze job not having run yet today. More than
        # that, these outcomes can still move with later edits: say so.
        if live_from < today - timedelta(days=1):
            history['provisional_from'] = live_from

    overall = {'due': 0, 'met': 0}
    for sev, (due, met_n) in totals.items():
        overall['due'] += due
        overall['met'] += met_n
        if sev in result['by_severity']:
            result['by_severity'][sev] = _outcome(due, met_n)
    result['overall'] = _outcome(overall['due'], overall['met'])
    return result


def freeze_sla_outcomes(session, today: Optional[date] = None) -> int:
    """Record the outcome of every SLA deadline up to yesterday not yet recorded.

    Deadlines before the first run are recorded as ``reconstructed``, and any a
    run reaches after their deadline day (the job was down) as ``late``: both
    were read from the finding's state on the run day, not on the deadline day.
    The watermark advances in the same transaction as the rows. Returns the
    number of outcomes recorded.
    """
    from sqlalchemy import literal, select
    from sqlalchemy.dialects.postgresql import insert as pg_insert

    today = today or date.today()
    through = today - timedelta(days=1)
    watermark = (session.query(NativeSlaOutcomeWatermark)
                 .filter_by(id=1).with_for_update().first())
    first_run = watermark is None
    since = date(1970, 1, 1) if first_run else watermark.frozen_through + timedelta(days=1)
    if since > through:
        session.rollback()
        return 0

    rows = _sla_due_rows(session, since, through).subquery()
    source = case((rows.c.deadline == through, literal('frozen')),
                  else_=literal('reconstructed' if first_run else 'late'))
    stmt = pg_insert(NativeSlaOutcome).from_select(
        ['finding_id', 'severity', 'deadline', 'project_id', 'environment_id', 'met', 'source', 'frozen_at'],
        select(rows.c.finding_id, rows.c.severity, rows.c.deadline, rows.c.project_id,
               rows.c.environment_id, rows.c.met, source, func.timezone('utc', func.now())),
    ).on_conflict_do_nothing(constraint='uq_sla_outcome_finding_deadline')
    recorded = session.execute(stmt).rowcount or 0

    if first_run:
        session.add(NativeSlaOutcomeWatermark(id=1, frozen_through=through, first_frozen_on=today))
    else:
        watermark.frozen_through = through
    session.commit()
    return recorded


def run_sla_outcome_freeze(app, today: Optional[date] = None) -> Optional[int]:
    """Daily job body: claim today's slot, then freeze. ``None`` when another
    worker already holds today's slot (Scheduler rule: claim per run)."""
    from models import db
    from services.job_health_service import job_run
    from services.vuln_intel_service import _claim_vuln_intel_daily_slot

    today = today or date.today()
    with app.app_context():
        if not _claim_vuln_intel_daily_slot(db.session, today, job_name=SLA_OUTCOME_FREEZE_JOB):
            return None
        with job_run(SLA_OUTCOME_FREEZE_JOB) as outcome:
            try:
                recorded = freeze_sla_outcomes(db.session, today)
                outcome.report(succeeded=recorded)
                return recorded
            except Exception:
                db.session.rollback()
                raise


def _outcome(due, met):
    return {'due': due, 'met': met, 'missed': due - met,
            'rate': round(100.0 * met / due, 1) if due else None}


# -- Period comparison (MTQ-10) ---------------------------------------------------

def compute_period_comparison(session, start_date: date, end_date: date, *,
                              project_ids: Optional[Iterable[int]] = None,
                              environment_id: Optional[int] = None,
                              severity: Severity = None,
                              today: Optional[date] = None,
                              current: Optional[dict] = None,
                              watermark=UNREAD) -> dict:
    """Compares the current window [start_date, end_date] to an equal-length,
    non-overlapping prior window [prev_start, prev_end].

    ``current`` may carry ``{'flow', 'mttr', 'sla'}`` already computed for the
    same window and scope (the flow page has them); whatever it lacks is computed.
    ``watermark`` is the SLA watermark row a caller already read (`read_sla_watermark`), for both windows.

    Returns metrics comparison for:
    - technical fixes ('technical_fix')
    - incoming vulnerabilities ('opened': new + reopened)
    - net workload delta ('net')
    - remediation speed ('mttr_median_days')
    - SLA compliance rate ('sla_met_rate')

    Guarantees:
    - Identical scope and authorization.
    - Zero/empty denominators produce None (rendered as '—' or explicit baseline note).
    - Sample sizes (n=...) are included for MTTR to prevent misleading small-sample shifts.
    - Negative Net workload is never framed as risk elimination.
    - Incomplete/ongoing period and prior data insufficiency signals are explicitly provided.
    """
    today = today or date.today()
    is_partial = (end_date >= today)

    days = (end_date - start_date).days + 1
    prev_end = start_date - timedelta(days=1)
    prev_start = prev_end - timedelta(days=days - 1)

    # Historical data sufficiency (R3-F05): check if prior window predates earliest scoped lifecycle event
    if _nothing_visible(project_ids, environment_id):
        earliest_evt_date = None
        has_sufficient_prior_data = False
    else:
        q_earliest = (
            session.query(func.min(func.date(NativeFindingLifecycleEvent.created_at)))
            .join(NativeFinding, NativeFinding.id == NativeFindingLifecycleEvent.finding_id)
            .join(NativeTest, NativeTest.id == NativeFinding.test_id)
        )
        q_earliest = _scoped(q_earliest, project_ids, environment_id, severity)
        earliest_evt_date = q_earliest.scalar()
        if earliest_evt_date is None or prev_start < earliest_evt_date:
            has_sufficient_prior_data = False
        else:
            has_sufficient_prior_data = True

    kw = dict(project_ids=project_ids, environment_id=environment_id, severity=severity)

    # Current window metrics. The flow page computes these three for the same window and scope anyway and hands
    # them in as `current`; recomputing them here was a third of that page's database time (PERF-02).
    current = current or {}
    curr_flow = current.get('flow') or compute_flow(session, start_date, end_date, **kw)
    curr_mttr = current.get('mttr') or compute_mttr(session, start_date, end_date, **kw)
    curr_sla = current.get('sla') or compute_sla_outcomes(session, start_date, end_date, watermark=watermark, **kw)

    # Prior window metrics
    prev_flow = compute_flow(session, prev_start, prev_end, **kw)
    prev_mttr = compute_mttr(session, prev_start, prev_end, **kw)
    prev_sla = compute_sla_outcomes(session, prev_start, prev_end, watermark=watermark, **kw)

    def _calc_diff(curr_val, prev_val, higher_is_better=True):
        if curr_val is None or prev_val is None:
            return {'curr': curr_val, 'prev': prev_val, 'diff': None, 'pct': None, 'tone': 'neutral'}
        diff = round(curr_val - prev_val, 1) if isinstance(curr_val, float) else curr_val - prev_val
        pct = round((diff / prev_val) * 100, 1) if prev_val > 0 else None
        if diff == 0:
            tone = 'neutral'
        elif (diff > 0 and higher_is_better) or (diff < 0 and not higher_is_better):
            tone = 'positive'
        else:
            tone = 'negative'
        return {'curr': curr_val, 'prev': prev_val, 'diff': diff, 'pct': pct, 'tone': tone}

    ct = curr_flow['totals']
    pt = prev_flow['totals']

    c_mttr_med = curr_mttr['overall']['median']
    p_mttr_med = prev_mttr['overall']['median']
    c_mttr_cnt = curr_mttr['overall']['count']
    p_mttr_cnt = prev_mttr['overall']['count']

    c_sla_rate = curr_sla['overall']['rate']
    p_sla_rate = prev_sla['overall']['rate']

    c_opened = ct.get('new', 0) + ct.get('reopened', 0)
    p_opened = pt.get('new', 0) + pt.get('reopened', 0)

    return {
        'prior_window': {'start_date': prev_start, 'end_date': prev_end, 'days': days},
        'technical_fixes': _calc_diff(ct.get('technical_fix', 0), pt.get('technical_fix', 0), higher_is_better=True),
        'opened': _calc_diff(c_opened, p_opened, higher_is_better=False),
        'net_workload': {
            'curr': ct.get('net', 0),
            'prev': pt.get('net', 0),
            'diff': ct.get('net', 0) - pt.get('net', 0),
            'tone': 'warning' if (ct.get('net', 0) - pt.get('net', 0)) > 0 else 'neutral'
        },
        'mttr': {
            'curr_median': c_mttr_med,
            'curr_count': c_mttr_cnt,
            'prev_median': p_mttr_med,
            'prev_count': p_mttr_cnt,
            'diff_days': round(c_mttr_med - p_mttr_med, 1) if (c_mttr_med is not None and p_mttr_med is not None) else None,
            'tone': 'positive' if (c_mttr_med is not None and p_mttr_med is not None and c_mttr_med < p_mttr_med) else (
                'negative' if (c_mttr_med is not None and p_mttr_med is not None and c_mttr_med > p_mttr_med) else 'neutral'
            ),
            'low_sample': (c_mttr_cnt < 5 or p_mttr_cnt < 5)
        },
        'sla': {
            'curr_rate': c_sla_rate,
            'curr_due': curr_sla['overall']['due'],
            'curr_met': curr_sla['overall']['met'],
            'prev_rate': p_sla_rate,
            'prev_due': prev_sla['overall']['due'],
            'prev_met': prev_sla['overall']['met'],
            'diff_points': round(c_sla_rate - p_sla_rate, 1) if (c_sla_rate is not None and p_sla_rate is not None) else None,
            'tone': 'positive' if (c_sla_rate is not None and p_sla_rate is not None and c_sla_rate > p_sla_rate) else (
                'negative' if (c_sla_rate is not None and p_sla_rate is not None and c_sla_rate < p_sla_rate) else 'neutral'
            )
        },
        'period_completion': {
            'is_partial': is_partial,
            # A key, not text (I18N-12): the page writes the sentence in the reader's language.
            'warning': 'partial' if is_partial else None
        },
        'data_sufficiency': {
            'is_sufficient': has_sufficient_prior_data,
            'earliest_date': earliest_evt_date,
            'warning': 'insufficient_prior' if not has_sufficient_prior_data else None
        }
    }


# -- the older weekly charts ------------------------------------------------------

def weekly_new_vs_fixed(session, weeks: int, *, project_ids: Iterable[int], today: Optional[date] = None) -> dict:
    """The last `weeks` ISO weeks, the current one included, in the shape the
    brief and developer home charts read: ``{'labels', 'datasets': {'new', 'closed'}}``.

    They read ``get_trend_data``, which counted a scan stream's first import as
    new and a retired stream's sweep as closed (MCON-05).
    """
    today = today or date.today()
    start = today - timedelta(days=today.weekday()) - timedelta(weeks=weeks - 1)
    flow = compute_flow(session, start, today, project_ids=project_ids, granularity='week')
    return {'labels': flow['labels'],
            'datasets': {'new': flow['series']['new'], 'closed': flow['series']['technical_fix']},
            'onboarding': flow['totals']['onboarding']}


def brief_flow(session, today: date, weeks: int, *, project_ids: Optional[Iterable[int]]) -> dict:
    """The three flows the brief shows, from one statement: this week, the week before and the weekly chart.

    The brief used to ask `compute_flow` three times -- the last seven days, the seven before, and `weeks` ISO weeks
    (`weekly_new_vs_fixed`) -- and each answer cost one pass over `n_finding` and `n_test` (about 55, 55 and 127 ms on
    the production-size seed). The chart's window starts on a Monday at least `weeks - 1` weeks back, so for
    `weeks >= 2` it contains both weeks. Every series is a count of rows put in a bucket by one date, so one statement
    grouped by day gives all three: a week's totals are the sum of its seven days, and a chart slot is the sum of the
    days whose ISO week it is. The statement is `_counts`' own, with the day key `compute_flow` uses for a daily axis.

    One difference remains, and no production row shows it. The legacy-fix branch of `_count_rows`
    (`~has_mitig_evt_in_window`) is window-relative: a finding whose `mitigated` falls in one seven-day window while
    its `mitigated` lifecycle event falls in another window of the twelve weeks was counted by both separate calls,
    and is counted once here (by its event, in the wider window). The application writes `mitigated` and the event
    at the same instant, so the two dates only differ in hand-made fixtures
    (`test_a_mitigated_date_and_event_in_different_weeks_is_counted_once`).

    Returns ``{'this_week': totals, 'prev_week': totals, 'trend': weekly_new_vs_fixed's dict}``; each ``totals`` is
    what ``compute_flow(...)['totals']`` is for that window.
    """
    if weeks < 2:
        raise ValueError('brief_flow needs at least two weeks: the chart window must contain the week before this one')
    if project_ids is not None:
        project_ids = list(project_ids)
    first_day = today - timedelta(days=today.weekday()) - timedelta(weeks=weeks - 1)

    per_day = {}                      # 'YYYY-MM-DD' -> {series: count}
    if not _nothing_visible(project_ids, None):
        for bucket, name, count in _counts(
                session, first_day, today, lambda col: func.to_char(col, 'YYYY-MM-DD'),
                project_ids=project_ids, environment_id=None, severity=None):
            day = per_day.setdefault(bucket, {})
            day[name] = day.get(name, 0) + count

    def window_totals(start, end):
        totals = {name: 0 for name in SERIES}
        d = start
        while d <= end:
            for name, count in per_day.get(d.strftime('%Y-%m-%d'), {}).items():
                totals[name] += count
            d += timedelta(days=1)
        totals['net'] = _net(totals)
        return totals

    slots = _buckets(first_day, today, 'week')
    index = {key: i for i, (key, _) in enumerate(slots)}
    series = {name: [0] * len(slots) for name in SERIES}
    for bucket, counts in per_day.items():
        year, week, _ = date.fromisoformat(bucket).isocalendar()
        slot = index.get(f'{year}-{week:02d}')
        if slot is not None:
            for name, count in counts.items():
                series[name][slot] += count

    return {
        'this_week': window_totals(today - timedelta(days=6), today),
        'prev_week': window_totals(today - timedelta(days=13), today - timedelta(days=7)),
        'trend': {'labels': [label for _, label in slots],
                  'datasets': {'new': series['new'], 'closed': series['technical_fix']},
                  'onboarding': sum(series['onboarding'])},
    }
