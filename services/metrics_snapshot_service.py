"""The open backlog right now: one definition for every "Durum" number.

MCON-01 (internal plan). The Executive tab built its
headline from the cached per-project stats, which take no severity and no
environment: the severity select changed nothing and an environment selection
left the headline project-wide while the table below it narrowed. Its own
environment table then counted SLA breaches without the SLA-policy check the
findings list applies, so a card and the list it links to disagreed.

Every number here uses the definitions the findings list uses, so a click
from a count lands on a list of the same length:

* active       — ``FindingsService._robust_active_filter()``
* severity     — ``ilike``, as the list's severity filter
* SLA breach   — active, policy enabled (``SLAService.enabled_filter``), past
                 ``sla_expiration_date`` (the list's ``breached=true``)
* aging        — the list's ``age_bucket`` boundaries on ``NativeFinding.date``
* KEV / EPSS   — the live ``NativeVulnIntel`` row, never the finding's copied
                 columns (those go stale)

One query: rows grouped by project or environment; ``totals`` is their sum (PERF, 2026-10-17: it used to be a
second, ungrouped pass over the same joins). Every measure is a count, so the sum is exact (tested).
"""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from typing import Iterable, Optional

from sqlalchemy import and_, case, func, or_

from models.native import (
    NativeEnvironment, NativeFinding, NativeProject, NativeTest, NativeVulnIntel,
)
from services.advisory_identity import effective_cve_expr

from services.setting_registry import default_of as _registry_default  # noqa: E402

SEVERITIES = ('critical', 'high', 'medium', 'low', 'info')
AGE_BUCKETS = ('0-30', '30-60', '60-90', '90+')
DEFAULT_EPSS_THRESHOLD = _registry_default('EPSS_THRESHOLD')   # SET-02


def epss_threshold() -> float:
    """The same cut-off the findings list's ``exploitable`` filter reads."""
    from services.settings_service import SettingsService
    try:
        return float(SettingsService().get('EPSS_THRESHOLD') or DEFAULT_EPSS_THRESHOLD)
    except (TypeError, ValueError):
        return DEFAULT_EPSS_THRESHOLD


def _count(condition):
    return func.count(case((condition, NativeFinding.id)))


def _measures(today: date, epss_cutoff: float, pairs=None):
    from services.sla_service import SLAService
    sev = func.lower(NativeFinding.severity)
    # The one breach definition (RETRO-02); the rows are robust-active already, so its open-finding half is moot.
    breached = SLAService.breach_filter(NativeEnvironment.product_id, NativeFinding.severity, today, pairs=pairs)
    measures = [('active', func.count(NativeFinding.id))]
    measures += [(s, _count(sev == s)) for s in SEVERITIES]
    measures += [
        ('urgent', _count(NativeFinding.risk_level == 'urgent')),
        ('kev', _count(NativeVulnIntel.kev_listed.is_(True))),
        ('high_epss', _count(NativeVulnIntel.epss_score >= epss_cutoff)),
        ('kev_only', _count(and_(NativeVulnIntel.kev_listed.is_(True),
                                 or_(NativeVulnIntel.epss_score.is_(None), NativeVulnIntel.epss_score < epss_cutoff)))),
        ('high_epss_only', _count(and_(NativeVulnIntel.kev_listed.is_(False),
                                       NativeVulnIntel.epss_score >= epss_cutoff))),
        ('kev_and_epss', _count(and_(NativeVulnIntel.kev_listed.is_(True),
                                     NativeVulnIntel.epss_score >= epss_cutoff))),
        ('no_intel', _count(or_(effective_cve_expr().is_(None), NativeVulnIntel.cve.is_(None)))),
        ('exploitable', _count(or_(NativeVulnIntel.kev_listed.is_(True),
                                   NativeVulnIntel.epss_score >= epss_cutoff))),
        ('breaches', _count(breached)),
    ]
    measures += [(f'breaches_{s}', _count(and_(breached, sev == s))) for s in SEVERITIES]
    d30, d60, d90 = (today - timedelta(days=n) for n in (30, 60, 90))
    measures += [
        ('age_0-30', _count(NativeFinding.date >= d30)),
        ('age_30-60', _count(and_(NativeFinding.date < d30, NativeFinding.date >= d60))),
        ('age_60-90', _count(and_(NativeFinding.date < d60, NativeFinding.date >= d90))),
        ('age_90+', _count(NativeFinding.date < d90)),
    ]
    return measures


def _base(session, columns, project_ids, environment_id, severity, pairs=None):
    from services.findings_service import FindingsService
    q = (session.query(*columns)
         .select_from(NativeFinding)
         .join(NativeTest, NativeTest.id == NativeFinding.test_id)
         .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
         .outerjoin(NativeVulnIntel, NativeVulnIntel.cve == effective_cve_expr())
         .filter(FindingsService._vulnerability_filter()))
    if pairs is not None:
        from services.sla_service import SLAService
        q = q.outerjoin(pairs, SLAService.pairs_join_condition(pairs, NativeEnvironment.product_id, NativeFinding.severity))
    if environment_id is not None:
        q = q.filter(NativeEnvironment.id == environment_id)
    elif project_ids is not None:
        q = q.filter(NativeEnvironment.product_id.in_(sorted(project_ids)))
    if severity:
        q = q.filter(NativeFinding.severity.ilike(severity))
    return q


def _shape(values: dict) -> dict:
    """Flat SQL labels -> the nested shape callers read."""
    out = {k: values[k] or 0 for k in (
        'active', 'urgent', 'kev', 'high_epss', 'kev_only',
        'high_epss_only', 'kev_and_epss', 'no_intel',
        'exploitable', 'breaches'
    )}
    out.update({s: values[s] or 0 for s in SEVERITIES})
    out['breaches_by_severity'] = {s: values[f'breaches_{s}'] or 0 for s in SEVERITIES}
    out['aging'] = {b: values[f'age_{b}'] or 0 for b in AGE_BUCKETS}
    return out


#: How long a posture page may show the previous "intel updated" date. The template prints a day, and the feed
#: writes it once a day, so five minutes cannot be seen; the exact ``max(updated_at)`` read a sequential scan of
#: the whole intel table (about 387k rows in production, no index on the column) on every page view.
INTEL_UPDATED_AT_TTL_SECONDS = 300


def _intel_updated_at(session):
    """``max(n_vuln_intel.updated_at)``, from the shared cache for up to five minutes."""
    from flask import current_app, has_app_context
    from services.cache_scope_service import scoped_cache_key
    cache = current_app.config.get('CACHE') if has_app_context() else None
    cache_key = scoped_cache_key('intel-updated-at', session) if cache else None
    if cache:
        try:
            cached = cache.get(cache_key)
            if cached is not None:
                return cached
        except Exception:
            pass
    value = session.query(func.max(NativeVulnIntel.updated_at)).scalar()
    if cache and value is not None:
        try:
            cache.set(cache_key, value, timeout=INTEL_UPDATED_AT_TTL_SECONDS)
        except Exception:
            pass
    return value


def _risk_order(row):
    return (-row['urgent'], -row['kev'], -row.get('high_epss', 0),
            -row['breaches_by_severity']['critical'], -row['critical'],
            -row['breaches_by_severity']['high'], -row['high'], -row['active'],
            row['name'].lower())


def compute_snapshot(session, *, project_ids: Optional[Iterable[int]] = None,
                     environment_id: Optional[int] = None,
                     severity: Optional[str] = None,
                     group_by: str = 'project',
                     today: Optional[date] = None) -> dict:
    """``{'totals': {...}, 'rows': [...], 'epss_threshold': float, 'intel_updated_at': datetime}`` for the open backlog in scope.

    ``project_ids=None`` is no restriction, ``[]`` is nothing visible.
    ``group_by`` is ``'project'`` or ``'environment'``. Rows come sorted by
    risk — urgent, kev, high epss, critical breaches, critical, high breaches, high, active —
    because a leadership table is read from the top.
    """
    if group_by not in ('project', 'environment'):
        raise ValueError(f'group_by must be project or environment, not {group_by!r}')
    today = today or datetime.now(timezone.utc).date()
    if project_ids is not None:
        project_ids = list(project_ids)
    epss_cutoff = epss_threshold()
    # The breach measures read the SLA policy through a join, not `IN (subquery)`: see SLAService.enabled_pairs_table().
    from services.sla_service import SLAService
    pairs = SLAService.enabled_pairs_table()
    measures = _measures(today, epss_cutoff, pairs=pairs)
    labels = [name for name, _ in measures]

    intel_updated_at = _intel_updated_at(session)

    empty = _shape({name: 0 for name in labels})
    if project_ids == [] and environment_id is None:
        return {'totals': empty, 'rows': [], 'epss_threshold': epss_cutoff, 'intel_updated_at': intel_updated_at}

    # One grouped pass; the totals are the sum of its rows. Every one of the 35 measures is a count(case ...), so
    # it is additive over any partition of the findings. The project grouping joins NativeProject with an OUTER
    # join so that a finding whose environment has no project row stays in the totals exactly as the former
    # ungrouped totals query counted it; such a group is not a table row (it had no row before either).
    if group_by == 'project':
        keys = [NativeProject.id.label('id'), NativeProject.name.label('name')]
        q = _base(session, keys + [expr.label(n) for n, expr in measures],
                  project_ids, environment_id, severity, pairs=pairs) \
            .outerjoin(NativeProject, NativeProject.id == NativeEnvironment.product_id) \
            .group_by(NativeProject.id, NativeProject.name)
    else:
        keys = [NativeEnvironment.id.label('id'), NativeEnvironment.name.label('name')]
        q = _base(session, keys + [expr.label(n) for n, expr in measures],
                  project_ids, environment_id, severity, pairs=pairs) \
            .group_by(NativeEnvironment.id, NativeEnvironment.name)

    rows = []
    summed = {name: 0 for name in labels}
    for record in q.all():
        values = dict(zip(['id', 'name'] + labels, record))
        for name in labels:
            summed[name] += values[name] or 0
        if values['id'] is None:
            continue
        row = _shape(values)
        row['id'], row['name'] = values['id'], values['name'] or ''
        rows.append(row)
    totals = _shape(summed)
    rows.sort(key=_risk_order)
    return {'totals': totals, 'rows': rows, 'epss_threshold': epss_cutoff, 'intel_updated_at': intel_updated_at}
