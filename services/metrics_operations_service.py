"""The Operations page's own numbers (MCON-04): "is the machinery working, are
the queues building up?"

Most of the page reads services that already exist -- scanner health and the
coverage matrix (`coverage_service`), the risk-acceptance pipeline
(`FindingsService.get_governance_metrics`), AI review trust
(`analytics.get_ai_review_stats`). What lives here is the queue strip, which the
SecOps tab computed inline in its route, and the coverage-gap annotation that
turns the matrix into its own gap filter.

Every function takes an explicit list of project ids. The route builds it from
the authorized, selected, in-development project list; an empty list is
"nothing", never "everything".
"""
from __future__ import annotations

from typing import Iterable

from sqlalchemy import func, select

from models.native import (
    NativeEnvironment, NativeFinding, NativeRiskAcceptance, NativeRiskAcceptanceFinding,
    NativeTest,
)


def _finding_in_projects(project_ids):
    return NativeFinding.test_id.in_(
        select(NativeTest.id)
        .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
        .where(NativeEnvironment.product_id.in_(project_ids)))


def _age_days(dt) -> int:
    if dt is None:
        return 0
    from utils.helpers import calculate_age
    return calculate_age(dt)


def compute_queues(session, *, project_ids: Iterable[int]) -> dict:
    """Work waiting on a person, right now.

    * triage       -- open findings nobody has verified: the findings list's
                      ``verified=false`` view, same active definition.
    * pending_ra   -- risk acceptances awaiting a second approver. One reaches
                      the scope through the findings it covers.
    * review_cases -- open manual-review cases (``review_case_service``).
    """
    from services.findings_service import FindingsService
    from services import review_case_service

    ids = sorted({int(p) for p in project_ids})
    if not ids:
        return {
            'triage': {'count': 0, 'avg_age': 0.0, 'oldest_age': 0},
            'pending_ra': {'count': 0, 'oldest_age': 0},
            'review_cases': {'total': 0, 'overdue': 0, 'by_type': {}},
        }
    in_scope = _finding_in_projects(ids)

    # Triage and pending acceptances in one statement (MCON-07 step 6): the acceptance aggregates are scalar
    # subqueries beside the triage aggregates, each the query it was.
    age = func.greatest(0, func.current_date() - NativeFinding.date)
    pending_in_scope = (
        NativeRiskAcceptance.status == 'pending',
        NativeRiskAcceptance.id.in_(
            select(NativeRiskAcceptanceFinding.risk_acceptance_id)
            .join(NativeFinding, NativeFinding.id == NativeRiskAcceptanceFinding.finding_id)
            .where(in_scope)),
    )
    ra_count_q = select(func.count(NativeRiskAcceptance.id)).where(*pending_in_scope).scalar_subquery()
    ra_oldest_q = select(func.min(NativeRiskAcceptance.created_at)).where(*pending_in_scope).scalar_subquery()
    count, avg_age, oldest, ra_count, ra_oldest = session.query(
        func.count(NativeFinding.id),
        func.avg(age),
        func.max(age),
        ra_count_q,
        ra_oldest_q,
    ).filter(
        FindingsService._robust_active_filter(),
        NativeFinding.verified.is_(False),
        in_scope,
    ).one()

    return {
        'triage': {
            'count': int(count or 0),
            'avg_age': round(float(avg_age), 1) if count and avg_age is not None else 0.0,
            'oldest_age': int(oldest or 0),
        },
        'pending_ra': {'count': int(ra_count or 0), 'oldest_age': _age_days(ra_oldest)},
        'review_cases': review_case_service.queue_summary(session, product_ids=ids),
    }


def annotate_coverage_gaps(matrix: list[dict]) -> int:
    """Mark each coverage-matrix row with the critical categories it lacks.

    Uses the same rule as ``get_coverage_gaps_for_products`` (one definition,
    in ``coverage_service``), so the page's gap filter and the old Coverage
    Gaps card agree. Rows with a gap sort first. Returns how many have one.
    """
    from services.coverage_service import critical_gap_categories, missing_critical_categories

    critical = critical_gap_categories()
    with_gaps = 0
    for item in matrix:
        item['gaps'] = missing_critical_categories(item, critical)
        with_gaps += bool(item['gaps'])
    matrix.sort(key=lambda i: (not i['gaps'], (i.get('name') or '').lower()))
    return with_gaps


def scanner_rows(health: dict) -> list[dict]:
    """Per-scanner run counts, the worst-performing scanner first.

    ``unverified`` (legacy imports) is its own column and never counts as a
    success -- MET-07's rule. ``other`` is whatever status is none of the
    three, so every row adds up to its run count.
    """
    rows = []
    for t in health.get('by_tool') or []:
        other = t['runs'] - t['successful'] - t['unverified'] - t['failed']
        rows.append(dict(t, other=max(other, 0)))
    rows.sort(key=lambda r: (-r['failed'], r['success_rate'] if r['success_rate'] is not None else 101,
                             -r['runs'], r['tool']))
    return rows


def upload_rejections(session, *, project_ids: Iterable[int], days: int, include_unresolved: bool) -> dict:
    """Refused CI uploads in the window (SCANS-10), by project and by token.

    Rows whose sent project name resolved to no project are read only when
    ``include_unresolved`` (the page has no project filter): they belong to no
    project, so a filter cannot narrow them. A failed query raises; the page
    shows "unavailable" (MET-08).
    """
    from services import upload_rejection_service
    return upload_rejection_service.upload_rejections(
        session, project_ids=project_ids, days=days, include_unresolved=include_unresolved)


def late_streams(session, *, project_ids: Iterable[int], now=None) -> list:
    """Regular scan streams that missed their own rhythm (SCANS-10), cached for five minutes.

    Computed on each request from the imports, no table. A failed query raises; the page shows
    "unavailable" (MET-08).
    """
    from services import stream_cadence_service
    return stream_cadence_service.late_streams(session, project_ids=project_ids, now=now, cache=True)
