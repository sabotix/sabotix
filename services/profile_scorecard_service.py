"""PROFILE-02 follow-up (0.9.3): the developer scorecard, drawn inside the Profile.

The scorecard used to be its own page (`/developer/<id>`); it is now the "Scorecard" tab of the person's own Profile
and a block of the administrator's view of someone else (`routes/profile.py`). The numbers are the ones the page always
showed, computed the same way: the Projects the person holds at `developer` level or above (their access map, group and
Product grants included), their stats from `FindingsService.get_developer_products`, the 12-week series from
`get_developer_historical_metrics`, and the grade from `calculate_security_grade` over the Projects that count. A Project
marked out of development is listed in the table but left out of the totals (`scope_service.metric_scope`).
"""
from services.access_service import _rank, request_project_access_map
from services.scope_service import metric_scope

#: The weeks of the trend chart.
TREND_WEEKS = 12


def _rate(part, whole, empty):
    """`part` of `whole` as a percentage with one decimal; `empty` when there is nothing to divide by."""
    return round(part / whole * 100, 1) if whole > 0 else empty


def scorecard(subject, findings_service, gitlab_url=''):
    """The scorecard of the dashboard user `subject`: `{'products': [...], 'stats': {...}, 'historical': {...}}`.

    `findings_service` is the app's `FindingsService`; `gitlab_url` is the base the Project links use. It reads only
    `subject`'s own access, so the same call serves the person and an administrator looking at them.
    """
    access_map = request_project_access_map(subject)   # the page already read it for the Overview: not read twice
    product_ids = [pid for pid, level in access_map.items() if _rank(level) >= _rank('developer')]
    products = findings_service.get_developer_products(product_ids, gitlab_url=gitlab_url)
    historical = findings_service.get_developer_historical_metrics(product_ids, weeks=TREND_WEEKS)

    # The table lists every Project the person owns; only the totals above it leave out the ones marked out of development.
    counted = metric_scope(products)
    stats = {key: sum(p['stats'][key] for p in counted)
             for key in ('active', 'critical', 'high', 'medium', 'low', 'mitigated', 'breaches', 'total')}
    stats['projects'] = len(counted)
    # Compliance: the share of open findings still inside their SLA; 100 for a person with Projects and nothing open.
    if stats['active'] > 0:
        stats['compliance'] = round(max(0, (stats['active'] - stats['breaches']) / stats['active'] * 100), 1)
    else:
        stats['compliance'] = 100.0 if stats['projects'] > 0 else 0.0
    stats['mitigation_rate'] = _rate(stats['mitigated'], stats['total'], 100.0)
    stats['grade'], stats['grade_class'] = findings_service.calculate_security_grade(stats)

    products.sort(key=lambda p: p['stats']['score'], reverse=True)
    return {'products': products, 'stats': stats, 'historical': historical}
