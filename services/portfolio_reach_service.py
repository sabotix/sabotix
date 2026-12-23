"""
FDI-11 — "this CVE is also open in N other projects".

On a KEV finding the next question is whether it is one project's problem or
the portfolio's: one pull request, or a shared library bump. This module
answers it with one count.

Three rules, each one a way this would otherwise go wrong:

* **Scope.** The count covers only projects the viewer may see. `None` means
  "no restriction" (admin, sec_admin); an empty collection means "sees
  nothing" and must never be read as `None`. Project names are never returned,
  only numbers.
* **Cache per viewer.** The cache key carries the viewer, so one person's count
  is never shown to another. Access is resolved only on a cache miss; a change
  in someone's access therefore reaches this count within the TTL, and what it
  can reveal meanwhile is a number, not a name.
* **Never break the page.** The query runs in a savepoint; a failure is logged
  and the line is simply not drawn.

It is the board's single exception to "no new SELECT on the finding page"
(user decision, 2026-09-27): one indexed aggregate (`ix_n_finding_cve_open`,
migration 130) on a cold cache, none on a warm one.
"""
import logging

from sqlalchemy import func

logger = logging.getLogger(__name__)

CACHE_TTL_SECONDS = 300
_KEY = 'portfolio_reach:{cve}:{viewer}'


def count_open_elsewhere(session, cve, *, current_project_id, product_ids):
    """{'findings': n, 'projects': m} for open findings of `cve` in other projects.

    `product_ids`: None = no restriction; a collection = only these projects
    (empty = nothing, returns zeros without querying). Returns None when the
    query fails.
    """
    if not cve:
        return None
    if product_ids is not None and not product_ids:
        return {'findings': 0, 'projects': 0}
    from models.native import NativeFinding, NativeTest, NativeEnvironment
    from services.advisory_identity import effective_cve_equals
    from services.findings_service import FindingsService

    # Building the statement is inside the guard as well as running it: the
    # page must render even if this line cannot be computed at all.
    try:
        project = NativeEnvironment.product_id
        query = (session.query(func.count(NativeFinding.id), func.count(func.distinct(project)))
                 .join(NativeTest, NativeTest.id == NativeFinding.test_id)
                 .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
                 .filter(effective_cve_equals(cve),
                         FindingsService._robust_active_filter(),
                         project.isnot(None)))
        if current_project_id is not None:
            query = query.filter(project != current_project_id)
        if product_ids is not None:
            query = query.filter(project.in_(list(product_ids)))
        with session.begin_nested():
            findings, projects = query.one()
    except Exception:
        logger.warning("portfolio_reach: count failed for %s", cve, exc_info=True)
        return None
    return {'findings': int(findings or 0), 'projects': int(projects or 0)}


def viewer_scope(user):
    """Projects `user` may see: None for admin/sec_admin/manager (KC-03), else a list (maybe empty)."""
    from utils.roles import reads_everything
    if reads_everything(user):
        return None
    from services.access_service import get_all_project_access_levels
    return [pid for pid, level in (get_all_project_access_levels(user) or {}).items() if level]


def portfolio_reach(session, cache, *, cve, current_project_id, user):
    """Cached `count_open_elsewhere` for this viewer, or None when there is nothing to draw."""
    if not cve or user is None:
        return None
    viewer = getattr(user, 'id', None) or 'anonymous'
    key = _KEY.format(cve=cve, viewer=viewer)
    if cache:
        try:
            cached = cache.get(key)
            if cached is not None:
                return cached if cached.get('projects') else None
        except Exception:
            logger.warning("portfolio_reach: cache read failed", exc_info=True)
    try:
        scope = viewer_scope(user)
    except Exception:
        logger.warning("portfolio_reach: could not resolve the viewer's scope", exc_info=True)
        return None
    result = count_open_elsewhere(session, cve, current_project_id=current_project_id, product_ids=scope)
    if result is None:
        return None
    if cache:
        try:
            cache.set(key, result, timeout=CACHE_TTL_SECONDS)
        except Exception:
            logger.warning("portfolio_reach: cache write failed", exc_info=True)
    return result if result.get('projects') else None
