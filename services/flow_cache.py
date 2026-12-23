"""Short shared cache for the Flow page's heavy statements, the org-wide MTTR and the brief's org-wide summary (PERF-4,
PERF-02-F4).

Measured 2026-10-17 on the VM seed: `/metrics/flow` 1.03 s (17 statements, the windowed counts and the
`percentile_cont` MTTR passes are the heavy ones), `/home` and `/brief` 0.9 and 1.5 s, two org-wide
`get_mttr_stats()` statements of 109-121 ms each on both.

The flow page does not compute any window twice (`tests/test_perf_02_slow_requests.py` pins that): the page window,
the project table and the prior window are three different statements. What a repeat visit repeats is the same
three, so this module serves them from the shared cache for a few minutes.

What is cached
--------------
Raw result rows, as tuples, never the page's dicts. `compute_flow` puts day and week labels in the viewer's language
into its result (I18N-06); caching the rows and building the labels after the read keeps that per request. The
numbers are the rows' numbers, so a cached page and an uncached one are the same page.

* Flow page, `shared_rows()`: one entry per statement of `metrics_flow_service` (`_counts`, `_mttr_query`,
  `_new_by_project`).
* Home and brief, `org_mttr_stats()`: the whole `get_mttr_stats()` dict for no arguments.
* Brief, `org_summary_stats()`: the whole `get_findings_summary_stats()` dict for no arguments (PERF-02-F4).
* Brief, `org_ai_review_stats()`: the whole `get_ai_review_stats(days=90)` dict for no scope (PERF-02-F4 c).

Exactly two callers switch `shared_rows()` on (`enable()` on `flask.g`): the Flow page (`/metrics/flow`) and the brief
(`/brief`, whose `brief_flow` reads the same `_counts` statement; production measured 1.8 s per open with nothing
cached on a 256 MB `shared_buffers`, PERF-02-F4). `compute_flow` and friends are also called by the weekly report, the
developer home and a dozen tests that change data and read again; for them nothing changes. The brief passes the
projects of the org-wide scope (`scope_service.metric_scope`), which every role that may open it shares, and the
scope is in the key in full, so an entry is shared with the Flow page only when the project set is the same.

Keys
----
    flow:v1:<generation>:<digest of (statement, identity, window, scope)>
    mttr-org:v1:<generation>
    summary-org:v1:<generation>:<digest of the UTC date>
    ai-review-org:v1:<generation>:<digest of the day count>

All go through `scoped_cache_key`, so the database and the application mode are in front, and the cache's own
`CACHE_KEY_PREFIX` names the database as well.

* The **scope is in the key, in full**: `project_ids` (None = no restriction, [] = nothing visible, otherwise the
  sorted distinct ids, hashed), `environment_id` and `severity`. The flow page passes the projects the *viewer* may
  see, so two viewers with different projects read different entries and never each other's. None and [] differ in
  the digest, so "no restriction" is never served to a viewer who sees nothing.
* The **statement identity** is the compiled grouping expression (for the chart `to_char(n_finding.date,
  'YYYY-MM-DD')` or `'IYYY-IW'`, for the table `n_environment.product_id`), so the day chart, the week chart and the
  two tables cannot collide, and neither can the MTTR rollup and the per-project median.
* The **window** is both dates; nothing else in the statements depends on today.
* The **org-wide MTTR** takes no argument that reaches the query and no viewer: it is the same number for every
  viewer ("MTTR is still org-wide (the card says so)"), so it is keyed per database only. Which environments count
  (`exclude_out_of_development`) is settings and project data, which the generation below watches.
* The **org-wide summary** takes no argument that reaches the query and no viewer either: `get_findings_summary_stats()`
  with its defaults (no product ids, no environment, out-of-development projects left out). Its age buckets and
  average age are measured against the UTC date, so the date is in the key and the buckets move at UTC midnight, not
  after the TTL. **Only that no-argument call goes through `org_summary_stats()`**; the developer home passes its
  `product_ids` and must keep calling `get_findings_summary_stats()` itself, or its figures would be shared.
* The **generation** is the product aggregate's (`products_cache`): any committed change to findings, tests,
  environments, projects, grants, SLA or settings moves it on, so a decision made on one page is on the next one.
  The TTL bounds what the generation does not see (a lifecycle event inserted by raw SQL).
"""
import copy
import hashlib
import json
import logging
from datetime import date, datetime, timezone

logger = logging.getLogger(__name__)

#: How long a computed statement is served at most. The brief's range was 120-300 s; code constant, nobody tunes it.
FLOW_CACHE_TTL_SECONDS = 180

#: The org-wide MTTR moves slowly and every viewer of `/home` and `/brief` reads it.
ORG_MTTR_TTL_SECONDS = 300

#: The brief's org-wide findings summary: one pass over the findings table, the same range as the MTTR next to it.
ORG_SUMMARY_TTL_SECONDS = 300

#: The brief's org-wide AI review figures (90 days): one pass over the table, the same range as the two above.
ORG_AI_REVIEW_TTL_SECONDS = 300

_ENABLED = 'flow_shared_cache'


def enable():
    """Switch the shared cache on for the rest of this request (`flask.g`)."""
    from flask import g, has_app_context
    if has_app_context():
        setattr(g, _ENABLED, True)


def _enabled():
    from flask import g, has_app_context
    return has_app_context() and bool(getattr(g, _ENABLED, False))


def _cache():
    from flask import current_app, has_app_context
    if not has_app_context():
        return None
    return current_app.config.get('CACHE')


def _plain(value):
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_plain(v) for v in value]
    return value


def scope_token(project_ids, environment_id, severity):
    """The viewer's scope as a string. None, [] and a list are three different tokens."""
    if project_ids is None:
        ids = None
    else:
        ids = sorted({int(i) for i in project_ids})
    if severity is None or severity == '':
        sev = None
    elif isinstance(severity, str):
        sev = severity
    else:
        sev = sorted(severity)
    raw = json.dumps([ids, environment_id, sev], separators=(',', ':'))
    return hashlib.sha256(raw.encode()).hexdigest()[:24]


def _key(cache, session, name, parts):
    from services import products_cache
    from services.cache_scope_service import scoped_cache_key
    generation = products_cache._generation(cache)
    if generation is None:
        return None
    digest = hashlib.sha256(json.dumps(_plain(parts), separators=(',', ':'), default=str).encode()).hexdigest()[:24]
    return scoped_cache_key(f'{name}:v1:{generation}:{digest}', session)


def shared_rows(session, name, parts, compute):
    """`compute()` (a list of row tuples) for these parts, from the shared cache when the page switched it on.

    `parts` must name everything that changes the rows: the statement, the window and `scope_token(...)`. An empty
    result is stored like any other: no scope or window here answers [] because a query failed (a failure raises).
    """
    cache = _cache() if _enabled() else None
    if cache is None:
        return compute()
    key = None
    try:
        key = _key(cache, session, f'flow:{name}', parts)
        if key is not None:
            hit = cache.get(key)
            if hit is not None:
                return [tuple(r) for r in hit]
    except Exception as exc:
        logger.warning("Flow cache unreadable (%s); computing", type(exc).__name__)
        key = None
    rows = [tuple(r) for r in compute()]
    if key is not None:
        try:
            cache.set(key, rows, timeout=FLOW_CACHE_TTL_SECONDS)
        except Exception as exc:
            logger.warning("Flow cache not written (%s)", type(exc).__name__)
    return rows


def org_mttr_stats(findings_service):
    """`findings_service.get_mttr_stats()` with no arguments, from the shared cache when it is there.

    Org-wide by definition, the same for every viewer; see the module docstring. Never pass a scope here.
    """
    cache = _cache()
    if cache is None:
        return findings_service.get_mttr_stats()
    key = None
    try:
        key = _key(cache, findings_service.session, 'mttr-org', [])
        if key is not None:
            hit = cache.get(key)
            if hit is not None:
                return hit
    except Exception as exc:
        logger.warning("Org MTTR cache unreadable (%s); computing it", type(exc).__name__)
        key = None
    stats = findings_service.get_mttr_stats()
    if key is not None:
        try:
            cache.set(key, stats, timeout=ORG_MTTR_TTL_SECONDS)
        except Exception as exc:
            logger.warning("Org MTTR cache not written (%s)", type(exc).__name__)
    return stats


def org_summary_stats(findings_service):
    """`findings_service.get_findings_summary_stats()` with no arguments, from the shared cache when it is there.

    Org-wide by definition, the same for every viewer of `/brief` (admin, sec_admin, manager: they read everything);
    see the module docstring. Never pass a scope here: a call with `product_ids`, `environment_id` or any other filter
    depends on the viewer and must call `get_findings_summary_stats()` directly. The UTC date is in the key because
    the age buckets are measured against it.
    """
    cache = _cache()
    if cache is None:
        return findings_service.get_findings_summary_stats()
    key = None
    try:
        today = datetime.now(timezone.utc).date().isoformat()
        key = _key(cache, findings_service.session, 'summary-org', [today])
        if key is not None:
            hit = cache.get(key)
            if hit is not None:
                return copy.deepcopy(hit)
    except Exception as exc:
        logger.warning("Org summary cache unreadable (%s); computing it", type(exc).__name__)
        key = None
    stats = findings_service.get_findings_summary_stats()
    if key is not None:
        try:
            cache.set(key, copy.deepcopy(stats), timeout=ORG_SUMMARY_TTL_SECONDS)
        except Exception as exc:
            logger.warning("Org summary cache not written (%s)", type(exc).__name__)
    return stats


def org_ai_review_stats(days=90):
    """`services.analytics.get_ai_review_stats(days=days)` with no scope, from the shared cache when it is there.

    Org-wide by definition, the same for every viewer of `/brief`; see the module docstring. Never pass a scope here:
    a call with `product_ids` or `environment_id` depends on the viewer and must call `get_ai_review_stats()` itself.
    One pass over 90 days of `ai_review` (200k rows in production). `ai_review` is not a table the generation watches
    (a review is written every few seconds), so a person's assessment reaches the figures within the TTL, not at once;
    the brief's flagged list and its count are not cached and stay live. A failed computation (`error` is set, the
    zeroed fallback) is never stored.
    """
    from services.analytics import get_ai_review_stats
    cache = _cache()
    if cache is None:
        return get_ai_review_stats(days=days)
    key = None
    try:
        from models import db
        key = _key(cache, db.session, 'ai-review-org', [int(days)])
        if key is not None:
            hit = cache.get(key)
            if hit is not None:
                return copy.deepcopy(hit)
    except Exception as exc:
        logger.warning("Org AI review stats cache unreadable (%s); computing it", type(exc).__name__)
        key = None
    stats = get_ai_review_stats(days=days)
    if key is not None and not stats.get('error'):
        try:
            cache.set(key, copy.deepcopy(stats), timeout=ORG_AI_REVIEW_TTL_SECONDS)
        except Exception as exc:
            logger.warning("Org AI review stats cache not written (%s)", type(exc).__name__)
    return stats
