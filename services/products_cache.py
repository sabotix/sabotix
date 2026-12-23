"""The product aggregate in the shared cache (PERF-1).

`FindingsService.get_all_products()` passes over every finding three times plus every import; production measured
2.85 s per call (`/api/v1/products`, 2026-10-17). Ten screens and five API endpoints read it through
`routes.dashboard.get_cached_products()`, which used to recompute it on every request.

What is cached, and under which key
-----------------------------------
The value is the *scope-free* list: `get_all_products(excluded_types, included_projects, gitlab_url)` with no
`product_ids` and no `user`. The key is

    products:v1:<generation>:<digest of (sorted excluded_types, sorted included_projects, gitlab_url)>

and nothing else, because nothing else changes the value: every per-project field is computed from that project's own
rows, so the list for a scope is exactly the cached list filtered by project id. **No viewer's scope ever reaches the
cache.** The caller filters by scope after the read, on every call, hit or miss (`routes.dashboard.get_cached_products`).
A viewer-specific input must never be added to `get_all_products()`'s cached call; it would be served to every viewer.
The cache's own `CACHE_KEY_PREFIX` already names the database (`services/cache_scope_service.py`), so the web pods and
the scheduler process, whose database URLs may differ in their query parameters, share one generation.

When it changes
---------------
* After `PRODUCTS_CACHE_TTL_SECONDS` at the latest.
* At once on any committed change to a table the aggregate reads (`WATCHED_TABLES`): a session hook marks the session
  when a flush or a bulk UPDATE/DELETE/INSERT touches one, and the commit then moves the generation on. That covers
  imports, every finding status change (false positive, risk acceptance, mitigation, duplicate, out of scope), project
  and Product edits, access grants, SLA policies and settings, whichever route, service or job made them.
* Explicitly through `invalidate()` (`routes.dashboard.invalidate_products_cache()`).
* An exclusion setting or the GitLab address is part of the key, so a change to one reads a new entry.

A generation rather than a key delete: a request that read the generation before a commit and finishes its 3-second
query after it stores its (stale) result under a generation nobody reads any more. Deleting the key instead would let
that late write survive a whole TTL. Raw SQL that does not go through a session (`engine.connect()`) is not seen; the
TTL bounds it.

The scheduler's `take_snapshot` writes history and calls `FindingsService.get_all_products()` itself: it never reads
this cache.
"""
import hashlib
import json
import logging
import uuid

logger = logging.getLogger(__name__)

#: How long a computed aggregate is served. The brief's range was 60-120 s; a code constant, nobody tunes it.
PRODUCTS_CACHE_TTL_SECONDS = 90

#: The generation key outlives every data entry; when it goes, the next read starts a new generation (a miss).
GENERATION_TTL_SECONDS = 86400

GENERATION_KEY = 'products:v1:generation'
DATA_KEY_PREFIX = 'products:v1:'

#: The tables whose committed changes move the generation on: what `get_all_products()` reads, directly or through
#: the contacts, SLA, grading and mapping lookups. A table left out here is still bounded by the TTL.
WATCHED_TABLES = frozenset({
    'n_finding', 'n_test', 'n_test_import', 'n_environment',
    'n_product', 'n_product_type', 'n_project',
    'n_vuln_intel', 'project_mapping', 'system_setting', 'n_app_user',
    'n_product_member', 'n_product_type_member', 'n_team_member', 'n_product_team', 'n_product_type_team',
    'sla_instance_config', 'sla_product_type_config', 'sla_product_config', 'sla_risk_config',
})

_DIRTY = 'products_cache_dirty'
_installed = False


def _cache():
    from flask import current_app, has_app_context
    if not has_app_context():
        return None
    return current_app.config.get('CACHE')


def filters_digest(excluded_types, included_projects, gitlab_url):
    """The part of the key that names the filters. With no excluded types the inclusion list does nothing
    (`get_all_products` filters only when `excluded_types` is set), so it is left out and the two share an entry."""
    excluded = sorted(str(t) for t in (excluded_types or []))
    included = sorted(str(p) for p in (included_projects or [])) if excluded else []
    raw = json.dumps([excluded, included, gitlab_url or ''], separators=(',', ':'))
    return hashlib.sha256(raw.encode()).hexdigest()[:24]


def _generation(cache):
    generation = cache.get(GENERATION_KEY)
    if generation is None:
        cache.add(GENERATION_KEY, uuid.uuid4().hex, timeout=GENERATION_TTL_SECONDS)
        generation = cache.get(GENERATION_KEY)
    return generation


def data_key(cache, excluded_types, included_projects, gitlab_url):
    """The current key for these filters, or None when the cache cannot tell the generation."""
    generation = _generation(cache)
    if generation is None:
        return None
    return f'{DATA_KEY_PREFIX}{generation}:{filters_digest(excluded_types, included_projects, gitlab_url)}'


def cached_all_products(findings_service, excluded_types=None, included_projects=None, gitlab_url='',
                        gitlab_fallback=None):
    """`findings_service.get_all_products(...)` for these filters, from the shared cache when it is there.

    Never pass a scope or a user here: the value is shared by every viewer (see the module docstring). An empty list
    is not stored, since `get_all_products()` also answers [] when its query failed.

    `gitlab_fallback` is a callable giving the address to link on when `gitlab_url` is empty. It is not part of the key
    (it is asked only on a miss, and only when a project needs it), so a change to it is bounded by the TTL.
    """
    def compute():
        return findings_service.get_all_products(excluded_types=excluded_types, included_projects=included_projects,
                                                 gitlab_url=gitlab_url, gitlab_fallback=gitlab_fallback)

    cache = _cache()
    if cache is None:
        return compute()
    key = None
    try:
        key = data_key(cache, excluded_types, included_projects, gitlab_url)
        if key is not None:
            hit = cache.get(key)
            if hit is not None:
                return hit
    except Exception as exc:
        logger.warning("Product aggregate cache unreadable (%s); computing it", type(exc).__name__)
        key = None
    products = compute()
    if key is not None and products:
        try:
            cache.set(key, products, timeout=PRODUCTS_CACHE_TTL_SECONDS)
        except Exception as exc:
            logger.warning("Product aggregate cache not written (%s)", type(exc).__name__)
    return products


def invalidate():
    """Start a new generation: every cached aggregate of the database is unreachable from now on."""
    cache = _cache()
    if cache is None:
        return
    try:
        cache.set(GENERATION_KEY, uuid.uuid4().hex, timeout=GENERATION_TTL_SECONDS)
    except Exception as exc:
        logger.warning("Product aggregate cache not invalidated (%s); it expires within %s s",
                       type(exc).__name__, PRODUCTS_CACHE_TTL_SECONDS)


# --- the session hook -------------------------------------------------------------------------------------------------

def _watched(obj):
    return getattr(type(obj), '__tablename__', None) in WATCHED_TABLES


def _after_flush(session, flush_context):
    if session.info.get(_DIRTY):
        return
    for obj in session.new:
        if _watched(obj):
            session.info[_DIRTY] = True
            return
    for obj in session.deleted:
        if _watched(obj):
            session.info[_DIRTY] = True
            return
    for obj in session.dirty:
        if _watched(obj) and session.is_modified(obj, include_collections=False):
            session.info[_DIRTY] = True
            return


def _do_orm_execute(state):
    if not (state.is_update or state.is_delete or getattr(state, 'is_insert', False)):
        return
    table = getattr(state.statement, 'table', None)
    if getattr(table, 'name', None) in WATCHED_TABLES:
        state.session.info[_DIRTY] = True


def _after_commit(session):
    if session.info.pop(_DIRTY, False):
        invalidate()


def _after_soft_rollback(session, previous_transaction):
    if previous_transaction.parent is None:
        session.info.pop(_DIRTY, None)


def install():
    """Register the session hook once per process (every Session, Flask-SQLAlchemy's and the services' own)."""
    global _installed
    if _installed:
        return
    from sqlalchemy import event
    from sqlalchemy.orm import Session
    event.listen(Session, 'after_flush', _after_flush)
    event.listen(Session, 'do_orm_execute', _do_orm_execute)
    event.listen(Session, 'after_commit', _after_commit)
    event.listen(Session, 'after_soft_rollback', _after_soft_rollback)
    _installed = True
