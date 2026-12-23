"""Which projects count towards org-wide numbers.

A project marked out-of-development is not hidden: its page, its cards, its
findings and its scans all keep working, and it stays in every list, picker and
export. It just stops being part of anyone else's totals, grade, ranking or
report -- otherwise a project nobody has touched in months goes on dominating
the dashboard. (On the dev cluster one such project carried 17% of all criticals
and an eighth of the org risk score.)

The flag is therefore never a filter on the source query. `get_all_products()`
still returns the row -- `routes/projects.py::project_page` reads that same list
and would 404 the project's own page if it did not -- and the exclusion happens
here, at the aggregation boundaries.
"""
import logging

logger = logging.getLogger(__name__)


def out_of_development_product_ids(session=None):
    """Ids of the projects currently marked out-of-development.

    Memoised per request only. A second cache with its own TTL would drift
    against the 900s product cache, and the product-dict aggregations (which
    read the marker off a cached dict) would then disagree with the DB-level
    aggregates (which read n_product live) for minutes at a time -- one page
    counting a project the next page had dropped.
    """
    from models import db
    from models.native import NativeProject

    try:
        from flask import g, has_app_context
        cached = getattr(g, '_ood_product_ids', None) if has_app_context() else None
        if cached is not None:
            return cached
    except Exception:
        g = None

    try:
        s = session or db.session
        ids = {row[0] for row in s.query(NativeProject.id)
               .filter(NativeProject.out_of_development == True).all()}
    except Exception as e:
        # Pre-migration deploys and any DB hiccup degrade to "nothing is
        # flagged", i.e. exactly today's behaviour, rather than a 500.
        logger.warning(f"Could not read out-of-development projects, treating none as flagged: {e}")
        return set()

    try:
        from flask import g, has_app_context
        if has_app_context():
            g._ood_product_ids = ids
    except Exception:
        pass

    return ids


def is_out_of_development(p):
    """True for a product dict whose project is flagged.

    Always .get(): the 900s product cache may still hold entries written before
    this key existed, and several tests build product dicts by hand.
    """
    return bool(p.get('info', {}).get('out_of_development'))


def metric_scope(products, force_include_ids=None):
    """The subset of `products` that counts towards org-wide numbers.

    `force_include_ids` keeps a project the reader explicitly asked for -- when
    you drill into one project, that project IS the scope, and showing it zeroed
    would be a lie.
    """
    forced = set(force_include_ids or [])
    return [
        p for p in products
        if not is_out_of_development(p) or p.get('info', {}).get('id') in forced
    ]


def excluded_from_scope(products):
    """The complement of metric_scope() -- what the totals leave out.

    Pages use this to say so out loud: totals that quietly drop 17% of the
    criticals with no explanation are worse than no change at all.
    """
    return [p for p in products if is_out_of_development(p)]
