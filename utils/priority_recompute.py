import threading
import logging
from flask import current_app

logger = logging.getLogger(__name__)

SYNC_RECOMPUTE_THRESHOLD = 200


def _count_findings_for_product(product_id):
    """Exactly the scope recompute_findings_for_product() walks — the two have
    to agree or this picks the wrong strategy for the work that follows.

    This used to join `NativeEnvironment.project_id` (an *engagement* id) to
    `NativeProject.id` (a product id) and filter on `NativeProject.product_id`,
    a column that does not exist. Every call raised AttributeError, the caller
    logged it and returned, and no recompute has run since — so a product whose
    business context changed kept scoring its findings on the old context until
    the next reimport.
    """
    from models import db
    from models.native import NativeFinding, NativeTest, NativeEnvironment
    # NativeEnvironment.product_id alone: production check 2026-10-17, 0 of 143 environments with an engagement
    # differ from it (tests/test_engagement_or_cleanup.py).
    return (
        db.session.query(NativeFinding)
        .join(NativeTest, NativeFinding.test_id == NativeTest.id)
        .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
        .filter(NativeEnvironment.product_id == product_id)
        .count()
    )


def trigger_priority_recompute(product_id):
    """
    Recompute priority/risk_level for every finding in a product, after its
    business context or assigned prioritization engine changed. Small
    products recompute inline (the admin sees it happen immediately);
    larger ones run in a background thread so the request doesn't block —
    mirrors utils/async_sync.py's trigger_finding_sync pattern.
    """
    from models import db

    try:
        count = _count_findings_for_product(product_id)
    except Exception as e:
        # Not being able to size the job is no reason to skip it — that is how
        # this went unnoticed: the count raised, this returned, and the stale
        # scores it exists to fix stayed stale in silence. Fall through to the
        # background path, which is the safe choice at unknown size.
        logger.error(f"Priority recompute: failed to count findings for product #{product_id}: {e} "
                     f"— recomputing in the background anyway")
        count = SYNC_RECOMPUTE_THRESHOLD + 1

    if count <= SYNC_RECOMPUTE_THRESHOLD:
        from services.priority_service import recompute_findings_for_product
        try:
            recompute_findings_for_product(product_id, session=db.session)
        except Exception as e:
            logger.error(f"Priority recompute: failed for product #{product_id}: {e}")
            db.session.rollback()
        return

    app = current_app._get_current_object()

    def run_recompute():
        with app.app_context():
            from services.priority_service import recompute_findings_for_product
            try:
                logger.info(f"Priority recompute: starting background recompute for product #{product_id} ({count} findings)")
                recompute_findings_for_product(product_id, session=db.session)
                logger.info(f"Priority recompute: finished background recompute for product #{product_id}")
            except Exception as e:
                logger.error(f"Priority recompute: background recompute failed for product #{product_id}: {e}")
                db.session.rollback()

    thread = threading.Thread(target=run_recompute, name=f"PriorityRecompute-{product_id}")
    thread.daemon = True
    thread.start()
    logger.debug(f"Priority recompute: triggered background thread for product #{product_id} ({count} findings)")


def trigger_priority_recompute_all_products():
    """Used when the global default engine changes (or the engine assigned
    to 'all' products is edited) — recomputes every product, one at a time,
    always in a background thread regardless of size, so one slow/failing
    product never blocks the rest or the request."""
    from models import db
    from models.native import NativeProject

    app = current_app._get_current_object()

    def run_recompute_all():
        with app.app_context():
            from services.priority_service import recompute_findings_for_product
            # Projects (n_product): recompute_findings_for_product takes a
            # project id. BUG-02: this walked portfolio ids, so every project
            # whose id no portfolio shared kept its stale scores.
            product_ids = [p.id for p in db.session.query(NativeProject.id).all()]
            logger.info(f"Priority recompute: starting background recompute for {len(product_ids)} product(s)")
            for pid in product_ids:
                try:
                    recompute_findings_for_product(pid, session=db.session)
                except Exception as e:
                    logger.error(f"Priority recompute: failed for product #{pid}: {e}")
                    db.session.rollback()
            logger.info("Priority recompute: finished background recompute for all products")

    thread = threading.Thread(target=run_recompute_all, name="PriorityRecomputeAll")
    thread.daemon = True
    thread.start()
    logger.debug("Priority recompute: triggered background thread for all products")
