import logging
from datetime import datetime, date, timedelta, timezone
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from models import db, SyncSnapshot, ProductSnapshot, ScanNotification, StaleNotification, SlaDigestNotification
from services.email_service import send_scan_notification, send_stale_notification
from services.notification_pref_service import KIND_SLA, KIND_STALE
from utils.helpers import calculate_age, to_utc_aware, calculate_sla_status

logger = logging.getLogger(__name__)


def _claim_stale_notification_slot(p_id, now, cutoff_seconds=86400):
    """Atomically claims the right to send a stale-scan notification for this
    product. Returns True if this call won the claim (go ahead and send),
    False if another process already claimed it within the window.

    Using an UPDATE...WHERE / INSERT-and-catch pair instead of read-then-write
    closes a race where two scheduler instances running concurrently (e.g.
    two pods briefly overlapping during a rollover) could both read "not
    recently warned" and both send — a plain read-then-write check can't
    prevent that no matter how it's ordered, since both sides read before
    either writes.

    The window ends a little early (OPS-02 R8): the hourly check claims it at
    its own start, and a run that started a moment earlier than yesterday's lost
    its day, so the warning slid an hour later every day or two.
    """
    from services.job_claim_service import window_tolerance_seconds
    cutoff = now - timedelta(seconds=cutoff_seconds - window_tolerance_seconds(cutoff_seconds))
    result = db.session.execute(
        db.update(StaleNotification)
        .where(
            StaleNotification.product_id == p_id,
            db.or_(StaleNotification.last_warned_at == None, StaleNotification.last_warned_at < cutoff),
        )
        .values(last_warned_at=now)
    )
    if result.rowcount > 0:
        db.session.commit()
        return True
    db.session.rollback()

    if StaleNotification.query.filter_by(product_id=p_id).first():
        return False  # exists and still within the window

    try:
        db.session.add(StaleNotification(product_id=p_id, last_warned_at=now))
        db.session.commit()
        return True
    except IntegrityError:
        db.session.rollback()
        return False


def _release_stale_notification_claim(p_id):
    """Undo a claim after a failed send so the next hourly run can retry.
    Safe to call even though the claim already closed the race window — no
    other process could have sent successfully in between, since they would
    have seen the claim and skipped."""
    db.session.execute(
        db.update(StaleNotification).where(StaleNotification.product_id == p_id).values(last_warned_at=None)
    )
    db.session.commit()


def _claim_sla_digest_slot(p_id, today):
    """Same atomic-claim idea as _claim_stale_notification_slot, keyed by
    calendar day instead of a rolling time window. The SLA breach digest had
    no dedup guard of any kind before this — a double-fired cron job (or two
    schedulers briefly overlapping) sent a duplicate every time."""
    result = db.session.execute(
        db.update(SlaDigestNotification)
        .where(
            SlaDigestNotification.product_id == p_id,
            db.or_(SlaDigestNotification.last_sent_date == None, SlaDigestNotification.last_sent_date != today),
        )
        .values(last_sent_date=today)
    )
    if result.rowcount > 0:
        db.session.commit()
        return True
    db.session.rollback()

    if SlaDigestNotification.query.filter_by(product_id=p_id).first():
        return False  # already sent today

    try:
        db.session.add(SlaDigestNotification(product_id=p_id, last_sent_date=today))
        db.session.commit()
        return True
    except IntegrityError:
        db.session.rollback()
        return False


def _release_sla_digest_claim(p_id):
    """Undo a claim after a failed send so tomorrow isn't the first retry —
    same reasoning as _release_stale_notification_claim."""
    db.session.execute(
        db.update(SlaDigestNotification).where(SlaDigestNotification.product_id == p_id).values(last_sent_date=None)
    )
    db.session.commit()

def _get_product_contacts(dojo_service, product_id, kind=None):
    """A project's contacts: the product manager and technical contact, and the RBAC grantees at developer level or
    above. `kind` (`notification_pref_service.KINDS`) leaves out whoever refuses that kind of e-mail; None is for an
    e-mail no kind covers and leaves out only those who turned project e-mails off. The setting is the person's: an
    address that refuses is out whether it comes from a contact field or from a grant (NOTIF-01)."""
    from services.access_service import get_all_grantees_for_product, is_deactivated, _rank
    from services.notification_pref_service import address_key, mail_audience

    prod_obj = dojo_service.get_product_by_id(product_id) if dojo_service else None
    pm = getattr(prod_obj, 'product_manager', None)
    tc = getattr(prod_obj, 'technical_contact', None)
    min_rank = _rank('developer')
    grantees = [(user_id, level) for user_id, level in get_all_grantees_for_product(product_id)
                if _rank(level) >= min_rank]
    users, refused = mail_audience(db.session, product_id, kind, user_ids=[uid for uid, _ in grantees],
                                   contact_addresses=[getattr(person, 'email', None) for person in (pm, tc)])

    recipients_dict = {}

    # 1. Product Manager & Technical Contact on the product object (for compat)
    if pm and getattr(pm, 'email', None) and address_key(pm.email) not in refused:
        name = f"{getattr(pm, 'first_name', '') or ''} {getattr(pm, 'last_name', '') or ''}".strip() or getattr(pm, 'username', '') or pm.email.split('@')[0]
        recipients_dict[pm.email] = {
            'name': name,
            'email': pm.email,
            'role': 'Product Manager'
        }
    if tc and getattr(tc, 'email', None) and address_key(tc.email) not in refused:
        name = f"{getattr(tc, 'first_name', '') or ''} {getattr(tc, 'last_name', '') or ''}".strip() or getattr(tc, 'username', '') or tc.email.split('@')[0]
        role = 'Product Manager & Technical Contact' if tc.email in recipients_dict else 'Technical Contact'
        recipients_dict[tc.email] = {
            'name': name,
            'email': tc.email,
            'role': role
        }

    # 2. RBAC grantees (developer+)
    for user_id, level in grantees:
        user = users.get(user_id)
        # ACCESS-R2: a deactivated account keeps its grant rows but gets no mail.
        if not user or not user.email or user.email in recipients_dict or is_deactivated(user):
            continue
        if address_key(user.email) in refused:
            continue

        recipients_dict[user.email] = {
            'name': user.name or user.email.split('@')[0],
            'email': user.email,
            'role': f"Product {level.capitalize()}"
        }

    return list(recipients_dict.values())


def take_snapshot(dojo_service, excluded_types, included_projects=None):
    """Captures the current state of all products into the dashboard's analytics tables.

    Scan-import email notifications are handled synchronously at import time by
    services.notification_service.NotificationService (see
    services/import_service.py), which fires per-import instead of
    re-scanning every product's history once a minute.
    """
    logger.info("Starting background metric snapshot...")
    
    # Get the products
    try:
        products = dojo_service.get_all_products(excluded_types=excluded_types, included_projects=included_projects)
    except Exception as e:
        logger.error(f"Analytics: Failed to fetch products for snapshot: {e}")
        db.session.rollback()
        return
    
    # Calculate global totals
    g = {
        "total": 0, "active": 0, "mitigated": 0, "critical": 0, "high": 0, "breaches": 0, "score": 0
    }
    
    # Global totals drop out-of-development projects, but the per-project
    # ProductSnapshot loop below keeps writing rows for them. That asymmetry is
    # what makes the flag reversible: the project's own history chart and card
    # sparkline never break, and nothing has to be backfilled if it is unset.
    from services.scope_service import metric_scope
    for p in metric_scope(products):
        p_id = p['info']['id']
        g['total'] += p['stats']['total']
        g['active'] += p['stats']['active']
        g['mitigated'] += p['stats']['mitigated']
        g['critical'] += p['stats']['critical']
        g['high'] += p['stats']['high']
        g['breaches'] += p['stats']['breaches']
        g['score'] += p['stats']['score']

    try:
        snap = SyncSnapshot(
            total_findings=g['total'],
            mitigated_findings=g['mitigated'],
            active_findings=g['active'],
            critical_findings=g['critical'],
            high_findings=g['high'],
            sla_breaches=g['breaches']
        )
        db.session.add(snap)
        db.session.commit()
        
        for p in products:
            p_snap = ProductSnapshot(
                snapshot_id=snap.id,
                product_id=p['info']['id'],
                name=p['info']['name'],
                total=p['stats']['total'],
                active=p['stats']['active'],
                mitigated=p['stats']['mitigated'],
                critical=p['stats']['critical'],
                high=p['stats']['high'],
                score=p['stats']['score'],
                sla_breaches=p['stats'].get('breaches', 0)
            )
            db.session.add(p_snap)
        db.session.commit()
        logger.info(f"Snapshot #{snap.id} captured successfully.")
    except Exception as e:
        db.session.rollback()
        logger.error(f"Failed to capture snapshot: {e}")


def prune_old_snapshots(retention_weeks=13, batch_size=50000):
    """Deletes SyncSnapshot/ProductSnapshot rows older than retention_weeks.

    take_snapshot() ran every minute with no cleanup (every 15 minutes since), so these tables grew
    unbounded — confirmed in production at 16.6M ProductSnapshot rows after
    ~6 months, none of it queryable-in-reasonable-time, even though nothing
    in the app ever looks back further than 12 weeks (the longest historical
    metrics window exposed anywhere). The resulting full scans + disk-spilled
    sorts on get_all_product_trends() were the direct cause of ~8s+ cold page
    loads. Batched (largest-table-first, via idx_product_snapshot_snapshot_id)
    to avoid holding a long-lived lock or huge transaction on tables this size.

    Returns (product_snapshot_deleted, sync_snapshot_deleted).
    """
    cutoff = datetime.now(timezone.utc) - timedelta(weeks=retention_weeks)
    old_ids = [r[0] for r in db.session.query(SyncSnapshot.id).filter(SyncSnapshot.timestamp < cutoff).all()]
    if not old_ids:
        return 0, 0

    ps_deleted = 0
    try:
        for i in range(0, len(old_ids), batch_size):
            chunk = old_ids[i:i + batch_size]
            deleted = db.session.query(ProductSnapshot).filter(ProductSnapshot.snapshot_id.in_(chunk)).delete(synchronize_session=False)
            db.session.commit()
            ps_deleted += deleted

        sync_deleted = 0
        for i in range(0, len(old_ids), batch_size):
            chunk = old_ids[i:i + batch_size]
            deleted = db.session.query(SyncSnapshot).filter(SyncSnapshot.id.in_(chunk)).delete(synchronize_session=False)
            db.session.commit()
            sync_deleted += deleted
    except Exception as e:
        db.session.rollback()
        logger.error(f"Failed to prune old snapshots: {e}")
        raise

    logger.info(f"Pruned {ps_deleted} ProductSnapshot / {sync_deleted} SyncSnapshot row(s) older than {retention_weeks} weeks.")
    return ps_deleted, sync_deleted


def thin_dense_snapshots(target_minutes=15, batch_size=50000):
    """One-time catch-up, meant to be invoked manually (not scheduled): within
    whatever window prune_old_snapshots() left, keep only the first
    SyncSnapshot per target_minutes bucket and delete the rest (+ their
    ProductSnapshot children). Historical data was captured every 1 minute
    under the old take_snapshot_job cadence — reducing that job's interval
    only thins out *future* snapshots, so get_all_product_trends()'s 8-week
    query wouldn't see any benefit from the new cadence for 8 weeks on its
    own. This retroactively brings existing data in line with the new
    steady-state density immediately instead of waiting.

    Uses date_trunc/interval. There used to be a dialect guard here that made
    the whole function a no-op on anything but PostgreSQL; DB-01 made
    PostgreSQL the only supported backend, so the guard could only ever be
    dead code hiding a misconfiguration.
    Returns (product_snapshot_deleted, sync_snapshot_deleted).
    """
    bucket_expr = (
        f"date_trunc('hour', timestamp) + "
        f"(floor(extract(minute FROM timestamp) / {int(target_minutes)}) * interval '{int(target_minutes)} minutes')"
    )
    old_ids = [r[0] for r in db.session.execute(text(f"""
        SELECT id FROM (
            SELECT id, row_number() OVER (PARTITION BY {bucket_expr} ORDER BY id) AS rn
            FROM sync_snapshot
        ) ranked WHERE rn > 1
    """)).fetchall()]
    if not old_ids:
        return 0, 0

    ps_deleted = 0
    try:
        for i in range(0, len(old_ids), batch_size):
            chunk = old_ids[i:i + batch_size]
            deleted = db.session.query(ProductSnapshot).filter(ProductSnapshot.snapshot_id.in_(chunk)).delete(synchronize_session=False)
            db.session.commit()
            ps_deleted += deleted

        sync_deleted = 0
        for i in range(0, len(old_ids), batch_size):
            chunk = old_ids[i:i + batch_size]
            deleted = db.session.query(SyncSnapshot).filter(SyncSnapshot.id.in_(chunk)).delete(synchronize_session=False)
            db.session.commit()
            sync_deleted += deleted
    except Exception as e:
        db.session.rollback()
        logger.error(f"Failed to thin dense snapshots: {e}")
        raise

    logger.info(f"Thinned {ps_deleted} ProductSnapshot / {sync_deleted} SyncSnapshot row(s) down to a {target_minutes}-minute cadence.")
    return ps_deleted, sync_deleted



def get_global_stats(products, findings_summary, include_out_of_development=False):
    """Org-wide roll-up over `products`.

    Out-of-development projects are dropped here rather than by every caller:
    this one reducer backs the index dashboard, all five metrics tabs, the
    developer home, the sec-admin brief and /api/v1/metrics/summary.
    """
    from services.scope_service import metric_scope
    if not include_out_of_development:
        products = metric_scope(products)

    stats = {
        "total": 0, "active": 0, "mitigated": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, 
        "breaches": 0, "score": 0, "age_dist": {"0-30": 0, "30-60": 0, "60-90": 0, "90+": 0},
        "avg_age": 0, "efficiency": 0, "sla_compliance": 0,
        "false_positive": 0, "risk_accepted": 0
    }
    
    for p in products:
        stats['total'] += p['stats']['total']
        stats['active'] += p['stats']['active']
        stats['mitigated'] += p['stats']['mitigated']
        stats['critical'] += p['stats']['critical']
        stats['high'] += p['stats']['high']
        # Medium/Low were declared above and never summed, so every consumer
        # read 0 for them regardless of the backlog. .get(): not every caller
        # builds its product rows from the full cache shape.
        stats['medium'] += p['stats'].get('medium', 0) or 0
        stats['low'] += p['stats'].get('low', 0) or 0
        stats['breaches'] += p['stats']['breaches']
        stats['score'] += p['stats']['score']

    # NOTE ON POPULATIONS. Everything above this line is summed over `products`,
    # which carries no date range and is therefore always all-time. Everything
    # below is summed over `findings_summary`, which the caller may have limited
    # to a window. The two must never be divided by each other: avg_age used to
    # be `total_age / stats['active']` -- a windowed numerator over an all-time
    # denominator -- and read 10 days against a real backlog average of 37.
    # `findings_summary` is the dict `FindingsService.get_findings_summary_stats()` / `get_findings_summary_totals()`
    # returns. The row-by-row list form (one dict per finding) was removed with `get_findings_summary()`.
    if not isinstance(findings_summary, dict):
        raise TypeError(
            f"get_global_stats needs the findings summary as a dict, not {type(findings_summary).__name__}")
    stats['false_positive'] = findings_summary.get('false_positive', 0)
    stats['risk_accepted'] = findings_summary.get('risk_accepted', 0)
    stats['avg_age'] = findings_summary.get('avg_age', 0)
    for k, v in findings_summary.get('age_dist', {}).items():
        stats['age_dist'][k] = v

    # sla_compliance stays on the products population: both sides of it
    # (`active`, `breaches`) come from there, so it is internally consistent.
    # When active is 0, compliance is not applicable (None) rather than fabricated 100%.
    if stats['active'] > 0:
        stats['sla_compliance'] = int(((stats['active'] - stats['breaches']) / stats['active']) * 100)
    else:
        stats['sla_compliance'] = None

    stats["age_dist"]["0_30"] = stats["age_dist"]["0-30"]
    stats["age_dist"]["30_60"] = stats["age_dist"]["30-60"]
    stats["age_dist"]["60_90"] = stats["age_dist"]["60-90"]
    stats["age_dist"]["90_plus"] = stats["age_dist"]["90+"]

    if stats['total'] > 0:
        stats['efficiency'] = int((stats['mitigated'] / stats['total']) * 100)
    else:
        stats['efficiency'] = None
        
    return stats

def check_stale_scans(dojo_service, excluded_types=None, included_projects=None):
    """
    Checks for products that haven't been scanned in the last 14 days (or their own stale threshold).
    Runs hourly between 08:00 and 18:00 Turkey time (`stale_scan_check_job`, services/schedule.py); each
    product is warned at most once a day.

    Delivery policy: a stale project's per-day claim counts as satisfied when ANY channel delivered (the e-mail
    returned True, or a Slack/Teams webhook returned True). The claim is released for a retry on the next hourly run
    only when nothing was delivered. So a chat-only install (no MAIL_SERVER), a project without contacts or an SMTP
    failure no longer re-posts the same warning to chat every hour: once a chat message went in, the claim stays
    for the whole period. A chat that failed while the e-mail went out is not retried either (the warning arrived).
    """
    if excluded_types is None:
        excluded_types = []
    if included_projects is None:
        included_projects = []

    logger.info("Starting stale scan check...")
    
    # Get all products (filtered by exclusion/inclusion logic)
    try:
        products = dojo_service.get_all_products(excluded_types=excluded_types, included_projects=included_projects)
    except Exception as e:
        logger.error(f"Stale Scan Check: Failed to fetch products: {e}")
        db.session.rollback()
        return
    
    # A project nobody is developing is stale by definition -- warning its
    # contacts every hour, forever, is the loudest thing this flag has to stop.
    from services.scope_service import metric_scope
    products = metric_scope(products)

    count = 0
    now_utc = datetime.now(timezone.utc)

    for p in products:
        p_id = p['info']['id']
        p_name = p['info']['name']
        p_type = p['info']['type']
        
        if p_type in excluded_types:
            continue
            
        threshold_days = 14
        try:
            from models import NativeNotificationConfig
            # A savepoint: a failed query here must not abort the transaction the claims below run in.
            with db.session.begin_nested():
                config = db.session.query(NativeNotificationConfig).filter_by(product_id=p_id).first()
            if config and type(config).__name__ != 'MagicMock':
                if not config.stale_alerts_enabled:
                    continue
                if config.stale_threshold_days:
                    threshold_days = config.stale_threshold_days
        except Exception:
            pass
            
        # Use the raw datetime directly (avoids format mismatch with display string)
        last_scan_date = p['info'].get('last_scan_date')  # datetime or None
        
        # Check staleness
        is_stale = False
        if not last_scan_date:
            pass 
        else:
            # Calculate days diff
            delta = datetime.now(timezone.utc) - last_scan_date.replace(tzinfo=timezone.utc)
            if delta.days > threshold_days:
                is_stale = True
        
        if is_stale:
            if not _claim_stale_notification_slot(p_id, now_utc):
                continue  # already warned within the window, or another worker just claimed it

            logger.info(f"Product {p_name} is stale (Last scan: {last_scan_date}). Sending notification.")

            # Fetch users
            users = _get_product_contacts(dojo_service, p_id, kind=KIND_STALE)

            # Send Email
            email_sent = bool(send_stale_notification(users, p_id, p_name, last_scan_date))

            # Dispatch Slack / Teams Chat Notification if enabled
            chat_sent = False
            from models.native import NativeNotificationConfig
            config = db.session.query(NativeNotificationConfig).filter_by(product_id=p_id).first()
            if config and config.channels_enabled:
                from services.chat_notification_service import (page_link, send_slack_notification,
                                                                 send_teams_notification, stale_scan_message)
                stale_title, stale_msg = stale_scan_message(p_name, last_scan_date)
                link = page_link('project', p_id)
                if config.slack_webhook_url:
                    chat_sent = bool(send_slack_notification(config.slack_webhook_url, stale_title, stale_msg,
                                                             link=link)) \
                        or chat_sent
                if config.teams_webhook_url:
                    chat_sent = bool(send_teams_notification(config.teams_webhook_url, stale_title, stale_msg,
                                                             link=link)) \
                        or chat_sent

            if email_sent or chat_sent:
                count += 1  # delivered somewhere: the claim stands, so nothing is posted again today
            else:
                _release_stale_notification_claim(p_id)  # nothing arrived anywhere: the next hourly run retries

    logger.info(f"Stale scan check completed. Sent {count} notifications.")


#: The most breached findings one digest run reads, highest priority first. A code constant: nobody tunes it.
SLA_DIGEST_MAX_FINDINGS = 5000


def check_sla_breaches(dojo_service):
    """Finds all active findings that have breached their SLA, groups them by product,
       and sends a consolidated digest email to each product's contacts.
    """
    logger.info("Starting SLA breach check...")

    try:
        # The breached findings (SLAService.breach_filter, the one definition), not the 5,000 active findings with
        # the highest priority, of which only some had breached: a breach below that line never reached the digest
        # (OPS-02). The same bound; every breach the old read found is still found.
        findings = dojo_service.get_all_findings(active_only=True, breached_only=True,
                                                 limit=SLA_DIGEST_MAX_FINDINGS)
    except Exception as e:
        logger.error(f"SLA Breach Check: Failed to fetch findings: {e}")
        return
    if len(findings) >= SLA_DIGEST_MAX_FINDINGS:
        logger.warning("SLA Breach Check: %s or more breached findings; the digest lists the %s with the highest "
                       "priority.", SLA_DIGEST_MAX_FINDINGS, SLA_DIGEST_MAX_FINDINGS)
        
    # UTC, matching calculate_sla_status()'s own "today" -- using local
    # date.today() here (as this used to) would disagree with it for the ~3
    # daily hours where Turkey's local date has rolled over but UTC's
    # hasn't, so a finding right at the boundary could be judged breached by
    # one and not-yet-breached by the other.
    today = datetime.now(timezone.utc).date()
    breaches_by_product = {}

    # The findings themselves stay real and still show on the project page --
    # this only stops the weekly nag mail for a project nobody is developing.
    from services.scope_service import out_of_development_product_ids
    ood_ids = out_of_development_product_ids()

    for f in findings:
        sla_info = calculate_sla_status(f.get('date'), f.get('severity'), f.get('sla_expiration_date'),
                                        product_id=f.get('product_id'))
        if sla_info and sla_info.get('days_overdue') is not None:
            p_id = f.get('product_id')
            if not p_id or p_id in ood_ids:
                continue
            if p_id not in breaches_by_product:
                breaches_by_product[p_id] = {
                    'id': p_id,
                    'name': f.get('product_name', 'Unknown'),
                    'findings': []
                }
            breaches_by_product[p_id]['findings'].append(f)
            
    if not breaches_by_product:
        logger.info("No SLA breaches found.")
        return
        
    from services.email_service import send_sla_breach_digest
    
    count = 0
    for p_id, prod_data in breaches_by_product.items():
        if not _claim_sla_digest_slot(p_id, today):
            continue  # already sent today, or another worker just claimed it

        users = _get_product_contacts(dojo_service, p_id, kind=KIND_SLA)

        # Dispatch Slack / Teams Chat Notification if enabled
        from models.native import NativeNotificationConfig
        config = db.session.query(NativeNotificationConfig).filter_by(product_id=p_id).first()
        if config and config.channels_enabled:
            from services.chat_notification_service import (page_link, send_slack_notification,
                                                             send_teams_notification, sla_breach_message)
            breach_title, breach_msg = sla_breach_message(prod_data['name'], len(prod_data['findings']))
            link = page_link('project', prod_data['id'])
            if config.slack_webhook_url:
                send_slack_notification(config.slack_webhook_url, breach_title, breach_msg, link=link)
            if config.teams_webhook_url:
                send_teams_notification(config.teams_webhook_url, breach_title, breach_msg, link=link)

        if not users:
            logger.info(f"No contacts assigned for {prod_data['name']}, skipping digest email.")
            continue
            
        sent = send_sla_breach_digest(users, prod_data['name'], prod_data['id'], prod_data['findings'])
        if sent:
            count += 1
        else:
            _release_sla_digest_claim(p_id)

    logger.info(f"SLA breach daily digest completed. Sent {count} notifications.")


def _ai_token_budget_snapshot():
    """Today's global token budget and call metrics, or None when unavailable.

    None rather than zeros: "no ledger" and "nothing spent yet" are different
    facts and a panel that shows the first as the second is telling somebody
    their spend is under control when nobody is measuring it.
    """
    try:
        from models import db
        from services.ai_budget_service import budget_status, GLOBAL_SCOPE
        return budget_status(db.session).get(GLOBAL_SCOPE)
    except Exception:
        logger.warning('AI token budget snapshot unavailable', exc_info=True)
        return None


def get_ai_review_stats(days=90, product_ids=None, environment_id=None):
    """
    Computes aggregate metrics for AI vulnerability reviews over the past N days,
    including human feedback precision metrics for 'confirmed' vs 'flagged' verdicts.

    `product_ids` or `environment_id` narrows the reviews to those whose finding belongs to
    the given scope. `None` means no restriction; an empty list means the caller may see nothing.
    """
    from models.dashboard import AIReview
    from models.native import NativeFinding, NativeTest, NativeEnvironment
    from models import db
    from sqlalchemy import select, func, case, and_, or_
    from datetime import datetime, timezone, timedelta
    
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    cutoff_7d = datetime.now(timezone.utc) - timedelta(days=7)

    empty = {
        'total': 0, 'agree': 0, 'disagree': 0, 'flagged': 0, 'reverted': 0,
        'pct_agree': 0, 'pct_flagged': 0, 'pct_reverted': 0,
        'by_status_type': {'false_p': 0, 'risk_accepted': 0},
        'assessed_count': 0, 'assessed_correct': 0, 'assessed_incorrect': 0,
        'precision_overall': None, 'confirmed_precision': None, 'flagged_precision': None,
        'inferred_fp_count': 0,
        'unassessed_last_7d_count': 0, 'auto_fp_assessed_count': 0,
        'auto_fp_precision': None, 'auto_fp_precision_lower_bound': None,
        'token_budget': _ai_token_budget_snapshot(),
        'error': False,
    }
    if product_ids is not None and not product_ids:
        return empty

    try:
        is_confirmed = AIReview.verdict.in_(['confirmed', 'agree'])
        is_flagged = AIReview.verdict.in_(['flagged', 'disagree'])
        has_human_assessment = AIReview.human_assessment.in_(['correct', 'incorrect'])
        not_human_assessed = or_(AIReview.human_assessment.is_(None), ~has_human_assessment)

        # Inferred signal: flagged by AI and currently marked FP on the finding,
        # but NOT explicitly validated by a human. Reported apart from human checks.
        # PERF-04-F1: this is the only aggregate that reads n_finding, so it is counted by its
        # own small query over the flagged, unassessed reviews. The main counts read ai_review alone.
        is_inferred_candidate = and_(
            is_flagged,
            or_(AIReview.human_assessment.is_(None), AIReview.human_assessment == ''),
        )

        # LOGIN-07-F1: the assessor's e-mail ignoring case, the same test as the auto-FP gate
        # (ai_review_service._auto_fp_cohort_verdict).
        from services.user_identity import emails_with_role
        trusted_admins = emails_with_role(['admin', 'sec_admin'])
        is_trusted_auto_fp = and_(
            AIReview.status_type == 'AUTO_TRIAGE',
            AIReview.assessment == 'false_positive',
            AIReview.human_assessment.in_(['correct', 'incorrect']),
            func.lower(AIReview.assessed_by_email).in_(trusted_admins)
        )

        query = db.session.query(
            func.count(AIReview.id).label('total'),
            func.count().filter(is_confirmed).label('agree_cnt'),
            func.count().filter(is_flagged).label('flagged_cnt'),
            func.count().filter(AIReview.reverted == True).label('reverted_cnt'),
            func.count().filter(AIReview.status_type == 'false_p').label('status_false_p'),
            func.count().filter(AIReview.status_type == 'risk_accepted').label('status_risk_accepted'),
            func.count().filter(AIReview.human_assessment == 'correct').label('assessed_correct'),
            func.count().filter(AIReview.human_assessment == 'incorrect').label('assessed_incorrect'),
            func.count().filter(and_(AIReview.human_assessment == 'correct', is_confirmed)).label('confirmed_correct'),
            func.count().filter(and_(has_human_assessment, is_confirmed)).label('confirmed_total'),
            func.count().filter(and_(AIReview.human_assessment == 'correct', is_flagged)).label('flagged_correct'),
            func.count().filter(and_(has_human_assessment, is_flagged)).label('flagged_total'),
            func.count().filter(and_(not_human_assessed, AIReview.created_at >= cutoff_7d)).label('unassessed_7d'),
            func.count().filter(is_trusted_auto_fp).label('auto_fp_count'),
            func.count().filter(and_(is_trusted_auto_fp, AIReview.human_assessment == 'correct')).label('auto_fp_correct')
        ).select_from(AIReview).filter(AIReview.created_at >= cutoff)

        # The inferred-FP count: only reviews whose finding exists and is false_p can count
        # (a missing finding was coalesce(NULL, false) = false before).
        inferred_query = db.session.query(func.count(AIReview.id)).select_from(AIReview).join(
            NativeFinding, NativeFinding.id == AIReview.finding_id
        ).filter(
            AIReview.created_at >= cutoff,
            is_inferred_candidate,
            NativeFinding.false_p.is_(True),
        )

        if environment_id is not None or product_ids:
            finding_subq = select(NativeFinding.id)\
                .join(NativeTest, NativeTest.id == NativeFinding.test_id)\
                .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
            if environment_id is not None:
                finding_subq = finding_subq.where(NativeEnvironment.id == environment_id)
            elif product_ids:
                finding_subq = finding_subq.where(NativeEnvironment.product_id.in_(sorted(product_ids)))
            query = query.filter(AIReview.finding_id.in_(finding_subq))
            inferred_query = inferred_query.filter(AIReview.finding_id.in_(finding_subq))

        row = query.first()
        if not row or not row.total:
            return empty
        inferred_fp_cnt = inferred_query.scalar() or 0

        total = row.total or 0
        agree_cnt = row.agree_cnt or 0
        flagged_cnt = row.flagged_cnt or 0
        disagree_cnt = flagged_cnt
        reverted_cnt = row.reverted_cnt or 0

        by_status_type = {
            'false_p': row.status_false_p or 0,
            'risk_accepted': row.status_risk_accepted or 0,
        }

        assessed_correct = row.assessed_correct or 0
        assessed_incorrect = row.assessed_incorrect or 0
        assessed_count = assessed_correct + assessed_incorrect

        confirmed_correct = row.confirmed_correct or 0
        confirmed_total = row.confirmed_total or 0
        flagged_correct = row.flagged_correct or 0
        flagged_total = row.flagged_total or 0

        unassessed_7d = row.unassessed_7d or 0

        precision_overall = round((assessed_correct / assessed_count * 100), 1) if assessed_count > 0 else None
        confirmed_precision = round((confirmed_correct / confirmed_total * 100), 1) if confirmed_total > 0 else None
        flagged_precision = round((flagged_correct / flagged_total * 100), 1) if flagged_total > 0 else None

        auto_fp_count = row.auto_fp_count or 0
        auto_fp_correct = row.auto_fp_correct or 0
        auto_fp_precision = round(
            (auto_fp_correct / auto_fp_count * 100), 1,
        ) if auto_fp_count else None
        from services.ai_review_service import _wilson_lower_bound
        auto_fp_lower_bound = round(
            _wilson_lower_bound(auto_fp_correct, auto_fp_count) * 100, 1,
        ) if auto_fp_count else None

        return {
            'total': total,
            'agree': agree_cnt,
            'disagree': disagree_cnt,
            'flagged': flagged_cnt,
            'reverted': reverted_cnt,
            'pct_agree': int((agree_cnt / total) * 100) if total > 0 else 0,
            'pct_flagged': int((flagged_cnt / total) * 100) if total > 0 else 0,
            'pct_reverted': int((reverted_cnt / total) * 100) if total > 0 else 0,
            'by_status_type': by_status_type,
            'assessed_count': assessed_count,
            'assessed_correct': assessed_correct,
            'assessed_incorrect': assessed_incorrect,
            'precision_overall': precision_overall,
            'confirmed_precision': confirmed_precision,
            'flagged_precision': flagged_precision,
            'inferred_fp_count': inferred_fp_cnt,
            'unassessed_last_7d_count': unassessed_7d,
            'auto_fp_assessed_count': auto_fp_count,
            'auto_fp_precision': auto_fp_precision,
            'auto_fp_precision_lower_bound': auto_fp_lower_bound,
            'token_budget': _ai_token_budget_snapshot(),
            'error': False,
        }
    except Exception as e:
        logger.error(f"Error fetching AI review stats: {e}")
        db.session.rollback()
        err_res = dict(empty)
        err_res['error'] = True
        return err_res
