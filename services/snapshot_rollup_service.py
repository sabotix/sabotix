"""Closed-week product snapshot rollups (PERF-2c, migration 235).

The source readers do not select a last or maximum sample.  They average every ``ProductSnapshot`` value in an ISO
week; the project history reader averages the same values by calendar day.  A rollup therefore keeps the weekly
active sum/count and the small ordered sample vector needed for the first partial week and daily buckets.  Readers
touch ``product_snapshot`` for the current open ISO week and for any closed week of the window that has no rollup
row yet (the nightly fill has not run since the week closed, a night failed, or the history is still backfilling).
"""
from collections import defaultdict
from datetime import datetime, time, timedelta, timezone
from decimal import Decimal

from sqlalchemy import and_, or_, text

from models import ProductSnapshot, ProductSnapshotWeeklyRollup, SyncSnapshot, db


MAX_WEEKS_PER_RUN = 26


def _naive_utc(value):
    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def iso_week_start(value):
    """Monday 00:00 UTC for the ISO week containing ``value`` (the snapshot columns store naive UTC)."""
    value = _naive_utc(value)
    return datetime.combine(value.date() - timedelta(days=value.weekday()), time.min)


def _sample_time(value):
    return datetime.fromisoformat(value)


def _oldest_unrolled_week_with_data(session, open_week):
    """Monday of the oldest closed ISO week that has source samples but no rollup row, or ``None``.

    The rollup table is tiny (one row per product and week), so its distinct weeks are read whole; the source is
    touched through ``idx_sync_snapshot_timestamp`` only: one ``min`` and one range probe per rollup-less week,
    counted from the oldest sample, until a week with data is found.  A week of history without any sample (a gap)
    costs one probe and does not hold the bound back.
    """
    rolled = {row[0] for row in session.execute(text(
        "SELECT DISTINCT week_start FROM product_snapshot_weekly_rollup"))}
    oldest = session.execute(text(
        "SELECT min(timestamp) FROM sync_snapshot WHERE timestamp < :open_week"), {'open_week': open_week}).scalar()
    if oldest is None:
        return None
    week = iso_week_start(oldest)
    while week < open_week:
        if week.date() not in rolled:
            has_data = session.execute(text("""
                SELECT EXISTS (
                    SELECT 1 FROM sync_snapshot ss
                    JOIN product_snapshot ps ON ps.snapshot_id = ss.id
                    WHERE ss.timestamp >= :week_start AND ss.timestamp < :week_end
                )
            """), {'week_start': week, 'week_end': week + timedelta(days=7)}).scalar()
            if has_data:
                return week
        week += timedelta(days=7)
    return None


def fill_missing_closed_weeks(session=None, *, now=None, max_weeks=MAX_WEEKS_PER_RUN):
    """Insert every missing product row in at most ``max_weeks`` closed ISO weeks.

    Existing rows are immutable: a completed week is aggregated once, and ``ON CONFLICT DO NOTHING`` makes a retry
    safe after a lost response.  The distinct-week bound limits the source scan and transaction while still filling
    every product found in each selected week.

    Returns ``(inserted_rows, selected_weeks)``.
    """
    session = session or db.session
    open_week = iso_week_start(now or datetime.now(timezone.utc))
    limit = max(0, min(int(max_weeks), MAX_WEEKS_PER_RUN))
    if limit == 0:
        return 0, 0

    lower_bound = _oldest_unrolled_week_with_data(session, open_week)
    if lower_bound is None:
        return 0, 0

    # The scan starts at the oldest closed week that still lacks rollup rows (not at the beginning of history), so a
    # steady night reads one week of source rows through the timestamp index, while a first run or a long outage
    # still starts at its oldest missing week and backfills oldest first, ``limit`` weeks per run.
    weeks = [row.week_start for row in session.execute(text("""
        WITH source_pairs AS (
            SELECT DISTINCT ps.product_id, date_trunc('week', ss.timestamp)::date AS week_start
            FROM product_snapshot ps
            JOIN sync_snapshot ss ON ss.id = ps.snapshot_id
            WHERE ss.timestamp >= :lower_bound
              AND ss.timestamp < :open_week
        )
        SELECT source_pairs.week_start
        FROM source_pairs
        WHERE NOT EXISTS (
            SELECT 1
            FROM product_snapshot_weekly_rollup rollup
            WHERE rollup.product_id = source_pairs.product_id
              AND rollup.week_start = source_pairs.week_start
        )
        GROUP BY source_pairs.week_start
        ORDER BY source_pairs.week_start
        LIMIT :week_limit
    """), {'open_week': open_week, 'lower_bound': lower_bound, 'week_limit': limit})]

    inserted = 0
    statement = text("""
        INSERT INTO product_snapshot_weekly_rollup
            (product_id, week_start, active_sum, active_count, samples)
        SELECT
            ps.product_id,
            :week_start,
            COALESCE(sum(ps.active), 0),
            count(ps.active),
            jsonb_agg(
                jsonb_build_array(
                    to_char(ss.timestamp, 'YYYY-MM-DD"T"HH24:MI:SS.US'),
                    ps.active,
                    ps.critical,
                    ps.high,
                    ps.sla_breaches
                )
                ORDER BY ss.timestamp, ps.id
            )
        FROM product_snapshot ps
        JOIN sync_snapshot ss ON ss.id = ps.snapshot_id
        WHERE ss.timestamp >= :week_start
          AND ss.timestamp < :week_end
        GROUP BY ps.product_id
        ON CONFLICT (product_id, week_start) DO NOTHING
    """)
    try:
        for week in weeks:
            result = session.execute(statement, {
                'week_start': week,
                'week_end': week + timedelta(days=7),
            })
            inserted += result.rowcount
        session.commit()
    except Exception:
        session.rollback()
        raise
    return inserted, len(weeks)


def _source_filter(rolled_weeks, cutoff_naive, first_week, open_week):
    """Filter on ``SyncSnapshot.timestamp`` selecting everything the rollup cannot answer.

    That is the open week plus every closed ISO week of the window whose Monday is not in ``rolled_weeks`` (a set of
    dates).  The fill writes every product of a week in one transaction, so week granularity is enough.  A week
    that has no rollup row and no source data yields nothing, exactly as the old query did.  Adjacent gaps are
    merged so the usual case (nothing missing) is a single ``timestamp >= open_week`` range.
    """
    week_step = timedelta(days=7)
    ranges = []
    week = first_week
    while week < open_week:
        if week.date() not in rolled_weeks:
            start, end = max(week, cutoff_naive), week + week_step
            if ranges and ranges[-1][1] == week:
                ranges[-1] = (ranges[-1][0], end)
            else:
                ranges.append((start, end))
        week += week_step
    open_start = max(cutoff_naive, open_week)
    if ranges and ranges[-1][1] == open_week:
        ranges[-1] = (ranges[-1][0], None)
    else:
        ranges.append((open_start, None))
    conditions = [SyncSnapshot.timestamp >= start if end is None
                  else and_(SyncSnapshot.timestamp >= start, SyncSnapshot.timestamp < end)
                  for start, end in ranges]
    return or_(*conditions)


def _boundary_week_sums(session, first_week, cutoff_naive):
    """``{product_id: (sum of active, number of samples)}`` over the samples of ``first_week`` at or after the cutoff.

    A sample is ``[timestamp, active, critical, high, breaches]``. One whose ``active`` is JSON null is not counted,
    as the average ignores NULL. A product with no such sample is absent.
    """
    rows = session.execute(text("""
        SELECT r.product_id, sum((s.value ->> 1)::numeric) AS total, count(*) AS n
        FROM product_snapshot_weekly_rollup r
        CROSS JOIN LATERAL jsonb_array_elements(r.samples) AS s(value)
        WHERE r.week_start = :week_start
          AND (s.value ->> 0)::timestamp >= :cutoff
          AND (s.value ->> 1) IS NOT NULL
        GROUP BY r.product_id
    """), {'week_start': first_week.date(), 'cutoff': cutoff_naive}).all()
    return {row.product_id: (row.total, row.n) for row in rows}


def weekly_active_rows(session, cutoff, *, now=None):
    """Rollup-backed ``(product_id, ISO week label, average)`` rows, or ``None`` for the empty-table fallback."""
    cutoff_naive = _naive_utc(cutoff)
    first_week = iso_week_start(cutoff_naive)
    open_week = iso_week_start(now or datetime.now(timezone.utc))
    closed = (session.query(
        ProductSnapshotWeeklyRollup.product_id,
        ProductSnapshotWeeklyRollup.week_start,
        ProductSnapshotWeeklyRollup.active_sum,
        ProductSnapshotWeeklyRollup.active_count)
              .filter(ProductSnapshotWeeklyRollup.week_start >= first_week.date(),
                      ProductSnapshotWeeklyRollup.week_start < open_week.date())
              .order_by(ProductSnapshotWeeklyRollup.product_id,
                        ProductSnapshotWeeklyRollup.week_start)
              .all())
    if not closed:
        return None

    # Full weeks need only two small scalar columns.  The one boundary week, whose first days precede the rolling
    # cutoff, needs the samples at or after the cutoff; PostgreSQL adds those up (`_boundary_week_sums`) instead of
    # sending every product's whole week of samples (about 70,000 JSON values on the benchmark data) to Python to be
    # decoded one by one.
    boundary_sums = {}
    if first_week < cutoff_naive:
        boundary_sums = _boundary_week_sums(session, first_week, cutoff_naive)

    rows = []
    for rollup in closed:
        week_time = datetime.combine(rollup.week_start, time.min)
        if week_time < cutoff_naive:
            total, count = boundary_sums.get(rollup.product_id, (None, 0))
            if not count:
                continue
            average = Decimal(total) / Decimal(count)
        elif rollup.active_count:
            average = Decimal(rollup.active_sum) / Decimal(rollup.active_count)
        else:
            average = Decimal(0)
        rows.append((rollup.product_id, rollup.week_start.strftime('%G-%V'), average))

    from sqlalchemy import func
    rolled_weeks = {rollup.week_start for rollup in closed}
    source_filter = _source_filter(rolled_weeks, cutoff_naive, first_week, open_week)
    current = (session.query(
        ProductSnapshot.product_id,
        func.to_char(SyncSnapshot.timestamp, 'IYYY-IW').label('week'),
        func.avg(ProductSnapshot.active).label('active'))
        .join(SyncSnapshot, ProductSnapshot.snapshot_id == SyncSnapshot.id)
        .filter(source_filter)
        .group_by(ProductSnapshot.product_id, func.to_char(SyncSnapshot.timestamp, 'IYYY-IW'))
        .all())          # no ORDER BY: the rows are sorted below, and asking for the order forces a sort plan
    rows.extend((row.product_id, row.week, row.active or Decimal(0)) for row in current)
    rows.sort(key=lambda row: (row[0], row[1]))
    return rows


def daily_product_rows(session, product_id, cutoff, *, now=None):
    """Rollup-backed daily averages for one product, or ``None`` for the empty-product fallback."""
    cutoff_naive = _naive_utc(cutoff)
    first_week = iso_week_start(cutoff_naive)
    open_week = iso_week_start(now or datetime.now(timezone.utc))
    closed = (session.query(ProductSnapshotWeeklyRollup)
              .filter(ProductSnapshotWeeklyRollup.product_id == product_id,
                      ProductSnapshotWeeklyRollup.week_start >= first_week.date(),
                      ProductSnapshotWeeklyRollup.week_start < open_week.date())
              .order_by(ProductSnapshotWeeklyRollup.week_start)
              .all())
    if not closed:
        return None

    # One independent sum/count per metric, matching PostgreSQL avg's NULL handling.
    buckets = defaultdict(lambda: [[0, 0] for _ in range(4)])
    for rollup in closed:
        for sample in rollup.samples:
            stamp = _sample_time(sample[0])
            if stamp < cutoff_naive:
                continue
            bucket = buckets[stamp.strftime('%Y-%m-%d')]
            # Stored order is timestamp, active, critical, high, breaches; the reader returns critical, high,
            # active, breaches.
            for index, value in enumerate((sample[2], sample[3], sample[1], sample[4])):
                if value is not None:
                    bucket[index][0] += value
                    bucket[index][1] += 1

    from sqlalchemy import func
    date_expr = func.to_char(SyncSnapshot.timestamp, 'YYYY-MM-DD')
    rolled_weeks = {row[0] for row in session.query(ProductSnapshotWeeklyRollup.week_start)
                    .filter(ProductSnapshotWeeklyRollup.week_start >= first_week.date(),
                            ProductSnapshotWeeklyRollup.week_start < open_week.date())
                    .distinct().all()}
    source_filter = _source_filter(rolled_weeks, cutoff_naive, first_week, open_week)
    current = (session.query(
        date_expr.label('day'),
        func.avg(ProductSnapshot.critical).label('critical'),
        func.avg(ProductSnapshot.high).label('high'),
        func.avg(ProductSnapshot.active).label('active'),
        func.avg(ProductSnapshot.sla_breaches).label('breaches'))
        .join(SyncSnapshot, ProductSnapshot.snapshot_id == SyncSnapshot.id)
        .filter(source_filter, ProductSnapshot.product_id == product_id)
        .group_by(date_expr).order_by(date_expr).all())

    rows = []
    for day, values in buckets.items():
        averages = [Decimal(total) / Decimal(count) if count else Decimal(0) for total, count in values]
        rows.append((day, *averages))
    rows.extend((row.day, row.critical or Decimal(0), row.high or Decimal(0),
                 row.active or Decimal(0), row.breaches or Decimal(0)) for row in current)
    rows.sort(key=lambda row: row[0])
    return rows
