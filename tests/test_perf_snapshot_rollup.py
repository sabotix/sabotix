"""PERF-2c: closed-week rollups preserve all three product-snapshot readers."""
import unittest
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from sqlalchemy import func

from tests import pg_support


UTC = timezone.utc
NOW = datetime(2026, 10, 17, 12, 34, tzinfo=UTC)  # Saturday: an 8-week cutoff splits its first ISO week and day.
MONDAY = datetime(2026, 10, 19, 0, 30, tzinfo=UTC)  # the week just closed, before the 04:10 TR nightly fill


class SnapshotRollupTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        from models import db
        cls.db = db
        db.create_all()

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()
        cls.app = None

    def setUp(self):
        from models import ProductSnapshot, ProductSnapshotWeeklyRollup, ScheduledJobClaim, ScheduledJobRun, SyncSnapshot
        for model in (ProductSnapshotWeeklyRollup, ProductSnapshot, SyncSnapshot, ScheduledJobRun, ScheduledJobClaim):
            self.db.session.query(model).delete()
        self.db.session.commit()
        self._clear_cache()

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()

    def _clear_cache(self):
        cache = self.app.config.get('CACHE')
        if cache:
            cache.clear()

    @staticmethod
    def _open_week(now=NOW):
        naive = now.astimezone(UTC).replace(tzinfo=None)
        return naive.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=naive.weekday())

    def _seed(self, weeks=10, products=(101, 102, 103), dense=True, now=NOW):
        from models import ProductSnapshot, SyncSnapshot
        open_week = self._open_week(now)
        for age in range(weeks):
            days = (0, 2, 5) if dense else (1,)
            for day in days:
                hours = (8, 16) if dense else (9,)
                for hour in hours:
                    stamp = open_week - timedelta(weeks=age) + timedelta(days=day, hours=hour)
                    # Do not invent a future snapshot in the open week.
                    if stamp >= now.replace(tzinfo=None):
                        continue
                    sync = SyncSnapshot(timestamp=stamp)
                    self.db.session.add(sync)
                    self.db.session.flush()
                    for product_index, product_id in enumerate(products, start=1):
                        active = product_index * 100 + age * 10 + day + (hour // 8)
                        self.db.session.add(ProductSnapshot(
                            snapshot_id=sync.id, product_id=product_id, name=f'Project {product_id}',
                            total=active + 20, active=active, mitigated=20,
                            critical=active // 7, high=active // 5, score=0,
                            sla_breaches=active // 11,
                        ))
        self.db.session.commit()

    def _old_weekly(self, weeks, rounded, now=NOW):
        from models import ProductSnapshot, SyncSnapshot
        cutoff = now - timedelta(weeks=weeks)
        week = func.to_char(SyncSnapshot.timestamp, 'IYYY-IW')
        rows = (self.db.session.query(ProductSnapshot.product_id, week.label('week'),
                                      func.avg(ProductSnapshot.active).label('active'))
                .join(SyncSnapshot, ProductSnapshot.snapshot_id == SyncSnapshot.id)
                .filter(SyncSnapshot.timestamp >= cutoff)
                .group_by(ProductSnapshot.product_id, week)
                .order_by(ProductSnapshot.product_id, week).all())
        answer = defaultdict(list)
        for row in rows:
            answer[row.product_id].append(int(round(row.active or 0)) if rounded else int(row.active or 0))
        return dict(answer)

    def _old_daily(self, product_id, weeks, now=NOW):
        from models import ProductSnapshot, SyncSnapshot
        cutoff = now - timedelta(weeks=weeks)
        day = func.to_char(SyncSnapshot.timestamp, 'YYYY-MM-DD')
        rows = (self.db.session.query(
            day.label('day'), func.avg(ProductSnapshot.critical).label('critical'),
            func.avg(ProductSnapshot.high).label('high'), func.avg(ProductSnapshot.active).label('active'),
            func.avg(ProductSnapshot.sla_breaches).label('breaches'))
            .join(SyncSnapshot, ProductSnapshot.snapshot_id == SyncSnapshot.id)
            .filter(SyncSnapshot.timestamp >= cutoff, ProductSnapshot.product_id == product_id)
            .group_by(day).order_by(day).all())
        active = [int(row.active or 0) for row in rows]
        breaches = [int(row.breaches or 0) for row in rows]
        return {
            'labels': [row.day for row in rows],
            'critical': [int(row.critical or 0) for row in rows],
            'high': [int(row.high or 0) for row in rows],
            'active': active,
            'breaches': breaches,
            'sla_compliance': [max(0, min(100, int(((a - b) / a) * 100))) if a else 100
                               for a, b in zip(active, breaches)],
        }

    def _reader_results(self, weeks=8, now=NOW):
        from services.findings_service import FindingsService
        service = FindingsService(self.db.session)
        with patch('services.findings_service.datetime') as clock:
            clock.now.return_value = now
            trends = dict(service.get_all_product_trends(weeks))
            history = service.get_product_historical_metrics(101, weeks)
            sparklines = service.get_all_products_historical_sparklines(weeks)
        return trends, history, sparklines

    def test_rollup_readers_equal_the_old_queries_and_open_week_stays_live(self):
        from models import ProductSnapshot, ProductSnapshotWeeklyRollup, SyncSnapshot
        from services.snapshot_rollup_service import fill_missing_closed_weeks
        self._seed()
        oracle = (self._old_weekly(8, False), self._old_daily(101, 8), self._old_weekly(8, True))

        inserted, selected = fill_missing_closed_weeks(self.db.session, now=NOW)
        self.assertEqual(selected, 9)
        self.assertEqual(inserted, 27)
        self.assertEqual(self._reader_results(), oracle)

        # The open week is deliberately absent from the rollup. A new source sample must immediately change all three
        # readers, proving that they still query product_snapshot for that week.
        rollup_count = self.db.session.query(ProductSnapshotWeeklyRollup).count()
        sync = SyncSnapshot(timestamp=NOW.replace(tzinfo=None) - timedelta(minutes=1))
        self.db.session.add(sync)
        self.db.session.flush()
        self.db.session.add(ProductSnapshot(snapshot_id=sync.id, product_id=101, name='Project 101', total=1020,
                                            active=1000, mitigated=20, critical=100, high=200, score=0,
                                            sla_breaches=10))
        self.db.session.commit()
        self._clear_cache()
        updated_oracle = (self._old_weekly(8, False), self._old_daily(101, 8), self._old_weekly(8, True))
        self.assertEqual(self._reader_results(), updated_oracle)
        self.assertNotEqual(updated_oracle, oracle)
        self.assertEqual(self.db.session.query(ProductSnapshotWeeklyRollup).count(), rollup_count)

    def _oracle(self, now):
        return (self._old_weekly(8, False, now), self._old_daily(101, 8, now), self._old_weekly(8, True, now))

    def test_closed_week_not_yet_rolled_is_read_from_the_source(self):
        from models import ProductSnapshotWeeklyRollup
        from services.snapshot_rollup_service import fill_missing_closed_weeks
        self._seed(now=MONDAY)
        oracle = self._oracle(MONDAY)
        # The last night's fill ran on Saturday: the week that closed at Monday 00:00 has no rollup row yet.
        fill_missing_closed_weeks(self.db.session, now=NOW)
        last_closed = self._open_week(MONDAY) - timedelta(weeks=1)
        self.assertEqual(self.db.session.query(ProductSnapshotWeeklyRollup).filter(
            ProductSnapshotWeeklyRollup.week_start >= last_closed.date()).count(), 0)
        self.assertEqual(self._reader_results(now=MONDAY), oracle)
        # After the fill the answer is unchanged.
        fill_missing_closed_weeks(self.db.session, now=MONDAY)
        self._clear_cache()
        self.assertEqual(self._reader_results(now=MONDAY), oracle)

    def test_week_missing_in_the_middle_of_the_window_is_read_from_the_source(self):
        from models import ProductSnapshotWeeklyRollup
        from services.snapshot_rollup_service import fill_missing_closed_weeks
        self._seed(now=MONDAY)
        oracle = self._oracle(MONDAY)
        fill_missing_closed_weeks(self.db.session, now=MONDAY)
        open_week = self._open_week(MONDAY)
        for age in (4, 8):  # one hole in the middle, one in the cutoff's boundary week
            deleted = self.db.session.query(ProductSnapshotWeeklyRollup).filter(
                ProductSnapshotWeeklyRollup.week_start == (open_week - timedelta(weeks=age)).date()).delete()
            self.assertEqual(deleted, 3)
        self.db.session.commit()
        self._clear_cache()
        self.assertEqual(self._reader_results(now=MONDAY), oracle)

    def test_fill_scan_starts_at_the_oldest_missing_week_and_backfills_older_history(self):
        from models import ProductSnapshotWeeklyRollup
        from services.snapshot_rollup_service import fill_missing_closed_weeks
        self._seed(weeks=40, products=(101,), dense=False)
        self.assertEqual(fill_missing_closed_weeks(self.db.session, now=NOW, max_weeks=5), (5, 5))
        self.assertEqual(fill_missing_closed_weeks(self.db.session, now=NOW), (26, 26))  # the per-run cap
        self.assertEqual(fill_missing_closed_weeks(self.db.session, now=NOW), (8, 8))
        self.assertEqual(fill_missing_closed_weeks(self.db.session, now=NOW), (0, 0))
        # A week missing behind newer rolled weeks is still found.
        deleted = self.db.session.query(ProductSnapshotWeeklyRollup).filter(
            ProductSnapshotWeeklyRollup.week_start == (self._open_week() - timedelta(weeks=20)).date()).delete()
        self.db.session.commit()
        self.assertEqual(deleted, 1)
        self.assertEqual(fill_missing_closed_weeks(self.db.session, now=NOW), (1, 1))

    def test_empty_rollup_uses_the_original_queries(self):
        self._seed()
        oracle = (self._old_weekly(8, False), self._old_daily(101, 8), self._old_weekly(8, True))
        self.assertEqual(self._reader_results(), oracle)

    def test_fill_is_idempotent(self):
        from models import ProductSnapshotWeeklyRollup
        from services.snapshot_rollup_service import fill_missing_closed_weeks
        self._seed()
        first = fill_missing_closed_weeks(self.db.session, now=NOW)
        count = self.db.session.query(ProductSnapshotWeeklyRollup).count()
        second = fill_missing_closed_weeks(self.db.session, now=NOW)
        self.assertEqual(first, (27, 9))
        self.assertEqual(second, (0, 0))
        self.assertEqual(self.db.session.query(ProductSnapshotWeeklyRollup).count(), count)

    def test_fill_processes_at_most_26_distinct_weeks(self):
        from models import ProductSnapshotWeeklyRollup
        from services.snapshot_rollup_service import MAX_WEEKS_PER_RUN, fill_missing_closed_weeks
        self._seed(weeks=31, products=(101,), dense=False)
        inserted, selected = fill_missing_closed_weeks(self.db.session, now=NOW)
        self.assertEqual((inserted, selected), (MAX_WEEKS_PER_RUN, MAX_WEEKS_PER_RUN))
        self.assertEqual(self.db.session.query(ProductSnapshotWeeklyRollup.week_start).distinct().count(),
                         MAX_WEEKS_PER_RUN)

    def test_registered_job_claims_once_per_day(self):
        from models import ScheduledJobRun
        from tests.test_ops_02_claims import scheduler_app
        app, _startup = scheduler_app()
        with app.app_context(), patch(
                'services.snapshot_rollup_service.fill_missing_closed_weeks', return_value=(7, 2)) as fill:
            job = app.apscheduler.get_job('snapshot_rollup_job')
            self.assertIsNotNone(job)
            job.func()
            job.func()  # a second scheduler/worker on the same UTC day loses the atomic date claim
            self.assertEqual(fill.call_count, 1)
            self.assertEqual(self.db.session.query(ScheduledJobRun).filter_by(
                job_name='snapshot_weekly_rollup').count(), 1)
        app = None
