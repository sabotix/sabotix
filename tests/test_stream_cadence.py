"""SCANS-10 second half: which regular scan streams missed their own rhythm (N=8, k=3, floor 48 h).

Synthetic histories with `now` injected; the rules are the plan's, fixed with production numbers.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support
from services.stream_cadence_service import LateParams, assess

P = LateParams()                      # N=8, k=3, floor 48 h
NOW = datetime(2026, 9, 29, 12, 0)    # a Tuesday


def every(hours, count, last):
    """`count` imports `hours` apart, the last one at `last`."""
    return [last - timedelta(hours=hours * i) for i in range(count)][::-1]


class AssessTestCase(unittest.TestCase):

    def test_nightly_four_day_gap_is_late_one_night_is_not(self):
        self.assertIsNotNone(assess(every(24, 12, NOW - timedelta(days=4)), now=NOW, params=P))
        self.assertIsNone(assess(every(24, 12, NOW - timedelta(hours=30)), now=NOW, params=P))

    def test_threshold_is_k_times_the_median_but_never_below_the_floor(self):
        verdict = assess(every(24, 12, NOW - timedelta(hours=73)), now=NOW, params=P)
        self.assertEqual((verdict['median_hours'], verdict['threshold_hours']), (24, 72))
        self.assertIsNone(assess(every(24, 12, NOW - timedelta(hours=71)), now=NOW, params=P))
        # Four runs a day: 3 x 6 h = 18 h, but the floor keeps it quiet until 48 h.
        self.assertIsNone(assess(every(6, 20, NOW - timedelta(hours=40)), now=NOW, params=P))
        self.assertEqual(assess(every(6, 20, NOW - timedelta(hours=49)), now=NOW, params=P)['threshold_hours'], 48)

    def test_weekday_nightly_is_not_late_over_the_weekend(self):
        # Mon-Fri at 02:00 for four weeks; the last run is Friday 2026-09-25 02:00.
        runs = [datetime(2026, 9, 1, 2) + timedelta(days=d) for d in range(25)]
        runs = [r for r in runs if r.weekday() < 5]
        self.assertEqual(runs[-1], datetime(2026, 9, 25, 2))
        monday_1am = datetime(2026, 9, 28, 1)          # 71 h after Friday's run
        self.assertIsNone(assess(runs, now=monday_1am, params=P))
        sunday_morning = datetime(2026, 9, 27, 8)
        self.assertIsNone(assess(runs, now=sunday_morning, params=P))
        # Monday's run did not come: late once 72 h have passed.
        self.assertIsNotNone(assess(runs, now=datetime(2026, 9, 28, 3), params=P))

    def test_weekly_is_late_at_21_days_not_14(self):
        self.assertIsNone(assess(every(168, 10, NOW - timedelta(days=14)), now=NOW, params=P))
        verdict = assess(every(168, 10, NOW - timedelta(days=22)), now=NOW, params=P)
        self.assertEqual(verdict['threshold_hours'], 21 * 24)

    def test_scattered_tag_release_is_never_judged(self):
        gaps = [2, 200, 5, 400, 24, 700, 3, 90, 150]
        times, t = [], NOW - timedelta(days=80)
        for g in gaps:
            times.append(t)
            t += timedelta(hours=g)
        times.append(t)
        self.assertIsNone(assess(times, now=t + timedelta(days=20), params=P))

    def test_fewer_than_eight_intervals_is_not_judged(self):
        self.assertIsNone(assess(every(24, 8, NOW - timedelta(days=5)), now=NOW, params=P))    # 7 intervals
        self.assertIsNotNone(assess(every(24, 9, NOW - timedelta(days=5)), now=NOW, params=P))

    def test_imports_within_30_minutes_are_one_run(self):
        # amd64/arm64 pairs five minutes apart every night: the rhythm is a day, not five minutes.
        nightly = every(24, 12, NOW - timedelta(days=4))
        pairs = nightly + [t + timedelta(minutes=5) for t in nightly]
        verdict = assess(pairs, now=NOW, params=P)
        self.assertEqual(verdict['median_hours'], 24)

    def test_after_30_days_the_stream_is_the_orphan_sweeps(self):
        self.assertIsNotNone(assess(every(168, 10, NOW - timedelta(days=29)), now=NOW, params=P))
        self.assertIsNone(assess(every(168, 10, NOW - timedelta(days=31)), now=NOW, params=P))

    def test_settings_are_read_and_bad_values_fall_back(self):
        params = LateParams.from_settings({'STREAM_LATE_K': '2.5', 'STREAM_LATE_FLOOR_HOURS': '24',
                                           'STREAM_LATE_HISTORY_RUNS': '4', 'STREAM_LATE_ENABLED': 'false'})
        self.assertEqual((params.k, params.floor_hours, params.history_runs, params.enabled), (2.5, 24, 4, False))
        params = LateParams.from_settings({'STREAM_LATE_K': 'x', 'STREAM_LATE_FLOOR_HOURS': '0',
                                           'STREAM_LATE_HISTORY_RUNS': '1'})
        self.assertEqual((params.k, params.floor_hours, params.history_runs, params.enabled), (3, 48, 8, True))


class LateStreamsQueryTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['CACHE'] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool
        self.db = db
        portfolio = NativeProduct(name='Cadence'); db.session.add(portfolio); db.session.flush()
        self.project = NativeProject(name='cad-api', prod_type_id=portfolio.id)
        self.other = NativeProject(name='cad-web', prod_type_id=portfolio.id)
        db.session.add_all([self.project, self.other]); db.session.flush()
        self.env = NativeEnvironment(name='Nightly', product_id=self.project.id)
        self.other_env = NativeEnvironment(name='Nightly', product_id=self.other.id)
        db.session.add_all([self.env, self.other_env]); db.session.flush()
        self.trivy = NativeScanTool(name='Trivy Scan')
        db.session.add(self.trivy)
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _stream(self, times, env=None, title='Base image', service='base', statuses=None):
        from models.native import NativeTest, NativeTestImport
        env = env or self.env
        for i, t in enumerate(times):
            test = NativeTest(environment_id=env.id, scan_tool_id=self.trivy.id, title=title, service=service,
                              scan_date=date.today())
            self.db.session.add(test); self.db.session.flush()
            status = (statuses or {}).get(i, 'ok')
            self.db.session.add(NativeTestImport(test_id=test.id, status=status, created=t))
        self.db.session.commit()

    def _late(self, **kw):
        from services.stream_cadence_service import late_streams
        kw.setdefault('project_ids', [self.project.id])
        return late_streams(self.db.session, now=NOW, params=P, **kw)

    def test_a_late_nightly_with_its_names(self):
        self._stream(every(24, 12, NOW - timedelta(days=4)))
        [row] = self._late()
        self.assertEqual((row['project_name'], row['environment_name'], row['tool_name'], row['label']),
                         ('cad-api', 'Nightly', 'Trivy Scan', 'Base image / base'))
        self.assertAlmostEqual(row['cadences'], 4.0)
        self.assertFalse(row['probably_renamed'])

    def test_scope_is_only_the_given_projects(self):
        self._stream(every(24, 12, NOW - timedelta(days=4)), env=self.other_env)
        self.assertEqual(self._late(), [])
        self.assertEqual(self._late(project_ids=[]), [])
        self.assertEqual(len(self._late(project_ids=[self.other.id])), 1)

    def test_any_import_status_resets_the_clock(self):
        times = every(24, 12, NOW - timedelta(days=4)) + [NOW - timedelta(hours=10)]
        self._stream(times, statuses={12: 'format_invalid'})
        self.assertEqual(self._late(), [])

    def test_a_sibling_importing_since_marks_a_probable_rename(self):
        self._stream(every(24, 12, NOW - timedelta(days=4)))
        self._stream([NOW - timedelta(days=2), NOW - timedelta(days=1)], title='Base image v2')
        [row] = self._late()
        self.assertTrue(row['probably_renamed'])

    def test_disabled(self):
        from services.stream_cadence_service import late_streams
        self._stream(every(24, 12, NOW - timedelta(days=4)))
        self.assertEqual(late_streams(self.db.session, project_ids=[self.project.id], now=NOW,
                                      params=LateParams(enabled=False)), [])

    def test_annotate_puts_it_on_the_coverage_row_or_returns_it(self):
        from services.stream_cadence_service import annotate_coverage
        self._stream(every(24, 12, NOW - timedelta(days=4)))
        late = self._late()
        row = {'environment_id': self.env.id, 'scan_tool_id': self.trivy.id, 'test_title': 'Base image',
               'service': 'base'}
        filler = [{'environment_id': 0} for _ in range(5)]
        self.assertEqual(annotate_coverage([row] + filler, late), [])
        self.assertIs(row['late'], late[0])
        self.assertEqual(annotate_coverage(filler + [dict(row)], late), late)   # below the cut


if __name__ == '__main__':
    unittest.main()
