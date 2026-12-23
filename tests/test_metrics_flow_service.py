"""MCON-01: one flow definition for the card and the chart.

The production finding this pins (2026-09-25): the Executive trend counted a
scan stream's first import as new vulnerabilities — 67-75% of the org's 30-day
"new", 19,061 of portal's in three days against a 6,359 backlog. The closures
were sound (97.9% of portal's 18 Sep closures never reappeared) except for the
orphan sweep's, which close a retired stream rather than fix anything.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support
from app import create_app
from models import db
from models.native import (
    NativeProduct, NativeProject, NativeEnvironment, NativeTest, NativeScanTool,
    NativeFinding, NativeFindingLifecycleEvent, SLAInstanceConfig,
    NativeSlaOutcome, NativeSlaOutcomeWatermark,
)
from services.metrics_flow_service import (
    compute_flow, compute_flow_by_group, compute_mttr, compute_sla_outcomes,
    freeze_sla_outcomes, compute_period_comparison, rising_risk, SERIES,
)
from services.scan_stream_service import ORPHAN_CLOSE_REASON_PREFIX

TODAY = date(2026, 9, 25)
START = TODAY - timedelta(days=13)


class ComputeFlowTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()

        portfolio = NativeProduct(name="Flow Portfolio")
        db.session.add(portfolio); db.session.flush()
        self.project = NativeProject(name="flow-api", prod_type_id=portfolio.id)
        self.other_project = NativeProject(name="flow-other", prod_type_id=portfolio.id)
        db.session.add_all([self.project, self.other_project]); db.session.flush()
        self.env = NativeEnvironment(name="Tag Release", product_id=self.project.id)
        db.session.add(self.env); db.session.flush()
        self.tool = db.session.query(NativeScanTool).filter_by(name="Trivy Scan").first()
        if not self.tool:
            self.tool = NativeScanTool(name="Trivy Scan")
            db.session.add(self.tool)
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    # -- fixtures ---------------------------------------------------------

    def _test(self, *, service="api", branch_tag="v1.0.0", env=None):
        t = NativeTest(environment_id=(env or self.env).id, scan_tool_id=self.tool.id,
                       title="Trivy (api)", service=service, branch_tag=branch_tag,
                       scan_date=TODAY)
        db.session.add(t); db.session.flush()
        return t

    def _finding(self, test, *, created, severity="High", **flags):
        fields = dict(test_id=test.id, title=f"CVE {created} {severity}", severity=severity,
                      date=created, active=True, false_p=False, duplicate=False,
                      out_of_scope=False, risk_accepted=False)
        fields.update(flags)
        f = NativeFinding(**fields)
        db.session.add(f); db.session.flush()
        return f

    def _close(self, finding, when, *, orphan=False):
        finding.active = False
        finding.mitigated = datetime.combine(when, datetime.min.time()) + timedelta(hours=9)
        if orphan:
            db.session.add(NativeFindingLifecycleEvent(
                finding_id=finding.id, event_type='mitigated', created_at=finding.mitigated,
                reason=f'{ORPHAN_CLOSE_REASON_PREFIX}: no import since 2026-08-01 (…)'))
        db.session.flush()

    def _event(self, finding, event_type, when):
        db.session.add(NativeFindingLifecycleEvent(
            finding_id=finding.id, event_type=event_type,
            created_at=datetime.combine(when, datetime.min.time()) + timedelta(hours=10)))
        db.session.flush()

    def _flow(self, **kw):
        kw.setdefault('project_ids', [self.project.id])
        return compute_flow(db.session, START, TODAY, **kw)

    # -- onboarding --------------------------------------------------------

    def test_a_streams_first_import_is_onboarding_not_new(self):
        baseline = self._test()
        for _ in range(5):
            self._finding(baseline, created=TODAY - timedelta(days=10))
        later = self._test()
        self._finding(later, created=TODAY - timedelta(days=2))
        db.session.commit()

        totals = self._flow()['totals']
        self.assertEqual(totals['onboarding'], 5)
        self.assertEqual(totals['new'], 1)

    def test_a_new_release_tag_of_an_existing_stream_is_not_onboarding(self):
        """The branch/tag is not part of the key — same as close-old. With it,
        every release tag read as a fresh onboarding (tdm: 27.6% -> 70.1%)."""
        self._finding(self._test(branch_tag="v1.0.57"), created=TODAY - timedelta(days=9))
        self._finding(self._test(branch_tag="v1.0.58"), created=TODAY - timedelta(days=3))
        db.session.commit()

        totals = self._flow()['totals']
        self.assertEqual((totals['onboarding'], totals['new']), (1, 1))

    def test_a_second_service_is_its_own_stream(self):
        self._finding(self._test(service="api"), created=TODAY - timedelta(days=9))
        self._finding(self._test(service="worker"), created=TODAY - timedelta(days=3))
        db.session.commit()

        self.assertEqual(self._flow()['totals']['onboarding'], 2)

    def test_duplicates_are_neither_new_nor_onboarding(self):
        t = self._test()
        self._finding(t, created=TODAY - timedelta(days=4))
        self._finding(t, created=TODAY - timedelta(days=4), duplicate=True)
        db.session.commit()

        totals = self._flow()['totals']
        self.assertEqual(totals['onboarding'] + totals['new'], 1)

    # -- closures ------------------------------------------------------------

    def test_orphan_sweep_closures_are_not_technical_fixes(self):
        t = self._test()
        fixed = self._finding(t, created=TODAY - timedelta(days=30))
        retired = self._finding(t, created=TODAY - timedelta(days=30))
        self._close(fixed, TODAY - timedelta(days=5))
        self._close(retired, TODAY - timedelta(days=5), orphan=True)
        db.session.commit()

        totals = self._flow()['totals']
        self.assertEqual(totals['technical_fix'], 1)
        self.assertEqual(totals['orphan_closed'], 1)

    def test_a_false_positive_is_a_decision_not_a_fix(self):
        t = self._test()
        f = self._finding(t, created=TODAY - timedelta(days=30))
        self._close(f, TODAY - timedelta(days=5))
        f.false_p = True
        self._event(f, 'false_positive', TODAY - timedelta(days=5))
        db.session.commit()

        totals = self._flow()['totals']
        self.assertEqual(totals['technical_fix'], 0)
        self.assertEqual(totals['false_positive'], 1)

    def test_decisions_and_reopenings_count_once_per_finding_per_bucket(self):
        t = self._test()
        f = self._finding(t, created=TODAY - timedelta(days=30))
        g = self._finding(t, created=TODAY - timedelta(days=30))
        day = TODAY - timedelta(days=3)
        self._event(f, 'reopened', day)
        self._event(f, 'reopened', day)
        self._event(g, 'ra_expired_reopened', day)
        self._event(g, 'risk_accepted', TODAY - timedelta(days=1))
        db.session.commit()

        totals = self._flow()['totals']
        self.assertEqual(totals['reopened'], 2)
        self.assertEqual(totals['risk_accepted'], 1)

    # -- net, window, card == chart -------------------------------------------

    def test_net_leaves_out_onboarding_and_orphan_closures(self):
        baseline = self._test()
        for _ in range(4):
            self._finding(baseline, created=TODAY - timedelta(days=10))
        later = self._test()
        self._finding(later, created=TODAY - timedelta(days=2))
        self._finding(later, created=TODAY - timedelta(days=2))
        old = self._finding(baseline, created=TODAY - timedelta(days=60))
        self._close(old, TODAY - timedelta(days=1))
        orphan = self._finding(baseline, created=TODAY - timedelta(days=60))
        self._close(orphan, TODAY - timedelta(days=1), orphan=True)
        db.session.commit()

        totals = self._flow()['totals']
        # new 2 - technical_fix 1; onboarding 4 (plus the two 60-day-old rows,
        # outside the window) and the orphan closure are reported, not netted.
        self.assertEqual(totals['net'], 1)

    def test_totals_are_the_sum_of_the_chart_series(self):
        t = self._test()
        for days_ago in (12, 7, 7, 1):
            self._finding(t, created=TODAY - timedelta(days=days_ago))
        f = self._finding(self._test(), created=TODAY - timedelta(days=6))
        self._close(f, TODAY - timedelta(days=2))
        db.session.commit()

        flow = self._flow()
        self.assertEqual(flow['granularity'], 'day')
        self.assertEqual(len(flow['labels']), 14)
        for name in SERIES:
            self.assertEqual(flow['totals'][name], sum(flow['series'][name]), name)

    def test_rows_outside_the_window_are_not_counted(self):
        t = self._test()
        self._finding(t, created=START - timedelta(days=1))
        late = self._finding(t, created=START - timedelta(days=40))
        self._close(late, START - timedelta(days=1))
        db.session.commit()

        totals = self._flow()['totals']
        self.assertEqual(sum(totals[n] for n in SERIES), 0)

    def test_a_long_window_is_bucketed_by_iso_week(self):
        t = self._test()
        self._finding(t, created=TODAY - timedelta(days=50))
        db.session.commit()

        flow = compute_flow(db.session, TODAY - timedelta(days=89), TODAY,
                            project_ids=[self.project.id])
        self.assertEqual(flow['granularity'], 'week')
        self.assertTrue(all(label.startswith('W') for label in flow['labels']))
        self.assertEqual(flow['totals']['onboarding'], 1)

    # -- filters --------------------------------------------------------------

    def test_severity_narrows_every_series(self):
        t = self._test()
        self._finding(t, created=TODAY - timedelta(days=5), severity="Critical")
        self._finding(t, created=TODAY - timedelta(days=5), severity="Low")
        fixed_low = self._finding(t, created=TODAY - timedelta(days=40), severity="Low")
        self._close(fixed_low, TODAY - timedelta(days=1))
        reopened_low = self._finding(t, created=TODAY - timedelta(days=40), severity="Low")
        self._event(reopened_low, 'reopened', TODAY - timedelta(days=1))
        db.session.commit()

        critical = self._flow(severity="Critical")['totals']
        self.assertEqual(critical['onboarding'], 1)
        self.assertEqual((critical['technical_fix'], critical['reopened']), (0, 0))
        low = self._flow(severity="Low")['totals']
        self.assertEqual((low['onboarding'], low['technical_fix'], low['reopened']), (1, 1, 1))

    def test_an_empty_scope_sees_nothing_and_none_sees_everything(self):
        self._finding(self._test(), created=TODAY - timedelta(days=5))
        db.session.commit()

        self.assertEqual(self._flow(project_ids=[])['totals']['onboarding'], 0)
        self.assertEqual(self._flow(project_ids=[self.other_project.id])['totals']['onboarding'], 0)
        self.assertEqual(self._flow(project_ids=None)['totals']['onboarding'], 1)

    def test_environment_scope(self):
        other_env = NativeEnvironment(name="Development", product_id=self.project.id)
        db.session.add(other_env); db.session.flush()
        self._finding(self._test(), created=TODAY - timedelta(days=5))
        self._finding(self._test(env=other_env), created=TODAY - timedelta(days=5))
        db.session.commit()

        self.assertEqual(self._flow(environment_id=other_env.id)['totals']['onboarding'], 1)
        self.assertEqual(self._flow()['totals']['onboarding'], 2)


    # -- the project table --------------------------------------------------------

    def test_group_rows_add_up_to_the_totals_and_sort_worst_first(self):
        other_env = NativeEnvironment(name="Development", product_id=self.other_project.id)
        db.session.add(other_env); db.session.flush()
        t = self._test(); self._finding(t, created=TODAY - timedelta(days=12))
        later = self._test()
        for _ in range(3):
            self._finding(later, created=TODAY - timedelta(days=2))
        o = self._test(env=other_env); self._finding(o, created=TODAY - timedelta(days=12))
        fixed = self._finding(self._test(env=other_env), created=TODAY - timedelta(days=5))
        self._close(fixed, TODAY - timedelta(days=1))
        db.session.commit()

        ids = [self.project.id, self.other_project.id]
        rows = compute_flow_by_group(db.session, START, TODAY, project_ids=ids)
        totals = compute_flow(db.session, START, TODAY, project_ids=ids)['totals']
        for name in SERIES + ('net',):
            self.assertEqual(sum(r[name] for r in rows), totals[name], name)
        self.assertEqual([r['name'] for r in rows], ['flow-api', 'flow-other'])
        self.assertEqual(rows[0]['net'], 3)
        self.assertEqual(rows[1]['mttr_median_days'], 4.4)  # 4 days + 9h

    def test_group_by_environment(self):
        t = self._test(); self._finding(t, created=TODAY - timedelta(days=3))
        db.session.commit()
        rows = compute_flow_by_group(db.session, START, TODAY, project_ids=[self.project.id],
                                     group_by='environment')
        self.assertEqual([r['name'] for r in rows], ['Tag Release'])

    def test_rising_risk_ignores_onboarding(self):
        """The Program tab's Rising Risk counted every finding discovered in the
        window, so onboarding a scanner read as rising risk."""
        baseline = self._test()
        for _ in range(10):
            self._finding(baseline, created=TODAY - timedelta(days=3), severity="Critical")
        db.session.commit()
        self.assertEqual(rising_risk(db.session, START, TODAY, project_ids=[self.project.id]), [])

        later = self._test()
        self._finding(later, created=TODAY - timedelta(days=2), severity="High")
        self._finding(later, created=TODAY - timedelta(days=2), severity="Low")
        prev = self._test()
        # One High in the previous 14-day window.
        self._finding(prev, created=START - timedelta(days=3), severity="High")
        db.session.commit()
        rising = rising_risk(db.session, START, TODAY, project_ids=[self.project.id])
        self.assertEqual(rising, [])  # 1 High now vs 1 High before: not rising
        self._finding(later, created=TODAY - timedelta(days=1), severity="Critical")
        db.session.commit()
        rising = rising_risk(db.session, START, TODAY, project_ids=[self.project.id])
        self.assertEqual([(r['name'], r['previous'], r['new']) for r in rising], [('flow-api', 1, 2)])

    def test_rising_risk_windows_adjoin_without_overlap(self):
        """The current and previous windows share no day (was MET-04's rule for
        the Program tab's Rising Risk, carried over when it moved to Flow)."""
        baseline = self._test()
        self._finding(baseline, created=START - timedelta(days=60))
        later = self._test()
        self._finding(later, created=START)                        # first day of the current window
        self._finding(later, created=START - timedelta(days=1))    # last day of the previous one
        db.session.commit()
        self.assertEqual(rising_risk(db.session, START, TODAY, project_ids=[self.project.id]), [])
        self._finding(later, created=TODAY)
        db.session.commit()
        rising = rising_risk(db.session, START, TODAY, project_ids=[self.project.id])
        self.assertEqual([(r['previous'], r['new']) for r in rising], [(1, 2)])

    # -- MTTR ------------------------------------------------------------------

    def test_mttr_excludes_orphan_closures(self):
        t = self._test()
        quick = self._finding(t, created=TODAY - timedelta(days=4), severity="High")
        self._close(quick, TODAY - timedelta(days=2))          # 2 days + 9h
        slow = self._finding(t, created=TODAY - timedelta(days=10), severity="Low")
        self._close(slow, TODAY - timedelta(days=4))           # 6 days + 9h
        retired = self._finding(t, created=TODAY - timedelta(days=300), severity="High")
        self._close(retired, TODAY - timedelta(days=1), orphan=True)
        db.session.commit()

        mttr = self._mttr()
        self.assertEqual(mttr['overall']['count'], 2)
        self.assertAlmostEqual(mttr['overall']['median'], 4.4, places=1)
        self.assertEqual(mttr['by_severity']['high']['count'], 1)
        self.assertEqual(self._mttr(severity='Low')['overall']['count'], 1)

    def _mttr(self, **kw):
        return compute_mttr(db.session, START, TODAY, project_ids=[self.project.id], **kw)

    # -- SLA outcomes ------------------------------------------------------------

    def _sla_on(self, *severities):
        for sev in ('Critical', 'High', 'Medium', 'Low'):
            row = db.session.query(SLAInstanceConfig).filter_by(severity=sev).first()
            if row is None:
                row = SLAInstanceConfig(severity=sev, days=30)
                db.session.add(row)
            row.enabled = sev in severities
        db.session.flush()

    def test_sla_outcomes_count_only_passed_deadlines(self):
        self._sla_on('High', 'Critical')
        t = self._test()
        due = TODAY - timedelta(days=5)
        on_time = self._finding(t, created=TODAY - timedelta(days=30), sla_expiration_date=due)
        self._close(on_time, due)
        late = self._finding(t, created=TODAY - timedelta(days=30), sla_expiration_date=due)
        self._close(late, due + timedelta(days=1))
        self._finding(t, created=TODAY - timedelta(days=30), sla_expiration_date=due)   # still open
        self._finding(t, created=TODAY - timedelta(days=30), sla_expiration_date=TODAY + timedelta(days=3))  # not due
        self._finding(t, created=TODAY - timedelta(days=30), sla_expiration_date=due, false_p=True, active=False)
        self._finding(t, created=TODAY - timedelta(days=30), sla_expiration_date=due, severity="Low")  # policy off
        retired = self._finding(t, created=TODAY - timedelta(days=30), sla_expiration_date=due)
        self._close(retired, due, orphan=True)
        db.session.commit()

        out = compute_sla_outcomes(db.session, START, TODAY, project_ids=[self.project.id], today=TODAY)
        self.assertEqual(out['overall'], {'due': 3, 'met': 1, 'missed': 2, 'rate': 33.3})
        self.assertEqual(out['by_severity']['low']['due'], 0)

    # -- MTQ-01: Flow count consistency, bucket independence, idempotent deduplication --

    def test_mtq01_repeated_real_events_daily_weekly_table_exact_match(self):
        """MTQ-01: Multiple genuine reopenings of the same finding across days
        must produce identical totals in daily chart, weekly chart, and project table."""
        t = self._test()
        f = self._finding(t, created=TODAY - timedelta(days=25))
        # Initial closure 13 days ago
        self._close(f, TODAY - timedelta(days=13))
        self._event(f, 'mitigated', TODAY - timedelta(days=13))
        # First genuine reopen 10 days ago (inside 13-day window)
        self._event(f, 'reopened', TODAY - timedelta(days=10))
        # Closed again 7 days ago
        self._close(f, TODAY - timedelta(days=7))
        self._event(f, 'mitigated', TODAY - timedelta(days=7))
        # Second genuine reopen 3 days ago (inside window, different day and week)
        self._event(f, 'reopened', TODAY - timedelta(days=3))
        db.session.commit()

        # 1. Daily chart
        daily = compute_flow(db.session, START, TODAY, project_ids=[self.project.id], granularity='day')
        # 2. Weekly chart
        weekly = compute_flow(db.session, START, TODAY, project_ids=[self.project.id], granularity='week')
        # 3. Project table
        table_rows = compute_flow_by_group(db.session, START, TODAY, project_ids=[self.project.id])

        self.assertEqual(daily['totals']['reopened'], 2)
        self.assertEqual(sum(daily['series']['reopened']), 2)
        self.assertEqual(weekly['totals']['reopened'], 2)
        self.assertEqual(sum(weekly['series']['reopened']), 2)
        self.assertEqual(sum(r['reopened'] for r in table_rows), 2)
        self.assertEqual(daily['totals']['reopened'], sum(r['reopened'] for r in table_rows))

    def test_mtq01_idempotent_duplicate_events_ignored_separated_from_genuine_reopen(self):
        """MTQ-01: Consecutive identical events without an intervening state change
        are idempotent duplicates and must not be counted as a second transition."""
        t = self._test()
        f = self._finding(t, created=TODAY - timedelta(days=20))
        self._close(f, TODAY - timedelta(days=15))
        # Genuine reopen on day 10
        day10 = TODAY - timedelta(days=10)
        self._event(f, 'reopened', day10)
        # Idempotent repeat on day 10 (same day)
        self._event(f, 'reopened', day10)
        # Idempotent repeat on day 8 (different day, but still no intervening closure)
        self._event(f, 'reopened', TODAY - timedelta(days=8))
        db.session.commit()

        flow = compute_flow(db.session, START, TODAY, project_ids=[self.project.id])
        table_rows = compute_flow_by_group(db.session, START, TODAY, project_ids=[self.project.id])

        self.assertEqual(flow['totals']['reopened'], 1)
        self.assertEqual(sum(flow['series']['reopened']), 1)
        self.assertEqual(sum(r['reopened'] for r in table_rows), 1)

    def test_mtq01_ra_expired_and_reaccepted_consistency(self):
        """MTQ-01: Risk acceptance expiration followed by re-acceptance
        are genuine transitions into different states, counting exactly once each."""
        t = self._test()
        f = self._finding(t, created=TODAY - timedelta(days=20))
        # RA on day 12
        self._event(f, 'risk_accepted', TODAY - timedelta(days=12))
        # Idempotent RA duplicate on day 11
        self._event(f, 'risk_accepted', TODAY - timedelta(days=11))
        # RA expired (reopened) on day 7
        self._event(f, 'ra_expired_reopened', TODAY - timedelta(days=7))
        # Re-accepted on day 3
        self._event(f, 'risk_accepted', TODAY - timedelta(days=3))
        db.session.commit()

        flow = compute_flow(db.session, START, TODAY, project_ids=[self.project.id])
        table_rows = compute_flow_by_group(db.session, START, TODAY, project_ids=[self.project.id])

        self.assertEqual(flow['totals']['risk_accepted'], 2)  # day 12 and day 3
        self.assertEqual(flow['totals']['reopened'], 1)       # day 7
        self.assertEqual(sum(r['risk_accepted'] for r in table_rows), 2)
        self.assertEqual(sum(r['reopened'] for r in table_rows), 1)

    def test_sla_outcome_freeze_across_sessions_prevents_edit_rewrite(self):
        """MTQ-06: Frozen SLA outcomes in closed periods are durable across sessions
        and immune to subsequent edits to severity, SLA deadline, or false_p."""
        self._sla_on('High', 'Critical')
        t = self._test()
        f = self._finding(t, created=TODAY - timedelta(days=25), severity="High",
                          sla_expiration_date=TODAY - timedelta(days=8))
        self._close(f, TODAY - timedelta(days=10))
        self._event(f, 'mitigated', TODAY - timedelta(days=10))
        db.session.commit()

        pid = self.project.id
        fid = f.id

        # Freeze outcomes as of TODAY (freezes deadlines through yesterday)
        recorded = freeze_sla_outcomes(db.session, today=TODAY)
        self.assertGreaterEqual(recorded, 1)

        # Clear session to ensure separate transaction/session
        db.session.remove()

        kw = dict(project_ids=[pid], severity='High', today=TODAY)
        closed_end = TODAY - timedelta(days=6)
        before = compute_sla_outcomes(db.session, START, closed_end, **kw)
        self.assertEqual(before['overall']['due'], 1)
        self.assertEqual(before['overall']['met'], 1)

        # Mutate finding fields in a new session
        f_mut = db.session.get(NativeFinding, fid)
        f_mut.severity = 'Critical'
        f_mut.sla_expiration_date = TODAY + timedelta(days=10)
        f_mut.false_p = True
        db.session.commit()
        db.session.remove()

        # Query again in fresh session
        after = compute_sla_outcomes(db.session, START, closed_end, **kw)
        self.assertEqual(after['overall'], before['overall'])
        self.assertEqual(after['by_severity']['high'], before['by_severity']['high'])

    def test_sla_outcome_freeze_idempotent_and_watermark_advances(self):
        """MTQ-06: freeze_sla_outcomes advances watermark and is idempotent."""
        self._sla_on('High')
        t = self._test()
        self._finding(t, created=TODAY - timedelta(days=20), severity="High",
                      sla_expiration_date=TODAY - timedelta(days=10))
        db.session.commit()

        # First run on day -5 -> freezes through day -6
        first_today = TODAY - timedelta(days=5)
        rec1 = freeze_sla_outcomes(db.session, today=first_today)
        self.assertGreaterEqual(rec1, 1)

        wm = db.session.get(NativeSlaOutcomeWatermark, 1)
        self.assertIsNotNone(wm)
        self.assertEqual(wm.frozen_through, first_today - timedelta(days=1))
        self.assertEqual(wm.first_frozen_on, first_today)

        # Re-running on same date is a no-op (idempotent)
        rec2 = freeze_sla_outcomes(db.session, today=first_today)
        self.assertEqual(rec2, 0)
        wm = db.session.get(NativeSlaOutcomeWatermark, 1)
        self.assertEqual(wm.frozen_through, first_today - timedelta(days=1))

        # Advancing to TODAY advances watermark to yesterday
        rec3 = freeze_sla_outcomes(db.session, today=TODAY)
        wm = db.session.get(NativeSlaOutcomeWatermark, 1)
        self.assertEqual(wm.frozen_through, TODAY - timedelta(days=1))

    def test_sla_outcome_freeze_source_classification(self):
        """MTQ-06: First run marks past deadlines 'reconstructed'; delayed run marks missed ones 'late'."""
        self._sla_on('High')
        t = self._test()
        # f1 deadline 10 days ago (reconstructed on first run)
        f1 = self._finding(t, created=TODAY - timedelta(days=20), severity="High",
                           sla_expiration_date=TODAY - timedelta(days=10))
        # f2 deadline yesterday (frozen on time)
        f2 = self._finding(t, created=TODAY - timedelta(days=20), severity="High",
                           sla_expiration_date=TODAY - timedelta(days=1))
        db.session.commit()

        freeze_sla_outcomes(db.session, today=TODAY)

        o1 = db.session.query(NativeSlaOutcome).filter_by(finding_id=f1.id).one()
        o2 = db.session.query(NativeSlaOutcome).filter_by(finding_id=f2.id).one()
        self.assertEqual(o1.source, 'reconstructed')
        self.assertEqual(o2.source, 'frozen')

        # Add f3 with deadline at TODAY + 1 day
        f3 = self._finding(t, created=TODAY - timedelta(days=10), severity="High",
                           sla_expiration_date=TODAY + timedelta(days=1))
        db.session.commit()

        # Simulate job delayed until TODAY + 4 days (missed days are late)
        delayed_today = TODAY + timedelta(days=4)
        freeze_sla_outcomes(db.session, today=delayed_today)
        o3 = db.session.query(NativeSlaOutcome).filter_by(finding_id=f3.id).one()
        self.assertEqual(o3.source, 'late')

    def test_sla_outcomes_live_calculation_after_watermark(self):
        """MTQ-06: Deadlines past the watermark are computed live and flagged provisional if lagging."""
        self._sla_on('High')
        t = self._test()
        # Freeze up to day -5 (watermark = day -6)
        freeze_sla_outcomes(db.session, today=TODAY - timedelta(days=5))

        # f1 is before watermark; f2 is after watermark (live)
        self._finding(t, created=TODAY - timedelta(days=20), severity="High",
                      sla_expiration_date=TODAY - timedelta(days=10))
        self._finding(t, created=TODAY - timedelta(days=20), severity="High",
                      sla_expiration_date=TODAY - timedelta(days=2))
        db.session.commit()

        res = compute_sla_outcomes(db.session, START, TODAY - timedelta(days=1),
                                   project_ids=[self.project.id], today=TODAY)
        self.assertGreaterEqual(res['overall']['due'], 1)
        self.assertIsNotNone(res['history']['frozen_through'])
        self.assertIsNotNone(res['history']['provisional_from'])

    def test_period_comparison_scoped_lifecycle_telemetry(self):
        """R3-F05: compute_period_comparison checks data sufficiency against scoped lifecycle telemetry."""
        other_env = NativeEnvironment(name="Other Env", product_id=self.other_project.id)
        db.session.add(other_env); db.session.flush()
        t_a = self._test()
        t_b = self._test(env=other_env)
        f_a = self._finding(t_a, created=TODAY - timedelta(days=10))
        self._event(f_a, 'created', TODAY - timedelta(days=10))
        # Project B has a finding but NO lifecycle events
        self._finding(t_b, created=TODAY - timedelta(days=15))
        db.session.commit()

        # Scope project B: no lifecycle events -> insufficient prior data
        comp_b = compute_period_comparison(db.session, TODAY - timedelta(days=7), TODAY - timedelta(days=1),
                                           project_ids=[self.other_project.id], today=TODAY)
        self.assertFalse(comp_b['data_sufficiency']['is_sufficient'])
        self.assertIsNone(comp_b['data_sufficiency']['earliest_date'])
        self.assertIsNotNone(comp_b['data_sufficiency']['warning'])

        # Scope project A: earliest event is TODAY - 10d
        comp_a_insuf = compute_period_comparison(db.session, TODAY - timedelta(days=12), TODAY - timedelta(days=5),
                                                 project_ids=[self.project.id], today=TODAY)
        self.assertFalse(comp_a_insuf['data_sufficiency']['is_sufficient'])
        self.assertEqual(comp_a_insuf['data_sufficiency']['earliest_date'], TODAY - timedelta(days=10))

        # Scope project A with window whose prior window is >= day -10
        comp_a_suf = compute_period_comparison(db.session, TODAY - timedelta(days=5), TODAY - timedelta(days=2),
                                               project_ids=[self.project.id], today=TODAY)
        self.assertTrue(comp_a_suf['data_sufficiency']['is_sufficient'])
        self.assertIsNone(comp_a_suf['data_sufficiency']['warning'])


if __name__ == '__main__':
    unittest.main()
