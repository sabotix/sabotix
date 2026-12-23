"""Tests for MET-04: Historical data and period comparisons.

Ensures that:
1. get_historical_metrics supports product_ids via two-stage ProductSnapshot aggregation.
2. Short windows (days <= 30) are not silently truncated to 28 days.
3. get_trend_data supports days parameter with daily bucketing.
4. Tools tab historical chart reflects project scope, and environment scope is correctly flagged.
5. Previous comparison windows in Program tab are strictly non-overlapping.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from app import create_app
from models import db, User
from models.dashboard import SyncSnapshot, ProductSnapshot
from models.native import (
    NativeProduct, NativeProject, NativeEnvironment,
    NativeTest, NativeFinding, NativeScanTool, NativeFindingLifecycleEvent
)
from services.findings_service import FindingsService
from services.metrics_flow_service import compute_flow, compute_mttr, compute_sla_outcomes
from tests import pg_support


class TestMetricsHistoryAndPeriods(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        self.admin = User.query.filter_by(role="admin").first()
        if not self.admin:
            self.admin = User(id="admin-hist-user", name="Admin Hist", email="admin-hist@test.local")
            self.admin.role = "admin"
            db.session.add(self.admin)
            db.session.commit()

        self.data = self._seed_test_data()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def login_as(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id)
            sess['_fresh'] = True

    def _seed_test_data(self):
        prod_type = NativeProduct(name="Finance Portfolio")
        db.session.add(prod_type)
        db.session.flush()

        project1 = NativeProject(name="fin-gateway", prod_type_id=prod_type.id)
        project2 = NativeProject(name="fin-ledger", prod_type_id=prod_type.id)
        db.session.add_all([project1, project2])
        db.session.flush()

        env1 = NativeEnvironment(name="Production", product_id=project1.id)
        env2 = NativeEnvironment(name="Staging", product_id=project2.id)
        db.session.add_all([env1, env2])
        db.session.flush()

        tool = NativeScanTool(name="Semgrep")
        db.session.add(tool)
        db.session.flush()

        test1 = NativeTest(environment_id=env1.id, scan_tool_id=tool.id, scan_date=date.today())
        test2 = NativeTest(environment_id=env2.id, scan_tool_id=tool.id, scan_date=date.today())
        db.session.add_all([test1, test2])
        db.session.flush()

        today = date.today()

        # Seed findings across different dates within last 30 days
        f1 = NativeFinding(
            test_id=test1.id, title="SQLi", severity="Critical",
            date=today - timedelta(days=10), active=True,
            mitigated=None, false_p=False, duplicate=False,
            out_of_scope=False, risk_accepted=False, verified=True
        )
        f2 = NativeFinding(
            test_id=test1.id, title="XSS", severity="High",
            date=today - timedelta(days=5), active=False,
            mitigated=today - timedelta(days=2), false_p=False, duplicate=False,
            out_of_scope=False, risk_accepted=False, verified=True
        )
        f3 = NativeFinding(
            test_id=test2.id, title="RCE", severity="Critical",
            date=today - timedelta(days=15), active=True,
            mitigated=None, false_p=False, duplicate=False,
            out_of_scope=False, risk_accepted=False, verified=True
        )
        # Previous period finding (40 days ago)
        f4 = NativeFinding(
            test_id=test1.id, title="Info Leak", severity="High",
            date=today - timedelta(days=40), active=True,
            mitigated=None, false_p=False, duplicate=False,
            out_of_scope=False, risk_accepted=False, verified=True
        )
        db.session.add_all([f1, f2, f3, f4])
        db.session.flush()

        # Seed Snapshots
        now = datetime.now(timezone.utc)
        # Day -2 snapshot
        snap1 = SyncSnapshot(
            timestamp=now - timedelta(days=2),
            active_findings=25, critical_findings=5, high_findings=10,
            sla_breaches=2, total_findings=50, mitigated_findings=25
        )
        # Day -1 snapshot
        snap2 = SyncSnapshot(
            timestamp=now - timedelta(days=1),
            active_findings=30, critical_findings=6, high_findings=12,
            sla_breaches=3, total_findings=55, mitigated_findings=25
        )
        db.session.add_all([snap1, snap2])
        db.session.flush()

        # ProductSnapshots for snap1: p1 has 15 active (2 crit, 6 high, 1 breach), p2 has 10 active (3 crit, 4 high, 1 breach)
        ps1_p1 = ProductSnapshot(snapshot_id=snap1.id, product_id=project1.id, name="fin-gateway",
                                 active=15, critical=2, high=6, sla_breaches=1, total=30, mitigated=15)
        ps1_p2 = ProductSnapshot(snapshot_id=snap1.id, product_id=project2.id, name="fin-ledger",
                                 active=10, critical=3, high=4, sla_breaches=1, total=20, mitigated=10)

        # ProductSnapshots for snap2: p1 has 18 active (3 crit, 7 high, 2 breach), p2 has 12 active (3 crit, 5 high, 1 breach)
        ps2_p1 = ProductSnapshot(snapshot_id=snap2.id, product_id=project1.id, name="fin-gateway",
                                 active=18, critical=3, high=7, sla_breaches=2, total=35, mitigated=17)
        ps2_p2 = ProductSnapshot(snapshot_id=snap2.id, product_id=project2.id, name="fin-ledger",
                                 active=12, critical=3, high=5, sla_breaches=1, total=20, mitigated=8)

        db.session.add_all([ps1_p1, ps1_p2, ps2_p1, ps2_p2])
        db.session.commit()

        return {
            'project1': project1,
            'project2': project2,
            'env1': env1,
            'env2': env2,
        }

    def test_historical_metrics_scoped_by_product_ids(self):
        """Scoped get_historical_metrics uses ProductSnapshot and matches expected project totals."""
        fs = FindingsService(session=db.session)

        # Scoped to project 1 only
        p1_hist = fs.get_historical_metrics(days=7, product_ids=[self.data['project1'].id])
        self.assertEqual(len(p1_hist['labels']), 2)
        # Snap1 (day -2): active=15, crit=2, high=6, breach=1
        # Snap2 (day -1): active=18, crit=3, high=7, breach=2
        self.assertIn(15, p1_hist['active'])
        self.assertIn(18, p1_hist['active'])
        self.assertIn(2, p1_hist['critical'])
        self.assertIn(3, p1_hist['critical'])
        # SLA compliance: (15 - 1)/15 * 100 = 93%, (18 - 2)/18 * 100 = 88%
        self.assertEqual(len(p1_hist['sla_compliance']), 2)
        self.assertTrue(all(80 <= s <= 100 for s in p1_hist['sla_compliance']))

        # Scoped to both projects: should equal 15+10=25 and 18+12=30 active
        both_hist = fs.get_historical_metrics(days=7, product_ids=[self.data['project1'].id, self.data['project2'].id])
        self.assertIn(25, both_hist['active'])
        self.assertIn(30, both_hist['active'])

    def test_historical_metrics_unscoped_matches_sync_snapshot(self):
        """Unscoped get_historical_metrics queries SyncSnapshot directly."""
        fs = FindingsService(session=db.session)
        global_hist = fs.get_historical_metrics(days=7, product_ids=None)
        self.assertEqual(len(global_hist['labels']), 2)
        self.assertIn(25, global_hist['active'])
        self.assertIn(30, global_hist['active'])
        self.assertIn(5, global_hist['critical'])
        self.assertIn(6, global_hist['critical'])

    def test_daily_bucketing_for_30_days_no_truncation(self):
        """days=30 uses daily bucketing without truncating to 28 days."""
        fs = FindingsService(session=db.session)
        trend = fs.get_trend_data(days=30)
        # Trend data for days=30 should produce 31 labels (start_date to end_date inclusive)
        self.assertEqual(len(trend['labels']), 31)
        # Labels should be daily ('Sep 10' in English since I18N-06; the order follows the locale), not weekly ('W37 Sep')
        self.assertTrue(all(any(t.isdigit() for t in l.split()) and not l.startswith('W') for l in trend['labels']))
        # Total new findings within last 30 days: f1 (10d), f2 (5d), f3 (15d) -> 3 findings
        total_new = sum(trend['datasets']['new'])
        self.assertEqual(total_new, 3)
        # Closed findings within last 30 days: f2 (2d ago) -> 1 finding
        total_closed = sum(trend['datasets']['closed'])
        self.assertEqual(total_closed, 1)

    def test_trend_data_scoped_by_product(self):
        """get_trend_data narrows new/closed counts to scoped products."""
        fs = FindingsService(session=db.session)
        # Scoped to project 1: f1 (new), f2 (new, closed). f3 is on project 2.
        p1_trend = fs.get_trend_data(days=30, product_ids=[self.data['project1'].id])
        self.assertEqual(sum(p1_trend['datasets']['new']), 2)
        self.assertEqual(sum(p1_trend['datasets']['closed']), 1)

        # Scoped to project 2: f3 (new).
        p2_trend = fs.get_trend_data(days=30, product_ids=[self.data['project2'].id])
        self.assertEqual(sum(p2_trend['datasets']['new']), 1)
        self.assertEqual(sum(p2_trend['datasets']['closed']), 0)


class TestHistoricalFlowAndPeriodStability(unittest.TestCase):
    """MTQ-06: Historical Flow, MTTR, and SLA outcomes remain stable across periods."""

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        portfolio = NativeProduct(name="Stability Portfolio")
        db.session.add(portfolio)
        db.session.flush()

        self.project = NativeProject(name="stability-api", prod_type_id=portfolio.id)
        db.session.add(self.project)
        db.session.flush()

        self.env = NativeEnvironment(name="Production", product_id=self.project.id)
        db.session.add(self.env)
        db.session.flush()

        self.tool = NativeScanTool(name="Semgrep")
        db.session.add(self.tool)
        db.session.flush()

        self.test = NativeTest(
            environment_id=self.env.id,
            scan_tool_id=self.tool.id,
            title="Semgrep scan",
            service="backend",
            scan_date=date.today()
        )
        db.session.add(self.test)
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def test_subsequent_reopen_preserves_past_mitigation_and_flow(self):
        """A finding mitigated in Period 1 and reopened in Period 2 does not erase Period 1's fix."""
        today = date.today()
        p1_start = today - timedelta(days=30)
        p1_end = today - timedelta(days=15)
        p2_start = today - timedelta(days=14)
        p2_end = today

        # Finding created 40 days ago (prior to Period 1)
        f = NativeFinding(
            test_id=self.test.id,
            title="CVE-Past-Fix",
            severity="High",
            date=today - timedelta(days=40),
            active=True,
            false_p=False,
            duplicate=False,
            out_of_scope=False,
            risk_accepted=False,
            verified=True
        )
        db.session.add(f)
        db.session.flush()

        # Mitigated 20 days ago (during Period 1)
        mitig_time = datetime.combine(today - timedelta(days=20), datetime.min.time()) + timedelta(hours=10)
        f.active = False
        f.mitigated = mitig_time
        db.session.add(NativeFindingLifecycleEvent(
            finding_id=f.id,
            event_type='mitigated',
            created_at=mitig_time
        ))
        db.session.commit()

        # Reopened 5 days ago (during Period 2): state is now active=True, mitigated=None
        reopen_time = datetime.combine(today - timedelta(days=5), datetime.min.time()) + timedelta(hours=14)
        f.active = True
        f.mitigated = None
        db.session.add(NativeFindingLifecycleEvent(
            finding_id=f.id,
            event_type='reopened',
            created_at=reopen_time
        ))
        db.session.commit()

        # Period 1 must still record the technical fix
        flow_p1 = compute_flow(db.session, p1_start, p1_end, project_ids=[self.project.id])
        self.assertEqual(flow_p1['totals']['technical_fix'], 1,
                         "Period 1 technical_fix must remain 1 despite subsequent reopening")
        self.assertEqual(flow_p1['totals']['reopened'], 0)

        # Period 2 records the reopening
        flow_p2 = compute_flow(db.session, p2_start, p2_end, project_ids=[self.project.id])
        self.assertEqual(flow_p2['totals']['technical_fix'], 0)
        self.assertEqual(flow_p2['totals']['reopened'], 1)

    def test_mttr_measured_from_reopen_rather_than_initial_discovery(self):
        """MTTR measures from the latest reopen when reopened prior to mitigation."""
        today = date.today()
        # Created 60 days ago
        f = NativeFinding(
            test_id=self.test.id,
            title="CVE-Reopen-MTTR",
            severity="Critical",
            date=today - timedelta(days=60),
            active=False,
            mitigated=datetime.combine(today - timedelta(days=10), datetime.min.time()) + timedelta(hours=10),
            false_p=False,
            duplicate=False,
            out_of_scope=False,
            risk_accepted=False,
            verified=True
        )
        db.session.add(f)
        db.session.flush()

        # Reopen occurred 20 days ago
        reopen_time = datetime.combine(today - timedelta(days=20), datetime.min.time()) + timedelta(hours=10)
        db.session.add(NativeFindingLifecycleEvent(
            finding_id=f.id,
            event_type='reopened',
            created_at=reopen_time
        ))
        # Mitigation occurred 10 days ago
        mitig_time = datetime.combine(today - timedelta(days=10), datetime.min.time()) + timedelta(hours=10)
        db.session.add(NativeFindingLifecycleEvent(
            finding_id=f.id,
            event_type='mitigated',
            created_at=mitig_time
        ))
        db.session.commit()

        # Query MTTR for past 30 days
        mttr_data = compute_mttr(db.session, today - timedelta(days=30), today, project_ids=[self.project.id])
        self.assertIsNotNone(mttr_data)
        # Should be ~10 days (reopen 20d ago -> mitig 10d ago), not 50 days (initial discovery 60d ago)
        self.assertAlmostEqual(mttr_data['overall']['median'], 10.0, delta=1.0)

    def test_sla_outcomes_stable_after_reopen(self):
        """A finding mitigated before SLA expiration retains its 'met' outcome after reopening."""
        today = date.today()
        p1_start = today - timedelta(days=30)
        p1_end = today - timedelta(days=15)

        # Finding with SLA due 18 days ago (in Period 1)
        f = NativeFinding(
            test_id=self.test.id,
            title="CVE-SLA-Stability",
            severity="Critical",
            date=today - timedelta(days=25),
            sla_expiration_date=today - timedelta(days=18),
            active=True,
            mitigated=None,
            false_p=False,
            duplicate=False,
            out_of_scope=False,
            risk_accepted=False,
            verified=True
        )
        db.session.add(f)
        db.session.flush()

        # Mitigated at 20 days ago (prior to SLA expiration of 18 days ago)
        mitig_time = datetime.combine(today - timedelta(days=20), datetime.min.time()) + timedelta(hours=10)
        db.session.add(NativeFindingLifecycleEvent(
            finding_id=f.id,
            event_type='mitigated',
            created_at=mitig_time
        ))

        # Reopened at 5 days ago (after Period 1)
        reopen_time = datetime.combine(today - timedelta(days=5), datetime.min.time()) + timedelta(hours=10)
        db.session.add(NativeFindingLifecycleEvent(
            finding_id=f.id,
            event_type='reopened',
            created_at=reopen_time
        ))
        db.session.commit()

        # Compute SLA outcomes for Period 1
        outcomes = compute_sla_outcomes(db.session, p1_start, p1_end, project_ids=[self.project.id])
        self.assertEqual(outcomes['by_severity']['critical']['due'], 1)
        self.assertEqual(outcomes['by_severity']['critical']['met'], 1,
                         "SLA outcome must remain 'met' in historical period despite later reopening")


if __name__ == "__main__":
    unittest.main()

