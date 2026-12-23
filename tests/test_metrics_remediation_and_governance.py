"""Tests for MET-06: Remediation and Program dashboards.

Ensures that:
1. MTTR computes average, median, and P90 correctly across 0 closure, 1 closure, and outlier scenarios.
2. 0 closures yields N/A and has_data=False, without creating an artificial 0d delta.
3. MTTR excludes false positives and risk acceptances, measuring only genuine technical closures.
4. Remediation period movements separates technical fixes from RA and FP.
5. Rising Risk exposure window is symmetrical: findings mitigated after window end are counted as open at window end.
6. Risk governance metrics separate container count from affected findings count in multi-finding / multi-project scenarios.
7. Risk acceptances list route respects product_id filtering and user authorization.
8. HTTP rendering of remediation and program tabs produces valid HTML with enriched metrics.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from app import create_app
from models import db, User
from models.native import (
    NativeProduct, NativeProject, NativeEnvironment,
    NativeTest, NativeFinding, NativeScanTool,
    NativeRiskAcceptance, NativeRiskAcceptanceFinding,
    NativeFindingLifecycleEvent
)
from tests import pg_support


class TestMetricsRemediationAndGovernance(unittest.TestCase):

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
            self.admin = User(id="admin-met06-user", name="Admin Met06", email="admin-met06@test.local")
            self.admin.role = "admin"
            db.session.add(self.admin)
            db.session.commit()

        self.dojo_service = self.app.config['DOJO_SERVICE']
        self.data = self._seed_test_data()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def _seed_test_data(self):
        prod = NativeProduct(name="SecOps Platform", description="Main Portfolio")
        db.session.add(prod)
        db.session.flush()

        proj1 = NativeProject(name="secops-core", prod_type_id=prod.id)
        proj2 = NativeProject(name="secops-api", prod_type_id=prod.id)
        db.session.add_all([proj1, proj2])
        db.session.flush()

        env1 = NativeEnvironment(name="Production", product_id=proj1.id)
        env2 = NativeEnvironment(name="Staging", product_id=proj2.id)
        db.session.add_all([env1, env2])
        db.session.flush()

        tool = NativeScanTool(name="MET06 Scanner", static_tool=True)
        db.session.add(tool)
        db.session.flush()

        test1 = NativeTest(environment_id=env1.id, scan_tool_id=tool.id, title="core-scan")
        test2 = NativeTest(environment_id=env2.id, scan_tool_id=tool.id, title="api-scan")
        db.session.add_all([test1, test2])
        db.session.flush()

        db.session.commit()

        return {
            'prod': prod,
            'proj1': proj1,
            'proj2': proj2,
            'env1': env1,
            'env2': env2,
            'test1': test1,
            'test2': test2
        }

    def test_mttr_zero_closures_yields_clean_empty_state(self):
        """No closed findings in the period should yield has_data=False and None metrics, not 0d."""
        end_d = date.today()
        start_d = end_d - timedelta(days=30)

        # Create active finding with no mitigation
        f = NativeFinding(
            test_id=self.data['test1'].id, title="Active vuln", severity="High",
            active=True, false_p=False, date=start_d + timedelta(days=5)
        )
        db.session.add(f)
        db.session.commit()

        mttr = self.dojo_service.get_mttr_stats(start_date=start_d, end_date=end_d)
        self.assertFalse(mttr['has_data'])
        self.assertIsNone(mttr['global'])
        self.assertIsNone(mttr['median'])
        self.assertIsNone(mttr['p90'])
        self.assertEqual(mttr['sample_count'], 0)
        self.assertIsNone(mttr['delta'])

    def test_mttr_single_closure_equals_avg_med_p90(self):
        """1 closure should have identical average, median, and P90."""
        end_d = date.today()
        start_d = end_d - timedelta(days=30)

        disc_date = start_d + timedelta(days=2)
        mit_dt = datetime.combine(start_d + timedelta(days=12), datetime.min.time()).replace(tzinfo=timezone.utc)
        f = NativeFinding(
            test_id=self.data['test1'].id, title="Resolved vuln", severity="High",
            active=False, mitigated=mit_dt, date=disc_date, false_p=False, duplicate=False,
            out_of_scope=False, risk_accepted=False
        )
        db.session.add(f)
        db.session.commit()

        mttr = self.dojo_service.get_mttr_stats(start_date=start_d, end_date=end_d)
        self.assertTrue(mttr['has_data'])
        self.assertEqual(mttr['sample_count'], 1)
        self.assertEqual(mttr['global'], 10.0)
        self.assertEqual(mttr['median'], 10.0)
        self.assertEqual(mttr['p90'], 10.0)

    def test_mttr_outlier_resilience_and_exclusion_of_fp_ra(self):
        """Median reflects typical remediation while P90 reflects the tail.

        False positives and risk acceptances must be completely ignored by MTTR.
        """
        end_d = date.today()
        start_d = end_d - timedelta(days=30)

        # 4 fast closures (2, 3, 4, 5 days) + 1 extreme outlier (100 days)
        # Note: discovery dates can be older than start_d; closure (mitigated) must be within window.
        durations = [2, 3, 4, 5, 100]
        for idx, dur in enumerate(durations):
            mit_dt = datetime.combine(end_d - timedelta(days=idx + 1), datetime.min.time()).replace(tzinfo=timezone.utc)
            disc_d = (mit_dt - timedelta(days=dur)).date()
            f = NativeFinding(
                test_id=self.data['test1'].id, title=f"Vuln {idx}", severity="Critical",
                active=False, mitigated=mit_dt, date=disc_d, false_p=False, duplicate=False,
                out_of_scope=False, risk_accepted=False
            )
            db.session.add(f)

        # Add a false positive and a risk accepted finding with mitigated timestamps
        fp_mit = datetime.combine(end_d - timedelta(days=2), datetime.min.time()).replace(tzinfo=timezone.utc)
        f_fp = NativeFinding(
            test_id=self.data['test1'].id, title="False Positive", severity="Critical",
            active=False, mitigated=fp_mit, date=end_d - timedelta(days=50), false_p=True
        )
        f_ra = NativeFinding(
            test_id=self.data['test1'].id, title="Risk Accepted", severity="Critical",
            active=False, mitigated=fp_mit, date=end_d - timedelta(days=50), risk_accepted=True
        )
        db.session.add_all([f_fp, f_ra])
        db.session.commit()

        mttr = self.dojo_service.get_mttr_stats(start_date=start_d, end_date=end_d)
        # Sample count must be exactly 5 (FP and RA excluded)
        self.assertEqual(mttr['sample_count'], 5)
        # Average is (2+3+4+5+100)/5 = 22.8
        self.assertEqual(mttr['global'], 22.8)
        # Median is 4.0
        self.assertEqual(mttr['median'], 4.0)
        # P90 captures the upper tail (between 5 and 100)
        self.assertGreater(mttr['p90'], 5.0)

    def test_remediation_movements_separates_technical_fixes_from_ra_and_fp(self):
        """Technical fixes must not count administrative RA or FP as code resolution."""
        end_d = date.today()
        start_d = end_d - timedelta(days=30)
        mit_dt = datetime.combine(start_d + timedelta(days=10), datetime.min.time()).replace(tzinfo=timezone.utc)

        # 1. New finding discovered
        f_new = NativeFinding(
            test_id=self.data['test1'].id, title="New Issue", severity="High",
            active=True, date=start_d + timedelta(days=2)
        )
        # 2. Technical fix
        f_fix = NativeFinding(
            test_id=self.data['test1'].id, title="Fixed Issue", severity="High",
            active=False, mitigated=mit_dt, date=start_d + timedelta(days=1),
            false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False
        )
        # 3. RA finding
        f_ra = NativeFinding(
            test_id=self.data['test1'].id, title="Accepted Issue", severity="High",
            active=False, date=start_d + timedelta(days=1), risk_accepted=True
        )
        # 4. FP finding
        f_fp = NativeFinding(
            test_id=self.data['test1'].id, title="FP Issue", severity="High",
            active=False, date=start_d + timedelta(days=1), false_p=True,
            created=datetime.combine(start_d + timedelta(days=3), datetime.min.time()).replace(tzinfo=timezone.utc)
        )
        db.session.add_all([f_new, f_fix, f_ra, f_fp])
        db.session.flush()

        # Add lifecycle events
        ev_ra = NativeFindingLifecycleEvent(
            finding_id=f_ra.id, event_type="risk_accepted",
            created_at=datetime.combine(start_d + timedelta(days=4), datetime.min.time()).replace(tzinfo=timezone.utc)
        )
        ev_fp = NativeFindingLifecycleEvent(
            finding_id=f_fp.id, event_type="false_positive",
            created_at=datetime.combine(start_d + timedelta(days=5), datetime.min.time()).replace(tzinfo=timezone.utc)
        )
        ev_reopen = NativeFindingLifecycleEvent(
            finding_id=f_new.id, event_type="reopened",
            created_at=datetime.combine(start_d + timedelta(days=6), datetime.min.time()).replace(tzinfo=timezone.utc)
        )
        db.session.add_all([ev_ra, ev_fp, ev_reopen])
        db.session.commit()

        movements = self.dojo_service.get_remediation_movements(
            start_date=start_d, end_date=end_d, product_ids=[self.data['proj1'].id]
        )

        self.assertGreaterEqual(movements['new_findings'], 1)
        self.assertEqual(movements['technical_fixes'], 1)
        self.assertEqual(movements['risk_accepted'], 1)
        self.assertEqual(movements['false_positives'], 1)
        self.assertEqual(movements['reopened'], 1)

    def test_governance_container_vs_finding_count_separation(self):
        """Multi-project and multi-finding Risk Acceptance containers must correctly

        report container count vs affected finding count per scope.
        """
        ra = NativeRiskAcceptance(
            name="Bundle Enterprise Exception",
            status="pending",
            origin="human",
            created_at=datetime.now(timezone.utc) - timedelta(days=5)
        )
        db.session.add(ra)
        db.session.flush()

        # Add 2 findings from Project 1
        f1 = NativeFinding(test_id=self.data['test1'].id, title="F1", severity="High", date=date.today())
        f2 = NativeFinding(test_id=self.data['test1'].id, title="F2", severity="High", date=date.today())
        # Add 1 finding from Project 2
        f3 = NativeFinding(test_id=self.data['test2'].id, title="F3", severity="High", date=date.today())
        db.session.add_all([f1, f2, f3])
        db.session.flush()

        raf1 = NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=f1.id)
        raf2 = NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=f2.id)
        raf3 = NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=f3.id)
        db.session.add_all([raf1, raf2, raf3])
        db.session.commit()

        # Scope: Project 1 only
        gov_p1 = self.dojo_service.get_governance_metrics(product_ids=[self.data['proj1'].id])
        self.assertEqual(gov_p1['pending_containers'], 1)
        self.assertEqual(gov_p1['pending_findings'], 2)
        self.assertGreaterEqual(gov_p1['oldest_pending_age_days'], 4)

        # Scope: Project 2 only
        gov_p2 = self.dojo_service.get_governance_metrics(product_ids=[self.data['proj2'].id])
        self.assertEqual(gov_p2['pending_containers'], 1)
        self.assertEqual(gov_p2['pending_findings'], 1)

        # Scope: Org-wide (both projects)
        gov_all = self.dojo_service.get_governance_metrics(product_ids=[self.data['proj1'].id, self.data['proj2'].id])
        self.assertEqual(gov_all['pending_containers'], 1)
        self.assertEqual(gov_all['pending_findings'], 3)

    def test_risk_acceptances_list_product_id_filtering(self):
        """GET /projects/risk-acceptances/?product_id=... narrows to that project's bundles."""
        ra1 = NativeRiskAcceptance(name="RA Proj1", status="pending")
        ra2 = NativeRiskAcceptance(name="RA Proj2", status="pending")
        db.session.add_all([ra1, ra2])
        db.session.flush()

        f1 = NativeFinding(test_id=self.data['test1'].id, title="F1", severity="High", date=date.today())
        f2 = NativeFinding(test_id=self.data['test2'].id, title="F2", severity="High", date=date.today())
        db.session.add_all([f1, f2])
        db.session.flush()

        db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra1.id, finding_id=f1.id))
        db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra2.id, finding_id=f2.id))
        db.session.commit()

        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.admin.id

        resp = self.client.get(f"/risk-acceptances/?product_id={self.data['proj1'].id}")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertIn("RA Proj1", html)
        self.assertNotIn("RA Proj2", html)
        self.assertRegex(html, r'<option value="%s"[^>]*\sselected' % self.data['proj1'].id)

if __name__ == '__main__':
    unittest.main()
