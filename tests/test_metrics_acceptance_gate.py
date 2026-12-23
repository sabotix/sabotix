"""Tests for MET-08: Acceptance, load, and performance gate.

Validates the closing handover items:
1. Madde 6 & 7: /risk-acceptances/ authorization boundary and enumeration prevention:
   - Non-admin + no product_id -> scoped strictly to user's permitted projects.
   - Non-admin + permitted product_id -> 200 OK, scoped to project.
   - Non-admin + unauthorized product_id -> 404 Not Found (no project name leak, enumeration-proof).
   - Non-admin + non-existent product_id -> 404 Not Found.
   - Admin + valid product_id -> 200 OK.
   - Admin + non-existent product_id -> 404 Not Found.
2. Madde 4: Active finding definition consistency:
   - Both get_backlog_aging() and get_findings_summary_stats() return identical 'active'
     (robust_active total) and 'active_with_date' (dated subset for aging).
   - Findings with date=None do not cause discrepancies between functions.
"""
import os
import sys
import re
import unittest
from datetime import date, datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from app import create_app
from models import db, User
from models.native import (
    NativeProduct, NativeProject, NativeEnvironment,
    NativeTest, NativeFinding, NativeScanTool,
    NativeRiskAcceptance, NativeRiskAcceptanceFinding,
    NativeProjectMember
)
from tests import pg_support


class TestMetricsAcceptanceGate(unittest.TestCase):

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

        try:
            self.admin = User.query.filter_by(role="admin").first()
            if not self.admin:
                self.admin = User(id="admin-gate-user", name="Admin Gate", email="admin-gate@test.local")
                self.admin.role = "admin"
                db.session.add(self.admin)
            self.dev_user = User(id="dev-gate-user", name="Dev Gate", email="dev-gate@test.local")
            self.dev_user.role = "user"
            db.session.add(self.dev_user)
            db.session.commit()

            self.dojo_service = self.app.config['DOJO_SERVICE']
            self.data = self._seed_test_data()
        except Exception:
            db.session.remove()
            raise

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def _seed_test_data(self):
        prod = NativeProduct(name="SecOps Portfolio")
        db.session.add(prod)
        db.session.flush()

        proj1 = NativeProject(name="Alpha Project", prod_type_id=prod.id)
        proj2 = NativeProject(name="Secret Beta Project", prod_type_id=prod.id)
        db.session.add_all([proj1, proj2])
        db.session.flush()

        # Grant dev_user access ONLY to proj1
        member = NativeProjectMember(product_id=proj1.id, user_id=self.dev_user.id, access_level="developer")
        db.session.add(member)

        env1 = NativeEnvironment(name="Production", product_id=proj1.id)
        env2 = NativeEnvironment(name="Staging", product_id=proj2.id)
        db.session.add_all([env1, env2])
        db.session.flush()

        tool = NativeScanTool(name="Semgrep SAST")
        db.session.add(tool)
        db.session.flush()

        test1 = NativeTest(environment_id=env1.id, scan_tool_id=tool.id, title="Test 1")
        test2 = NativeTest(environment_id=env2.id, scan_tool_id=tool.id, title="Test 2")
        db.session.add_all([test1, test2])
        db.session.flush()

        # Findings for proj1
        f1 = NativeFinding(test_id=test1.id, title="Vuln Alpha 1", severity="High",
                           date=date(2026, 9, 1), active=True, mitigated=None, false_p=False,
                           duplicate=False, out_of_scope=False, risk_accepted=False)
        f2 = NativeFinding(test_id=test1.id, title="Vuln Alpha Undated", severity="Medium",
                           date=None, active=True, mitigated=None, false_p=False,
                           duplicate=False, out_of_scope=False, risk_accepted=False)
        f3_ra = NativeFinding(test_id=test1.id, title="Vuln Alpha RA", severity="Low",
                              date=date(2026, 9, 5), active=True, mitigated=None, false_p=False,
                              duplicate=False, out_of_scope=False, risk_accepted=True)

        # Findings for proj2
        f4 = NativeFinding(test_id=test2.id, title="Vuln Beta 1", severity="Critical",
                           date=date(2026, 9, 10), active=True, mitigated=None, false_p=False,
                           duplicate=False, out_of_scope=False, risk_accepted=False)
        f5_ra = NativeFinding(test_id=test2.id, title="Vuln Beta RA", severity="High",
                              date=date(2026, 9, 12), active=True, mitigated=None, false_p=False,
                              duplicate=False, out_of_scope=False, risk_accepted=True)

        db.session.add_all([f1, f2, f3_ra, f4, f5_ra])
        db.session.flush()

        # Risk acceptances
        ra1 = NativeRiskAcceptance(name="RA Alpha Bundle", status="approved")
        ra2 = NativeRiskAcceptance(name="RA Secret Beta Bundle", status="pending")
        db.session.add_all([ra1, ra2])
        db.session.flush()

        db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra1.id, finding_id=f3_ra.id))
        db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra2.id, finding_id=f5_ra.id))
        db.session.commit()

        return {
            'prod': prod,
            'proj1': proj1,
            'proj2': proj2,
            'env1': env1,
            'env2': env2,
            'f1': f1,
            'f2': f2,
            'f3_ra': f3_ra,
            'f4': f4,
            'f5_ra': f5_ra,
            'ra1': ra1,
            'ra2': ra2,
        }

    def test_risk_acceptances_non_admin_permissions(self):
        """Validates Madde 6 & 7: Permission boundary and enumeration prevention for non-admin user."""
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.dev_user.id
            sess['_fresh'] = True

        # Case (a): Non-admin + no product_id -> shows only proj1 RA, does not show proj2 RA
        resp_unscoped = self.client.get("/risk-acceptances/")
        self.assertEqual(resp_unscoped.status_code, 200)
        html_unscoped = resp_unscoped.get_data(as_text=True)
        self.assertIn("RA Alpha Bundle", html_unscoped)
        self.assertNotIn("RA Secret Beta Bundle", html_unscoped)
        self.assertIsNone(re.search(r'<select[^>]*name="product_id"[^>]*>(?:(?!</select>).)*selected', html_unscoped, re.S))

        # Case (b): Non-admin + permitted product_id -> 200 OK, filtered by project
        resp_permitted = self.client.get(f"/risk-acceptances/?product_id={self.data['proj1'].id}")
        self.assertEqual(resp_permitted.status_code, 200)
        html_permitted = resp_permitted.get_data(as_text=True)
        self.assertIn("RA Alpha Bundle", html_permitted)
        self.assertRegex(html_permitted, r'<option value="%s"[^>]*\sselected' % self.data['proj1'].id)
        self.assertIn("Alpha Project", html_permitted)

        # Case (c): Non-admin + unauthorized product_id -> 404 Not Found (no leak of project name)
        resp_unauthorized = self.client.get(f"/risk-acceptances/?product_id={self.data['proj2'].id}")
        self.assertEqual(resp_unauthorized.status_code, 404)
        html_unauthorized = resp_unauthorized.get_data(as_text=True)
        self.assertNotIn("Secret Beta Project", html_unauthorized)
        self.assertNotRegex(html_unauthorized, r'<option value="%s"[^>]*\sselected' % self.data['proj2'].id)

        # Case (d): Non-admin + non-existent product_id -> 404 Not Found
        resp_nonexistent = self.client.get("/risk-acceptances/?product_id=999999")
        self.assertEqual(resp_nonexistent.status_code, 404)

    def test_risk_acceptances_admin_permissions(self):
        """Validates Madde 6 & 7: Permission boundary and enumeration prevention for admin user."""
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.admin.id)
            sess['_fresh'] = True

        # Case (e): Admin + any valid product_id -> 200 OK
        resp_admin = self.client.get(f"/risk-acceptances/?product_id={self.data['proj2'].id}")
        self.assertEqual(resp_admin.status_code, 200)
        html_admin = resp_admin.get_data(as_text=True)
        self.assertIn("RA Secret Beta Bundle", html_admin)
        self.assertRegex(html_admin, r'<option value="%s"[^>]*\sselected' % self.data['proj2'].id)
        self.assertIn("Secret Beta Project", html_admin)

        # Case (f): Admin + non-existent product_id -> 404 Not Found
        resp_admin_404 = self.client.get("/risk-acceptances/?product_id=999999")
        self.assertEqual(resp_admin_404.status_code, 404)

    def test_active_definition_consistency_between_aging_and_summary(self):
        """Validates Madde 4: get_backlog_aging and get_findings_summary_stats active definition."""
        fs = self.dojo_service

        # Global scope:
        # proj1 has f1 (dated active), f2 (undated active), f3_ra (risk_accepted=True)
        # proj2 has f4 (dated active), f5_ra (risk_accepted=True)
        # Total robust active: f1, f2, f4 = 3
        # Dated active: f1, f4 = 2
        aging_all = fs.get_backlog_aging()
        summary_all = fs.get_findings_summary_stats()

        self.assertEqual(aging_all['active'], 3)
        self.assertEqual(summary_all['active'], 3)
        self.assertEqual(aging_all['active_with_date'], 2)
        self.assertEqual(summary_all['active_with_date'], 2)
        self.assertEqual(aging_all['active'], summary_all['active'])

        # Verify bucket sum equals active_with_date and active includes undated findings (§3b-kalan)
        canonical_buckets = ["0-30", "30-60", "60-90", "90+"]
        bucket_sum_all = sum(aging_all['age_dist'][k] for k in canonical_buckets)
        self.assertEqual(bucket_sum_all, aging_all['active_with_date'])
        self.assertGreater(aging_all['active'], aging_all['active_with_date'])

        # Scoped to proj1:
        # Active total: f1, f2 = 2
        # Dated active: f1 = 1
        aging_p1 = fs.get_backlog_aging(product_ids=[self.data['proj1'].id])
        summary_p1 = fs.get_findings_summary_stats(product_ids=[self.data['proj1'].id])

        self.assertEqual(aging_p1['active'], 2)
        self.assertEqual(summary_p1['active'], 2)
        self.assertEqual(aging_p1['active_with_date'], 1)
        self.assertEqual(summary_p1['active_with_date'], 1)
        self.assertEqual(aging_p1['active'], summary_p1['active'])

        bucket_sum_p1 = sum(aging_p1['age_dist'][k] for k in canonical_buckets)
        self.assertEqual(bucket_sum_p1, aging_p1['active_with_date'])
        self.assertGreater(aging_p1['active'], aging_p1['active_with_date'])

        # Empty scope:
        aging_empty = fs.get_backlog_aging(product_ids=[])
        summary_empty = fs.get_findings_summary_stats(product_ids=[])

        self.assertEqual(aging_empty['active'], 0)
        self.assertEqual(summary_empty['active'], 0)
        self.assertEqual(aging_empty['active_with_date'], 0)
        self.assertEqual(summary_empty['active_with_date'], 0)
        self.assertEqual(sum(aging_empty['age_dist'][k] for k in canonical_buckets), 0)
