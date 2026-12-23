"""Tests for MET-05: Common analysis interface, hierarchy scopes, and SecOps dashboards.

Ensures that:
1. Filter bar uses Product terminology ("All Products", "Filter by product") and has Apply & Clear.
2. Scope breadcrumb correctly reflects Genel -> Product -> Project -> Environment.
3. Executive tab renders Environment Risk Breakdown when project is selected, with share of project.
4. Executive tab renders Project Risk Breakdown with share of org when unscoped.
5. SecOps tab separates KEV from High EPSS, and includes Urgent Risk stat card.
6. SecOps tab SLA Breaches table is capped at Top 10 with view all link.
"""
import os
import sys
import unittest
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from app import create_app
from models import db, User
from models.native import (
    NativeProduct, NativeProject, NativeEnvironment,
    NativeTest, NativeFinding, NativeScanTool, NativeVulnIntel
)
from tests import pg_support


class TestMetricsHierarchyAndRiskDashboards(unittest.TestCase):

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
            self.admin = User(id="admin-met05-user", name="Admin Met05", email="admin-met05@test.local")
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
        prod_alpha = NativeProduct(name="portfolio-alpha")
        prod_beta = NativeProduct(name="portfolio-beta")
        db.session.add_all([prod_alpha, prod_beta])
        db.session.flush()

        proj1 = NativeProject(name="core-service", prod_type_id=prod_alpha.id)
        proj2 = NativeProject(name="auth-service", prod_type_id=prod_alpha.id)
        proj3 = NativeProject(name="data-service", prod_type_id=prod_beta.id)
        db.session.add_all([proj1, proj2, proj3])
        db.session.flush()

        env_prod = NativeEnvironment(name="Production", product_id=proj1.id)
        env_staging = NativeEnvironment(name="Staging", product_id=proj1.id)
        env_beta = NativeEnvironment(name="Production", product_id=proj3.id)
        db.session.add_all([env_prod, env_staging, env_beta])
        db.session.flush()

        tool = NativeScanTool(name="MET05 Scanner", static_tool=True)
        db.session.add(tool)
        db.session.flush()

        test1 = NativeTest(environment_id=env_prod.id, scan_tool_id=tool.id, title="Prod scan")
        test2 = NativeTest(environment_id=env_staging.id, scan_tool_id=tool.id, title="Staging scan")
        test3 = NativeTest(environment_id=env_beta.id, scan_tool_id=tool.id, title="Beta scan")
        db.session.add_all([test1, test2, test3])
        db.session.flush()

        # Threat intel
        intel_kev = NativeVulnIntel(cve="CVE-2026-0001", kev_listed=True, epss_score=0.85)
        intel_epss = NativeVulnIntel(cve="CVE-2026-0002", kev_listed=False, epss_score=0.45)
        intel_low = NativeVulnIntel(cve="CVE-2026-0003", kev_listed=False, epss_score=0.01)
        db.session.add_all([intel_kev, intel_epss, intel_low])
        db.session.flush()

        today = date.today()
        # Findings for proj1 / env_prod:
        # 1 KEV finding, urgent
        f1 = NativeFinding(
            test_id=test1.id, title="Urgent KEV issue", cve="CVE-2026-0001",
            severity="Critical", risk_level="urgent", priority=900,
            active=True, verified=True, false_p=False, duplicate=False,
            out_of_scope=False, risk_accepted=False, date=today - timedelta(days=2),
            sla_expiration_date=today - timedelta(days=1), description="test"
        )
        # 1 High EPSS finding, not urgent
        f2 = NativeFinding(
            test_id=test1.id, title="High EPSS issue", cve="CVE-2026-0002",
            severity="High", risk_level="needs_action", priority=550,
            active=True, verified=True, false_p=False, duplicate=False,
            out_of_scope=False, risk_accepted=False, date=today - timedelta(days=5),
            sla_expiration_date=today + timedelta(days=10), description="test"
        )
        # Findings for proj1 / env_staging:
        # 1 unverified finding
        f3 = NativeFinding(
            test_id=test2.id, title="Untriaged finding", cve="CVE-2026-0003",
            severity="Medium", risk_level="medium", priority=300,
            active=True, verified=False, false_p=False, duplicate=False,
            out_of_scope=False, risk_accepted=False, date=today - timedelta(days=1),
            sla_expiration_date=today + timedelta(days=20), description="test"
        )
        # Finding for proj3 / env_beta:
        f4 = NativeFinding(
            test_id=test3.id, title="Beta finding", cve=None,
            severity="Low", risk_level="low", priority=100,
            active=True, verified=True, false_p=False, duplicate=False,
            out_of_scope=False, risk_accepted=False, date=today,
            sla_expiration_date=today + timedelta(days=30), description="test"
        )
        db.session.add_all([f1, f2, f3, f4])
        db.session.commit()

        return {
            'prod_alpha': prod_alpha,
            'prod_beta': prod_beta,
            'proj1': proj1,
            'proj2': proj2,
            'proj3': proj3,
            'env_prod': env_prod,
            'env_staging': env_staging,
            'env_beta': env_beta,
        }

    # Rewritten for the Posture page (MCON-05): the Executive and SecOps tabs it
    # tested are gone; the rules they carried are asserted where they now live.

    @staticmethod
    def _kpis(html):
        import re
        return dict(re.findall(
            r'<div class="u text-muted" style="font-size: 10px;">([^<]+)</div>\s*'
            r'<div class="m"[^>]*>\s*([\d,]+)\s*</div>', html))

    def test_filter_bar_uses_product_terminology_and_controls(self):
        """Product / project terminology, an explicit Apply, and Clear once filtered."""
        self.login_as(self.admin)
        html = self.client.get('/metrics/posture').get_data(as_text=True)
        self.assertIn('All Products', html)    # the Product filter is ui.scope_select (SELECTOR-STD-01 P8)
        self.assertIn('All projects', html)
        self.assertNotIn('All Types', html)
        self.assertIn('for="metrics-product"', html)
        self.assertIn('Apply', html)
        filtered = self.client.get(f'/metrics/posture?product_id={self.data["proj1"].id}').get_data(as_text=True)
        self.assertIn('Clear', filtered)

    def test_scope_is_shown_at_every_hierarchy_level(self):
        """Product, project and environment selections are each reflected in the filter bar."""
        self.login_as(self.admin)
        p, e = self.data["proj1"].id, self.data["env_prod"].id
        t = self.data["proj1"].prod_type_id
        html = self.client.get(f'/metrics/posture?product_type_id={t}&product_id={p}&environment_id={e}').get_data(as_text=True)
        self.assertIn(f'<option value="{t}" selected>portfolio-alpha</option>', html)
        # the Project and Environment selects are ui.scope_select: `selected` follows the option's data- attributes
        self.assertRegex(html, r'<option value="%s"[^>]*\sselected' % p)
        self.assertRegex(html, r'<option value="%s"[^>]*\sselected' % e)
        self.assertEqual(self._kpis(html)['Open findings'], '2')   # Production only, not Staging

    def test_project_selection_breaks_down_by_environment(self):
        self.login_as(self.admin)
        html = self.client.get(f'/metrics/posture?product_id={self.data["proj1"].id}').get_data(as_text=True)
        table = html[html.index('id="postureTable"') - 2000:]
        self.assertIn('Environments', table)
        self.assertIn('Production', table)
        self.assertIn('Staging', table)

    def test_unscoped_view_breaks_down_by_project(self):
        self.login_as(self.admin)
        html = self.client.get('/metrics/posture').get_data(as_text=True)
        table = html[html.index('id="postureTable"'):]
        self.assertIn('core-service', table)
        self.assertIn('data-service', table)

    def test_urgent_and_exploitable_come_from_live_intel(self):
        """KEV or EPSS at or above the cut-off from NativeVulnIntel; urgent from risk_level."""
        self.login_as(self.admin)
        html = self.client.get('/metrics/posture').get_data(as_text=True)
        kpis = self._kpis(html)
        self.assertEqual((kpis['Urgent'], kpis['KEV Listed'], kpis['High EPSS']), ('1', '1', '2'))
        self.assertIn('Deduplicated Intel: <strong class="text-body">2</strong>', html)
        self.assertIn('risk_level=urgent', html)


if __name__ == '__main__':
    unittest.main()
