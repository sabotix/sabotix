"""Regression and functional tests for MET-02:
Metric Correctness, Tabs, and Drill-down Navigation.
"""

from tests import pg_support
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ["FLASK_SECRET_KEY"] = "test-secret"

from app import create_app
from models import db, User
from models.native import (
    NativeProduct, NativeProject, NativeEngagement, NativeEnvironment,
    NativeTest, NativeScanTool, NativeFinding,
)


def _utc_today():
    return datetime.now(timezone.utc).date()


class TestMetricsCorrectnessAndNavigation(unittest.TestCase):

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

        self.admin = User(id="admin-user", name="Admin", email="admin@test.local")
        self.admin.role = "admin"
        db.session.add(self.admin)

        self.normal_user = User(id="normal-user", name="Dev", email="dev@test.local")
        self.normal_user.role = "user"
        db.session.add(self.normal_user)
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def login_as(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id)
            sess['_fresh'] = True

    def _create_hierarchy(self, project_name="Project Alpha"):
        prod_type = NativeProduct(name=f"Portfolio {project_name}")
        db.session.add(prod_type)
        db.session.commit()

        project = NativeProject(name=project_name, prod_type_id=prod_type.id)
        db.session.add(project)
        db.session.commit()

        eng = NativeEngagement(product_id=project.id, name=f"{project_name} Eng")
        db.session.add(eng)
        db.session.commit()

        env = NativeEnvironment(project_id=eng.id, product_id=project.id, name="Production")
        db.session.add(env)
        db.session.commit()

        tool = db.session.query(NativeScanTool).filter_by(name="Trivy").first()
        if not tool:
            tool = NativeScanTool(name="Trivy")
            db.session.add(tool)
            db.session.commit()

        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title="Container Scan")
        db.session.add(test)
        db.session.commit()

        return prod_type, project, env, test

    def _finding(self, test, **kw):
        fields = dict(test_id=test.id, title="Finding", severity="High",
                      date=_utc_today() - timedelta(days=10), active=True, mitigated=None,
                      false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
                      verified=True)
        fields.update(kw)
        f = NativeFinding(**fields)
        db.session.add(f)
        db.session.commit()
        return f

    @staticmethod
    def _kpis(body):
        import re
        return dict(re.findall(
            r'<div class="u text-muted" style="font-size: 10px;">([^<]+)</div>\s*'
            r'<div class="m"[^>]*>\s*([\d,]+)\s*</div>', body))

    # 1. Trailing slash and routing correctness (the three pages, MCON-05)
    def test_trailing_slash_routes_return_ok(self):
        self.login_as(self.admin)
        for route in ('/metrics/posture', '/metrics/posture/', '/metrics/flow', '/metrics/flow/',
                      '/metrics/operations', '/metrics/operations/'):
            res = self.client.get(route)
            self.assertEqual(res.status_code, 200, f"Route {route} failed with {res.status_code}")
        for route in ('/metrics', '/metrics/', '/metrics/executive/', '/metrics/tools/'):
            self.assertEqual(self.client.get(route).status_code, 302, route)

    # 2. RBAC on the Operations page (was the SecOps tab)
    def test_non_admin_cannot_see_or_access_operations(self):
        self.login_as(self.normal_user)
        self.assertEqual(self.client.get('/metrics/operations').status_code, 403)
        body = self.client.get('/metrics/posture').data.decode()
        self.assertNotIn('/metrics/operations', body)

    def test_admin_can_see_and_access_operations(self):
        self.login_as(self.admin)
        self.assertEqual(self.client.get('/metrics/operations').status_code, 200)
        self.assertIn('/metrics/operations', self.client.get('/metrics/posture').data.decode())

    # 3. Honest numbers when there is nothing to count
    def test_zero_findings_shows_zero_not_a_compliance_rate(self):
        self._create_hierarchy("Empty Project")
        self.login_as(self.admin)
        body = self.client.get('/metrics/posture').data.decode()
        kpis = self._kpis(body)
        self.assertEqual((kpis['Open findings'], kpis['Past SLA']), ('0', '0'))
        self.assertNotIn(">100%<", body)

    def test_a_breach_is_counted_where_the_page_leads(self):
        from models.native import SLAInstanceConfig
        row = db.session.query(SLAInstanceConfig).filter_by(severity='High').first()
        if row is None:
            db.session.add(SLAInstanceConfig(severity='High', days=30, enabled=True))
        else:
            row.enabled = True
        _, _, _, test = self._create_hierarchy("Breached Project")
        self._finding(test, date=_utc_today() - timedelta(days=60),
                      sla_expiration_date=_utc_today() - timedelta(days=10))
        self.login_as(self.admin)
        body = self.client.get('/metrics/posture').data.decode()
        self.assertEqual(self._kpis(body)['Past SLA'], '1')

    def test_zero_closed_findings_shows_a_dash_for_time_to_fix(self):
        _, _, _, test = self._create_hierarchy("Unmitigated Project")
        self._finding(test)
        self.login_as(self.admin)
        body = self.client.get('/metrics/flow').data.decode()
        card = body[body.index('Time to fix'):body.index('SLA deadlines in the range')]
        self.assertIn('—', card)
        self.assertNotIn('0.0 d', card)

    # 4. The project table does not truncate at 15 (was the Program tab)
    def test_posture_table_lists_all_projects(self):
        for i in range(18):
            _, _, _, test = self._create_hierarchy(f"Product Number {i:02d}")
            self._finding(test)
        self.login_as(self.admin)
        body = self.client.get('/metrics/posture').data.decode()
        table = body[body.index('id="postureTable"'):]
        for i in range(18):
            self.assertIn(f"Product Number {i:02d}", table)

    # 5. Scoped drill-down links preserve query filters
    def test_drilldown_links_preserve_project_and_environment(self):
        _, project, env, test = self._create_hierarchy("Drilldown Target")
        self._finding(test)
        self.login_as(self.admin)
        res = self.client.get(f'/metrics/posture?product_id={project.id}&environment_id={env.id}')
        self.assertEqual(res.status_code, 200)
        body = res.data.decode()
        body = body[body.index('>Security Posture</h1>'):]   # the page, not the sidebar
        links = [h for h in __import__('re').findall(r'href="(/findings[^"]*)"', body)]
        self.assertTrue(links)
        for href in links:
            self.assertIn(f"product_id={project.id}", href)
            self.assertIn(f"environment_id={env.id}", href)

    def test_mtq08_drilldown_links_preserve_product_type_and_do_not_widen_to_other_portfolio(self):
        type_a, proj_a, _, test_a = self._create_hierarchy("Alpha Project")
        type_b, proj_b, _, test_b = self._create_hierarchy("Beta Project")
        # 2 findings in Alpha, 3 in Beta
        f_a1 = self._finding(test_a, title="Alpha Finding 1", severity="Critical")
        f_a2 = self._finding(test_a, title="Alpha Finding 2", severity="Critical")
        f_b1 = self._finding(test_b, title="Beta Finding 1", severity="Critical")
        f_b2 = self._finding(test_b, title="Beta Finding 2", severity="Critical")
        f_b3 = self._finding(test_b, title="Beta Finding 3", severity="Critical")

        self.login_as(self.admin)
        # Request Posture scoped to Portfolio Alpha
        res = self.client.get(f'/metrics/posture?product_type_id={type_a.id}')
        self.assertEqual(res.status_code, 200)
        body = res.data.decode()
        body = body[body.index('>Security Posture</h1>'):]
        links = [h for h in __import__('re').findall(r'href="(/findings[^"]*)"', body)]
        self.assertTrue(links, "Should find drilldown links on Posture page")
        for href in links:
            self.assertIn("product_type=", href)

        # Drill down into /findings using the scope
        res_findings = self.client.get(f'/findings?product_type={type_a.name}&severity=Critical')
        self.assertEqual(res_findings.status_code, 200)
        findings_body = res_findings.data.decode()
        self.assertIn("Alpha Finding 1", findings_body)
        self.assertIn("Alpha Finding 2", findings_body)
        # Must not widen to Beta!
        self.assertNotIn("Beta Finding 1", findings_body)
        self.assertNotIn("Beta Finding 2", findings_body)
        self.assertNotIn("Beta Finding 3", findings_body)

    def test_mtq08_unauthorized_user_cannot_widen_portfolio_or_project(self):
        from werkzeug.datastructures import MultiDict
        from routes.dashboard import read_finding_filters
        from models.native import NativeProjectMember

        type_a, proj_a, _, test_a = self._create_hierarchy("Permitted Project")
        type_b, proj_b, _, test_b = self._create_hierarchy("Forbidden Project")
        self._finding(test_a, title="Permitted Finding")
        self._finding(test_b, title="Forbidden Finding")

        # Grant access to proj_a only
        member = NativeProjectMember(user_id=str(self.normal_user.id), product_id=proj_a.id, access_level='developer')
        db.session.add(member)
        db.session.commit()

        # Querying unpermitted portfolio type_b must return 0 projects in product_ids
        filters = read_finding_filters(MultiDict({'product_type': type_b.name}), self.normal_user)
        self.assertEqual(filters['product_ids'], [])

        # Querying unpermitted project directly must result in empty product_ids
        filters_proj = read_finding_filters(MultiDict({'product_id': str(proj_b.id)}), self.normal_user)
        self.assertIsNone(filters_proj['product_id'])
        self.assertEqual(filters_proj['product_ids'], [])

        # Querying permitted portfolio type_a must return [proj_a.id]
        filters_ok = read_finding_filters(MultiDict({'product_type': type_a.name}), self.normal_user)
        self.assertEqual(filters_ok['product_ids'], [proj_a.id])

    def test_mtq08_operations_page_preserves_scope(self):
        type_a, proj_a, _, test_a = self._create_hierarchy("Ops Project A")
        self.login_as(self.admin)
        res = self.client.get(f'/metrics/operations?product_type_id={type_a.id}')
        self.assertEqual(res.status_code, 200)
        body = res.data.decode()
        # Verify triage link carries product_type
        import re
        triage_links = re.findall(r'href="(/findings\?[^"]*verified=false[^"]*)"', body)
        self.assertTrue(triage_links)
        self.assertIn(f"product_type={type_a.name}".replace(" ", "+"), triage_links[0])


if __name__ == '__main__':
    unittest.main()

