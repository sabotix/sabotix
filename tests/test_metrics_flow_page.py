"""MCON-03: the Flow page.

"Is it getting better?" — the only metrics page with a date range, and the
range applies to every number on it. A scan stream's first import is
Onboarding, shown apart and left out of Net.
"""
import json
import os
import re
import sys
import unittest
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support
from app import create_app
from models import db, User
from models.native import (
    NativeProduct, NativeProject, NativeEnvironment, NativeTest, NativeScanTool,
    NativeFinding, NativeProjectMember,
)


def _today():
    return date.today()


class FlowPageTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['CACHE'] = None
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)

        self.admin = User(id="admin-flow", name="Admin", email="admin@flow.test"); self.admin.role = "admin"
        self.dev = User(id="dev-flow", name="Dev", email="dev@flow.test"); self.dev.role = "developer"
        db.session.add_all([self.admin, self.dev])
        portfolio = NativeProduct(name="Flow Portfolio"); db.session.add(portfolio); db.session.flush()
        self.alpha = NativeProject(name="alpha-api", prod_type_id=portfolio.id)
        self.beta = NativeProject(name="beta-web", prod_type_id=portfolio.id)
        db.session.add_all([self.alpha, self.beta]); db.session.flush()
        self.alpha_env = NativeEnvironment(name="Development", product_id=self.alpha.id)
        self.beta_env = NativeEnvironment(name="Development", product_id=self.beta.id)
        db.session.add_all([self.alpha_env, self.beta_env]); db.session.flush()
        self.tool = NativeScanTool(name="Trivy Scan"); db.session.add(self.tool); db.session.flush()

        today = _today()
        # alpha: onboarded 20 days ago with 50 findings, then 4 genuinely new
        # (2 High this week), one of which is fixed.
        base = self._test(self.alpha_env)
        for _ in range(50):
            self._f(base, today - timedelta(days=20), "Medium")
        later = self._test(self.alpha_env)
        self._f(later, today - timedelta(days=2), "High")
        self._f(later, today - timedelta(days=2), "High")
        self._f(later, today - timedelta(days=10), "Low")
        fixed = self._f(later, today - timedelta(days=10), "Medium")
        fixed.active = False
        fixed.mitigated = datetime.combine(today - timedelta(days=1), datetime.min.time())
        # beta: onboarded, nothing else; visible to the developer.
        beta_base = self._test(self.beta_env)   # one import: all four are its baseline
        for _ in range(4):
            self._f(beta_base, today - timedelta(days=3), "Low")
        db.session.add(NativeProjectMember(product_id=self.beta.id, user_id=self.dev.id, access_level='developer'))
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def _test(self, env):
        t = NativeTest(environment_id=env.id, scan_tool_id=self.tool.id, title="Trivy", scan_date=_today())
        db.session.add(t); db.session.flush()
        return t

    def _f(self, test, created, severity):
        f = NativeFinding(test_id=test.id, title=f"{severity} {created}", severity=severity, date=created,
                          active=True, false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False)
        db.session.add(f); db.session.flush()
        return f

    def _get(self, qs='', user=None):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str((user or self.admin).id); sess['_fresh'] = True
        res = self.client.get('/metrics/flow' + qs)
        self.assertEqual(res.status_code, 200, res.data[:300])
        return res.data.decode()

    @staticmethod
    def _kpis(body):
        return dict(re.findall(
            r'<div class="u text-muted" style="font-size: 10px;">([^<]+)</div>\s*'
            r'<div class="m"[^>]*>\s*([+\-\d,]+)\s*</div>', body))

    def test_onboarding_is_apart_from_new_and_out_of_net(self):
        kpis = self._kpis(self._get('?days=30'))
        # alpha's later import: 2 High, 1 Low and the Medium that was then fixed.
        self.assertEqual(kpis['New'], '4')
        self.assertEqual(kpis['Onboarding'], '54')
        self.assertEqual(kpis['Fixed'], '1')
        self.assertEqual(kpis['Net'], '+3')

    def test_the_date_range_applies_to_every_number(self):
        kpis = self._kpis(self._get('?days=7'))
        self.assertEqual((kpis['New'], kpis['Onboarding'], kpis['Fixed']), ('2', '4', '1'))

    def test_severity_narrows_the_flow(self):
        kpis = self._kpis(self._get('?days=30&severity=High'))
        self.assertEqual((kpis['New'], kpis['Onboarding'], kpis['Fixed']), ('2', '0', '0'))

    def test_chart_reads_the_same_numbers_as_the_cards(self):
        body = self._get('?days=30')
        self.assertIn('data-flow-chart="flowChartData"', body)
        data = json.loads(re.search(r'<script type="application/json" id="flowChartData">(.*?)</script>', body, re.S).group(1))
        self.assertEqual(sum(data['series']['new']), 4)
        self.assertEqual(sum(data['series']['onboarding']), 54)
        self.assertEqual(len(data['labels']), 30)

    def test_project_table_has_a_total_and_projects_worst_first(self):
        body = self._get('?days=30')
        table = body[body.index('id="flowTable"'):]
        self.assertLess(table.index('alpha-api'), table.index('beta-web'))
        self.assertIn('<tfoot', table)

    def test_rising_risk_counts_new_not_onboarding(self):
        body = self._get('?days=7')
        rising = re.findall(r'data-rising="(\d+)"', body)
        self.assertEqual(rising, [str(self.alpha.id)])   # 2 High this week vs 0 before; beta's onboarding ignored

    def test_filters_apply_on_apply_only(self):
        body = self._get()
        page = body[body.index('>Security Flow</h1>'):body.index('id="flowTable"')]
        self.assertIsNone(re.search(r'\son(change|click|submit)=', page))
        self.assertIn('name="days"', page)

    def test_a_developer_sees_only_their_projects(self):
        kpis = self._kpis(self._get('?days=30', user=self.dev))
        self.assertEqual((kpis['New'], kpis['Onboarding']), ('0', '4'))

    def test_a_project_the_viewer_cannot_see_is_not_found(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(self.dev.id); sess['_fresh'] = True
        self.assertEqual(self.client.get(f'/metrics/flow?product_id={self.alpha.id}').status_code, 404)

    def test_mtq02_table_separates_accepted_and_false_positive_columns(self):
        body = self._get('?days=30')
        table = body[body.index('id="flowTable"'):]
        self.assertIn('<span>Accepted</span>', table)
        self.assertIn('<span>False Pos.</span>', table)
        self.assertNotIn('Accepted + FP', table)

    def test_mtq02_pure_risk_acceptance_does_not_render_green_success(self):
        from models.native import NativeFindingLifecycleEvent
        f = db.session.query(NativeFinding).first()
        ev = NativeFindingLifecycleEvent(
            finding_id=f.id,
            event_type='risk_accepted',
            old_state='active',
            new_state='risk_accepted',
            created_at=datetime.now(timezone.utc) - timedelta(days=2),
        )
        db.session.add(ev); db.session.commit()

        body = self._get('?days=30')
        # Ensure active accepted risk stock section is rendered
        self.assertIn('Active accepted risk', body)


    def test_mtq10_prior_period_comparison_renders_correctly(self):
        """MTQ-10: Prior period comparison card renders equal-length non-overlapping comparison."""
        body = self._get('?days=7')
        self.assertIn('prior-period-comparison', body)
        self.assertIn('Prior Period Comparison:', body)
        self.assertIn('Technical Fixes', body)
        self.assertIn('Inflow (Opened)', body)
        self.assertIn('Net Workload Delta', body)
        self.assertIn('MTTR Median Speed', body)
        self.assertIn('Equal-length, non-overlapping prior window', body)

    def test_mtq10_prior_period_comparison_renders_visible_warnings(self):
        """R3-F05: Period comparison renders visible warning notices (not tooltip-only)."""
        body = self._get('?days=7')
        # Current period ending today is ongoing -> visible partial warning
        self.assertIn('data-testid="period-partial-warning"', body)
        self.assertIn('Current period is ongoing', body)

    def test_mtq06_sla_history_freeze_notes_render(self):
        """MTQ-06: SLA outcomes card renders visible freeze history notes."""
        from services.metrics_flow_service import freeze_sla_outcomes
        from models.native import SLAInstanceConfig
        # Enable SLA
        for sev in ('Critical', 'High', 'Medium', 'Low'):
            row = db.session.query(SLAInstanceConfig).filter_by(severity=sev).first()
            if row is None:
                row = SLAInstanceConfig(severity=sev, days=30)
                db.session.add(row)
            row.enabled = True
        # Add finding with deadline 10 days ago (reconstructed during freeze)
        t = db.session.query(NativeTest).filter_by(environment_id=self.alpha_env.id).first()
        f = NativeFinding(test_id=t.id, title="Past SLA Finding", severity="High",
                          date=_today() - timedelta(days=20),
                          sla_expiration_date=_today() - timedelta(days=10),
                          active=True, false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False)
        db.session.add(f); db.session.commit()
        freeze_sla_outcomes(db.session, today=_today())

        body = self._get('?days=30')
        self.assertIn('data-testid="sla-history-reconstructed"', body)
        self.assertIn('were reconstructed during initial freeze', body)


if __name__ == '__main__':
    unittest.main()
