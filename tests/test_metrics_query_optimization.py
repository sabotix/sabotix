"""Tests for MET-03: PostgreSQL aggregations, query optimization, and memory reduction.

Ensures that SQL aggregates for aging, summary stats, tool distribution, and team queries
produce correct results without hydrating tens of thousands of ORM objects into Python memory.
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
    NativeTest, NativeFinding, NativeScanTool, NativeTeam, NativeProjectTeam
)
from services.findings_service import FindingsService
from services.analytics import get_global_stats
from tests import pg_support


class TestMetricsQueryOptimization(unittest.TestCase):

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
            self.admin = User(id="admin-opt-user", name="Admin Opt", email="admin-opt@test.local")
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
        prod_type = NativeProduct(name="Enterprise Portfolio")
        db.session.add(prod_type)
        db.session.flush()

        project1 = NativeProject(name="core-service", prod_type_id=prod_type.id)
        project2 = NativeProject(name="web-frontend", prod_type_id=prod_type.id)
        db.session.add_all([project1, project2])
        db.session.flush()

        env1 = NativeEnvironment(name="Production", product_id=project1.id)
        env2 = NativeEnvironment(name="Staging", product_id=project2.id)
        db.session.add_all([env1, env2])
        db.session.flush()

        tool_sast = NativeScanTool(name="Semgrep SAST")
        tool_sca = NativeScanTool(name="Trivy SCA")
        db.session.add_all([tool_sast, tool_sca])
        db.session.flush()

        test1 = NativeTest(environment_id=env1.id, scan_tool_id=tool_sast.id)
        test2 = NativeTest(environment_id=env2.id, scan_tool_id=tool_sca.id)
        db.session.add_all([test1, test2])
        db.session.flush()

        # Ages are measured against the UTC date; a local date.today() is a day
        # ahead between local midnight and 03:00 (+03), and every age came out one short.
        today = datetime.now(timezone.utc).date()

        # Active finding in env1, age 10 days (bucket 0-30), Critical
        f1 = NativeFinding(
            test_id=test1.id, title="SQLi", severity="Critical",
            date=today - timedelta(days=10), active=True,
            mitigated=None, false_p=False, duplicate=False,
            out_of_scope=False, risk_accepted=False, verified=True
        )
        # Active finding in env1, age 45 days (bucket 30-60), High
        f2 = NativeFinding(
            test_id=test1.id, title="XSS", severity="High",
            date=today - timedelta(days=45), active=True,
            mitigated=None, false_p=False, duplicate=False,
            out_of_scope=False, risk_accepted=False, verified=False
        )
        # Active finding in env1, age 75 days (bucket 60-90), Medium
        f3 = NativeFinding(
            test_id=test1.id, title="CSRF", severity="Medium",
            date=today - timedelta(days=75), active=True,
            mitigated=None, false_p=False, duplicate=False,
            out_of_scope=False, risk_accepted=False, verified=False
        )
        # Active finding in env2, age 120 days (bucket 90+), Critical
        f4 = NativeFinding(
            test_id=test2.id, title="RCE", severity="Critical",
            date=today - timedelta(days=120), active=True,
            mitigated=None, false_p=False, duplicate=False,
            out_of_scope=False, risk_accepted=False, verified=True
        )
        # Inactive / mitigated finding
        f5 = NativeFinding(
            test_id=test1.id, title="Closed Vuln", severity="Low",
            date=today - timedelta(days=50), active=False,
            mitigated=today - timedelta(days=5), false_p=False, duplicate=False,
            out_of_scope=False, risk_accepted=False, verified=True
        )
        # False positive finding
        f6 = NativeFinding(
            test_id=test2.id, title="False Alarm", severity="Low",
            date=today - timedelta(days=20), active=True,
            mitigated=None, false_p=True, duplicate=False,
            out_of_scope=False, risk_accepted=False, verified=True
        )
        # Risk accepted finding
        f7 = NativeFinding(
            test_id=test1.id, title="Accepted Risk", severity="Low",
            date=today - timedelta(days=25), active=True,
            mitigated=None, false_p=False, duplicate=False,
            out_of_scope=False, risk_accepted=True, verified=True
        )

        db.session.add_all([f1, f2, f3, f4, f5, f6, f7])
        db.session.flush()

        from models.dashboard import AIReview
        r1 = AIReview(finding_id=f1.id, verdict='confirmed', status_type='false_p', user_email="ai@test.local", user_name="AI Bot")
        r2 = AIReview(finding_id=f4.id, verdict='flagged', status_type='risk_accepted', user_email="ai@test.local", user_name="AI Bot")
        db.session.add_all([r1, r2])

        # Seed teams for batch query test
        team1 = NativeTeam(name="Backend Team")
        team2 = NativeTeam(name="Frontend Team")
        db.session.add_all([team1, team2])
        db.session.flush()

        pt1 = NativeProjectTeam(team_id=team1.id, product_id=project1.id, access_level="member")
        pt2 = NativeProjectTeam(team_id=team2.id, product_id=project2.id, access_level="member")
        db.session.add_all([pt1, pt2])
        db.session.commit()

        return {
            'project1': project1,
            'project2': project2,
            'env1': env1,
            'env2': env2,
            'test1': test1,
            'test2': test2,
            'tool_sast': tool_sast,
            'tool_sca': tool_sca,
            'team1': team1,
            'team2': team2
        }

    def test_get_backlog_aging_sql_aggregate(self):
        fs = FindingsService(session=db.session)

        # Global active backlog aging
        aging = fs.get_backlog_aging()
        # Active findings: f1 (10d), f2 (45d), f3 (75d), f4 (120d) -> 4 total
        self.assertEqual(aging['active'], 4)
        self.assertEqual(aging['age_dist']['0-30'], 1)  # f1 (10d)
        self.assertEqual(aging['age_dist']['30-60'], 1)  # f2 (45d)
        self.assertEqual(aging['age_dist']['60-90'], 1)  # f3 (75d)
        self.assertEqual(aging['age_dist']['90+'], 1)  # f4 (120d)
        expected_avg = int((10 + 45 + 75 + 120) / 4)  # 62
        self.assertEqual(aging['avg_age'], expected_avg)

        # Filtered by project1
        aging_p1 = fs.get_backlog_aging(product_ids=[self.data['project1'].id])
        self.assertEqual(aging_p1['active'], 3)  # f1, f2, f3
        self.assertEqual(aging_p1['age_dist']['0-30'], 1)
        self.assertEqual(aging_p1['age_dist']['30-60'], 1)
        self.assertEqual(aging_p1['age_dist']['60-90'], 1)
        self.assertEqual(aging_p1['age_dist']['90+'], 0)
        expected_avg_p1 = int((10 + 45 + 75) / 3)  # 43
        self.assertEqual(aging_p1['avg_age'], expected_avg_p1)

        # Filtered by severity
        aging_crit = fs.get_backlog_aging(severity="Critical")
        self.assertEqual(aging_crit['active'], 2)  # f1 (10d), f4 (120d)
        self.assertEqual(aging_crit['age_dist']['0-30'], 1)
        self.assertEqual(aging_crit['age_dist']['90+'], 1)

        # Empty scope returns zeroed dict
        aging_empty = fs.get_backlog_aging(product_ids=[])
        self.assertEqual(aging_empty['active'], 0)
        self.assertEqual(aging_empty['avg_age'], 0)
        self.assertEqual(aging_empty['age_dist']['0-30'], 0)

    def test_get_findings_summary_stats(self):
        fs = FindingsService(session=db.session)

        stats = fs.get_findings_summary_stats()
        self.assertEqual(stats['active'], 4)
        self.assertEqual(stats['false_positive'], 1)
        self.assertEqual(stats['risk_accepted'], 1)
        self.assertEqual(stats['age_dist']['0-30'], 1)
        self.assertEqual(stats['age_dist']['30-60'], 1)
        self.assertEqual(stats['age_dist']['60-90'], 1)
        self.assertEqual(stats['age_dist']['90+'], 1)

        # Compare with get_global_stats
        products = fs.get_all_products()
        g_stats = get_global_stats(products, stats)
        self.assertEqual(g_stats['false_positive'], 1)
        self.assertEqual(g_stats['risk_accepted'], 1)
        self.assertEqual(g_stats['age_dist']['0-30'], 1)

        # Scoped to project2
        p2_stats = fs.get_findings_summary_stats(product_ids=[self.data['project2'].id])
        self.assertEqual(p2_stats['active'], 1)  # f4
        self.assertEqual(p2_stats['false_positive'], 1)  # f6
        self.assertEqual(p2_stats['risk_accepted'], 0)
        self.assertEqual(p2_stats['age_dist']['90+'], 1)

    def test_get_tool_distribution_sql_aggregate(self):
        fs = FindingsService(session=db.session)

        # Global tool distribution
        tool_dist = fs.get_tool_distribution()
        # Semgrep SAST has f1, f2, f3 -> 3 active
        # Trivy SCA has f4 -> 1 active
        self.assertEqual(tool_dist.get('Semgrep SAST'), 3)
        self.assertEqual(tool_dist.get('Trivy SCA'), 1)

        # Scoped to project1
        p1_dist = fs.get_tool_distribution(product_ids=[self.data['project1'].id])
        self.assertEqual(p1_dist.get('Semgrep SAST'), 3)
        self.assertNotIn('Trivy SCA', p1_dist)

        # Empty scope returns empty dict
        empty_dist = fs.get_tool_distribution(product_ids=[])
        self.assertEqual(empty_dist, {})

    def test_metrics_routes_render_with_optimized_queries(self):
        self.login_as(self.admin)

        for endpoint in ['/metrics/posture', '/metrics/flow', '/metrics/operations']:
            resp = self.client.get(endpoint)
            self.assertEqual(resp.status_code, 200)

    def test_get_all_products_scoped_query(self):
        fs = FindingsService(session=db.session)

        # Query all products
        all_prods = fs.get_all_products()
        self.assertEqual(len(all_prods), 2)

        # Query scoped to single project
        p1_prods = fs.get_all_products(product_ids=[self.data['project1'].id])
        self.assertEqual(len(p1_prods), 1)
        self.assertEqual(p1_prods[0]['info']['id'], self.data['project1'].id)

        # Empty product_ids returns empty list immediately with zero queries
        empty_prods = fs.get_all_products(product_ids=[])
        self.assertEqual(empty_prods, [])

    def test_get_cached_products_scoped(self):
        from routes.dashboard import get_cached_products
        from services.metrics_scope_service import MetricsScope

        # Scope allowing only project1
        scope_p1 = MetricsScope(allowed_project_ids=frozenset({self.data['project1'].id}))
        cached_p1 = get_cached_products(scope=scope_p1)
        self.assertEqual(len(cached_p1['products']), 1)
        self.assertEqual(cached_p1['products'][0]['info']['id'], self.data['project1'].id)

        # Scope with no access
        scope_no_access = MetricsScope(allowed_project_ids=frozenset())
        cached_empty = get_cached_products(scope=scope_no_access)
        self.assertEqual(cached_empty['products'], [])

        # Unrestricted scope (None) returns all products
        scope_admin = MetricsScope(allowed_project_ids=None)
        cached_admin = get_cached_products(scope=scope_admin)
        self.assertEqual(len(cached_admin['products']), 2)

    def test_get_trend_data_environment_scope(self):
        fs = FindingsService(session=db.session)

        # Global trend data (weeks=20 covers 140 days, so all 7 findings including 120d old f4)
        trend_all = fs.get_trend_data(weeks=20)
        total_new_all = sum(trend_all['datasets']['new'])
        self.assertEqual(total_new_all, 7)

        # Scoped to env1: f1, f2, f3, f5, f7 -> 5 findings
        trend_env1 = fs.get_trend_data(weeks=20, environment_id=self.data['env1'].id)
        total_new_env1 = sum(trend_env1['datasets']['new'])
        self.assertEqual(total_new_env1, 5)

        # Scoped to env2: f4, f6 -> 2 findings
        trend_env2 = fs.get_trend_data(weeks=20, environment_id=self.data['env2'].id)
        total_new_env2 = sum(trend_env2['datasets']['new'])
        self.assertEqual(total_new_env2, 2)

    def test_get_ai_review_stats_environment_scope(self):
        from services.analytics import get_ai_review_stats

        # Global AI review stats: r1 + r2 = 2
        ai_all = get_ai_review_stats(days=90)
        self.assertEqual(ai_all['total'], 2)

        # Scoped to env1 (f1 has r1): 1 review
        ai_env1 = get_ai_review_stats(days=90, environment_id=self.data['env1'].id)
        self.assertEqual(ai_env1['total'], 1)
        self.assertEqual(ai_env1['agree'], 1)

        # Scoped to env2 (f4 has r2): 1 review
        ai_env2 = get_ai_review_stats(days=90, environment_id=self.data['env2'].id)
        self.assertEqual(ai_env2['total'], 1)
        self.assertEqual(ai_env2['flagged'], 1)


if __name__ == '__main__':
    unittest.main()


