"""PERF-4: the Flow page's heavy statements and the org-wide MTTR on /home and /brief come from a short shared cache.

Pinned here (services/flow_cache.py):
* the Flow page issues each heavy statement once per request (none with the same text and parameters twice);
* a second identical request issues none of them, and its numbers are the uncached page's numbers;
* two viewers with different scopes read their own entries, whichever came first;
* a committed change to a finding shows on the next request (the product aggregate's generation is in the key);
* the org-wide MTTR is cached per database, identical to the uncached value, and read by /home and /brief;
* nothing outside the Flow page and `/brief` (PERF-02-F4, tests/test_perf_02_f4_brief_cache.py) switches the cache on.
"""
import json
import os
import re
import sys
import unittest
from datetime import date, datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support, sql_counter
from app import create_app
from models import db, User
from models.native import (
    NativeProduct, NativeProject, NativeEnvironment, NativeTest, NativeScanTool, NativeFinding, NativeProjectMember,
)


def _heavy(statement, params):
    """The statements this module exists for: the flow counts (the UNION ALL over lifecycle events), the rising-risk
    pass (the onboarding set) and every percentile_cont pass."""
    return ('percentile_cont' in statement
            or ('UNION ALL' in statement and 'n_finding_lifecycle_event' in statement)
            or 'min(n_test_1.id)' in statement)


class FlowHomeBriefCacheTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.assertIsNotNone(self.app.config.get('CACHE'), 'this test needs the shared cache the app builds')
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        self.app.config['CACHE'].clear()

        self.admin = User(id="admin-pfhb", name="Admin", email="admin@pfhb.test"); self.admin.role = "admin"
        self.dev = User(id="dev-pfhb", name="Dev", email="dev@pfhb.test"); self.dev.role = "developer"
        db.session.add_all([self.admin, self.dev])
        portfolio = NativeProduct(name="Perf Portfolio"); db.session.add(portfolio); db.session.flush()
        self.alpha = NativeProject(name="alpha-api", prod_type_id=portfolio.id)
        self.beta = NativeProject(name="beta-web", prod_type_id=portfolio.id)
        db.session.add_all([self.alpha, self.beta]); db.session.flush()
        self.alpha_env = NativeEnvironment(name="Development", product_id=self.alpha.id)
        self.beta_env = NativeEnvironment(name="Development", product_id=self.beta.id)
        db.session.add_all([self.alpha_env, self.beta_env]); db.session.flush()
        self.tool = NativeScanTool(name="Trivy Scan"); db.session.add(self.tool); db.session.flush()

        today = date.today()
        base = self._test(self.alpha_env)
        for _ in range(20):
            self._f(base, today - timedelta(days=20), "Medium")
        later = self._test(self.alpha_env)
        self._f(later, today - timedelta(days=2), "High")
        self._f(later, today - timedelta(days=2), "High")
        self.fixed = self._f(later, today - timedelta(days=10), "Medium")
        self.fixed.active = False
        self.fixed.mitigated = datetime.combine(today - timedelta(days=1), datetime.min.time())
        beta_base = self._test(self.beta_env)
        for _ in range(4):
            self._f(beta_base, today - timedelta(days=3), "Low")
        beta_later = self._test(self.beta_env)
        self._f(beta_later, today - timedelta(days=1), "Critical")
        db.session.add(NativeProjectMember(product_id=self.beta.id, user_id=self.dev.id, access_level='developer'))
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def _test(self, env):
        t = NativeTest(environment_id=env.id, scan_tool_id=self.tool.id, title="Trivy", scan_date=date.today())
        db.session.add(t); db.session.flush()
        return t

    def _f(self, test, created, severity):
        f = NativeFinding(test_id=test.id, title=f"{severity} {created}", severity=severity, date=created,
                          active=True, false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False)
        db.session.add(f); db.session.flush()
        return f

    def _get(self, path, user=None):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str((user or self.admin).id); sess['_fresh'] = True
        with sql_counter.statements(db.engine, where=_heavy) as seen:
            res = self.client.get(path)
        self.assertEqual(res.status_code, 200, res.data[:300])
        return res.data.decode(), seen

    @staticmethod
    def _numbers(body):
        """Everything on the page that is a number: the cards, the chart data and the project table."""
        kpis = dict(re.findall(
            r'<div class="u text-muted" style="font-size: 10px;">([^<]+)</div>\s*'
            r'<div class="m"[^>]*>\s*([+\-\d,]+)\s*</div>', body))
        chart = json.loads(re.search(
            r'<script type="application/json" id="flowChartData">(.*?)</script>', body, re.S).group(1))
        start = body.index('id="flowTable"')
        table = body[start:body.index('</table>', start)]
        return kpis, chart, table

    # -- the flow page -------------------------------------------------------------------------------------

    def test_flow_page_issues_each_heavy_statement_once(self):
        _body, seen = self._get('/metrics/flow?days=30')
        self.assertGreaterEqual(len(seen), 4, 'the page ran no heavy statements; the test would prove nothing')
        calls = [(statement, repr(params)) for statement, params in seen.records]
        self.assertEqual(len(calls), len(set(calls)), 'the same statement with the same parameters ran twice')

    def test_a_second_identical_request_issues_none_of_them(self):
        first, cold = self._get('/metrics/flow?days=30')
        second, warm = self._get('/metrics/flow?days=30')
        self.assertGreaterEqual(len(cold), 4)
        self.assertEqual(len(warm), 0, warm.records)
        self.assertEqual(self._numbers(first), self._numbers(second))

    def test_cached_results_equal_the_uncached_page(self):
        cache = self.app.config['CACHE']
        for qs in ('?days=30', '?days=7', '?days=30&severity=High', '?days=90'):
            with self.subTest(qs=qs):
                cache.clear()
                self.app.config['CACHE'] = None
                try:
                    uncached, _ = self._get('/metrics/flow' + qs)
                finally:
                    self.app.config['CACHE'] = cache
                cold, _ = self._get('/metrics/flow' + qs)
                warm, issued = self._get('/metrics/flow' + qs)
                self.assertEqual(len(issued), 0)
                self.assertEqual(self._numbers(uncached), self._numbers(cold))
                self.assertEqual(self._numbers(uncached), self._numbers(warm))

    def test_two_viewers_with_different_scopes_get_their_own_results(self):
        # The admin sees both projects, the developer only beta; whichever reads first, neither gets the other's.
        admin_first, _ = self._get('/metrics/flow?days=30', self.admin)
        dev_body, dev_issued = self._get('/metrics/flow?days=30', self.dev)
        admin_kpis = self._numbers(admin_first)[0]
        dev_kpis = self._numbers(dev_body)[0]
        self.assertNotEqual(admin_kpis, dev_kpis)
        self.assertGreater(len(dev_issued), 0, 'the developer was served the admin entry')
        self.assertNotIn('alpha-api', self._numbers(dev_body)[2])
        self.assertIn('alpha-api', self._numbers(admin_first)[2])
        # and each, warm, still its own
        admin_again, admin_issued = self._get('/metrics/flow?days=30', self.admin)
        dev_again, dev_issued2 = self._get('/metrics/flow?days=30', self.dev)
        self.assertEqual((len(admin_issued), len(dev_issued2)), (0, 0))
        self.assertEqual(self._numbers(admin_again), self._numbers(admin_first))
        self.assertEqual(self._numbers(dev_again), self._numbers(dev_body))

    def test_scope_tokens(self):
        from services.flow_cache import scope_token
        self.assertEqual(scope_token([2, 1, 2], None, None), scope_token((1, 2), None, None))
        self.assertNotEqual(scope_token(None, None, None), scope_token([], None, None))
        self.assertNotEqual(scope_token([1], None, None), scope_token([1, 2], None, None))
        self.assertNotEqual(scope_token([1], None, None), scope_token([1], 5, None))
        self.assertNotEqual(scope_token([1], None, None), scope_token([1], None, 'High'))
        self.assertNotEqual(scope_token([1], None, 'High'), scope_token([1], None, ['High', 'Critical']))

    def test_the_window_and_the_grouping_are_in_the_key(self):
        from services import flow_cache
        calls = []
        scope = flow_cache.scope_token([1], None, None)
        with self.app.test_request_context('/'):
            flow_cache.enable()
            for parts in (['counts', 'a', date(2026, 1, 1), date(2026, 1, 7), scope],
                          ['counts', 'a', date(2026, 1, 1), date(2026, 1, 8), scope],
                          ['counts', 'b', date(2026, 1, 1), date(2026, 1, 7), scope]):
                flow_cache.shared_rows(db.session, 'counts', parts, lambda p=parts: calls.append(p) or [(1, 'x', 2)])
            self.assertEqual(len(calls), 3)
            flow_cache.shared_rows(db.session, 'counts', ['counts', 'a', date(2026, 1, 1), date(2026, 1, 7), scope],
                                   lambda: calls.append('again') or [])
            self.assertEqual(len(calls), 3)

    def test_a_committed_change_shows_on_the_next_request(self):
        before, _ = self._get('/metrics/flow?days=30')
        self._get('/metrics/flow?days=30')                     # warm
        later = self._test(self.alpha_env)
        self._f(later, date.today(), "High")
        db.session.commit()
        after, issued = self._get('/metrics/flow?days=30')
        self.assertGreater(len(issued), 0)
        self.assertEqual(int(self._numbers(after)[0]['New']), int(self._numbers(before)[0]['New']) + 1)

    def test_other_callers_of_the_flow_service_do_not_use_the_cache(self):
        """Everything but the two named pages (`/metrics/flow`, `/brief`) reads the tables every time."""
        from services.metrics_flow_service import compute_flow, compute_mttr
        end, start = date.today(), date.today() - timedelta(days=13)
        with self.app.test_request_context('/'):
            for fn in (compute_flow, compute_mttr):
                with sql_counter.statements(db.engine, where=_heavy) as first:
                    fn(db.session, start, end, project_ids=[self.alpha.id])
                with sql_counter.statements(db.engine, where=_heavy) as second:
                    fn(db.session, start, end, project_ids=[self.alpha.id])
                self.assertEqual(len(first), len(second), fn.__name__)
                self.assertGreater(len(second), 0, fn.__name__)

    # -- org-wide MTTR on /home and /brief -------------------------------------------------------------------

    def test_org_mttr_is_cached_and_identical(self):
        from services.flow_cache import org_mttr_stats
        service = self.app.config['DOJO_SERVICE']
        with self.app.test_request_context('/'):
            uncached = service.get_mttr_stats()
            with sql_counter.statements(db.engine, where=_heavy) as cold:
                first = org_mttr_stats(service)
            with sql_counter.statements(db.engine, where=_heavy) as warm:
                second = org_mttr_stats(service)
        self.assertEqual(first, uncached)
        self.assertEqual(second, uncached)
        self.assertEqual(len(cold), 2, 'the org-wide MTTR is two statements')
        self.assertEqual(len(warm), 0)
        self.assertTrue(first['has_data'])

    def test_org_mttr_key_is_per_database_and_generation_only(self):
        from services import flow_cache
        service = self.app.config['DOJO_SERVICE']
        cache = self.app.config['CACHE']
        with self.app.test_request_context('/'):
            key = flow_cache._key(cache, service.session, 'mttr-org', [])
            self.assertIn(':mttr-org:v1:', key)
            self.assertTrue(key.startswith('secops:'))
            # no viewer anywhere in it: the same key whoever is signed in
            self.assertEqual(key, flow_cache._key(cache, service.session, 'mttr-org', []))
        self.assertNotIn('admin-pfhb', key)
        self.assertNotIn('dev-pfhb', key)

    def test_org_mttr_follows_a_committed_change(self):
        from services.flow_cache import org_mttr_stats
        service = self.app.config['DOJO_SERVICE']
        with self.app.test_request_context('/'):
            before = org_mttr_stats(service)
            org_mttr_stats(service)
            extra = self._f(self._test(self.alpha_env), date.today() - timedelta(days=40), "High")
            extra.active = False
            extra.mitigated = datetime.combine(date.today() - timedelta(days=1), datetime.min.time())
            db.session.commit()
            after = org_mttr_stats(service)
            self.assertEqual(after, service.get_mttr_stats())
        self.assertEqual(after['sample_count'], before['sample_count'] + 1)

    def test_brief_and_home_read_the_org_mttr_from_the_cache(self):
        for path in ('/brief', '/home'):
            with self.subTest(path=path):
                self.app.config['CACHE'].clear()
                body, cold = self._get(path)
                with sql_counter.statements(db.engine, where=lambda s, p: 'percentile_cont' in s) as warm_seen:
                    with self.client.session_transaction() as sess:
                        sess['_user_id'] = str(self.admin.id); sess['_fresh'] = True
                    again = self.client.get(path)
                self.assertEqual(again.status_code, 200)
                self.assertEqual(len(warm_seen), 0, warm_seen.records)
                self.assertGreaterEqual(len(cold), 2)


if __name__ == '__main__':
    unittest.main()
