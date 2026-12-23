"""PERF-02-F4 (a)+(b): `/brief` reads the flow counts and the org-wide findings summary from the shared cache.

Production measured `/brief` at 1.8 s per open with nothing cached (a 256 MB `shared_buffers` against a 236 MB findings
heap, three full passes per open). Pinned here (services/flow_cache.py):
* a second render issues fewer SELECTs, none of the two heavy statements, and shows the same page;
* the cached page equals the page rendered with no cache at all;
* the roles that open `/brief` (admin, manager) share the one org-wide entry;
* a committed change (it moves the product aggregate's generation) makes the next render recompute and show the change;
* an unreadable or missing cache computes, with the same numbers;
* only the Flow page and the brief switch `flow_cache` on, and only the brief reads the org-wide summary through the
  cache (the developer home passes its own `product_ids` and must never share an entry).

Step (c) adds the brief's 90-day AI review figures (`flow_cache.org_ai_review_stats`): a second render issues none of
the `ai_review` statistics statements while the flagged list and count stay live; an unreadable cache computes; a
failed computation is never stored; only the brief reads it through the cache.
"""
import os
import re
import sys
import unittest
from datetime import date, datetime, timedelta
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support, sql_counter
from app import create_app
from models import db, User
from models.dashboard import AIReview
from models.native import (
    NativeProduct, NativeProject, NativeEnvironment, NativeTest, NativeScanTool, NativeFinding,
)

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _summary_statement(statement, params=None):
    """`get_findings_summary_stats()`: one aggregate over the findings with FILTER counts and an average age."""
    return ('FILTER' in statement and 'avg(' in statement and 'n_finding' in statement
            and 'percentile_cont' not in statement)


def _flow_statement(statement, params=None):
    """The brief's flow counts: the UNION ALL over the findings and the lifecycle events."""
    return 'UNION ALL' in statement and 'n_finding_lifecycle_event' in statement


def _ai_stats_statement(statement, params=None):
    """`get_ai_review_stats`: the FILTER counts over `ai_review`, and the inferred-FP count that joins `n_finding`."""
    if 'FROM ai_review' not in statement:
        return False
    return 'FILTER' in statement or 'JOIN n_finding' in statement


class BriefCacheTest(unittest.TestCase):
    maxDiff = None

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
        self.cache = self.app.config['CACHE']
        self.cache.clear()

        self.admin = User(id="f4-admin", name="F4 Admin", email="admin@f4.test"); self.admin.role = "admin"
        self.manager = User(id="f4-mgr", name="F4 Manager", email="mgr@f4.test"); self.manager.role = "manager"
        db.session.add_all([self.admin, self.manager])
        portfolio = NativeProduct(name="F4 Portfolio"); db.session.add(portfolio); db.session.flush()
        self.alpha = NativeProject(name="alpha-api", prod_type_id=portfolio.id)
        self.beta = NativeProject(name="beta-web", prod_type_id=portfolio.id)
        db.session.add_all([self.alpha, self.beta]); db.session.flush()
        self.alpha_env = NativeEnvironment(name="Development", product_id=self.alpha.id)
        self.beta_env = NativeEnvironment(name="Development", product_id=self.beta.id)
        db.session.add_all([self.alpha_env, self.beta_env]); db.session.flush()
        self.tool = NativeScanTool(name="Trivy Scan"); db.session.add(self.tool); db.session.flush()

        today = date.today()
        base = self._test(self.alpha_env)
        for i in range(12):
            self._f(base, today - timedelta(days=20 + i), "Medium")
        later = self._test(self.alpha_env)
        self._f(later, today - timedelta(days=2), "High")
        self._f(later, today - timedelta(days=3), "Critical")
        fixed = self._f(later, today - timedelta(days=10), "Medium")
        fixed.active = False
        fixed.mitigated = datetime.combine(today - timedelta(days=1), datetime.min.time())
        beta_base = self._test(self.beta_env)
        for _ in range(4):
            self._f(beta_base, today - timedelta(days=5), "Low")
        beta_later = self._test(self.beta_env)
        self._f(beta_later, today - timedelta(days=1), "Critical")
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

    @staticmethod
    def _normal(html):
        text = html.decode('utf-8', 'replace')
        text = re.sub(r'nonce="[^"]*"', 'nonce=""', text)
        text = re.sub(r'<div hidden data-whats-new-src="[^"]*"[^>]*></div>', '', text)
        text = re.sub(r'<div hidden data-locale-prompt-src="[^"]*"[^>]*></div>', '', text)
        text = re.sub(r'<aside class="hint-card".*?</aside>', '', text, flags=re.S)
        return re.sub(r'(name="csrf_token"[^>]*value=")[^"]*', r'\1', text)

    def _sign_in(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = user.id
            sess['_fresh'] = True

    def _render(self, user=None):
        """(normalised page, statements by kind) of one /brief request."""
        self._sign_in(user or self.admin)
        with sql_counter.statements(db.engine, kinds=('select', 'with')) as selects:
            response = self.client.get('/brief')
        self.assertEqual(response.status_code, 200, response.data[:300])
        return self._normal(response.data), selects

    def _settle(self):
        """Two renders for the once-per-session blocks (locale prompt, What's new), then an empty cache: what follows
        is a cold render and a warm one that differ only in what the cache holds."""
        self._render()
        self._render()
        self.cache.clear()

    # -- the cache ----------------------------------------------------------------------------------------

    def test_a_second_render_issues_fewer_selects_and_shows_the_same_page(self):
        self._settle()
        cold_html, cold = self._render()
        warm_html, warm = self._render()
        self.assertEqual(len([s for s in cold if _summary_statement(s)]), 1, 'cold: the summary is one statement')
        self.assertGreaterEqual(len([s for s in cold if _flow_statement(s)]), 1)
        self.assertEqual([s for s in warm if _summary_statement(s)], [])
        self.assertEqual([s for s in warm if _flow_statement(s)], [])
        self.assertLess(len(warm), len(cold), 'the warm render issued as many SELECTs as the cold one')
        self.assertEqual(warm_html, cold_html)

    def test_the_cached_page_equals_the_page_with_no_cache(self):
        self._settle()
        self.app.config['CACHE'] = None
        try:
            uncached_html, uncached = self._render()
        finally:
            self.app.config['CACHE'] = self.cache
        self.assertEqual(len([s for s in uncached if _summary_statement(s)]), 1)
        cold_html, _ = self._render()
        warm_html, warm = self._render()
        self.assertEqual([s for s in warm if _summary_statement(s) or _flow_statement(s)], [])
        self.assertEqual(cold_html, uncached_html)
        self.assertEqual(warm_html, uncached_html)

    def test_admin_and_manager_share_the_org_wide_entry(self):
        self._settle()
        admin_html, _ = self._render(self.admin)
        manager_html, issued = self._render(self.manager)
        self.assertEqual([s for s in issued if _summary_statement(s) or _flow_statement(s)], [])
        # The shell differs by role (navigation); the brief's own figures do not. The read-only manager has no triage
        # queue, so its brief leaves out the Priority Actions block (ALIAS-CLEANUP-01); compare the rest.
        def figures(html):
            main = html[html.index('<main'):html.index('</main>')]
            main = re.sub(r'<div [^>]*data-brief-priority-actions[^>]*>.*?</a>\s*</div>', '', main, flags=re.S)
            # ONBOARD-01 part F: AI review is off here, and the line that says so links staff to its settings.
            main = re.sub(r' <a href="[^"]*"[^>]*>Settings › AI review</a>', '', main)
            return re.sub(r'\s+', ' ', main)       # the block's own template lines leave blank lines behind
        self.assertEqual(figures(manager_html), figures(admin_html))
        self.assertIn('secadminTrendData', manager_html)

    def test_a_committed_change_makes_the_next_render_recompute(self):
        self._settle()
        before_html, _ = self._render()
        self._render()                                                            # warm
        service = self.app.config['DOJO_SERVICE']
        from services.flow_cache import org_summary_stats
        with self.app.test_request_context('/'):
            active_before = org_summary_stats(service)['active']
        self._f(self._test(self.alpha_env), date.today(), "High")
        db.session.commit()                                                       # moves the generation
        after_html, issued = self._render()
        self.assertEqual(len([s for s in issued if _summary_statement(s)]), 1)
        self.assertGreaterEqual(len([s for s in issued if _flow_statement(s)]), 1)
        self.assertNotEqual(after_html, before_html)
        with self.app.test_request_context('/'):
            self.assertEqual(org_summary_stats(service)['active'], active_before + 1)
            self.assertEqual(org_summary_stats(service), service.get_findings_summary_stats())

    def test_org_summary_is_cached_identical_and_independent_of_the_caller(self):
        from services import flow_cache
        service = self.app.config['DOJO_SERVICE']
        with self.app.test_request_context('/'):
            uncached = service.get_findings_summary_stats()
            with sql_counter.statements(db.engine, where=_summary_statement) as cold:
                first = flow_cache.org_summary_stats(service)
            first['active'] = -1                                # a caller that edits its copy must not poison the entry
            first['age_dist']['0-30'] = -1
            with sql_counter.statements(db.engine, where=_summary_statement) as warm:
                second = flow_cache.org_summary_stats(service)
            key = flow_cache._key(self.cache, service.session, 'summary-org',
                                  [flow_cache.datetime.now(flow_cache.timezone.utc).date().isoformat()])
        self.assertEqual(len(cold), 1)
        self.assertEqual(len(warm), 0)
        self.assertEqual(second, uncached)
        self.assertTrue(uncached['active'] > 0)
        self.assertIn(':summary-org:v1:', key)
        self.assertNotIn('f4-admin', key)

    def test_the_utc_date_is_in_the_key(self):
        from services import flow_cache
        service = self.app.config['DOJO_SERVICE']
        with self.app.test_request_context('/'):
            keys = {flow_cache._key(self.cache, service.session, 'summary-org', [d])
                    for d in ('2026-10-18', '2026-10-19')}
        self.assertEqual(len(keys), 2)

    def test_an_unreadable_cache_computes(self):
        from services import flow_cache
        service = self.app.config['DOJO_SERVICE']

        class Broken:
            def get(self, key):
                raise RuntimeError('cache down')

            def set(self, *a, **k):
                raise RuntimeError('cache down')

            add = get

        real = self.cache
        with self.app.test_request_context('/'):
            expected = service.get_findings_summary_stats()
            self.app.config['CACHE'] = Broken()
            try:
                self.assertEqual(flow_cache.org_summary_stats(service), expected)
            finally:
                self.app.config['CACHE'] = real
            self.app.config['CACHE'] = None
            try:
                self.assertEqual(flow_cache.org_summary_stats(service), expected)
            finally:
                self.app.config['CACHE'] = real

    # -- (c) the 90-day AI review figures ------------------------------------------------------------------

    def _seed_reviews(self):
        """Six reviews: three that need validation (flagged, not reverted, not assessed) and three that do not."""
        now = datetime.now()
        rows = []
        for n in range(3):
            rows.append(AIReview(finding_id=100 + n, status_type='false_p', user_email='ai@f4.test', verdict='flagged',
                                 reverted=False, created_at=now - timedelta(hours=n + 1)))
        rows.append(AIReview(finding_id=110, status_type='false_p', user_email='ai@f4.test', verdict='flagged',
                             reverted=True, created_at=now - timedelta(hours=5)))
        rows.append(AIReview(finding_id=111, status_type='false_p', user_email='ai@f4.test', verdict='flagged',
                             reverted=False, human_assessment='correct', created_at=now - timedelta(hours=6)))
        rows.append(AIReview(finding_id=112, status_type='false_p', user_email='ai@f4.test', verdict='confirmed',
                             reverted=False, created_at=now - timedelta(hours=7)))
        db.session.add_all(rows)
        db.session.commit()

    def test_a_second_render_issues_none_of_the_ai_review_statistics_statements(self):
        self._seed_reviews()
        self._settle()
        cold_html, cold = self._render()
        warm_html, warm = self._render()
        self.assertGreaterEqual(len([s for s in cold if _ai_stats_statement(s)]), 1, 'cold: the stats are computed')
        self.assertEqual([s for s in warm if _ai_stats_statement(s)], [])
        # the flagged list and its count are not cached: they are read on every render
        flagged = [s for s in warm if 'FROM ai_review' in s and 'ai_review.verdict' in s and not _ai_stats_statement(s)]
        self.assertEqual(len(flagged), 2, flagged)
        self.assertEqual(warm_html, cold_html)
        self.assertIn('#100', warm_html)

    def test_the_cached_ai_figures_equal_the_uncached_ones(self):
        from services import flow_cache
        from services.analytics import get_ai_review_stats
        self._seed_reviews()
        with self.app.test_request_context('/'):
            uncached = get_ai_review_stats(days=90)
            cold = flow_cache.org_ai_review_stats(days=90)
            cold['total'] = -1                                  # a caller that edits its copy must not poison the entry
            cold['by_status_type']['false_p'] = -1
            with sql_counter.statements(db.engine, where=_ai_stats_statement) as warm_statements:
                warm = flow_cache.org_ai_review_stats(days=90)
            key = flow_cache._key(self.cache, db.session, 'ai-review-org', [90])
            other_days = flow_cache._key(self.cache, db.session, 'ai-review-org', [30])
        self.assertEqual(uncached['total'], 6)
        self.assertEqual(uncached['flagged'], 5)                # three pending, one reverted, one assessed
        self.assertEqual(warm, uncached)
        self.assertEqual(warm_statements, [])
        self.assertIn(':ai-review-org:v1:', key)
        self.assertNotEqual(key, other_days)
        self.assertNotIn('f4-admin', key)

    def test_the_flagged_list_and_count_return_the_rows_that_need_validation(self):
        self._seed_reviews()
        self._sign_in(self.admin)
        response = self.client.get('/brief')
        self.assertEqual(response.status_code, 200)
        html = response.data.decode('utf-8', 'replace')
        for finding_id in (100, 101, 102):
            self.assertIn(f'#{finding_id}</td>', html)
        for finding_id in (110, 111, 112):                      # reverted, assessed, confirmed: not on the list
            self.assertNotIn(f'#{finding_id}</td>', html)
        needs = (db.session.query(AIReview).filter(AIReview.verdict == 'flagged', AIReview.reverted == False,  # noqa: E712
                                                   AIReview.human_assessment.is_(None)))
        self.assertEqual(needs.count(), 3)
        self.assertEqual([r.finding_id for r in needs.order_by(AIReview.created_at.desc()).limit(10).all()],
                         [100, 101, 102])

    def test_an_unreadable_cache_computes_the_ai_figures(self):
        from services import flow_cache
        from services.analytics import get_ai_review_stats
        self._seed_reviews()

        class Broken:
            def get(self, key):
                raise RuntimeError('cache down')

            def set(self, *a, **k):
                raise RuntimeError('cache down')

            add = get

        real = self.cache
        with self.app.test_request_context('/'):
            expected = get_ai_review_stats(days=90)
            for broken in (Broken(), None):
                self.app.config['CACHE'] = broken
                try:
                    self.assertEqual(flow_cache.org_ai_review_stats(days=90), expected)
                finally:
                    self.app.config['CACHE'] = real

    def test_a_failed_computation_is_not_stored(self):
        from services import flow_cache
        self._seed_reviews()
        failed = {'total': 0, 'error': True}
        with self.app.test_request_context('/'):
            with mock.patch('services.analytics.get_ai_review_stats', return_value=failed):
                self.assertEqual(flow_cache.org_ai_review_stats(days=90), failed)
            real = flow_cache.org_ai_review_stats(days=90)      # nothing was stored: this computes the real figures
        self.assertFalse(real['error'])
        self.assertEqual(real['total'], 6)

    def test_only_the_brief_reads_the_ai_figures_through_the_cache(self):
        import inspect
        from routes import dashboard
        users = sorted(fn.__name__ for _, fn in inspect.getmembers(dashboard, inspect.isfunction)
                       if 'org_ai_review_stats' in inspect.getsource(fn))
        self.assertEqual(users, ['secadmin_brief'])
        self.assertIn('org_ai_review_stats(days=90)', inspect.getsource(dashboard.secadmin_brief))
        for folder in ('routes', 'services', 'utils'):
            for name in os.listdir(os.path.join(REPO, folder)):
                if not name.endswith('.py') or name in ('flow_cache.py', 'dashboard.py'):
                    continue
                with open(os.path.join(REPO, folder, name), encoding='utf-8') as fh:
                    self.assertNotIn('org_ai_review_stats', fh.read(), f'{folder}/{name}')

    # -- who may switch it on ---------------------------------------------------------------------------------

    def test_only_the_flow_page_and_the_brief_switch_the_cache_on(self):
        callers = {}
        for folder in ('routes', 'services', 'utils'):
            for name in sorted(os.listdir(os.path.join(REPO, folder))):
                if not name.endswith('.py'):
                    continue
                with open(os.path.join(REPO, folder, name), encoding='utf-8') as fh:
                    source = fh.read()
                if name == 'flow_cache.py':
                    continue
                hits = [m for m in re.finditer(r'flow_cache\.enable\(\)', source)]
                if hits:
                    callers[f'{folder}/{name}'] = len(hits)
        self.assertEqual(callers, {'routes/dashboard.py': 2})
        import inspect
        from routes import dashboard
        owners = sorted(
            fn.__name__ for _, fn in inspect.getmembers(dashboard, inspect.isfunction)
            if 'flow_cache.enable()' in inspect.getsource(fn))
        self.assertEqual(len(owners), 2, owners)
        self.assertIn('secadmin_brief', owners)

    def test_only_the_brief_reads_the_org_summary_through_the_cache(self):
        import inspect
        from routes import dashboard
        users = sorted(fn.__name__ for _, fn in inspect.getmembers(dashboard, inspect.isfunction)
                       if 'org_summary_stats' in inspect.getsource(fn))
        self.assertEqual(users, ['secadmin_brief'])
        for folder in ('routes', 'services', 'utils'):
            for name in os.listdir(os.path.join(REPO, folder)):
                if not name.endswith('.py') or name in ('flow_cache.py', 'dashboard.py'):
                    continue
                with open(os.path.join(REPO, folder, name), encoding='utf-8') as fh:
                    self.assertNotIn('org_summary_stats', fh.read(), f'{folder}/{name}')
        # the developer home passes its own scope and so reads the summary itself
        self.assertIn('get_findings_summary_stats(product_ids=my_product_ids)',
                      inspect.getsource(dashboard.developer_home))

    def test_other_callers_of_the_flow_service_still_do_not_use_the_cache(self):
        from datetime import timedelta as td
        from services.metrics_flow_service import brief_flow, compute_flow
        end, start = date.today(), date.today() - td(days=13)
        ids = [self.alpha.id]
        heavy = lambda s, p: _flow_statement(s) or 'percentile_cont' in s
        with self.app.test_request_context('/'):                       # no enable(): the brief's helper reads the table
            with sql_counter.statements(db.engine, where=heavy) as first:
                brief_flow(db.session, end, 12, project_ids=ids)
            with sql_counter.statements(db.engine, where=heavy) as second:
                brief_flow(db.session, end, 12, project_ids=ids)
            self.assertEqual(len(first), len(second))
            self.assertGreater(len(second), 0)
            with sql_counter.statements(db.engine, where=heavy) as c1:
                compute_flow(db.session, start, end, project_ids=ids)
            with sql_counter.statements(db.engine, where=heavy) as c2:
                compute_flow(db.session, start, end, project_ids=ids)
            self.assertEqual(len(c1), len(c2))
            self.assertGreater(len(c2), 0)


if __name__ == '__main__':
    unittest.main()
