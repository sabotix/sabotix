"""PERF-1: the product aggregate behind `get_cached_products()` is served from the shared cache.

Pinned here: a second read within the TTL sends no aggregate SQL; the cached value equals a fresh computation; a
committed import, an attribute status change and a bulk status change each start a new generation; a rolled-back
change does not; two viewers with different scopes each get their own projects out of one cache entry; an exclusion
setting is part of the key; and the scheduler's `take_snapshot` never reads the cache.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from cachelib import SimpleCache
from sqlalchemy import text

from tests import pg_support, sql_counter


def _aggregate_sql(statement, parameters):
    return 'n_finding' in statement.lower()


class ProductsCacheTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.cache = SimpleCache()
        self.app.config['CACHE'] = self.cache
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self._cleanup)
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db
        self.db = db
        self._seed()

    def _cleanup(self):
        self.db.session.remove()
        self.db.drop_all()
        self.ctx.pop()

    def _seed(self):
        from models.native import NativeProduct, NativeProject, NativeEnvironment, NativeTest, NativeFinding, \
            NativeScanTool
        s = self.db.session
        self.portfolio_a = NativeProduct(name='Portfolio A')
        self.portfolio_b = NativeProduct(name='Portfolio B')
        s.add_all([self.portfolio_a, self.portfolio_b])
        s.flush()
        self.p1 = NativeProject(name='alpha-api', prod_type_id=self.portfolio_a.id)
        self.p2 = NativeProject(name='beta-web', prod_type_id=self.portfolio_b.id)
        s.add_all([self.p1, self.p2])
        s.flush()
        self.tool = NativeScanTool(name='Semgrep')
        s.add(self.tool)
        s.flush()
        self.tests = {}
        for project in (self.p1, self.p2):
            env = NativeEnvironment(name='Production', product_id=project.id)
            s.add(env)
            s.flush()
            test = NativeTest(environment_id=env.id, scan_tool_id=self.tool.id)
            s.add(test)
            s.flush()
            self.tests[project.id] = test
        today = datetime.now(timezone.utc).date()
        self.f1 = self._finding(self.p1, 'Critical', today - timedelta(days=3))
        self._finding(self.p1, 'High', today - timedelta(days=9))
        self.f3 = self._finding(self.p2, 'High', today - timedelta(days=4))
        s.commit()

    def _finding(self, project, severity, day):
        from models.native import NativeFinding
        f = NativeFinding(test_id=self.tests[project.id].id, title=f'{severity} in {project.name}', severity=severity,
                          date=day, active=True, mitigated=None, false_p=False, duplicate=False, out_of_scope=False,
                          risk_accepted=False, verified=True)
        self.db.session.add(f)
        self.db.session.flush()
        return f

    def _products(self, scope=None):
        from routes.dashboard import get_cached_products
        return get_cached_products(scope=scope)['products']

    def _active(self, products):
        return {p['info']['id']: p['stats']['active'] for p in products}

    def _generation(self):
        from services.products_cache import GENERATION_KEY
        return self.cache.get(GENERATION_KEY)

    # --- the cache serves --------------------------------------------------------------------------------------------

    def test_a_second_read_within_the_ttl_sends_no_aggregate_sql(self):
        with sql_counter.statements(self.db.engine, where=_aggregate_sql) as first:
            self._products()
        self.assertTrue(first, 'the first read computes the aggregate')
        with sql_counter.statements(self.db.engine, where=_aggregate_sql) as second:
            products = self._products()
        self.assertEqual(second, [])
        self.assertEqual(self._active(products), {self.p1.id: 2, self.p2.id: 1})

    def test_the_cached_value_equals_a_fresh_computation(self):
        from routes.dashboard import _product_link_gitlab_url
        from services.project_policy_service import ProjectPolicyService
        settings_service = self.app.config['SETTINGS_SERVICE']
        excluded, included = ProjectPolicyService.get_exclusion_settings(settings_service)
        fresh = self.app.config['DOJO_SERVICE'].get_all_products(
            excluded_types=excluded, included_projects=included,
            gitlab_url=_product_link_gitlab_url(settings_service))
        self._products()
        cached = self._products()
        self.assertEqual(cached, fresh)

    def test_a_caller_changing_its_copy_does_not_change_the_cache(self):
        self._products()
        mine = self._products()
        mine[0]['stats']['active'] = 999
        self.assertNotEqual(self._products()[0]['stats']['active'], 999)

    def test_the_unfiltered_reader_uses_the_cache_too(self):
        from routes.dashboard import get_cached_all_products_unfiltered
        get_cached_all_products_unfiltered()
        with sql_counter.statements(self.db.engine, where=_aggregate_sql) as seen:
            products = get_cached_all_products_unfiltered()
        self.assertEqual(seen, [])
        self.assertEqual(len(products), 2)

    # --- scope ---------------------------------------------------------------------------------------------------------

    def test_two_viewers_with_different_scopes_each_get_their_own_projects(self):
        from services.metrics_scope_service import MetricsScope
        scope_one = MetricsScope(allowed_project_ids=frozenset({self.p1.id}))
        scope_two = MetricsScope(allowed_project_ids=frozenset({self.p2.id}))
        nobody = MetricsScope(allowed_project_ids=frozenset())

        first = self._products(scope_one)
        with sql_counter.statements(self.db.engine, where=_aggregate_sql) as seen:
            second = self._products(scope_two)
            again = self._products(scope_one)
            empty = self._products(nobody)
            everyone = self._products(MetricsScope(allowed_project_ids=None))
        self.assertEqual(seen, [], 'every scope reads the one scope-free entry')
        self.assertEqual([p['info']['id'] for p in first], [self.p1.id])
        self.assertEqual([p['info']['id'] for p in second], [self.p2.id])
        self.assertEqual([p['info']['id'] for p in again], [self.p1.id])
        self.assertEqual(empty, [])
        self.assertEqual(sorted(p['info']['id'] for p in everyone), sorted([self.p1.id, self.p2.id]))

    def test_the_pickers_follow_the_scope_not_the_cached_list(self):
        from routes.dashboard import get_cached_products
        from services.metrics_scope_service import MetricsScope
        get_cached_products()
        scoped = get_cached_products(scope=MetricsScope(allowed_project_ids=frozenset({self.p2.id})))
        self.assertEqual(scoped['all_projects'], ['beta-web'])

    def test_no_viewer_input_reaches_the_cache_key(self):
        from services.products_cache import DATA_KEY_PREFIX
        from services.metrics_scope_service import MetricsScope
        self._products(MetricsScope(allowed_project_ids=frozenset({self.p1.id})))
        self._products(MetricsScope(allowed_project_ids=frozenset({self.p2.id})))
        self._products()
        keys = [k for k in self.cache._cache if k.startswith(DATA_KEY_PREFIX) and k.count(':') == 3]
        self.assertEqual(len(keys), 1, keys)
        self.assertEqual(len(self.cache.get(keys[0])), 2)

    # --- invalidation ------------------------------------------------------------------------------------------------

    def test_an_import_starts_a_new_generation(self):
        from models.native import NativeTestImport
        self._products()
        before = self._generation()
        today = datetime.now(timezone.utc).date()
        self.db.session.add(NativeTestImport(test_id=self.tests[self.p2.id].id))
        self._finding(self.p2, 'Critical', today)
        self.db.session.commit()
        self.assertNotEqual(self._generation(), before)
        self.assertEqual(self._active(self._products()), {self.p1.id: 2, self.p2.id: 2})

    def test_a_status_change_starts_a_new_generation(self):
        for flag in ('false_p', 'risk_accepted'):
            with self.subTest(flag=flag):
                self._products()
                before = self._generation()
                setattr(self.f1, flag, True)
                self.db.session.commit()
                self.assertNotEqual(self._generation(), before)
                self.assertEqual(self._active(self._products())[self.p1.id], 1)
                setattr(self.f1, flag, False)
                self.db.session.commit()
                self.assertEqual(self._active(self._products())[self.p1.id], 2)

    def test_a_bulk_mitigation_starts_a_new_generation(self):
        from models.native import NativeFinding
        self._products()
        before = self._generation()
        self.db.session.query(NativeFinding).filter(NativeFinding.id == self.f3.id).update(
            {'active': False, 'mitigated': datetime.now(timezone.utc).replace(tzinfo=None)},
            synchronize_session=False)
        self.db.session.commit()
        self.assertNotEqual(self._generation(), before)
        self.assertEqual(self._active(self._products())[self.p2.id], 0)

    def test_a_rolled_back_change_keeps_the_generation(self):
        self._products()
        before = self._generation()
        self.f1.false_p = True
        self.db.session.flush()
        self.db.session.rollback()
        self.db.session.commit()
        self.assertEqual(self._generation(), before)

    def test_an_unrelated_write_keeps_the_generation(self):
        from models.dashboard import SyncSnapshot
        self._products()
        before = self._generation()
        self.db.session.add(SyncSnapshot(total_findings=0, mitigated_findings=0, active_findings=0,
                                         critical_findings=0, high_findings=0, sla_breaches=0))
        self.db.session.commit()
        self.assertEqual(self._generation(), before)

    def test_invalidate_products_cache_starts_a_new_generation(self):
        from routes.dashboard import invalidate_products_cache
        self._products()
        before = self._generation()
        invalidate_products_cache()
        self.assertNotEqual(self._generation(), before)

    def test_an_exclusion_setting_reads_another_entry(self):
        from models import SystemSetting
        self._products()
        self.db.session.merge(SystemSetting(key='EXCLUDED_TYPES', value='Portfolio B'))
        self.db.session.commit()
        self.assertEqual([p['info']['id'] for p in self._products()], [self.p1.id])

    # --- the snapshot writes history from fresh data ---------------------------------------------------------------------

    def test_take_snapshot_never_reads_the_cache(self):
        from models.dashboard import ProductSnapshot
        from services.analytics import take_snapshot
        self._products()
        # A raw statement the session hook cannot see: the cache now holds a stale count until its TTL ends.
        self.db.session.execute(text("UPDATE n_finding SET false_p = true, active = false WHERE id = :id"),
                                {'id': self.f3.id})
        self.db.session.commit()
        self.assertEqual(self._active(self._products())[self.p2.id], 1, 'the cache is still warm and stale')

        with sql_counter.statements(self.db.engine, where=_aggregate_sql) as seen:
            take_snapshot(self.app.config['DOJO_SERVICE'], excluded_types=[], included_projects=[])
        self.assertTrue(seen, 'take_snapshot computes its own aggregate')
        row = self.db.session.query(ProductSnapshot).filter_by(product_id=self.p2.id).one()
        self.assertEqual(row.active, 0)


if __name__ == '__main__':
    unittest.main()
