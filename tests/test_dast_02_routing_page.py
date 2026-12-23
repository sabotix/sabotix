"""DAST-02 part 1: the Product's DAST routing page, read-only.

- The unrouted findings are grouped by host, then by the first two path segments; a path's count includes the paths
  below it; the same normaliser as the rules (trailing slash, host case); findings without a URL counted apart;
  closed findings not counted.
- What a user sees is limited to the Projects they can see (admin and sec_admin: all; an empty scope: nothing).
- Rules are listed with their target, status and the open findings they routed.
- Viewing is for any signed-in user; managing (parts 2 and 3) for admin, sec_admin, the Product's maintainer or owner.
"""
import io
import os
import sys
import unittest
from datetime import date
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support
from tests.test_dast_01_import_routing import FIRST, HOST, _zap

PAYLOAD = _zap(f'{HOST}/api/billing/invoices', f'{HOST}/api/billingx', f'{HOST}/api/users/1', f'{HOST}/home',
               f'{HOST}/home/', bare_site='internal')


class RoutingPageSetup:
    """One Product (shop) with two Projects, an enabled rule (/api/billing -> shop-billing), a disabled one, eight users
    and one ZAP upload to shop-gateway: 5 open unrouted findings and 1 routed. Part 2's tests reuse it."""

    def setUp(self):
        os.environ["DISABLE_SCHEDULER"] = "1"
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        for target in ("services.notification_service.NotificationService.schedule_scan_notification",
                       "services.ai_review_service.trigger_batch_ai_review"):
            patcher = patch(target)
            patcher.start()
            self.addCleanup(patcher.stop)
        from models import db, User
        from models.native import NativeProduct, NativeProductMember, NativeProject, NativeProjectMember
        from services.dast_route_service import save_route
        from utils.audit import system_actor
        self.db = db
        self.shop = NativeProduct(name='shop')
        db.session.add(self.shop)
        db.session.flush()
        self.gateway, self.billing = (NativeProject(name=n, prod_type_id=self.shop.id)
                                      for n in ('shop-gateway', 'shop-billing'))
        db.session.add_all([self.gateway, self.billing])
        db.session.flush()
        self.rule = save_route(db.session, product_id=self.shop.id, host='app.example.com', path_prefix='/api/billing',
                               target_project_id=self.billing.id, actor=system_actor('sec-admin'))
        self.off = save_route(db.session, product_id=self.shop.id, host='admin.example.com', path_prefix='',
                              target_project_id=self.billing.id, enabled=False,
                              actor=system_actor('owner'))
        self.users = {}
        for uid, role in (('admin', 'admin'), ('sec', 'sec_admin'), ('pmaint', 'user'), ('powner', 'user'),
                          ('pdev', 'user'), ('projmaint', 'user'), ('billdev', 'user'), ('outsider', 'user')):
            user = User(id=uid, name=uid, email=f'{uid}@example.com')
            user.role = role
            db.session.add(user)
            self.users[uid] = user
        db.session.flush()
        db.session.add_all([
            NativeProductMember(product_type_id=self.shop.id, user_id='pmaint', access_level='maintainer'),
            NativeProductMember(product_type_id=self.shop.id, user_id='powner', access_level='owner'),
            NativeProductMember(product_type_id=self.shop.id, user_id='pdev', access_level='developer'),
            NativeProjectMember(product_id=self.gateway.id, user_id='projmaint', access_level='maintainer'),
            NativeProjectMember(product_id=self.billing.id, user_id='billdev', access_level='developer'),
        ])
        db.session.commit()
        self._import(PAYLOAD)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _import(self, payload):
        from services.import_service import ImportService
        ImportService(self.db.session).import_scan(
            product_name='shop-gateway', project_name='dast', environment_name='dast', scan_type='ZAP Scan',
            file_obj=io.BytesIO(payload), filename='zap.xml', branch_tag='main', service='web',
            commit_hash='a' * 40, build_id='1', scan_date=date.today())

    def _overview(self, scope=None):
        from services.dast_route_service import unrouted_overview
        return unrouted_overview(self.db.session, self.shop.id, scope)

    def _login(self, uid):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True


class DastRoutingPageTest(RoutingPageSetup, unittest.TestCase):

    # -- grouping ----------------------------------------------------------------------------------------------

    def test_unrouted_findings_are_grouped_by_host_then_two_segments(self):
        overview = self._overview()
        self.assertEqual(overview['open'], 5)
        self.assertEqual(overview['reasons'], {'no_matching_rule': 4, 'no_url': 1, 'target_excluded': 0,
                                               'token_scope': 0})
        (host,) = overview['hosts']
        self.assertEqual((host['host'], host['count']), ('app.example.com', 4))
        self.assertEqual([(r['path'], r['depth'], r['count']) for r in host['rows']],
                         [('/api', 1, 2), ('/api/billingx', 2, 1), ('/api/users', 2, 1), ('/home', 1, 2)])
        home = host['rows'][-1]
        self.assertEqual((home['where'], home['project_id'], home['seen']),
                         ('shop-gateway › dast › ZAP Scan', self.gateway.id, date.today()))
        self.assertEqual(sum(home['mix']), 2)
        self.assertEqual(overview['last_routed']['visited_urls'], None)
        self.assertIsNotNone(overview['last_routed']['at'])

    def test_closed_and_target_excluded_findings(self):
        from models.native import NativeFinding
        closed = self.db.session.query(NativeFinding).filter_by(file_path=f'{HOST}/home/').one()
        closed.active = False
        closed.mitigated = date.today()
        excluded = self.db.session.query(NativeFinding).filter_by(file_path=f'{HOST}/api/users/1').one()
        excluded.dast_unrouted_reason = 'target_excluded'
        self.db.session.commit()
        overview = self._overview()
        self.assertEqual(overview['open'], 4)
        self.assertEqual(overview['reasons'], {'no_matching_rule': 2, 'no_url': 1, 'target_excluded': 1,
                                               'token_scope': 0})
        users = next(r for r in overview['hosts'][0]['rows'] if r['path'] == '/api/users')
        self.assertEqual(users['excluded'], 1)

    def test_the_scope_limits_what_is_counted(self):
        from services.dast_route_service import unrouted_open_count, visible_project_ids
        self.assertIsNone(visible_project_ids(self.users['admin'], self.shop.id))
        self.assertIsNone(visible_project_ids(self.users['sec'], self.shop.id))
        self.assertEqual(visible_project_ids(self.users['billdev'], self.shop.id), [self.billing.id])
        self.assertEqual(visible_project_ids(self.users['outsider'], self.shop.id), [])
        self.assertEqual(self._overview([self.billing.id])['open'], 0)
        self.assertEqual(self._overview([])['hosts'], [])
        self.assertEqual(unrouted_open_count(self.db.session, self.shop.id, None), 5)
        self.assertEqual(unrouted_open_count(self.db.session, self.shop.id, []), 0)

    def test_rules_are_listed_with_what_they_routed(self):
        from services.dast_route_service import rule_stats
        stats = {r['id']: r for r in rule_stats(self.db.session, self.shop.id)}
        self.assertEqual((stats[self.rule.id]['routed_open'], stats[self.rule.id]['last_matched'],
                          stats[self.rule.id]['target'], stats[self.rule.id]['created_by']),
                         (1, date.today(), 'shop-billing', 'sec-admin'))
        self.assertEqual((stats[self.off.id]['enabled'], stats[self.off.id]['routed_open'],
                          stats[self.off.id]['last_matched']), (False, 0, None))
        self.assertEqual(rule_stats(self.db.session, self.shop.id, [])[0]['routed_open'], 0)

    def test_a_rule_saved_by_a_person_names_them(self):
        """save_route put the actor itself in the text column, and the audit refused a string (found in part 1)."""
        from models.dashboard import AuditLog
        from services.dast_route_service import save_route
        route = save_route(self.db.session, product_id=self.shop.id, host='app.example.com', path_prefix='/api/users',
                           target_project_id=self.billing.id, actor=self.users['pmaint'])
        self.db.session.commit()
        self.assertEqual(route.created_by, 'pmaint')
        audit = self.db.session.query(AuditLog).filter_by(action='dast_route_save', target_id=str(route.id)).one()
        self.assertEqual(audit.user_email, 'pmaint@example.com')

    # -- who may do what ---------------------------------------------------------------------------------------

    def test_viewing_is_for_anyone_signed_in_and_managing_for_the_product_s_maintainers(self):
        from services.action_capability_service import ActionCapabilityService as caps
        with self.app.test_request_context():
            manage = {uid: bool(caps.can_product_manage_dast_routes(self.db.session, user, self.shop.id))
                      for uid, user in self.users.items()}
            view = {uid: bool(caps.can_product_view_dast_routes(self.db.session, user, self.shop.id))
                    for uid, user in self.users.items()}
        self.assertEqual(manage, {'admin': True, 'sec': True, 'pmaint': True, 'powner': True, 'pdev': False,
                                  'projmaint': False, 'billdev': False, 'outsider': False})
        self.assertTrue(all(view.values()))

    # -- the page ----------------------------------------------------------------------------------------------

    def test_the_unrouted_tab(self):
        self._login('admin')
        html = self.client.get(f'/product/{self.shop.id}/dast-routing').get_data(as_text=True)
        self.assertIn('app.example.com', html)
        self.assertIn('/api/billingx', html)
        self.assertIn('No matching rule: 4', html)
        self.assertIn(f'dast_route=unrouted&amp;dast_prefix=app.example.com/api/billingx&amp;product_type_id={self.shop.id}',
                      html)
        self.assertIn(f'dast_route=unrouted&amp;product_type_id={self.shop.id}', html)

    def test_the_rules_tab(self):
        self._login('admin')
        html = self.client.get(f'/product/{self.shop.id}/dast-routing?tab=rules').get_data(as_text=True)
        self.assertIn('/api/billing', html)
        self.assertIn('shop-billing', html)
        self.assertIn('admin.example.com', html)
        self.assertIn('Disabled', html)

    def test_a_user_who_sees_no_project_sees_no_finding_path(self):
        self._login('outsider')
        response = self.client.get(f'/product/{self.shop.id}/dast-routing')
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertNotIn('/api/billingx', html)
        self.assertIn('No unrouted findings', html)

    def test_an_unknown_product_is_404_and_anonymous_is_sent_to_login(self):
        self._login('admin')
        self.assertEqual(self.client.get('/product/999999/dast-routing').status_code, 404)

    def test_anonymous_is_sent_to_login(self):
        self.assertIn(self.client.get(f'/product/{self.shop.id}/dast-routing').status_code, (302, 401))

    def test_the_product_page_links_to_it_with_the_count(self):
        self._login('admin')
        html = self.client.get(f'/product/{self.shop.id}').get_data(as_text=True)
        self.assertIn(f'/product/{self.shop.id}/dast-routing', html)
        self.assertIn('5 open DAST findings no rule routes', html)


if __name__ == '__main__':
    unittest.main()
