"""DAST-12: the routing page says what happens with no enabled rule, and each Unrouted row counts its closed findings.

Closed is `not FindingsService._robust_active_filter()` (inactive, mitigated, false positive, duplicate, out of scope,
risk accepted). The count comes from one grouped query, not one per row.
"""
import io
import os
import sys
import unittest
from datetime import date, datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests.test_dast_01_import_routing import HOST, _zap
from tests.test_dast_02_routing_page import RoutingPageSetup

NO_RULE = ('Every DAST finding of this Product stays in the Project it is uploaded to. Unmatched URLs will be marked '
           'unrouted once the first rule exists.')


class RoutingEmptyStatesTest(RoutingPageSetup, unittest.TestCase):
    """The base upload: /api/billing/invoices (routed by the enabled rule), /api/billingx, /api/users/1, /home, /home/
    and one finding without a URL. A second upload, as another stream, adds four more."""

    def setUp(self):
        super().setUp()
        from services.import_service import ImportService
        ImportService(self.db.session).import_scan(
            product_name='shop-gateway', project_name='dast', environment_name='dast', scan_type='ZAP Scan',
            file_obj=io.BytesIO(_zap(f'{HOST}/api/users/2', f'{HOST}/api/users/3', f'{HOST}/api/billing/old',
                                     f'{HOST}/deep/x')),
            filename='zap2.xml', branch_tag='main', service='api', commit_hash='b' * 40, build_id='2',
            scan_date=date.today())

    def _close(self, url_tail, **state):
        from models.native import NativeFinding
        finding = self.db.session.query(NativeFinding).filter(NativeFinding.title == f'Issue at {HOST}{url_tail}').one()
        for name, value in state.items():
            setattr(finding, name, value)
        self.db.session.commit()

    def _close_some(self):
        self._close('/api/users/2', false_p=True)                       # under /api/users, unrouted: counted
        self._close('/home', risk_accepted=True)                        # beside the open /home/: counted
        self._close('/api/billing/invoices', duplicate=True)            # a rule routes it: not counted
        self._close('/api/billing/old', active=False)                   # a rule routes it: not counted
        self._close('/deep/x', mitigated=datetime(2026, 1, 1))          # a path with no open finding: no row
        self._close('/api/users/3', out_of_scope=True)

    def _rows(self, scope=None):
        overview = self._overview(scope)
        return {(g['host'], r['path']): r for g in overview['hosts'] for r in g['rows']}

    def test_each_row_counts_the_closed_findings_under_its_path(self):
        self._close_some()
        rows = self._rows()
        self.assertEqual({k: (r['count'], r['closed']) for k, r in rows.items()},
                         {('app.example.com', '/api'): (2, 2), ('app.example.com', '/api/users'): (1, 2),
                          ('app.example.com', '/api/billingx'): (1, 0), ('app.example.com', '/home'): (1, 1)})
        # /deep has no open finding, so it has no row; the closed finding there is not shown.
        self.assertNotIn(('app.example.com', '/deep'), rows)

    def test_every_closed_state_counts_and_an_open_finding_does_not(self):
        for tail, state in (('/api/users/1', {'false_p': True}), ('/api/billingx', {'duplicate': True}),
                            ('/home/', {'out_of_scope': True}), ('/api/users/2', {'risk_accepted': True}),
                            ('/api/users/3', {'active': False}), ('/deep/x', {'mitigated': datetime(2026, 1, 1)})):
            self._close(tail, **state)
        from services.dast_route_service import unrouted_closed_counts
        counts = unrouted_closed_counts(self.db.session, self.shop.id)
        self.assertEqual(counts[('app.example.com', '/api')], 4)
        self.assertEqual(counts[('app.example.com', '/api/users')], 3)
        self.assertEqual(counts[('app.example.com', '/api/billingx')], 1)
        self.assertEqual(counts[('app.example.com', '/home')], 1)
        self.assertEqual(counts[('app.example.com', '/deep')], 1)
        self.assertEqual(counts[('app.example.com', '/deep/x')], 1)

    def test_open_findings_and_routed_ones_do_not_count(self):
        from services.dast_route_service import unrouted_closed_counts
        self.assertEqual(unrouted_closed_counts(self.db.session, self.shop.id), {})
        self._close('/api/billing/invoices', false_p=True)
        self.assertEqual(unrouted_closed_counts(self.db.session, self.shop.id), {})

    def test_with_no_enabled_rule_a_closed_finding_under_the_old_rule_counts(self):
        self._close('/api/billing/invoices', false_p=True)
        self.rule.enabled = False
        self.db.session.commit()
        from services.dast_route_service import unrouted_closed_counts
        counts = unrouted_closed_counts(self.db.session, self.shop.id)
        self.assertEqual(counts[('app.example.com', '/api')], 1)
        self.assertEqual(counts[('app.example.com', '/api/billing')], 1)

    def test_the_count_follows_the_users_scope(self):
        self._close_some()
        self.assertEqual(self._overview([self.billing.id])['hosts'], [])
        rows = self._rows([self.billing.id, self.gateway.id])
        self.assertEqual(rows[('app.example.com', '/api')]['closed'], 2)

    def test_the_closed_counts_are_two_statements_however_many_rows(self):
        from services.dast_route_service import unrouted_closed_counts
        from tests import sql_counter
        self._close_some()
        shop_id = self.shop.id    # read before the window: a reload of the expired Product is not the count's
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
            unrouted_closed_counts(self.db.session, shop_id)
        self.assertEqual(len(seen), 2, seen)    # the grouped closed query and the Product's enabled rules
        self.assertIn('GROUP BY', seen[0].upper())

    # -- the page ----------------------------------------------------------------------------------------------

    def test_the_unrouted_tab_shows_a_closed_column(self):
        self._close_some()
        self._login('admin')
        html = self.client.get(f'/product/{self.shop.id}/dast-routing').get_data(as_text=True)
        self.assertIn('>Closed<', html)
        self.assertEqual(html.count('data-closed-count'), 4)
        self.assertIn('2 closed', html)
        self.assertIn('0 closed', html)

    def test_the_rules_tab_without_any_rule_says_where_findings_stay(self):
        from models.native import NativeDastRoute
        self.db.session.query(NativeDastRoute).delete()
        self.db.session.commit()
        self._login('admin')
        html = self.client.get(f'/product/{self.shop.id}/dast-routing?tab=rules').get_data(as_text=True)
        self.assertIn('No routing rules', html)
        self.assertIn(NO_RULE, html)
        self.assertNotIn('data-no-enabled-rule', html)

    def test_the_rules_tab_with_every_rule_disabled_says_it_in_a_band(self):
        self.rule.enabled = False
        self.db.session.commit()
        self._login('admin')
        html = self.client.get(f'/product/{self.shop.id}/dast-routing?tab=rules').get_data(as_text=True)
        self.assertIn('data-no-enabled-rule', html)
        self.assertIn(NO_RULE, html)
        self.assertIn('/api/billing', html)    # the list is still there

    def test_the_rules_tab_with_an_enabled_rule_has_no_notice(self):
        self._login('admin')
        html = self.client.get(f'/product/{self.shop.id}/dast-routing?tab=rules').get_data(as_text=True)
        self.assertNotIn(NO_RULE, html)
        self.assertNotIn('data-no-enabled-rule', html)

    def test_a_viewer_reads_the_no_rule_text_without_the_new_rule_button(self):
        from models.native import NativeDastRoute
        self.db.session.query(NativeDastRoute).delete()
        self.db.session.commit()
        self._login('pdev')
        html = self.client.get(f'/product/{self.shop.id}/dast-routing?tab=rules').get_data(as_text=True)
        self.assertIn(NO_RULE, html)
        self.assertNotIn('/dast-routing/rules/new', html)


if __name__ == '__main__':
    unittest.main()
