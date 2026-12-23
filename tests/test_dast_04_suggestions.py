"""DAST-04 part 1: rule suggestions from the findings alone (S1), the Suggestions tab, and the dismissal memory.

- `name_key`, `project_keys` and `match_target`: the confidence table (high, medium, low, none, several), the
  host-label rule (a host's first label is a low-confidence candidate at most), and the cap a caller sets.
- `build_suggestions`: the unrouted findings grouped by host and two-segment prefix with the same normaliser as the
  routing page, the unmarked findings of a Product without rules included; no suggestion where a rule exists or an
  enabled rule covers the prefix; a dismissed (host, prefix) goes to "Dismissed" with what it hides.
- Dismiss and restore: one row per (host, prefix), audited with `commit=False`.
- The tab and its endpoints are for those who may write rules (K4 a): the 8 users of DAST-02's matrix.
- Accept is a GET into DAST-02's form, prefilled, with the "Prefilled from a suggestion" band and a hidden `via`;
  nothing in this part writes a rule: the rule is written by the form's POST, and its audit names the suggestion.
- Dismiss and restore are POSTs behind CSRF.
"""
import os
import re
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests.test_dast_01_import_routing import _zap
from tests.test_dast_02_routing_page import RoutingPageSetup

#: A second stream of the same Product: hosts beside app.example.com, a root finding, and one under the disabled rule.
SECOND = _zap('https://console.example.com/', 'https://console.example.com/login', 'https://admin.example.com/',
              'https://static.example.com/assets/app.js', 'https://app.example.com/api/users/2')


def _keys(product_name, *projects):
    """`project_keys` over plain objects: (name, repository url or None) per Project, ids 1..n."""
    from services.dast_route_suggestion_service import project_keys
    product = SimpleNamespace(name=product_name, projects=[
        SimpleNamespace(id=index, name=name, environments=[SimpleNamespace(source_code_management_uri=repo)]
                        if repo else [])
        for index, (name, repo) in enumerate(projects, start=1)])
    return project_keys(product)


class MatchTargetTest(unittest.TestCase):
    """Pure functions, no database."""

    def test_name_key_normalises_case_underscores_and_one_suffix(self):
        from services.dast_route_suggestion_service import name_key, name_variants
        self.assertEqual(name_key(' Billing_API '), 'billing-api')
        self.assertEqual(name_variants('billing-svc'), {'billing-svc', 'billing'})
        self.assertEqual(name_variants('billing-api-svc'), {'billing-api-svc', 'billing-api'})   # one suffix only
        self.assertEqual(name_variants('api'), {'api'})                                           # never empty

    def test_project_keys_carry_the_name_the_prefix_dropped_name_and_the_repository(self):
        keys = {k.project_id: k for k in _keys('shop', ('shop-billing-api', 'https://git.example.com/shop/billing'),
                                                       ('shop-gateway', None))}
        billing = keys[1]
        self.assertEqual(billing.name, 'shop-billing-api')
        self.assertIn('shop-billing-api', billing.exact)
        self.assertIn('billing', billing.exact)             # the repository path's last part
        self.assertTrue({'billing-api', 'billing'} <= billing.normalized)
        self.assertEqual(billing.tokens, {'billing'})       # the portfolio prefix and the suffix word are not tokens

    def test_the_confidence_table(self):
        from services.dast_route_suggestion_service import Candidate, match_target
        keys = _keys('shop', ('shop-billing', 'https://git.example.com/shop/billing-service'),
                     ('shop-payments-gw', None), ('shop-gateway', None))
        # high: the full Project name, or the repository's last path part
        self.assertEqual(match_target(keys, [Candidate('shop-billing', 'service')])[:2], (1, 'high'))
        self.assertEqual(match_target(keys, [Candidate('billing-service', 'service')])[:2], (1, 'high'))
        # medium: the normalised key is equal (billing-svc ≡ billing ≡ shop-billing)
        self.assertEqual(match_target(keys, [Candidate('billing-svc', 'service')])[:2], (1, 'medium'))
        self.assertEqual(match_target(keys, [Candidate('Billing', 'segment')])[:2], (1, 'medium'))
        # low: a dash-separated word in common and one candidate Project
        project_id, confidence, reason = match_target(keys, [Candidate('payments', 'segment')])
        self.assertEqual((project_id, confidence), (2, 'low'))
        self.assertIn('payments', reason)
        # none: no word in common
        self.assertEqual(match_target(keys, [Candidate('static', 'segment')])[:2], (None, None))
        # none: a generic suffix word alone names nothing
        self.assertEqual(match_target(keys, [Candidate('api', 'segment')])[:2], (None, None))
        # none: several Projects at the best level
        self.assertEqual(match_target(keys, [Candidate('billing', 'segment'), Candidate('gateway', 'segment')])[:2],
                         (None, None))
        self.assertEqual(match_target(keys, [])[:2], (None, None))

    def test_a_candidate_cap_lowers_the_confidence_the_host_label_rule(self):
        """Organizer decision (2026-10-04): the host's first label counts, at low confidence, listed, not preselected."""
        from services.dast_route_suggestion_service import Candidate, match_target
        keys = _keys('portal', ('portal-admin', None), ('portal-web', None))
        self.assertEqual(match_target(keys, [Candidate('admin', 'host label', cap='low')])[:2], (1, 'low'))
        self.assertEqual(match_target(keys, [Candidate('portal-admin', 'host label', cap='low')])[:2], (1, 'low'))
        # a path segment is capped at medium in S1 even when it is the full name
        self.assertEqual(match_target(keys, [Candidate('portal-admin', 'segment', cap='medium')])[:2], (1, 'medium'))
        # the best candidate wins: a medium segment over a low host label
        self.assertEqual(match_target(keys, [Candidate('web', 'host label', cap='low'),
                                             Candidate('admin', 'segment', cap='medium')])[:2], (1, 'medium'))


class PrefixAndPortfolioTest(unittest.TestCase):

    def test_a_leaf_second_segment_collapses_to_the_first(self):
        from services.dast_route_suggestion_service import is_leaf_segment, suggestion_prefix
        self.assertEqual(suggestion_prefix('/'), '')
        self.assertEqual(suggestion_prefix('/static'), '/static')
        self.assertEqual(suggestion_prefix('/api/payments/refunds/7'), '/api/payments')
        self.assertEqual(suggestion_prefix('/static/app.js'), '/static')
        self.assertEqual(suggestion_prefix('/orders/7'), '/orders')
        self.assertEqual(suggestion_prefix('/legacy/v1/login'), '/legacy')
        self.assertEqual(suggestion_prefix('/v1/orders/1'), '/v1/orders')
        self.assertEqual(suggestion_prefix('/files/3f2a9c1e8b7d4e6f/x'), '/files')
        self.assertFalse(is_leaf_segment('payments'))
        self.assertTrue(is_leaf_segment('index.html'))

    def test_the_portfolio_name_names_no_project(self):
        """`portal-web` with `-web` dropped is `portal`; the host `portal.internal.example` must not point at it."""
        from services.dast_route_suggestion_service import Candidate, match_target
        keys = _keys('portal', ('portal-web', None), ('portal-backend', 'https://git.example.com/portal/portal-backend'))
        self.assertEqual(match_target(keys, [Candidate('portal', 'host label', cap='low')])[:2], (None, None))
        # a generic role word alone names nothing either; the full name still does
        self.assertEqual(match_target(keys, [Candidate('web', 'host label', cap='low')])[:2], (None, None))
        self.assertEqual(match_target(keys, [Candidate('portal-web', 'segment', cap='medium')])[:2], (1, 'medium'))


class SuggestionSetup(RoutingPageSetup):
    """DAST-02's Product (shop: shop-gateway, shop-billing; rule /api/billing enabled, admin.example.com disabled; eight users;
    one ZAP upload) plus two Projects (shop-users with a repository, shop-console) and a second upload (SECOND)."""

    def setUp(self):
        super().setUp()
        from models.native import NativeEnvironment, NativeProject
        db = self.db
        self.users_project, self.console = (NativeProject(name=n, prod_type_id=self.shop.id)
                                            for n in ('shop-users', 'shop-console'))
        db.session.add_all([self.users_project, self.console])
        db.session.flush()
        db.session.add(NativeEnvironment(name='main', product_id=self.users_project.id,
                                         source_code_management_uri='https://git.example.com/shop/users-service'))
        db.session.commit()
        self._import_second()

    def _import_second(self):
        import io
        from datetime import date
        from services.import_service import ImportService
        ImportService(self.db.session).import_scan(
            product_name='shop-gateway', project_name='dast', environment_name='dast', scan_type='ZAP Scan',
            file_obj=io.BytesIO(SECOND), filename='zap2.xml', branch_tag='main', service='console',
            commit_hash='b' * 40, build_id='2', scan_date=date.today())

    def _base(self):
        return f'/product/{self.shop.id}/dast-routing'

    def _suggestions(self):
        from services.dast_route_suggestion_service import build_suggestions
        return build_suggestions(self.db.session, self.shop.id)

    def _rows(self):
        result = self._suggestions()
        return {(g['host'], r['prefix']): r for g in result['groups'] for r in g['rows']}

    def _rule_count(self):
        from models.native import NativeDastRoute
        self.db.session.expire_all()
        return self.db.session.query(NativeDastRoute).count()

    def _audit(self, action):
        from models.dashboard import AuditLog
        return self.db.session.query(AuditLog).filter_by(action=action).order_by(AuditLog.id).all()


class BuildSuggestionsTest(SuggestionSetup, unittest.TestCase):

    def test_findings_are_grouped_by_host_and_two_segment_prefix(self):
        result = self._suggestions()
        self.assertEqual([(g['host'], g['count']) for g in result['groups']],
                         [('app.example.com', 5), ('console.example.com', 2), ('static.example.com', 1)])
        rows = self._rows()
        # A row counts the findings under its prefix, as the Unrouted tab and the form's preview do (part 3): the host
        # row of console.example.com counts the root finding and the one under /login.
        self.assertEqual(sorted((key, r['findings']) for key, r in rows.items()),
                         [(('app.example.com', '/api/billingx'), 1), (('app.example.com', '/api/users'), 2),
                          (('app.example.com', '/home'), 2), (('console.example.com', ''), 2), (('console.example.com', '/login'), 1),
                          (('static.example.com', '/assets'), 1)])
        users = rows[('app.example.com', '/api/users')]
        self.assertEqual(users['now_in'], 'shop-gateway › dast › ZAP Scan')
        self.assertIsNotNone(users['seen'])
        self.assertEqual(result['count'], 6)
        self.assertEqual(result['unseen'], [])          # K7's section is empty without a source (part 3)

    def test_the_target_follows_the_confidence_table(self):
        rows = self._rows()
        users = rows[('app.example.com', '/api/users')]
        self.assertEqual((users['target']['name'], users['confidence'], users['preselected'],
                          [b['code'] for b in users['badges']]),
                         ('shop-users', 'medium', True, ['name match']))
        self.assertIn('users', users['reason'])
        for prefix in ('', '/login'):                   # the host label: a candidate, not preselected
            row = rows[('console.example.com', prefix)]
            self.assertEqual((row['target']['name'], row['confidence'], row['preselected']),
                             ('shop-console', 'low', False))
        for key in (('app.example.com', '/api/billingx'), ('app.example.com', '/home'), ('static.example.com', '/assets')):
            self.assertEqual((rows[key]['target'], rows[key]['confidence'], rows[key]['preselected']),
                             (None, None, False), key)
        self.assertIn('shop', rows[('app.example.com', '/home')]['reason'])
        self.assertEqual(self._suggestions()['preselected'], 1)

    def test_no_suggestion_where_a_rule_exists(self):
        """admin.example.com has a (disabled) rule for the whole host: the root finding there is not suggested again."""
        self.assertNotIn(('admin.example.com', ''), self._rows())
        from services.dast_route_service import save_route
        from utils.audit import system_actor
        save_route(self.db.session, product_id=self.shop.id, host='console.example.com', path_prefix='/login',
                   target_project_id=self.console.id, enabled=False, actor=system_actor('t'))
        self.db.session.commit()
        self.assertNotIn(('console.example.com', '/login'), self._rows())
        self.assertIn(('console.example.com', ''), self._rows())

    def test_a_product_without_rules_gets_suggestions_from_its_unmarked_findings(self):
        """An import marks findings only when the Product has an enabled rule, so a Product's first DAST uploads, the
        ones its first rules are suggested from, carry no mark. They are suggested all the same; the Unrouted tab,
        which reads the marks, stays as DAST-02 left it."""
        import io
        from datetime import date
        from models.native import NativeProduct, NativeProject
        from services.dast_route_service import unrouted_overview
        from services.dast_route_suggestion_service import build_suggestions
        from services.import_service import ImportService
        blank = NativeProduct(name='blank')
        self.db.session.add(blank)
        self.db.session.flush()
        gateway, orders = (NativeProject(name=n, prod_type_id=blank.id) for n in ('blank-gw', 'blank-orders'))
        self.db.session.add_all([gateway, orders])
        self.db.session.commit()
        ImportService(self.db.session).import_scan(
            product_name='blank-gw', project_name='dast', environment_name='dast', scan_type='ZAP Scan',
            file_obj=io.BytesIO(_zap('https://shop.y.com/orders/1', 'https://shop.y.com/orders/2',
                                     'https://shop.y.com/cart')),
            filename='zap3.xml', branch_tag='main', service='web', commit_hash='c' * 40, build_id='3',
            scan_date=date.today())
        result = build_suggestions(self.db.session, blank.id)
        rows = {(g['host'], r['prefix']): r for g in result['groups'] for r in g['rows']}
        self.assertEqual(sorted((key, r['findings']) for key, r in rows.items()),
                         [(('shop.y.com', '/cart'), 1), (('shop.y.com', '/orders'), 2)])
        self.assertEqual((rows[('shop.y.com', '/orders')]['target']['name'], rows[('shop.y.com', '/orders')]['confidence']),
                         ('blank-orders', 'medium'))
        self.assertEqual(unrouted_overview(self.db.session, blank.id)['open'], 0)
        # a rule for the host covers the unmarked uploads from before it: they are not suggested under it
        from services.dast_route_service import save_route
        from utils.audit import system_actor
        save_route(self.db.session, product_id=blank.id, host='shop.y.com', path_prefix='', target_project_id=gateway.id,
                   actor=system_actor('t'))
        self.db.session.commit()
        self.assertEqual(build_suggestions(self.db.session, blank.id)['groups'], [])

    def test_a_segment_boundary_is_kept(self):
        """/api/billingx stays its own row: the enabled /api/billing rule does not cover it, and nor does a suggestion."""
        rows = self._rows()
        self.assertIn(('app.example.com', '/api/billingx'), rows)
        self.assertEqual(rows[('app.example.com', '/api/billingx')]['findings'], 1)

    def test_dismiss_hides_the_row_and_restore_brings_it_back_both_audited(self):
        from models.native import NativeDastRouteSuggestionDismissal
        from services.dast_route_suggestion_service import dismiss, restore
        row = dismiss(self.db.session, self.shop.id, 'Console.Example.com', '/', actor=self.users['pmaint'],
                      note='Probe endpoint, not an application.')
        self.db.session.commit()
        self.assertEqual((row.host, row.path_prefix, row.dismissed_by, row.note),
                         ('console.example.com', '', 'pmaint', 'Probe endpoint, not an application.'))
        result = self._suggestions()
        self.assertNotIn(('console.example.com', ''), {(g['host'], r['prefix']) for g in result['groups']
                                                 for r in g['rows']})
        (dismissed,) = result['dismissed']
        self.assertEqual((dismissed['host'], dismissed['prefix'], dismissed['hidden'], dismissed['by']),
                         ('console.example.com', '', 1, 'pmaint'))
        self.assertEqual(result['count'], 5)
        audit = self._audit('dast_route_suggestion_dismiss')
        self.assertEqual([(a.user_email, a.target_id) for a in audit], [('pmaint@example.com', str(row.id))])
        self.assertIn('console.example.com/', audit[0].detail)
        # a second dismiss of the same (host, prefix) is the same row, no second audit
        again = dismiss(self.db.session, self.shop.id, 'console.example.com', '', actor=self.users['admin'])
        self.db.session.commit()
        self.assertEqual(again.id, row.id)
        self.assertEqual(len(self._audit('dast_route_suggestion_dismiss')), 1)

        restore(self.db.session, self.shop.id, row.id, actor=self.users['admin'])
        self.db.session.commit()
        self.assertEqual(self.db.session.query(NativeDastRouteSuggestionDismissal).count(), 0)
        self.assertIn(('console.example.com', ''), self._rows())
        audit = self._audit('dast_route_suggestion_restore')
        self.assertEqual([(a.user_email, a.target_id) for a in audit], [('admin@example.com', str(row.id))])

    def test_a_dismissal_of_a_prefix_without_findings_is_listed_with_nothing_hidden(self):
        from services.dast_route_suggestion_service import dismiss
        dismiss(self.db.session, self.shop.id, 'app.example.com', '/healthz', actor=self.users['admin'])
        self.db.session.commit()
        (dismissed,) = self._suggestions()['dismissed']
        self.assertEqual((dismissed['prefix'], dismissed['hidden']), ('/healthz', 0))

    def test_restore_of_another_product_s_dismissal_is_refused(self):
        from models.native import NativeProduct
        from services.dast_route_service import DastRouteError
        from services.dast_route_suggestion_service import dismiss, restore
        other = NativeProduct(name='other')
        self.db.session.add(other)
        self.db.session.flush()
        row = dismiss(self.db.session, other.id, 'x.other.com', '', actor=self.users['admin'])
        self.db.session.commit()
        with self.assertRaises(DastRouteError):
            restore(self.db.session, self.shop.id, row.id, actor=self.users['admin'])


class SuggestionsRoutesTest(SuggestionSetup, unittest.TestCase):

    def _tab(self):
        return self.client.get(f'{self._base()}?tab=suggestions')

    def _dismiss(self, host='console.example.com', prefix='', note='', **extra):
        data = {'host': host, 'prefix': prefix, 'note': note}
        data.update(extra)
        return self.client.post(f'{self._base()}/suggestions/dismiss', data=data)

    def _dismissals(self):
        from models.native import NativeDastRouteSuggestionDismissal
        self.db.session.expire_all()
        return self.db.session.query(NativeDastRouteSuggestionDismissal).all()

    # -- who sees the tab (K4 a) ---------------------------------------------------------------------------------

    def test_the_tab_and_its_endpoints_are_for_those_who_may_write_rules(self):
        expected = {'admin': 200, 'sec': 200, 'pmaint': 200, 'powner': 200,
                    'pdev': 403, 'projmaint': 403, 'billdev': 403, 'outsider': 403}
        for uid, status in expected.items():
            self._login(uid)
            self.assertEqual(self._tab().status_code, status, uid)
            unrouted = self.client.get(self._base()).get_data(as_text=True)
            self.assertEqual('tab=suggestions' in unrouted, status == 200, uid)
            if status == 403:
                self.assertEqual(self._dismiss().status_code, 403, uid)
                self.assertEqual(self.client.post(f'{self._base()}/suggestions/1/restore').status_code, 403, uid)
        self.assertEqual(self._dismissals(), [])
        from flask import g
        self.client = self.app.test_client()
        self.assertIn(self._tab().status_code, (302, 401))
        self.assertIn(self._dismiss().status_code, (302, 401))

    # -- the tab -------------------------------------------------------------------------------------------------

    def test_the_tab_lists_the_suggestions_with_their_accept_links(self):
        self._login('pmaint')
        html = self._tab().get_data(as_text=True)
        base = self._base()
        self.assertIn('Suggested rules', html)
        # preselected: the target in the link, "Accept"
        self.assertIn(f'{base}/rules/new?host=app.example.com&amp;prefix=/api/users&amp;target={self.users_project.id}'
                      f'&amp;via=findings', html)
        self.assertIn('shop-users', html)
        self.assertIn('name match', html)
        # a low-confidence candidate: listed, no target in the link, "Create rule"
        self.assertIn(f'{base}/rules/new?host=console.example.com&amp;prefix=&amp;via=findings', html)
        self.assertIn('Candidate', html)
        self.assertIn('shop-console', html)
        self.assertIn('Not preselected', html)
        # no target: the rule shape alone
        self.assertIn(f'{base}/rules/new?host=static.example.com&amp;prefix=/assets&amp;via=findings', html)
        self.assertIn('Choose the Project', html)
        # the host with a rule is not suggested
        self.assertNotIn('host=admin.example.com', html)
        # the Dismissed card and the dismiss form
        self.assertIn('Dismissed', html)
        self.assertIn(f'{base}/suggestions/dismiss', html)
        # the Sources card with its upload control (part 2), no fetch button yet (part 4)
        self.assertIn('type="file"', html)
        self.assertNotIn('Fetch', html)

    def test_the_tab_count_and_the_kpi_strip(self):
        self._login('admin')
        html = self._tab().get_data(as_text=True)
        self.assertIn('Target preselected', html)
        self.assertIn('Not seen in scans yet', html)
        self.assertIn('How a target is matched', html)

    # -- accept: a GET into DAST-02's form ------------------------------------------------------------------------

    def test_accept_prefills_the_form_with_the_band_and_writes_nothing(self):
        self._login('powner')
        before = (self._rule_count(), len(self._audit('dast_route_save')))
        url = (f'{self._base()}/rules/new?host=app.example.com&prefix=/api/users&target={self.users_project.id}'
               f'&via=findings')
        html = self.client.get(url).get_data(as_text=True)
        self.assertIn('value="app.example.com"', html)
        self.assertIn('value="/api/users"', html)
        self.assertRegex(html, rf'<option value="{self.users_project.id}"[^>]*\sselected')
        self.assertIn('Prefilled from a suggestion', html)
        self.assertIn('name="via" value="findings"', html)
        self.assertIn('medium', html)
        self.assertIn('Nothing is saved yet', html)
        self.assertEqual((self._rule_count(), len(self._audit('dast_route_save'))), before)
        # a candidate without a target: the Project is left to choose
        html = self.client.get(f'{self._base()}/rules/new?host=console.example.com&prefix=&via=findings').get_data(
            as_text=True)
        self.assertIn('Choose a Project', html)
        self.assertIn('Prefilled from a suggestion', html)
        # an unknown `via` is dropped, the plain form shows
        html = self.client.get(f'{self._base()}/rules/new?host=app.example.com&prefix=/home&via=nope').get_data(
            as_text=True)
        self.assertNotIn('Prefilled from a suggestion', html)
        self.assertNotIn('name="via"', html)
        self.assertEqual((self._rule_count(), len(self._audit('dast_route_save'))), before)

    def test_the_rule_is_written_only_by_the_form_s_save_and_its_audit_names_the_suggestion(self):
        self._login('pmaint')
        before = self._rule_count()
        response = self.client.post(f'{self._base()}/rules', data={
            'host': 'app.example.com', 'path_prefix': '/api/users', 'target_project_id': self.users_project.id,
            'enabled': 'on', 'via': 'findings'})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self._rule_count(), before + 1)
        audit = self._audit('dast_route_save')[-1]
        self.assertIn('via suggestion: findings', audit.detail)
        self.assertIn('app.example.com/api/users', audit.detail)
        # the suggestion is gone now that the rule exists
        self.assertNotIn(('app.example.com', '/api/users'), {(g['host'], r['prefix'])
                                                      for g in self._suggestions()['groups'] for r in g['rows']})

    # -- dismiss and restore -------------------------------------------------------------------------------------

    def test_dismiss_and_restore_posts_with_csrf(self):
        self.app.config['WTF_CSRF_ENABLED'] = True
        self.addCleanup(self.app.config.__setitem__, 'WTF_CSRF_ENABLED', False)
        self._login('pmaint')
        self.assertEqual(self._dismiss().status_code, 400)
        self.assertEqual(self._dismissals(), [])
        html = self._tab().get_data(as_text=True)
        token = re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)
        response = self._dismiss(note='Probe endpoint.', csrf_token=token)
        self.assertEqual(response.status_code, 302)
        self.assertIn('tab=suggestions', response.headers['Location'])
        (row,) = self._dismissals()
        self.assertEqual((row.host, row.path_prefix, row.note, row.dismissed_by),
                         ('console.example.com', '', 'Probe endpoint.', 'pmaint'))
        html = self._tab().get_data(as_text=True)
        self.assertIn(f'{self._base()}/suggestions/{row.id}/restore', html)
        self.assertIn('Probe endpoint.', html)
        self.assertEqual(self.client.post(f'{self._base()}/suggestions/{row.id}/restore').status_code, 400)
        response = self.client.post(f'{self._base()}/suggestions/{row.id}/restore', data={'csrf_token': token})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self._dismissals(), [])
        self.assertEqual(len(self._audit('dast_route_suggestion_dismiss')), 1)
        self.assertEqual(len(self._audit('dast_route_suggestion_restore')), 1)

    def test_a_refused_dismiss_writes_nothing_and_says_why(self):
        self._login('admin')
        response = self._dismiss(host='not a host')
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self._dismissals(), [])
        html = self._tab().get_data(as_text=True)
        self.assertIn('Enter a host name', html)

    def test_a_dismissal_of_another_product_is_not_found_here(self):
        from models.native import NativeProduct
        from services.dast_route_suggestion_service import dismiss
        other = NativeProduct(name='other')
        self.db.session.add(other)
        self.db.session.flush()
        row = dismiss(self.db.session, other.id, 'x.other.com', '', actor=self.users['admin'])
        self.db.session.commit()
        self._login('admin')
        self.assertEqual(self.client.post(f'{self._base()}/suggestions/{row.id}/restore').status_code, 404)
        self.assertEqual(len(self._dismissals()), 1)

    def test_nothing_in_this_part_writes_a_rule(self):
        self._login('admin')
        before = self._rule_count()
        self._tab()
        self.client.get(f'{self._base()}/rules/new?host=app.example.com&prefix=/api/users&target={self.users_project.id}'
                        f'&via=findings')
        self._dismiss()
        (row,) = self._dismissals()
        self.client.post(f'{self._base()}/suggestions/{row.id}/restore')
        self.assertEqual(self._rule_count(), before)
        self.assertEqual(self._audit('dast_route_save')[-1].detail.count('via suggestion'), 0)


class CombinedSourcesTest(SuggestionSetup, unittest.TestCase):
    """Part 3: several sources and the findings contributing to one (host, prefix) suggestion.

    The fixtures of tests/fixtures/dast_route_sources name the Product's Projects: the Ingress list and the HTTPRoute
    list agree on /api/users (shop-users) and /legacy (shop-gateway), disagree on static.example.com/assets, send /home to
    cdn-proxy (a Project of another Product), and name pay.example.com, which no scan has reached; the OpenAPI documents add
    a relative server (/api/users) and the Billing API on pay.example.com/v1; the Swagger document names console.example.com/api.
    """

    FIXTURES = ('ingress-list.yaml', 'httproute-v1.yaml', 'openapi-3.0.yaml', 'openapi-3.1.json', 'swagger-2.0.json')

    def setUp(self):
        super().setUp()
        from models.native import NativeProduct, NativeProject
        shared = NativeProduct(name='shared')
        self.db.session.add(shared)
        self.db.session.flush()
        self.db.session.add(NativeProject(name='cdn-proxy', prod_type_id=shared.id))
        self.db.session.commit()
        self._load(*self.FIXTURES)

    def _load(self, *names):
        from pathlib import Path
        from services import dast_route_sources as sources
        folder = Path(__file__).resolve().parent / 'fixtures' / 'dast_route_sources'
        for name in names:
            data = (folder / name).read_bytes()
            sources.store_source(self.db.session, self.shop.id, sources.parse_source(data, name), label=name,
                                 fingerprint=sources.fingerprint(data), actor=self.users['admin'])
        self.db.session.commit()

    def _unseen(self):
        return {(g['host'], r['prefix']): r for g in self._suggestions()['unseen'] for r in g['rows']}

    @staticmethod
    def _badges(row):
        return [b['code'] for b in row['badges']]

    def test_sources_and_findings_that_agree_give_one_suggestion_with_the_badge(self):
        row = self._rows()[('app.example.com', '/api/users')]
        self.assertEqual((row['target']['name'], row['confidence'], row['preselected']), ('shop-users', 'high', True))
        self.assertIn('sources agree', self._badges(row))
        self.assertNotIn('name match', self._badges(row))
        self.assertEqual([e['kind'] for e in row['evidence']], ['ingress', 'httproute', 'openapi', 'findings'])
        ingress, route, openapi, findings = row['evidence']
        self.assertEqual((ingress['resource'], ingress['backend'], ingress['label'], ingress['doc'], ingress['ref']),
                         ('shop-public', 'users-service', 'ingress-list.yaml', 1, 'rules[0].http.paths[0]'))
        self.assertEqual((route['resource'], route['backend']), ('api-routes', 'shop-users'))
        # the OpenAPI relative server /api/users is attached to this host by the findings under it
        self.assertEqual((openapi['title'], openapi['relative'], openapi['server_url']), ('Users API', True, '/api/users'))
        self.assertEqual(findings['count'], 2)
        self.assertEqual(row['findings'], 2)
        self.assertEqual(row['via'], 'ingress')
        self.assertIn('users-service', row['reason'])

    def test_sources_that_disagree_leave_the_project_to_choose_with_the_conflict_badge(self):
        row = self._rows()[('static.example.com', '/assets')]
        self.assertEqual((row['target'], row['confidence'], row['preselected']), (None, None, False))
        self.assertEqual(self._badges(row), ['conflict'])
        self.assertIn('shop-gateway', row['reason'])
        self.assertIn('shop-billing', row['reason'])
        self.assertEqual([e['kind'] for e in row['evidence']], ['ingress', 'httproute', 'findings'])

    def test_a_regex_path_is_cut_and_badged_and_an_exact_path_is_noted(self):
        rows = self._rows()
        legacy = rows[('app.example.com', '/legacy')]
        self.assertEqual((legacy['findings'], legacy['target']['name'], legacy['confidence']), (0, 'shop-gateway', 'high'))
        self.assertEqual(sorted(self._badges(legacy)), ['regex shortened', 'sources agree'])
        self.assertEqual([e.get('cut_from') for e in legacy['evidence']], ['/legacy/(.*)', '/legacy/(v[0-9]+)/.*'])
        login = rows[('console.example.com', '/login')]
        self.assertIn('exact in source', self._badges(login))
        self.assertEqual((login['target']['name'], login['confidence']), ('shop-console', 'medium'))
        self.assertIn('sources agree', self._badges(login))     # the Ingress (medium) and the host label (low) agree

    def test_a_backend_of_another_product_is_shown_as_outside_and_is_no_target(self):
        row = self._rows()[('app.example.com', '/home')]
        self.assertEqual((row['target'], row['preselected']), (None, False))
        self.assertEqual(self._badges(row), ['outside'])
        self.assertIn('cdn-proxy', row['reason'])
        self.assertIn('shared', row['reason'])

    def test_hosts_no_scan_reached_are_their_own_section_when_a_source_names_a_project(self):
        """K7 (a). A row on an unseen host is listed when its target is preselected; the other hosts are counted."""
        result = self._suggestions()
        self.assertEqual([g['host'] for g in result['unseen']], ['pay.example.com'])
        unseen = self._unseen()
        root, v1 = unseen[('pay.example.com', '')], unseen[('pay.example.com', '/v1')]
        self.assertEqual((root['target']['name'], root['confidence'], root['findings']), ('shop-billing', 'high', 0))
        self.assertEqual((v1['target']['name'], v1['confidence'], self._badges(v1)), ('shop-billing', 'medium', ['name match']))
        self.assertEqual(v1['evidence'][0]['kind'], 'openapi')
        self.assertEqual((v1['evidence'][0]['server_url'], v1['evidence'][0]['common_prefix'], v1['evidence'][0]['path_count']),
                         ('https://pay.example.com', '/v1', 3))
        self.assertEqual([r['prefix'] for r in result['unseen'][0]['rows']], ['', '/v1'])   # high first
        self.assertEqual(result['not_listed'], {'other_hosts': 1, 'wildcards': 2, 'unresolved_servers': 1,
                                                'unattached_servers': 0})
        self.assertEqual((result['count'], result['seen_count'], result['source_count']), (10, 8, 5))
        self.assertEqual((result['high'], result['medium'], result['preselected']), (3, 4, 7))

    def test_a_prefix_without_findings_on_a_seen_host_is_listed_among_its_rows(self):
        """Organizer decision (2026-10-04): "0 · none yet" among the host's rows, not in the unseen section."""
        rows = self._rows()
        api = rows[('console.example.com', '/api')]
        self.assertEqual((api['findings'], api['target']['name'], api['confidence'], api['evidence'][0]['kind']),
                         (0, 'shop-console', 'medium', 'openapi'))
        self.assertEqual(api['evidence'][0]['version'], '2.0')
        self.assertNotIn(('console.example.com', '/api'), self._unseen())

    def test_rows_with_findings_and_high_confidence_come_first(self):
        groups = {g['host']: g for g in self._suggestions()['groups']}
        self.assertEqual([r['prefix'] for r in groups['app.example.com']['rows']],
                         ['/api/users', '/home', '/api/billingx', '/legacy'])
        self.assertEqual(groups['app.example.com']['count'], 5)
        self.assertEqual([r['prefix'] for r in groups['console.example.com']['rows']], ['', '/login', '/api'])

    def test_a_rule_hides_the_source_rows_it_covers_and_a_dismissal_hides_them_too(self):
        from services.dast_route_suggestion_service import dismiss
        self.assertNotIn(('app.example.com', '/api/billing'), self._rows())      # the enabled rule
        dismiss(self.db.session, self.shop.id, 'pay.example.com', '', actor=self.users['admin'])
        self.db.session.commit()
        result = self._suggestions()
        self.assertEqual([r['prefix'] for r in result['unseen'][0]['rows']], ['/v1'])
        (dismissed,) = result['dismissed']
        self.assertEqual((dismissed['hidden'], dismissed['hidden_sources']), (0, 1))

    def test_find_suggestion_reads_the_unseen_rows_too(self):
        from services.dast_route_suggestion_service import find_suggestion
        row = find_suggestion(self.db.session, self.shop.id, 'pay.example.com', '/v1')
        self.assertEqual((row['host'], row['target']['name']), ('pay.example.com', 'shop-billing'))

    def test_the_tab_shows_the_sections_the_badges_and_the_sources_card(self):
        self._login('pmaint')
        html = self.client.get(f'{self._base()}?tab=suggestions').get_data(as_text=True)
        for text in ('sources agree', 'conflict', 'regex shortened', 'exact in source', 'outside shop',
                     'Not seen in scans yet', 'pay.example.com', 'ingress-list.yaml', 'swagger-2.0.json', 'Remove',
                     'Not listed', 'none yet', 'shop-public', 'api-routes', 'Users API'):
            self.assertIn(text, html, text)
        base = self._base()
        self.assertIn(f'{base}/rules/new?host=app.example.com&amp;prefix=/api/users&amp;target={self.users_project.id}'
                      f'&amp;via=ingress', html)
        self.assertIn(f'{base}/rules/new?host=pay.example.com&amp;prefix=&amp;target={self.billing.id}&amp;via=ingress', html)
        self.assertIn(f'{base}/rules/new?host=static.example.com&amp;prefix=/assets&amp;via=ingress', html)

    def test_accepting_a_source_suggestion_writes_the_rule_through_the_form_with_its_kind_in_the_audit(self):
        self._login('pmaint')
        before = self._rule_count()
        html = self.client.get(f'{self._base()}/rules/new?host=pay.example.com&prefix=&target={self.billing.id}&via=ingress'
                               ).get_data(as_text=True)
        self.assertIn('Prefilled from a suggestion', html)
        self.assertIn('pay-public', html)          # the Ingress evidence line in the band
        self.assertIn('name="via" value="ingress"', html)
        self.assertEqual(self._rule_count(), before)
        response = self.client.post(f'{self._base()}/rules', data={
            'host': 'pay.example.com', 'path_prefix': '', 'target_project_id': self.billing.id, 'enabled': 'on',
            'via': 'ingress'})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self._rule_count(), before + 1)
        self.assertIn('via suggestion: ingress', self._audit('dast_route_save')[-1].detail)
        self.assertEqual(self._suggestions()['unseen'], [])    # the rule covers both pay.example.com rows

    def test_nothing_in_the_combination_writes_a_rule(self):
        before = self._rule_count()
        self._suggestions()
        self._login('admin')
        self.client.get(f'{self._base()}?tab=suggestions')
        self.assertEqual(self._rule_count(), before)


if __name__ == '__main__':
    unittest.main()
