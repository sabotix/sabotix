"""DAST-02 part 2: writing a Product's DAST routing rules from its routing page, forward only.

- Create, edit, disable/enable and delete; each is one commit with its audit rows, and a refused one writes nothing.
- Only admin, sec_admin and the Product's maintainer or owner may write (K2); the buttons show only for them.
- A rule routes the uploads after it; findings already uploaded stay where they are.
- When the Product's last enabled rule is disabled or deleted, the routing marks of its findings are cleared in the
  same transaction and audited (DAST-01 carryover). With an enabled rule left, a deleted rule's findings stay 'routed'.
- The import reads the rules FOR SHARE, so a rule write waits for an import that already read it.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests.test_dast_01_import_routing import HOST, _zap
from tests.test_dast_02_routing_page import PAYLOAD, RoutingPageSetup
from tests import sql_counter


class DastRuleWritesTest(RoutingPageSetup, unittest.TestCase):

    def _base(self):
        return f'/product/{self.shop.id}/dast-routing'

    def _rules(self):
        from models.native import NativeDastRoute
        self.db.session.expire_all()
        return {(r.host, r.path_prefix): r for r in self.db.session.query(NativeDastRoute)
                .filter_by(product_id=self.shop.id)}

    def _marks(self):
        """(state, route_id, reason) per finding URL (or title for the one without a URL)."""
        from models.native import NativeFinding
        self.db.session.expire_all()
        return {(f.file_path or f.title): (f.dast_route_state, f.dast_route_id, f.dast_unrouted_reason)
                for f in self.db.session.query(NativeFinding)}

    def _audit(self, action):
        from models.dashboard import AuditLog
        return self.db.session.query(AuditLog).filter_by(action=action).all()

    def _create(self, **form):
        values = {'host': 'App.Example.com:443', 'path_prefix': 'api/users/', 'target_project_id': self.billing.id,
                  'enabled': 'on'}
        values.update(form)
        return self.client.post(f'{self._base()}/rules', data={k: v for k, v in values.items() if v is not None})

    # -- create and edit ---------------------------------------------------------------------------------------

    def test_a_maintainer_creates_a_rule_normalised_named_and_audited(self):
        self._login('pmaint')
        response = self._create()
        self.assertEqual(response.status_code, 302)
        self.assertIn('tab=rules', response.headers['Location'])
        rule = self._rules()[('app.example.com', '/api/users')]
        self.assertEqual((rule.target_project_id, rule.enabled, rule.created_by), (self.billing.id, True, 'pmaint'))
        audit = [a for a in self._audit('dast_route_save') if a.target_id == str(rule.id)]
        self.assertEqual([a.user_email for a in audit], ['pmaint@example.com'])

    def test_a_refused_rule_shows_why_and_writes_nothing(self):
        from models.native import NativeProduct, NativeProject
        other = NativeProduct(name='other')
        self.db.session.add(other)
        self.db.session.flush()
        foreign = NativeProject(name='other-app', prod_type_id=other.id)
        self.db.session.add(foreign)
        self.db.session.commit()
        self._login('admin')
        before = (len(self._rules()), len(self._audit('dast_route_save')))
        # SELECTOR-STD-01 A18: a Project of another Product is not in the form's set, so the POST refuses it by
        # `require_offered` (403; 404 for an id that names no Project), before the rule service is asked.
        for target in (foreign.id, foreign.id + 1000):
            response = self._create(target_project_id=target)
            self.assertEqual(response.status_code, 403 if target == foreign.id else 404, target)
        self.assertEqual((len(self._rules()), len(self._audit('dast_route_save'))), before)
        for form, reason in (({'path_prefix': '/api/billing'}, 'already has a rule'),
                             ({'target_project_id': None}, 'Choose the Project')):
            response = self._create(**form)
            self.assertEqual(response.status_code, 400, form)
            html = response.get_data(as_text=True)
            self.assertIn(reason, html)
            self.assertIn('value="App.Example.com:443"', html)  # what was typed comes back
        self.assertEqual((len(self._rules()), len(self._audit('dast_route_save'))), before)

    def test_the_new_rule_form_is_prefilled_from_an_unrouted_row(self):
        self._login('admin')
        html = self.client.get(f'{self._base()}/rules/new?host=app.example.com&prefix=/api/users').get_data(as_text=True)
        self.assertIn('value="app.example.com"', html)
        self.assertIn('value="/api/users"', html)
        self.assertIn('Choose a Project', html)
        self.assertIn('shop-billing', html)

    def test_an_edit_applies_forward_and_leaves_routed_findings_where_they_are(self):
        from models.native import NativeFinding
        self._login('powner')
        response = self.client.post(f'{self._base()}/rules/{self.rule.id}',
                                    data={'host': 'app.example.com', 'path_prefix': '/api/billing',
                                          'target_project_id': self.gateway.id, 'enabled': 'on'})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self._rules()[('app.example.com', '/api/billing')].target_project_id, self.gateway.id)
        invoice = self.db.session.query(NativeFinding).filter_by(file_path=f'{HOST}/api/billing/invoices').one()
        self.assertEqual((invoice.test.environment.product_id, invoice.dast_route_state, invoice.dast_route_id),
                         (self.billing.id, 'routed', self.rule.id))
        (edit,) = [a for a in self._audit('dast_route_save') if a.target_id == str(self.rule.id)
                   and a.user_email == 'powner@example.com']
        self.assertIn(f'(was app.example.com/api/billing -> {self.billing.id})', edit.detail)

    def test_the_next_upload_follows_a_new_rule(self):
        from models.native import NativeFinding
        self._login('admin')
        self._create()
        self._import(_zap(f'{HOST}/api/users/2'))
        rule = self._rules()[('app.example.com', '/api/users')]
        found = self.db.session.query(NativeFinding).filter_by(file_path=f'{HOST}/api/users/2').one()
        self.assertEqual((found.test.environment.product_id, found.dast_route_state, found.dast_route_id),
                         (self.billing.id, 'routed', rule.id))
        # The earlier finding under the same path was not moved (part 3 moves).
        earlier = self.db.session.query(NativeFinding).filter_by(file_path=f'{HOST}/api/users/1').one()
        self.assertEqual((earlier.test.environment.product_id, earlier.dast_route_state),
                         (self.gateway.id, 'unrouted'))

    # -- disable, enable, delete, and the marks ----------------------------------------------------------------

    def test_disabling_the_last_enabled_rule_clears_the_marks_and_enabling_does_not_restore_them(self):
        self.assertEqual(sum(1 for mark in self._marks().values() if mark[0]), 6)
        self._login('sec')
        self.assertEqual(self.client.post(f'{self._base()}/rules/{self.rule.id}/toggle').status_code, 302)
        self.assertFalse(self._rules()[('app.example.com', '/api/billing')].enabled)
        self.assertEqual(set(self._marks().values()), {(None, None, None)})
        (cleared,) = self._audit('dast_route_marks_cleared')
        self.assertEqual((cleared.target_id, cleared.user_email), (str(self.shop.id), 'sec@example.com'))
        self.assertTrue(cleared.detail.startswith('6 findings'))
        self.client.post(f'{self._base()}/rules/{self.rule.id}/toggle')
        self.assertTrue(self._rules()[('app.example.com', '/api/billing')].enabled)
        self.assertEqual(set(self._marks().values()), {(None, None, None)})
        self.assertEqual(len(self._audit('dast_route_marks_cleared')), 1)

    def test_deleting_a_rule_with_another_enabled_leaves_its_findings_routed_without_a_rule(self):
        self._login('admin')
        self._create()
        self.assertEqual(self.client.post(f'{self._base()}/rules/{self.rule.id}/delete').status_code, 302)
        self.assertNotIn(('app.example.com', '/api/billing'), self._rules())
        marks = self._marks()
        self.assertEqual(marks[f'{HOST}/api/billing/invoices'], ('routed', None, None))
        self.assertEqual(marks[f'{HOST}/home'], ('unrouted', None, 'no_matching_rule'))
        self.assertEqual(self._audit('dast_route_marks_cleared'), [])
        self.assertEqual(len(self._audit('dast_route_delete')), 1)

    def test_deleting_the_last_enabled_rule_clears_the_marks(self):
        self._login('admin')
        self.client.post(f'{self._base()}/rules/{self.rule.id}/delete')
        self.assertEqual(set(self._marks().values()), {(None, None, None)})
        self.assertEqual(len(self._audit('dast_route_marks_cleared')), 1)
        # The disabled rule is still there; it was never routing.
        self.assertIn(('admin.example.com', ''), self._rules())

    def test_a_failure_while_clearing_rolls_the_delete_back(self):
        self._login('admin')
        with patch('services.dast_route_service.clear_marks_without_rules', side_effect=RuntimeError('boom')):
            response = self.client.post(f'{self._base()}/rules/{self.rule.id}/delete', follow_redirects=True)
        html = response.get_data(as_text=True)
        self.assertIn('could not be changed', html)
        self.assertNotIn('boom', html)
        self.assertIn(('app.example.com', '/api/billing'), self._rules())
        self.assertEqual(self._audit('dast_route_delete'), [])

    # -- who may write -----------------------------------------------------------------------------------------

    def test_only_the_product_s_maintainers_and_security_admins_may_write(self):
        rid = self.rule.id
        writes = (('get', f'{self._base()}/rules/new'), ('post', f'{self._base()}/rules'),
                  ('get', f'{self._base()}/rules/{rid}'), ('post', f'{self._base()}/rules/{rid}'),
                  ('post', f'{self._base()}/rules/{rid}/toggle'), ('post', f'{self._base()}/rules/{rid}/delete'))
        for uid in ('pdev', 'projmaint', 'billdev', 'outsider'):
            self._login(uid)
            for method, url in writes:
                self.assertEqual(getattr(self.client, method)(url).status_code, 403, (uid, method, url))
        self.assertEqual(len(self._rules()), 2)
        self.assertTrue(self._rules()[('app.example.com', '/api/billing')].enabled)
        self.client = self.app.test_client()
        self.assertIn(self.client.post(f'{self._base()}/rules/{rid}/delete').status_code, (302, 401))
        self.assertIn(('app.example.com', '/api/billing'), self._rules())

    def test_a_rule_of_another_product_is_not_found_here(self):
        from models.native import NativeProduct
        other = NativeProduct(name='other')
        self.db.session.add(other)
        self.db.session.commit()
        self._login('admin')
        # The shop's rule through the other Product's URL.
        for method, suffix in (('get', ''), ('post', '/toggle'), ('post', '/delete')):
            url = f'/product/{other.id}/dast-routing/rules/{self.rule.id}{suffix}'
            self.assertEqual(getattr(self.client, method)(url).status_code, 404, url)
        self.assertTrue(self._rules()[('app.example.com', '/api/billing')].enabled)

    def test_the_buttons_show_only_for_those_who_may_write(self):
        self._login('pmaint')
        unrouted = self.client.get(self._base()).get_data(as_text=True)
        rules = self.client.get(f'{self._base()}?tab=rules').get_data(as_text=True)
        self.assertIn(f'{self._base()}/rules/new', unrouted)
        self.assertIn(f'{self._base()}/rules/new?host=app.example.com&amp;prefix=/api/users', unrouted)
        self.assertIn(f'{self._base()}/rules/{self.rule.id}/toggle', rules)
        self.assertIn(f'{self._base()}/rules/{self.off.id}', rules)
        # The only enabled rule asks before it is disabled; the disabled one does not.
        self.assertEqual(rules.count('This is the last enabled rule of the Product.'), 2)  # table and phone card
        self._login('pdev')
        for html in (self.client.get(self._base()).get_data(as_text=True),
                     self.client.get(f'{self._base()}?tab=rules').get_data(as_text=True)):
            self.assertNotIn('/rules/new', html)
            self.assertNotIn('/toggle', html)

    def test_the_edit_page_offers_delete_with_a_warning(self):
        self._login('admin')
        html = self.client.get(f'{self._base()}/rules/{self.rule.id}').get_data(as_text=True)
        self.assertIn(f'{self._base()}/rules/{self.rule.id}/delete', html)
        self.assertIn('form="rule-delete-form"', html)
        self.assertIn('the routing marks of its findings are cleared', html)
        self.assertIn('value="/api/billing"', html)

    # -- the import's read of the rules ------------------------------------------------------------------------

    def test_the_import_reads_the_rules_for_share(self):
        with sql_counter.statements(self.db.engine) as statements:
            self._import(PAYLOAD)
        reads = [s for s in statements if 'FROM n_dast_route' in s and s.lstrip().upper().startswith('SELECT')]
        self.assertTrue(reads)
        self.assertIn('FOR SHARE', reads[0])


if __name__ == '__main__':
    unittest.main()
