"""SELECTOR-STD-01 P3: the prioritization engine assignment is a `ui.scope_select` and its POST asks `require_offered`.

The plan's finding 1: the edit route applied `int()` to the raw `products` / `projects` ids and never checked that a row
existed. A non-numeric id was a ValueError (500); an unknown id reached the commit and failed on the foreign key (500, no
audit row). Now an id the page did not offer is refused before anything is written: 404 for a value that names no row, 403
for a real row the set does not hold; the radio still decides which of the two lists is read.
"""
import os
import re
import unittest
from unittest.mock import patch

from tests import pg_support

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

ENGINE_FORM = {
    'name': 'Assign engine', 'description': '',
    'w_severity': '30', 'w_exploit': '20', 'w_criticality': '15', 'w_data_classification': '10',
    'w_compliance': '10', 'w_environment': '5', 'w_has_auth': '5', 'w_ext': '3', 'w_net': '2',
    't_urgent': '800', 't_needs_action': '500', 't_medium': '250',
}


class EngineAssignmentTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import User, db
        from models.native import NativePrioritizationEngine, NativeProduct, NativeProject
        self.db = db
        self.alpha = NativeProduct(name='alpha')
        self.beta = NativeProduct(name='beta')
        self.empty = NativeProduct(name='no-projects-yet')
        db.session.add_all([self.alpha, self.beta, self.empty])
        db.session.flush()
        self.a1 = NativeProject(name='alpha-api', prod_type_id=self.alpha.id)
        self.a2 = NativeProject(name='alpha-web', prod_type_id=self.alpha.id)
        self.b1 = NativeProject(name='beta-core', prod_type_id=self.beta.id)
        self.engine = NativePrioritizationEngine(
            name='Assign engine', is_default=False,
            weights={k: int(ENGINE_FORM[f]) for k, f in (
                ('severity', 'w_severity'), ('exploitability', 'w_exploit'), ('criticality', 'w_criticality'),
                ('data_classification', 'w_data_classification'), ('compliance', 'w_compliance'),
                ('environment', 'w_environment'), ('has_auth', 'w_has_auth'), ('external_audience', 'w_ext'),
                ('internet_accessible', 'w_net'))},
            risk_thresholds={'urgent': 800, 'needs_action': 500, 'medium': 250})
        admin = User(id='eng-admin', name='Admin', email='eng-admin@example.com')
        admin.role = 'admin'
        db.session.add_all([self.a1, self.a2, self.b1, self.engine, admin])
        db.session.commit()
        self.ids = {'alpha': self.alpha.id, 'beta': self.beta.id, 'empty': self.empty.id,
                    'a1': self.a1.id, 'a2': self.a2.id, 'b1': self.b1.id}
        self.url = f'/config/prioritization-engines/{self.engine.id}/edit'
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'eng-admin'
            sess['_fresh'] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers -----------------------------------------------------------------------------------------------------

    def post(self, **overrides):
        data = {**ENGINE_FORM, 'assignment_scope': 'product', **overrides}
        with patch('utils.priority_recompute.trigger_priority_recompute'), \
                patch('utils.priority_recompute.trigger_priority_recompute_all_products'):
            return self.client.post(self.url, data=data)

    def links(self):
        from models.native import NativeProductPrioritizationEngine, NativeProjectPrioritizationEngine
        self.db.session.expire_all()
        portfolios = sorted(r.product_type_id for r in self.db.session.query(NativeProductPrioritizationEngine)
                            .filter_by(engine_id=self.engine.id))
        projects = sorted(r.product_id for r in self.db.session.query(NativeProjectPrioritizationEngine)
                          .filter_by(engine_id=self.engine.id))
        return portfolios, projects

    def audit_rows(self):
        from models import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).filter_by(action='update_prioritization_engine').order_by(AuditLog.id).all()

    def engine_name(self):
        from models.native import NativePrioritizationEngine
        self.db.session.expire_all()
        return self.db.session.get(NativePrioritizationEngine, self.engine.id).name

    def assert_nothing_written(self):
        self.assertEqual(self.links(), ([], []))
        self.assertEqual(self.audit_rows(), [])
        self.assertEqual(self.engine_name(), 'Assign engine')

    # -- the page ----------------------------------------------------------------------------------------------------

    def test_the_page_offers_every_product_and_every_project_once_under_its_product(self):
        html = self.client.get(self.url).get_data(as_text=True)
        self.assertIn('data-mode="scope"', html)
        products = re.findall(r'name="products" value="(\d+)"', html)
        projects = re.findall(r'name="projects" value="(\d+)"', html)
        self.assertEqual(sorted(products), sorted(str(self.ids[k]) for k in ('alpha', 'beta', 'empty')))
        self.assertEqual(sorted(projects), sorted(str(self.ids[k]) for k in ('a1', 'a2', 'b1')))
        # A Project sits in the group of its own Product, and the Products list draws no Project boxes at all.
        for product, project in (('alpha', 'a1'), ('alpha', 'a2'), ('beta', 'b1')):
            group = re.search(r'<div class="scope-multi-group" data-product="%d"[^>]*>(?:(?!scope-multi-group).)*?'
                              r'name="projects" value="%d"' % (self.ids[product], self.ids[project]), html, re.S)
            self.assertIsNotNone(group, (product, project))
        self.assertNotIn('data-scope-product', html.split('id="projectsWrapper"')[1].split('id="submitBtn"')[0])
        self.assertNotIn('data-scope-project', html.split('id="productsWrapper"')[1].split('id="projectsWrapper"')[0])

    def test_the_radio_and_the_field_names_are_what_the_route_reads(self):
        html = self.client.get(self.url).get_data(as_text=True)
        for value in ('all', 'product', 'project'):
            self.assertRegex(html, r'name="assignment_scope" id="\w+" value="%s"' % value)
        self.assertNotIn('prodCheck', html)
        self.assertNotIn('projCheck', html)

    def test_the_assigned_rows_are_ticked_when_the_page_opens(self):
        self.assertEqual(self.post(products=[str(self.ids['beta'])]).status_code, 302)
        html = self.client.get(self.url).get_data(as_text=True)
        self.assertRegex(html, r'name="products" value="%d"[^>]*\bchecked\b' % self.ids['beta'])
        self.assertNotRegex(html, r'name="products" value="%d"[^>]*\bchecked\b' % self.ids['alpha'])
        self.assertEqual(self.post(assignment_scope='project', projects=[str(self.ids['a2'])]).status_code, 302)
        html = self.client.get(self.url).get_data(as_text=True)
        self.assertRegex(html, r'name="projects" value="%d"[^>]*\bchecked\b' % self.ids['a2'])
        self.assertNotRegex(html, r'name="projects" value="%d"[^>]*\bchecked\b' % self.ids['a1'])

    # -- the POST ----------------------------------------------------------------------------------------------------

    def test_an_unknown_or_malformed_id_is_a_404_and_nothing_is_written(self):
        unknown = 987654
        for scope, field in (('product', 'products'), ('project', 'projects')):
            for value in (str(unknown), 'abc', '', '-1', '0', '1.5', '²', '99999999999999999999'):
                with self.subTest(scope=scope, value=value):
                    response = self.post(assignment_scope=scope, name='renamed', **{field: [value]})
                    self.assertEqual(response.status_code, 404)
                    self.assert_nothing_written()

    def test_one_bad_id_among_good_ones_refuses_the_whole_edit(self):
        response = self.post(products=[str(self.ids['alpha']), '987654'], name='renamed')
        self.assertEqual(response.status_code, 404)
        self.assert_nothing_written()
        response = self.post(assignment_scope='project', projects=[str(self.ids['a1']), 'x'], name='renamed')
        self.assertEqual(response.status_code, 404)
        self.assert_nothing_written()

    def test_a_real_id_the_set_does_not_offer_is_a_403(self):
        from services.scope_options_service import ScopeOptions
        with patch('services.scope_options_service.options_for', return_value=ScopeOptions(action='manage')):
            for scope, field, key in (('product', 'products', 'alpha'), ('project', 'projects', 'a1')):
                with self.subTest(scope=scope):
                    response = self.post(assignment_scope=scope, name='renamed', **{field: [str(self.ids[key])]})
                    self.assertEqual(response.status_code, 403)
                    self.assert_nothing_written()

    def test_offered_products_and_projects_are_stored_audited_and_listed_once(self):
        response = self.post(products=[str(self.ids['alpha']), str(self.ids['alpha']), str(self.ids['empty'])])
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.links(), (sorted([self.ids['alpha'], self.ids['empty']]), []))
        response = self.post(assignment_scope='project', projects=[str(self.ids['a1']), str(self.ids['b1'])] * 2)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.links(), ([], sorted([self.ids['a1'], self.ids['b1']])))
        rows = self.audit_rows()
        self.assertEqual(len(rows), 2)
        self.assertIn(f"portfolios [] -> {sorted([self.ids['alpha'], self.ids['empty']])}", rows[0].detail)
        self.assertIn(f"projects [] -> {sorted([self.ids['a1'], self.ids['b1']])}", rows[1].detail)

    def test_the_list_the_radio_does_not_read_is_not_checked(self):
        """'All' (and a Products edit) ignores the Projects list, as before: its values never reach the database."""
        response = self.post(assignment_scope='all', products=['abc'], projects=['987654'])
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.links(), ([], []))
        response = self.post(products=[str(self.ids['beta'])], projects=['987654'])
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.links(), ([self.ids['beta']], []))

    def test_a_product_taken_off_the_list_is_unassigned(self):
        self.post(products=[str(self.ids['alpha']), str(self.ids['beta'])])
        self.post(products=[str(self.ids['beta'])])
        self.assertEqual(self.links(), ([self.ids['beta']], []))


if __name__ == '__main__':
    unittest.main()
