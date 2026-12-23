"""A Product can be created in the UI (Project management > New Product).

The v3 upload refuses an unknown Product and says to create it in the UI; this is that place:

- the button and its modal render for admin and sec_admin and for nobody else;
- `POST /config/products/new` creates the Product, makes the creator its owner and audits it with the human actor;
- an empty, over-long, control-character or invisible-character name and a duplicate are refused and write nothing;
- other roles are refused, and the form is CSRF-protected;
- "New Product…" in the Create Project form creates the Product and the Project in one transaction;
- the v3 refusal of an unknown Product names the place to create one.
"""
import os
import re
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support


class ProductCreateUiTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.app.config["CACHE"] = None
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import User, db
        from models.native import NativeAppUser
        self.db = db
        self.users = {}
        for role in ('admin', 'sec_admin', 'po', 'user'):
            user = User(id=f'pcu_{role}', name=f'PCU {role}', email=f'pcu_{role}@example.test')
            user.role = role
            db.session.add(user)
            db.session.add(NativeAppUser(email=user.email, first_name='PCU', last_name=role, username=f'pcu_{role}'))
            self.users[role] = user
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _client(self, role):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = self.users[role].id
            sess['_fresh'] = True
        return client

    def _products(self, name=None):
        from models.native import NativeProduct
        self.db.session.expire_all()
        query = self.db.session.query(NativeProduct)
        if name is not None:
            query = query.filter(NativeProduct.name == name)
        return query.all()

    def _audit(self, action):
        from models.dashboard import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).filter(AuditLog.action == action).all()

    # --- the button and the modal ---

    def test_button_and_modal_render_for_admin_and_sec_admin_only(self):
        for role in ('admin', 'sec_admin'):
            body = self._client(role).get('/config/products').get_data(as_text=True)
            self.assertIn('id="newPortfolioModal"', body, role)
            self.assertIn('data-bs-target="#newPortfolioModal"', body, role)
            self.assertIn('action="/config/products/new"', body, role)
            self.assertIn('name="new_product_name"', body, role)
        for role in ('po', 'user'):
            response = self._client(role).get('/config/products')
            self.assertIn(response.status_code, (200, 302, 403), role)
            body = response.get_data(as_text=True)
            self.assertNotIn('newPortfolioModal', body, role)
            self.assertNotIn('/config/products/new', body, role)

    # --- creating ---

    def test_create_makes_the_product_its_owner_and_the_audit_row(self):
        from models.native import NativeProductMember
        from utils.audit import ACTOR_HUMAN
        response = self._client('admin').post('/config/products/new', data={
            'name': '  contoso  ', 'description': 'The contoso portfolio'}, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Product &#39;contoso&#39; created", response.get_data(as_text=True))

        products = self._products('contoso')
        self.assertEqual(len(products), 1)
        product = products[0]
        self.assertEqual(product.description, 'The contoso portfolio')

        member = self.db.session.get(NativeProductMember, (product.id, self.users['admin'].id))
        self.assertIsNotNone(member)
        self.assertEqual(member.access_level, 'owner')

        rows = self._audit('create_product_type')
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].user_id, self.users['admin'].id)
        self.assertEqual(rows[0].user_role, 'admin')
        self.assertEqual(rows[0].actor_type, ACTOR_HUMAN)
        self.assertEqual(rows[0].target_type, 'product_type')
        self.assertEqual(rows[0].target_id, str(product.id))

    def test_sec_admin_may_create_and_the_new_product_is_selectable(self):
        client = self._client('sec_admin')
        self.assertEqual(client.post('/config/products/new', data={'name': 'driftwood'}).status_code, 302)
        self.assertEqual(len(self._products('driftwood')), 1)
        body = client.get('/config/products').get_data(as_text=True)
        self.assertRegex(body, r'<option value="\d+">driftwood</option>')

    def test_description_is_optional(self):
        self._client('admin').post('/config/products/new', data={'name': 'nodesc'})
        self.assertEqual(self._products('nodesc')[0].description, None)

    # --- refusals ---

    def test_duplicate_name_is_refused_and_writes_nothing(self):
        client = self._client('admin')
        client.post('/config/products/new', data={'name': 'contoso'})
        audit_before = len(self._audit('create_product_type'))
        response = client.post('/config/products/new', data={'name': 'contoso'}, follow_redirects=True)
        self.assertIn('already exists', response.get_data(as_text=True))
        self.assertEqual(len(self._products('contoso')), 1)
        self.assertEqual(len(self._audit('create_product_type')), audit_before)

    def test_same_name_in_other_capitalisation_is_refused_naming_the_existing_product(self):
        # PRODUCT-NAME-CI-01: a Product's name is unique regardless of letter case.
        client = self._client('admin')
        client.post('/config/products/new', data={'name': 'contoso'})
        response = client.post('/config/products/new', data={'name': 'CONToso'}, follow_redirects=True)
        self.assertIn("A product named &#39;contoso&#39; already exists.", response.get_data(as_text=True))
        self.assertEqual(len(self._products()), 1)

    def test_invalid_names_are_refused_and_write_nothing(self):
        client = self._client('admin')
        cases = {
            'empty': '   ',
            'too long': 'x' * 256,
            'line break': 'bad\nname',
            'control character': 'bad\x07name',
            'invisible character': 'bad​name',
        }
        for label, name in cases.items():
            response = client.post('/config/products/new', data={'name': name}, follow_redirects=True)
            self.assertEqual(response.status_code, 200, label)
            body = response.get_data(as_text=True)
            self.assertIn('alert-danger', body, label)
            self.assertNotIn('created', body, label)
        self.assertEqual(self._products(), [])
        self.assertEqual(self._audit('create_product_type'), [])

    def test_a_name_of_exactly_255_characters_is_accepted(self):
        self._client('admin').post('/config/products/new', data={'name': 'x' * 255})
        self.assertEqual(len(self._products('x' * 255)), 1)

    def test_other_roles_are_refused(self):
        for role in ('po', 'user'):
            response = self._client(role).post('/config/products/new', data={'name': f'by-{role}'})
            self.assertEqual(response.status_code, 302, role)
        self.assertEqual(self._products(), [])
        self.assertEqual(self._audit('create_product_type'), [])

    def test_anonymous_request_is_not_served(self):
        response = self.app.test_client().post('/config/products/new', data={'name': 'anon'})
        self.assertIn(response.status_code, (302, 401))
        self.assertEqual(self._products(), [])

    def test_csrf_token_is_required(self):
        self.app.config["WTF_CSRF_ENABLED"] = True
        client = self._client('admin')
        refused = client.post('/config/products/new', data={'name': 'nocsrf'})
        self.assertEqual(refused.status_code, 400)
        self.assertEqual(self._products(), [])
        page = client.get('/config/products').get_data(as_text=True)
        form = page[page.index('id="newPortfolioForm"'):]
        token = re.search(r'name="csrf_token" value="([^"]+)"', form).group(1)
        accepted = client.post('/config/products/new', data={'name': 'withcsrf', 'csrf_token': token})
        self.assertEqual(accepted.status_code, 302)
        self.assertEqual(len(self._products('withcsrf')), 1)

    # --- "New Product…" in the Create Project form ---

    def test_create_project_form_offers_new_product(self):
        body = self._client('admin').get('/config/products').get_data(as_text=True)
        self.assertRegex(body, r'<option value="new"[^>]*>New Product…</option>')
        self.assertIn('name="new_product_name"', body)

    def test_create_project_with_a_new_product_makes_both_in_one_transaction(self):
        from models.native import NativeProductMember, NativeProject
        response = self._client('admin').post('/config/products', data={
            'action': 'create', 'name': 'contoso-engine', 'prod_type_id': 'new',
            'new_product_name': ' contoso ', 'dedup_enabled': '1'}, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        product = self._products('contoso')[0]
        project = self.db.session.query(NativeProject).filter_by(name='contoso-engine').one()
        self.assertEqual(project.prod_type_id, product.id)
        member = self.db.session.get(NativeProductMember, (product.id, self.users['admin'].id))
        self.assertEqual(member.access_level, 'owner')
        rows = self._audit('create_product_type')
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].user_id, self.users['admin'].id)
        self.assertEqual(rows[0].target_id, str(product.id))

    def test_create_project_with_a_refused_product_name_creates_neither(self):
        from models.native import NativeProject
        client = self._client('admin')
        client.post('/config/products/new', data={'name': 'taken'})
        for label, name in (('empty', ''), ('duplicate', 'taken'), ('line break', 'a\nb')):
            response = client.post('/config/products', data={
                'action': 'create', 'name': 'proj-refused', 'prod_type_id': 'new',
                'new_product_name': name}, follow_redirects=True)
            self.assertIn('alert-danger', response.get_data(as_text=True), label)
        self.assertEqual(self.db.session.query(NativeProject).filter_by(name='proj-refused').count(), 0)
        self.assertEqual([p.name for p in self._products()], ['taken'])

    def test_create_project_with_a_taken_project_name_creates_no_product(self):
        from models.native import NativeProject
        client = self._client('admin')
        client.post('/config/products', data={'action': 'create', 'name': 'dup-project'})
        response = client.post('/config/products', data={
            'action': 'create', 'name': 'dup-project', 'prod_type_id': 'new',
            'new_product_name': 'orphan-product'}, follow_redirects=True)
        self.assertIn('A project named', response.get_data(as_text=True))
        self.assertEqual(self._products('orphan-product'), [])
        self.assertEqual(self.db.session.query(NativeProject).filter_by(name='dup-project').count(), 1)

    def test_create_project_with_an_existing_product_and_without_one_still_work(self):
        from models.native import NativeProject
        client = self._client('admin')
        client.post('/config/products/new', data={'name': 'existing'})
        product = self._products('existing')[0]
        client.post('/config/products', data={'action': 'create', 'name': 'p-in', 'prod_type_id': str(product.id)})
        client.post('/config/products', data={'action': 'create', 'name': 'p-out', 'prod_type_id': ''})
        self.db.session.expire_all()
        self.assertEqual(self.db.session.query(NativeProject).filter_by(name='p-in').one().prod_type_id, product.id)
        self.assertIsNone(self.db.session.query(NativeProject).filter_by(name='p-out').one().prod_type_id)
        self.assertEqual(len(self._products()), 1)

    # --- the v3 refusal ---

    def test_v3_refusal_of_an_unknown_product_says_where_to_create_one(self):
        from services.import_v3_service import V3ImportError, resolve_target
        request = SimpleNamespace(product_name='no-such-product')
        with self.assertRaises(V3ImportError) as caught:
            resolve_target(self.db.session, request)
        error = caught.exception
        self.assertEqual(error.status, 422)
        self.assertIn("Product 'no-such-product' does not exist", str(error))
        self.assertIn('Project management > New Product', str(error))
        self.assertEqual(error.extra.get('field'), 'product_name')


if __name__ == '__main__':
    unittest.main()
