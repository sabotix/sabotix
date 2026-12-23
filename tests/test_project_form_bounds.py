"""PROJECT-FORM-BOUNDS: validation for Project and Product forms.

- Duplicate names and names over 255 chars are refused with a flash;
- "²" and 20-digit numbers for integer fields (edit id, prod_type_id, user_records)
  are refused without raising 500;
- Invalid dedup_scope, criticality and data_classification values are refused and write nothing;
- Valid edits and creations succeed.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support

PORTFOLIO_1 = 9400
PORTFOLIO_2 = 9401
PROJECT_1 = 9410
PROJECT_2 = 9411


class ProjectFormBoundsTestCase(unittest.TestCase):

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
        from models.native import NativeAppUser, NativeProduct, NativeProject, NativeProjectMember
        self.db = db

        self.admin = User(id='pform_admin', name='PForm Admin', email='pform_admin@example.test')
        self.admin.role = 'admin'
        db.session.add(self.admin)
        db.session.add(NativeAppUser(email=self.admin.email, first_name='PForm', last_name='Admin', username='pform_admin'))

        self.port1 = NativeProduct(id=PORTFOLIO_1, name='Portfolio Alpha')
        self.port2 = NativeProduct(id=PORTFOLIO_2, name='Portfolio Beta')
        db.session.add(self.port1)
        db.session.add(self.port2)
        db.session.flush()

        self.proj1 = NativeProject(
            id=PROJECT_1, name='Project Alpha', prod_type_id=PORTFOLIO_1,
            dedup_scope='environment', criticality='none', data_classification='internal'
        )
        self.proj2 = NativeProject(
            id=PROJECT_2, name='Project Beta', prod_type_id=PORTFOLIO_1,
            dedup_scope='environment', criticality='none', data_classification='internal'
        )
        db.session.add(self.proj1)
        db.session.add(self.proj2)
        db.session.flush()

        db.session.add(NativeProjectMember(product_id=PROJECT_1, user_id=self.admin.id, access_level='owner'))
        db.session.add(NativeProjectMember(product_id=PROJECT_2, user_id=self.admin.id, access_level='owner'))
        db.session.commit()

        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.admin.id
            sess['_fresh'] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # --- Duplicate name & length checks ---

    def test_duplicate_project_rename_refused_and_db_unchanged(self):
        from models.native import NativeProject
        res = self.client.post('/config/products', data={
            'action': 'edit',
            'id': str(PROJECT_2),
            'name': 'Project Alpha',  # Already taken by PROJECT_1
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn('A project named', res.get_data(as_text=True))

        self.db.session.expire_all()
        proj2 = self.db.session.get(NativeProject, PROJECT_2)
        self.assertEqual(proj2.name, 'Project Beta')

    def test_duplicate_project_create_refused_and_db_unchanged(self):
        from models.native import NativeProject
        count_before = self.db.session.query(NativeProject).count()
        res = self.client.post('/config/products', data={
            'action': 'create',
            'name': 'Project Alpha',
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn('A project named', res.get_data(as_text=True))

        self.db.session.expire_all()
        self.assertEqual(self.db.session.query(NativeProject).count(), count_before)

    def test_duplicate_product_portfolio_rename_refused(self):
        from models.native import NativeProduct
        res = self.client.post(f'/product/{PORTFOLIO_2}/settings', data={
            'name': 'Portfolio Alpha',  # Already taken by PORTFOLIO_1
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn('A product named', res.get_data(as_text=True))

        self.db.session.expire_all()
        port2 = self.db.session.get(NativeProduct, PORTFOLIO_2)
        self.assertEqual(port2.name, 'Portfolio Beta')

    def test_project_name_over_255_chars_refused(self):
        from models.native import NativeProject
        long_name = 'x' * 256
        res = self.client.post('/config/products', data={
            'action': 'edit',
            'id': str(PROJECT_1),
            'name': long_name,
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn('Project name is too long (at most 255 characters).', res.get_data(as_text=True))

        self.db.session.expire_all()
        proj1 = self.db.session.get(NativeProject, PROJECT_1)
        self.assertEqual(proj1.name, 'Project Alpha')

    # --- Superscript "²" and 20-digit integer inputs ---

    def test_superscript_and_20_digit_numbers_refused(self):
        from models.native import NativeProject
        # Bad edit ID in config_products
        for bad_id in ('²', '12345678901234567890'):
            res = self.client.post('/config/products', data={
                'action': 'edit',
                'id': bad_id,
                'name': 'New Name',
            }, follow_redirects=True)
            self.assertEqual(res.status_code, 200)
            self.assertIn('Project not found.', res.get_data(as_text=True))

        # Bad prod_type_id in config_products
        for bad_type in ('²', '12345678901234567890'):
            res = self.client.post('/config/products', data={
                'action': 'edit',
                'id': str(PROJECT_1),
                'name': 'Project Alpha',
                'prod_type_id': bad_type,
            }, follow_redirects=True)
            self.assertEqual(res.status_code, 200)
            self.assertIn('Choose an existing product.', res.get_data(as_text=True))

        # Bad user_records in config_products
        for bad_ur in ('²', '12345678901234567890'):
            res = self.client.post('/config/products', data={
                'action': 'edit',
                'id': str(PROJECT_1),
                'name': 'Project Alpha',
                'user_records': bad_ur,
            }, follow_redirects=True)
            self.assertEqual(res.status_code, 200)
            self.assertIn('Estimated User Records must be a whole number, 0 or more.', res.get_data(as_text=True))

        self.db.session.expire_all()
        proj1 = self.db.session.get(NativeProject, PROJECT_1)
        self.assertEqual(proj1.name, 'Project Alpha')
        self.assertEqual(proj1.prod_type_id, PORTFOLIO_1)

    # --- Bad dedup_scope, criticality and data_classification ---

    def test_bad_dedup_scope_leaves_stored_value_unchanged(self):
        from models.native import NativeProject

        # In config_products
        res = self.client.post('/config/products', data={
            'action': 'edit',
            'id': str(PROJECT_1),
            'name': 'Project Alpha',
            'dedup_scope': 'bogus_scope',
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn('Dedup Scope must be Environment or Project.', res.get_data(as_text=True))

        self.db.session.expire_all()
        proj1 = self.db.session.get(NativeProject, PROJECT_1)
        self.assertEqual(proj1.dedup_scope, 'environment')

        # In projects.update_project_settings
        res = self.client.post(f'/project/{PROJECT_1}/settings', data={
            'dedup_scope': 'bogus_scope',
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn('Dedup Scope must be Environment or Project.', res.get_data(as_text=True))

        self.db.session.expire_all()
        proj1 = self.db.session.get(NativeProject, PROJECT_1)
        self.assertEqual(proj1.dedup_scope, 'environment')

    def test_bad_criticality_and_data_classification_refused(self):
        from models.native import NativeProject, NativeProduct

        # config_products
        res = self.client.post('/config/products', data={
            'action': 'edit',
            'id': str(PROJECT_1),
            'name': 'Project Alpha',
            'criticality': 'super_urgent',
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn('Choose a valid criticality.', res.get_data(as_text=True))

        res = self.client.post('/config/products', data={
            'action': 'edit',
            'id': str(PROJECT_1),
            'name': 'Project Alpha',
            'data_classification': 'top_secret',
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn('Choose a valid data classification.', res.get_data(as_text=True))

        # projects.update_project_settings
        res = self.client.post(f'/project/{PROJECT_1}/settings', data={
            'criticality': 'super_urgent',
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn('Choose a valid criticality.', res.get_data(as_text=True))

        res = self.client.post(f'/project/{PROJECT_1}/settings', data={
            'data_classification': 'top_secret',
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn('Choose a valid data classification.', res.get_data(as_text=True))

        # dashboard.update_product_detail
        res = self.client.post(f'/product/{PORTFOLIO_1}/settings', data={
            'name': 'Portfolio Alpha',
            'criticality': 'super_urgent',
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn('Choose a valid criticality.', res.get_data(as_text=True))

        res = self.client.post(f'/product/{PORTFOLIO_1}/settings', data={
            'name': 'Portfolio Alpha',
            'data_classification': 'top_secret',
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn('Choose a valid data classification.', res.get_data(as_text=True))

        self.db.session.expire_all()
        proj1 = self.db.session.get(NativeProject, PROJECT_1)
        self.assertEqual(proj1.criticality, 'none')
        self.assertEqual(proj1.data_classification, 'internal')

    # --- Valid edits work ---

    def test_valid_edits_succeed(self):
        from models.native import NativeProject, NativeProduct

        # config_products edit
        res = self.client.post('/config/products', data={
            'action': 'edit',
            'id': str(PROJECT_1),
            'name': 'Project Alpha Renamed',
            'description': 'Updated description',
            'prod_type_id': str(PORTFOLIO_2),
            'dedup_scope': 'product',
            'dedup_enabled': '1',
            'criticality': 'high',
            'data_classification': 'confidential',
            'user_records': '500',
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn('updated successfully', res.get_data(as_text=True))

        self.db.session.expire_all()
        proj1 = self.db.session.get(NativeProject, PROJECT_1)
        self.assertEqual(proj1.name, 'Project Alpha Renamed')
        self.assertEqual(proj1.description, 'Updated description')
        self.assertEqual(proj1.prod_type_id, PORTFOLIO_2)
        self.assertEqual(proj1.dedup_scope, 'product')
        self.assertEqual(proj1.criticality, 'high')
        self.assertEqual(proj1.data_classification, 'confidential')
        self.assertEqual(proj1.user_records, 500)

        # dashboard.update_product_detail edit
        res = self.client.post(f'/product/{PORTFOLIO_1}/settings', data={
            'name': 'Portfolio Alpha Renamed',
            'description': 'New desc',
            'criticality': 'medium',
            'data_classification': 'secret',
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn('configurations updated', res.get_data(as_text=True))

        self.db.session.expire_all()
        port1 = self.db.session.get(NativeProduct, PORTFOLIO_1)
        self.assertEqual(port1.name, 'Portfolio Alpha Renamed')
        self.assertEqual(port1.criticality, 'medium')
        self.assertEqual(port1.data_classification, 'secret')

        # projects.update_project_settings edit
        res = self.client.post(f'/project/{PROJECT_1}/settings', data={
            'dedup_scope': 'environment',
            'criticality': 'low',
            'data_classification': 'public',
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn('updated successfully', res.get_data(as_text=True))

        self.db.session.expire_all()
        proj1 = self.db.session.get(NativeProject, PROJECT_1)
        self.assertEqual(proj1.dedup_scope, 'environment')
        self.assertEqual(proj1.criticality, 'low')
        self.assertEqual(proj1.data_classification, 'public')


    # --- A lost race on the unique name, and any other IntegrityError ---

    def _names(self):
        from models.native import NativeProject
        self.db.session.expire_all()
        return sorted(n for (n,) in self.db.session.query(NativeProject.name).all())

    def test_lost_race_on_project_rename_is_a_flash(self):
        # The pre-check passes (two simultaneous requests) and the unique constraint decides.
        before = self._names()
        with patch('routes.config._project_name_taken', return_value=False):
            res = self.client.post('/config/products', data={
                'action': 'edit', 'id': str(PROJECT_2), 'name': 'Project Alpha',
            }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        text = res.get_data(as_text=True)
        self.assertIn('A project named', text)
        self.assertNotIn('Failed to update the project.', text)
        self.assertEqual(self._names(), before)

    def test_lost_race_on_project_create_is_a_flash(self):
        before = self._names()
        with patch('routes.config._project_name_taken', return_value=False):
            res = self.client.post('/config/products', data={'action': 'create', 'name': 'Project Alpha'},
                                   follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        text = res.get_data(as_text=True)
        self.assertIn('A project named', text)
        self.assertNotIn('Failed to create the project.', text)
        self.assertEqual(self._names(), before)

    def test_another_integrity_error_is_the_generic_error(self):
        from sqlalchemy.exc import IntegrityError
        before = self._names()
        error = IntegrityError('UPDATE', {}, Exception('foreign key violation'))
        with patch.object(self.db.session, 'commit', side_effect=error):
            res = self.client.post('/config/products', data={
                'action': 'edit', 'id': str(PROJECT_2), 'name': 'Project Gamma',
            }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        text = res.get_data(as_text=True)
        self.assertIn('Failed to update the project.', text)
        self.assertNotIn('A project named', text)
        self.assertNotIn('foreign key violation', text)
        self.assertEqual(self._names(), before)

    def test_lost_race_on_portfolio_rename_is_a_flash(self):
        from models.native import NativeProduct
        real_query = self.db.session.query

        def no_taken_check(*entities, **kw):
            # The pre-check reads NativeProduct.id; hide the other portfolio from it only.
            if len(entities) == 1 and entities[0] is NativeProduct.id:
                return real_query(NativeProduct.id).filter(NativeProduct.id < 0)
            return real_query(*entities, **kw)

        with patch.object(self.db.session, 'query', side_effect=no_taken_check):
            res = self.client.post(f'/product/{PORTFOLIO_2}/settings', data={'name': 'Portfolio Alpha'},
                                   follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn('A product named', res.get_data(as_text=True))
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeProduct, PORTFOLIO_2).name, 'Portfolio Beta')

    def test_portfolio_name_over_255_chars_refused(self):
        from models.native import NativeProduct
        res = self.client.post(f'/product/{PORTFOLIO_1}/settings', data={'name': 'y' * 256}, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn('Product name is too long (at most 255 characters).', res.get_data(as_text=True))
        self.db.session.expire_all()
        self.assertEqual(self.db.session.get(NativeProduct, PORTFOLIO_1).name, 'Portfolio Alpha')

    def test_create_with_bad_inputs_writes_nothing(self):
        before = self._names()
        # SELECTOR-STD-01 P10: a malformed Product id is not one the picker offered, so it is a 404, not a flash.
        for data, status in (({'prod_type_id': '²'}, 404), ({'prod_type_id': '12345678901234567890'}, 404),
                             ({'user_records': '²'}, 200), ({'dedup_scope': 'bogus'}, 200),
                             ({'criticality': 'bogus'}, 200), ({'data_classification': 'bogus'}, 200)):
            res = self.client.post('/config/products', data={'action': 'create', 'name': 'Project New', **data},
                                   follow_redirects=True)
            self.assertEqual(res.status_code, status, data)
            self.assertNotIn('created successfully', res.get_data(as_text=True), data)
        self.assertEqual(self._names(), before)

    def test_valid_project_create_works(self):
        res = self.client.post('/config/products', data={
            'action': 'create', 'name': ' Project New ', 'prod_type_id': str(PORTFOLIO_1),
            'dedup_scope': 'product', 'criticality': 'high', 'user_records': '7',
        }, follow_redirects=True)
        self.assertIn('created successfully', res.get_data(as_text=True))
        self.assertIn('Project New', self._names())


if __name__ == '__main__':
    unittest.main()
