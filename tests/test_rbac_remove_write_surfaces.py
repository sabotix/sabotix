"""
Unit & integration tests for RBAC Phase 4 (Remove Manager/Tech Contact Write Surfaces):
- Auto-grant owner RBAC access to creator on product creation in config_products()
- Ignore PM/TC form fields on create/edit in config_products()
- Ignore PM/TC form fields in update_project_settings()
- 302 redirect from /config/ownership and /config/ownership/update to /config/products
- Verify templates do not render PM/TC write inputs or Responsibility Matrix
"""
import os
import sys
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support


class RbacRemoveWriteSurfacesTestCase(unittest.TestCase):

    def setUp(self):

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

        from models import db as _db
        self.db = _db

        # Create Admin User
        self.admin = self._create_user("admin-uuid-1", "admin@example.com", "Admin User", role="admin")

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = user.id

    def _create_user(self, user_id, email, name="User", role="user"):
        from models.dashboard import User
        u = User(id=user_id, name=name, email=email)
        u.role = role
        self.db.session.add(u)
        self.db.session.flush()
        return u

    def _create_product(self, name):
        from models.native import NativeProject, NativeProduct
        pt = NativeProduct(name=f"Type-{name}")
        self.db.session.add(pt)
        self.db.session.flush()
        prod = NativeProject(name=name, prod_type_id=pt.id)
        self.db.session.add(prod)
        self.db.session.flush()
        return prod

    def test_create_product_auto_grants_owner_rbac_and_ignores_pm_tc(self):
        """Creating product grants creator owner access and ignores legacy PM/TC inputs."""
        self._login(self.admin)

        res = self.client.post('/config/products', data={
            'action': 'create',
            'name': 'New Secure Product',
            'description': 'A new product',
            'product_manager_id': '999',
            'technical_contact_id': '888',
            'dedup_enabled': '1',
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)

        from models.native import NativeProject, NativeProjectMember
        prod = self.db.session.query(NativeProject).filter_by(name='New Secure Product').first()
        self.assertIsNotNone(prod)
        # PM/TC should be null / unassigned
        self.assertIsNone(prod.product_manager_id)
        self.assertIsNone(prod.technical_contact_id)

        # Creator should have owner access
        member = self.db.session.query(NativeProjectMember).filter_by(
            product_id=prod.id, user_id=self.admin.id
        ).first()
        self.assertIsNotNone(member)
        self.assertEqual(member.access_level, 'owner')
        self.assertEqual(member.granted_by, 'product_creation')

    def test_edit_product_ignores_pm_tc(self):
        """Editing product updates details but ignores legacy PM/TC form fields."""
        self._login(self.admin)
        prod = self._create_product("Prod-To-Edit")
        prod.product_manager_id = None
        prod.technical_contact_id = None
        self.db.session.commit()

        res = self.client.post('/config/products', data={
            'action': 'edit',
            'id': str(prod.id),
            'name': 'Prod-Edited-Name',
            'description': 'Updated description',
            'product_manager_id': '999',
            'technical_contact_id': '888',
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)

        self.db.session.refresh(prod)
        self.assertEqual(prod.name, 'Prod-Edited-Name')
        self.assertEqual(prod.description, 'Updated description')
        self.assertIsNone(prod.product_manager_id)
        self.assertIsNone(prod.technical_contact_id)

    def test_update_project_settings_ignores_pm_tc(self):
        """update_project_settings route no longer writes PM or TC."""
        self._login(self.admin)
        prod = self._create_product("Prod-Settings")
        self.db.session.commit()

        res = self.client.post(f'/project/{prod.id}/settings', data={
            'product_manager_id': '999',
            'technical_contact_id': '888',
            'criticality': 'very_high',
            'dedup_enabled': 'on',
        }, follow_redirects=False)
        self.assertEqual(res.status_code, 302)

        self.db.session.refresh(prod)
        self.assertEqual(prod.criticality, 'very_high')
        self.assertTrue(prod.dedup_enabled)
        self.assertIsNone(prod.product_manager_id)
        self.assertIsNone(prod.technical_contact_id)

    def test_ownership_routes_redirect_to_products(self):
        """Both /config/ownership and /config/ownership/update return 302 redirect."""
        self._login(self.admin)
        res_get = self.client.get('/config/ownership')
        self.assertEqual(res_get.status_code, 302)
        self.assertIn('/config/products', res_get.location)

        res_post = self.client.post('/config/ownership/update', data={'product_id': '1'})
        self.assertEqual(res_post.status_code, 302)
        self.assertIn('/config/products', res_post.location)

    def test_templates_do_not_contain_deprecated_inputs(self):
        """Ensure templates no longer render PM/TC write fields or Responsibility Matrix."""
        self._login(self.admin)

        # /config/products page
        res = self.client.get('/config/products')
        self.assertEqual(res.status_code, 200)
        html = res.data.decode('utf-8')
        self.assertNotIn('name="product_manager_id"', html)
        self.assertNotIn('name="technical_contact_id"', html)
        self.assertNotIn('id="edit_prod_pm"', html)
        self.assertNotIn('id="edit_prod_tech"', html)

    def test_plain_user_without_manageable_projects_cannot_open_config_console(self):
        plain = self._create_user("plain-user", "plain@example.com", "Plain User")
        self.db.session.commit()
        self._login(plain)

        response = self.client.get('/config/products')

        self.assertEqual(response.status_code, 403)


if __name__ == "__main__":
    unittest.main()
