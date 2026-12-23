"""
routes/config.py::config_products() GET -- Product Management page never
had a search box or a product-type filter, unlike its sibling admin config
pages, and 89+ products rendered as one giant unfiltered table. Added a
name search (?q=) and a product-type filter (?type_id=), matching the
pattern already used elsewhere (Findings page, Triage Queue).
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class ConfigProductsSearchFilterTestCase(unittest.TestCase):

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

        from models import db as _db, User
        self.db = _db

        from models.native import NativeAppUser, NativeProduct, NativeProject

        self.admin = User(id="admin", name="Admin", email="admin@test.com")
        self.admin.role = "admin"
        self.db.session.add(self.admin)
        self.db.session.flush()
        self.db.session.add(NativeAppUser(email="admin@test.com", first_name="Admin", last_name="", username="admin"))
        self.db.session.commit()

        self.type_a = NativeProduct(name="Type A")
        self.type_b = NativeProduct(name="Type B")
        self.db.session.add_all([self.type_a, self.type_b]); self.db.session.flush()
        self.db.session.add_all([
            NativeProject(name="apistrike-backend", prod_type_id=self.type_a.id),
            NativeProject(name="apistrike-frontend", prod_type_id=self.type_a.id),
            NativeProject(name="fabrikam-backend", prod_type_id=self.type_b.id),
        ])
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login_as_admin(self):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.admin.id)
            sess["_fresh"] = True

    def test_no_filter_shows_all_products(self):
        self._login_as_admin()
        resp = self.client.get("/config/products")
        body = resp.data.decode()
        self.assertIn("apistrike-backend", body)
        self.assertIn("apistrike-frontend", body)
        self.assertIn("fabrikam-backend", body)

    def test_search_by_name_filters_products(self):
        self._login_as_admin()
        resp = self.client.get("/config/products?q=apistrike")
        body = resp.data.decode()
        self.assertIn("apistrike-backend", body)
        self.assertIn("apistrike-frontend", body)
        self.assertNotIn("fabrikam-backend", body)

    def test_filter_by_product_type(self):
        self._login_as_admin()
        resp = self.client.get(f"/config/products?type_id={self.type_b.id}")
        body = resp.data.decode()
        self.assertIn("fabrikam-backend", body)
        self.assertNotIn("apistrike-backend", body)
        self.assertNotIn("apistrike-frontend", body)

    def test_search_and_type_filter_combine(self):
        self._login_as_admin()
        resp = self.client.get(f"/config/products?q=apistrike&type_id={self.type_a.id}")
        body = resp.data.decode()
        self.assertIn("apistrike-backend", body)
        self.assertIn("apistrike-frontend", body)
        self.assertNotIn("fabrikam-backend", body)

    def test_search_box_and_type_dropdown_render(self):
        self._login_as_admin()
        resp = self.client.get("/config/products")
        body = resp.data.decode()
        self.assertIn('name="q"', body)
        self.assertIn('name="type_id"', body)


if __name__ == "__main__":
    unittest.main()
