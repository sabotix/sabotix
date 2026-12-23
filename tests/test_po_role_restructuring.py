"""
Regression coverage for narrowing 'po' from a blanket-privileged role to a
role whose remaining privileges are RBAC-scoped like everyone else's:

1. /triage no longer role-gates the whole page; it scopes findings/products
   to whatever the caller has maintainer/owner access on. admin/sec_admin
   keep unrestricted cross-product visibility for oversight.
2. update_project_settings no longer gives admin/sec_admin/po a free pass
   past the maintainer/owner requirement -- 'po' now needs a real grant
   like any other role (admin/sec_admin still bypass via
   require_product_access's own decorator-level check, untouched here).
3. /config/ownership (+ its update route) is no longer a blanket
   admin/sec_admin/po page -- it's scoped per-product to admin or whoever
   holds 'owner'-level RBAC on that specific product.
"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")


def _make_hierarchy(db, product_name="Prod A"):
    from models.native import (
        NativeProduct, NativeProject, NativeEngagement,
        NativeEnvironment, NativeScanTool, NativeTest,
    )
    pt = NativeProduct(name=f"Type for {product_name}")
    db.session.add(pt); db.session.flush()
    prod = NativeProject(name=product_name, prod_type_id=pt.id)
    db.session.add(prod); db.session.flush()
    proj = NativeEngagement(name=f"Proj for {product_name}", product_id=prod.id)
    db.session.add(proj); db.session.flush()
    env = NativeEnvironment(name="dev", project_id=proj.id, product_id=prod.id)
    db.session.add(env); db.session.flush()
    tool = db.session.query(NativeScanTool).filter_by(name="Trivy Scan").first()
    if not tool:
        tool = NativeScanTool(name="Trivy Scan")
        db.session.add(tool); db.session.flush()
    test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
    db.session.add(test); db.session.flush()
    return prod, test


def _make_finding(db, test_id, title="CVE-Finding", severity="High"):
    from models.native import NativeFinding
    f = NativeFinding(test_id=test_id, title=title, severity=severity, date=date.today(), active=True)
    db.session.add(f); db.session.flush()
    return f

from tests import pg_support


class PoRoleRestructuringTestCase(unittest.TestCase):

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

        self.po = User(id="po1", name="PO", email="po@test.com")
        self.po.role = "po"
        self.admin = User(id="admin1", name="Admin", email="admin@test.com")
        self.admin.role = "admin"
        self.sec_admin = User(id="secadmin1", name="SecAdmin", email="secadmin@test.com")
        self.sec_admin.role = "sec_admin"
        self.db.session.add_all([self.po, self.admin, self.sec_admin])
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _login_as(self, user):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(user.id)
            sess["_fresh"] = True

    def _grant(self, product_id, user_id, level):
        from models.native import NativeProjectMember
        self.db.session.add(NativeProjectMember(product_id=product_id, user_id=user_id, access_level=level))
        self.db.session.commit()

    # -- 1. Triage Queue: RBAC-scoped, not role-gated -----------------------

    def test_po_with_no_grants_sees_empty_triage(self):
        """'po' used to see every product's findings unconditionally --
        with no RBAC grant anywhere, the queue must now be empty (not 403,
        since the page itself is open; just content-scoped to nothing)."""
        prod, test = _make_hierarchy(self.db, "Prod A")
        _make_finding(self.db, test.id)

        self._login_as(self.po)
        resp = self.client.get('/triage')
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn(b"CVE-Finding", resp.data)

    def test_po_with_maintainer_grant_sees_only_that_products_findings(self):
        prod_a, test_a = _make_hierarchy(self.db, "Prod A Triage")
        _make_finding(self.db, test_a.id, title="Finding-A")
        prod_b, test_b = _make_hierarchy(self.db, "Prod B Triage")
        _make_finding(self.db, test_b.id, title="Finding-B")

        self._grant(prod_a.id, self.po.id, "maintainer")

        self._login_as(self.po)
        resp = self.client.get('/triage')
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Finding-A", resp.data)
        self.assertNotIn(b"Finding-B", resp.data)

    def test_developer_level_grant_not_enough_for_triage(self):
        """Triage is a maintainer/owner workspace -- a mere developer grant
        must not surface the product's findings there."""
        prod, test = _make_hierarchy(self.db, "Prod Dev Only")
        _make_finding(self.db, test.id, title="Dev-Level-Finding")
        self._grant(prod.id, self.po.id, "developer")

        self._login_as(self.po)
        resp = self.client.get('/triage')
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn(b"Dev-Level-Finding", resp.data)

    def test_admin_sees_all_products_in_triage_regardless_of_grants(self):
        prod, test = _make_hierarchy(self.db, "Prod Admin Sees")
        _make_finding(self.db, test.id, title="Admin-Visible-Finding")

        self._login_as(self.admin)
        resp = self.client.get('/triage')
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Admin-Visible-Finding", resp.data)

    def test_sec_admin_sees_all_products_in_triage_regardless_of_grants(self):
        """sec_admin keeps unrestricted Triage visibility for security
        oversight even though it lost the universal-viewer-only fallback
        earlier -- this is an explicit bypass, not accidental leftover."""
        prod, test = _make_hierarchy(self.db, "Prod SecAdmin Sees")
        _make_finding(self.db, test.id, title="SecAdmin-Visible-Finding")

        self._login_as(self.sec_admin)
        resp = self.client.get('/triage')
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"SecAdmin-Visible-Finding", resp.data)

    # -- 2. update_project_settings: po no longer bypasses ------------------

    def test_po_without_grant_cannot_update_project_settings(self):
        prod, _test = _make_hierarchy(self.db, "Prod Settings A")
        self._login_as(self.po)
        resp = self.client.post(f'/project/{prod.id}/settings', data={"criticality": "high"}, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)

        self.db.session.refresh(prod)
        self.assertEqual(prod.criticality, 'none')

    def test_po_with_maintainer_grant_can_still_update_project_settings(self):
        """The removed bypass was a role shortcut, not the whole
        permission -- a po with a real maintainer grant works exactly like
        any other role would."""
        prod, _test = _make_hierarchy(self.db, "Prod Settings B")
        self._grant(prod.id, self.po.id, "maintainer")

        self._login_as(self.po)
        resp = self.client.post(f'/project/{prod.id}/settings', data={"criticality": "high"}, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)

        self.db.session.refresh(prod)
        self.assertEqual(prod.criticality, 'high')

    # -- 3. /config/ownership: redirects to /config/products ----
    def test_ownership_route_redirects_to_products(self):
        self._login_as(self.po)
        resp = self.client.get('/config/ownership')
        self.assertEqual(resp.status_code, 302)
        self.assertIn('/config/products', resp.location)

    def test_update_ownership_route_redirects_to_products(self):
        self._login_as(self.po)
        resp = self.client.post('/config/ownership/update', data={"product_id": "1"})
        self.assertEqual(resp.status_code, 302)
        self.assertIn('/config/products', resp.location)


if __name__ == "__main__":
    unittest.main()
