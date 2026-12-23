"""
Unit & integration tests for RBAC Phase 5 (Product Management Page Redesign):
- /config/products renders Owner and Access columns
- Owner displays primary owner name linked to /developer/<uuid> or 'Unassigned'
- Access displays count of direct + team + portfolio grantees linked to /config/products/<id>/access
- Action button links to /config/products/<id>/access (not dead /members link)
- get_all_grantees_bulk() query efficiency and correctness
"""
import re
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support


class RbacProductManagementRedesignTestCase(unittest.TestCase):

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
        self.admin = self._create_user("admin-uuid-5", "admin@example.com", "Admin User", role="admin")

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

    def _create_product_type(self, name="DefaultType"):
        from models.native import NativeProduct
        pt = NativeProduct(name=name)
        self.db.session.add(pt)
        self.db.session.flush()
        return pt

    def _create_product(self, name, prod_type_id=None):
        from models.native import NativeProject
        if not prod_type_id:
            pt = self._create_product_type(f"Type-{name}")
            prod_type_id = pt.id
        prod = NativeProject(name=name, prod_type_id=prod_type_id)
        self.db.session.add(prod)
        self.db.session.flush()
        return prod

    def _add_product_member(self, product_id, user_id, access_level):
        from models.native import NativeProjectMember
        m = NativeProjectMember(product_id=product_id, user_id=user_id, access_level=access_level)
        self.db.session.add(m)
        self.db.session.flush()
        return m

    def test_products_table_renders_owner_and_access_columns(self):
        """Verify the redesigned table renders Owner and Access columns."""
        self._login(self.admin)

        owner_user = self._create_user("owner-alice", "alice@example.com", "Alice Owner")
        dev_user = self._create_user("dev-bob", "bob@example.com", "Bob Developer")

        prod_with_owner = self._create_product("Alpha Product")
        self._add_product_member(prod_with_owner.id, owner_user.id, "owner")
        self._add_product_member(prod_with_owner.id, dev_user.id, "developer")

        prod_unassigned = self._create_product("Beta Product")
        self._add_product_member(prod_unassigned.id, dev_user.id, "developer")  # no owner

        self.db.session.commit()

        res = self.client.get('/config/products')
        self.assertEqual(res.status_code, 200)
        html = res.data.decode('utf-8')

        # Table headers — assert on header TEXT, not on exact markup, so that
        # presentational attributes (scope, class) can change freely.
        headers = [
            re.sub(r"<[^>]+>", "", h).strip()
            for h in re.findall(r"<th\b[^>]*>(.*?)</th>", html, re.S)
        ]
        self.assertIn("Owner", headers)
        self.assertIn("Access", headers)
        self.assertNotIn("Manager", headers)
        self.assertNotIn("Tech Contact", headers)

        # Alpha product: owner is Alice, access count is 2
        self.assertIn("Alice Owner", html)
        self.assertIn(f"/developer/{owner_user.id}", html)
        self.assertIn("2 members", html)

        # Access badge tooltip lists both members by name and level (the level's label, I18N-05)
        self.assertIn("data-bs-toggle=\"tooltip\"", html)
        self.assertIn("Alice Owner <span class='text-muted'>(Owner)</span>", html)
        self.assertIn("Bob Developer <span class='text-muted'>(Developer)</span>", html)

        # Beta product: unassigned owner, access count is 1
        self.assertIn("Unassigned", html)
        self.assertIn("1 member", html)

        # Direct Members action button points to /config/products/<id>/access
        self.assertIn(f"/config/products/{prod_with_owner.id}/access", html)
        self.assertNotIn("/members", html)

    def test_create_product_flash_cta_link(self):
        """Creating product shows flash message with CTA link to manage access."""
        self._login(self.admin)

        res = self.client.post('/config/products', data={
            'action': 'create',
            'name': 'Gamma Product',
            'description': 'Product with CTA',
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        html = res.data.decode('utf-8')

        from models.native import NativeProject
        prod = self.db.session.query(NativeProject).filter_by(name='Gamma Product').first()
        self.assertIsNotNone(prod)
        self.assertIn(f"/config/products/{prod.id}/access", html)
        self.assertIn("Manage access & members", html)

    def test_granting_product_access_invalidates_products_cache(self):
        """Reproduces a live bug: granting a user Developer access on a
        product didn't invalidate routes.dashboard.get_cached_products()'s
        900s cache, so project.html/product_detail.html kept showing the
        previous (stale) owner/developer resolution for up to 15 minutes
        after the grant -- in the wild this showed the same person twice
        (once as Owner, once as Developer) because the product's legacy
        technical_contact_id fallback hadn't been overridden by RBAC yet
        at the time the cache was last populated."""
        prod = self._create_product("Cache-Invalidation-Prod")
        owner = self._create_user("owner-cache", "owner@example.com", "Owner Person")
        self._add_product_member(prod.id, owner.id, "owner")
        self.db.session.commit()

        self._login(self.admin)

        # Live risk/ownership aggregates must not be stored in the old cache.
        resp = self.client.get('/')
        self.assertEqual(resp.status_code, 200)
        cache = self.app.config.get('CACHE')
        with self.app.app_context():
            settings_service = self.app.config['SETTINGS_SERVICE']
            excluded_types = settings_service.get_list('EXCLUDED_TYPES', [])
            included_projects = settings_service.get_list('INCLUDED_PROJECTS', [])
        cache_key = f"products:{','.join(sorted(excluded_types))}:{','.join(sorted(included_projects))}"
        self.assertIsNone(cache.get(cache_key))
        cache.set('unrelated', 'keep')

        dev = self._create_user("dev-cache", "dev@example.com", "Dev Person")
        self.db.session.commit()

        resp = self.client.post(f'/config/products/{prod.id}/access/users', data={
            'user_id': dev.id, 'access_level': 'developer',
        })
        self.assertEqual(resp.status_code, 302)

        # The grant must have invalidated the cache -- otherwise the next
        # page view keeps showing the pre-grant owner/developer resolution.
        self.assertIsNone(cache.get(cache_key))
        self.assertEqual(cache.get('unrelated'), 'keep')

        resp = self.client.get('/')
        self.assertIn(b'Dev Person', resp.data)

    def test_get_all_grantees_bulk(self):
        """get_all_grantees_bulk correctly aggregates direct, portfolio, and team members."""
        from services.access_service import get_all_grantees_bulk
        from models.native import NativeProductMember, NativeTeam, NativeTeamMember, NativeProjectTeam

        pt = self._create_product_type("BulkType")
        p1 = self._create_product("P1", prod_type_id=pt.id)
        p2 = self._create_product("P2", prod_type_id=pt.id)

        u1 = self._create_user("u1", "u1@example.com", "U1")
        u2 = self._create_user("u2", "u2@example.com", "U2")
        u3 = self._create_user("u3", "u3@example.com", "U3")

        # u1 is direct owner on p1
        self._add_product_member(p1.id, u1.id, "owner")
        # u2 is portfolio maintainer on pt (inherited to p1 and p2)
        ptm = NativeProductMember(product_type_id=pt.id, user_id=u2.id, access_level="maintainer")
        self.db.session.add(ptm)
        # u3 is in a team granted developer on p2
        team = NativeTeam(name="Team Devs")
        self.db.session.add(team); self.db.session.flush()
        tm = NativeTeamMember(team_id=team.id, user_id=u3.id)
        self.db.session.add(tm)
        pt_team = NativeProjectTeam(product_id=p2.id, team_id=team.id, access_level="developer")
        self.db.session.add(pt_team)
        self.db.session.commit()

        result = get_all_grantees_bulk([p1.id, p2.id])
        self.assertEqual(len(result[p1.id]), 2)  # u1 (owner), u2 (maintainer)
        self.assertEqual(len(result[p2.id]), 2)  # u2 (maintainer), u3 (developer)

        p1_map = dict(result[p1.id])
        self.assertEqual(p1_map[u1.id], "owner")
        self.assertEqual(p1_map[u2.id], "maintainer")

        p2_map = dict(result[p2.id])
        self.assertEqual(p2_map[u2.id], "maintainer")
        self.assertEqual(p2_map[u3.id], "developer")


if __name__ == "__main__":
    unittest.main()
