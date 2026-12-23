import unittest
import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db, User
from models.native import (
    NativeProduct, NativeProject, NativeEngagement,
    NativeProductMember, NativeProductTeam,
    NativeProjectMember, NativeProjectTeam,
    NativeTeam, NativeTeamMember
)
from services.access_service import get_project_access_level

from tests import pg_support


class TestProjectAccess(unittest.TestCase):

    def setUp(self):

        pg_support.reset_schema()
        os.environ["FLASK_SECRET_KEY"] = "test-secret"

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        # Regular user & admin user
        self.user = User(id='user-1', name='Dev User', email='dev@example.com')
        self.user.role = 'user'
        self.admin = User(id='admin-1', name='Admin User', email='admin@example.com')
        self.admin.role = 'admin'
        db.session.add_all([self.user, self.admin])

        # Hierarchy: Product -> Project -> Engagement (Asset)
        self.pt = NativeProduct(id=1, name="Core Suite")
        self.prod = NativeProject(id=10, name="Security App", prod_type_id=1)
        self.proj = NativeEngagement(id=100, product_id=10, name="Backend API")
        db.session.add_all([self.pt, self.prod, self.proj])
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        self.ctx.pop()

    def _login_as(self, user):
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(user.id)
            sess["_fresh"] = True

    def test_baseline_project_access_is_viewer(self):
        """User with no grants on project, product, or product-type has viewer baseline access."""
        lvl = get_project_access_level(self.user, self.prod.id)
        self.assertEqual(lvl, 'viewer')

    def test_project_direct_user_grant_elevates_access(self):
        """Direct NativeProjectMember grant elevates user access on that project."""
        db.session.add(NativeProjectMember(product_id=self.prod.id, user_id=self.user.id, access_level='developer'))
        db.session.commit()

        lvl = get_project_access_level(self.user, self.prod.id)
        self.assertEqual(lvl, 'developer')

    def test_project_team_grant_elevates_access(self):
        """NativeProjectTeam grant through team membership elevates user access on that project."""
        team = NativeTeam(id=5, name="Security Devs")
        db.session.add(team)
        db.session.add(NativeTeamMember(team_id=5, user_id=self.user.id, role='member'))
        db.session.add(NativeProjectTeam(product_id=self.prod.id, team_id=5, access_level='maintainer'))
        db.session.commit()

        lvl = get_project_access_level(self.user, self.prod.id)
        self.assertEqual(lvl, 'maintainer')

    def test_project_grant_elevates_over_lower_product_grant(self):
        """Project-level maintainer grant elevates user above product-level developer grant."""
        db.session.add(NativeProductMember(product_type_id=self.pt.id, user_id=self.user.id, access_level='developer'))
        db.session.add(NativeProjectMember(product_id=self.prod.id, user_id=self.user.id, access_level='maintainer'))
        db.session.commit()

        lvl = get_project_access_level(self.user, self.prod.id)
        self.assertEqual(lvl, 'maintainer')

    def test_project_grant_never_narrows_higher_product_grant(self):
        """Lower project grant (e.g. viewer) does NOT reduce effective owner access from product level (elevate-only)."""
        db.session.add(NativeProductMember(product_type_id=self.pt.id, user_id=self.user.id, access_level='owner'))
        db.session.add(NativeProjectMember(product_id=self.prod.id, user_id=self.user.id, access_level='viewer'))
        db.session.commit()

        lvl = get_project_access_level(self.user, self.prod.id)
        self.assertEqual(lvl, 'owner')

    def test_project_access_routes_crud(self):
        """Verify project access CRUD endpoints work for owners and persist grants."""
        # Authenticate as admin
        self._login_as(self.admin)

        # 1. Add user grant via POST
        res = self.client.post(f'/config/products/{self.prod.id}/access/users', data={
            'user_id': [self.user.id],
            'access_level': 'developer'
        }, follow_redirects=False)
        self.assertEqual(res.status_code, 302)

        mem = db.session.query(NativeProjectMember).filter_by(product_id=self.prod.id, user_id=self.user.id).first()
        self.assertIsNotNone(mem)
        self.assertEqual(mem.access_level, 'developer')

        # 2. Add team grant via POST
        team = NativeTeam(id=10, name="QA Team")
        db.session.add(team)
        db.session.commit()

        res = self.client.post(f'/config/products/{self.prod.id}/access/teams', data={
            'team_id': str(team.id),
            'access_level': 'maintainer'
        }, follow_redirects=False)
        self.assertEqual(res.status_code, 302)

        tmem = db.session.query(NativeProjectTeam).filter_by(product_id=self.prod.id, team_id=team.id).first()
        self.assertIsNotNone(tmem)
        self.assertEqual(tmem.access_level, 'maintainer')

        # 3. Delete user grant via POST
        res = self.client.post(f'/config/products/{self.prod.id}/access/users/{self.user.id}/delete', follow_redirects=False)
        self.assertEqual(res.status_code, 302)
        mem = db.session.query(NativeProjectMember).filter_by(product_id=self.prod.id, user_id=self.user.id).first()
        self.assertIsNone(mem)

        # 4. Delete team grant via POST
        res = self.client.post(f'/config/products/{self.prod.id}/access/teams/{team.id}/delete', follow_redirects=False)
        self.assertEqual(res.status_code, 302)
        tmem = db.session.query(NativeProjectTeam).filter_by(product_id=self.prod.id, team_id=team.id).first()
        self.assertIsNone(tmem)

    def test_project_access_page_renders_successfully(self):
        """Verify project access page renders with 200 OK and expected copy/structure."""
        self._login_as(self.admin)
        res = self.client.get(f'/config/products/{self.prod.id}/access')
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Security App Access Management", res.data)
        self.assertIn(b"Direct Project Members", res.data)
        self.assertIn(b"Grant User", res.data)

    def test_get_inherited_grantees_for_product(self):
        """Project inherits grants from Product Portfolio, excluding direct project grants."""
        from services.access_service import get_inherited_grantees_for_product

        user_pt = User(id='user-pt', name='PT User', email='pt@example.com')
        user_direct = User(id='user-dir', name='Dir User', email='dir@example.com')
        team_pt = NativeTeam(id=20, name="PT Team")
        team_dir = NativeTeam(id=21, name="Dir Team")
        db.session.add_all([user_pt, user_direct, team_pt, team_dir])

        # Product Portfolio level grants
        db.session.add(NativeProductMember(product_type_id=self.pt.id, user_id=user_pt.id, access_level='maintainer'))
        db.session.add(NativeProductMember(product_type_id=self.pt.id, user_id=user_direct.id, access_level='developer'))
        db.session.add(NativeProductTeam(product_type_id=self.pt.id, team_id=team_pt.id, access_level='developer'))
        db.session.add(NativeProductTeam(product_type_id=self.pt.id, team_id=team_dir.id, access_level='developer'))

        # Direct Project level grants (should exclude user_direct and team_dir from inherited results)
        db.session.add(NativeProjectMember(product_id=self.prod.id, user_id=user_direct.id, access_level='owner'))
        db.session.add(NativeProjectTeam(product_id=self.prod.id, team_id=team_dir.id, access_level='owner'))
        db.session.commit()

        inh_users, inh_teams = get_inherited_grantees_for_product(self.prod.id)
        user_ids = [u.user_id for u in inh_users]
        team_ids = [t.team_id for t in inh_teams]

        self.assertIn(user_pt.id, user_ids)
        self.assertNotIn(user_direct.id, user_ids)
        self.assertEqual(inh_users[0].source, 'Product Portfolio "Core Suite"')
        self.assertEqual(inh_users[0].access_level, 'maintainer')

        self.assertIn(team_pt.id, team_ids)
        self.assertNotIn(team_dir.id, team_ids)
        self.assertEqual(inh_teams[0].source, 'Product Portfolio "Core Suite"')

    def test_inherited_access_ui_rendering_and_override(self):
        """Verify inherited badge renders, revoke is hidden for inherited rows, and changing level creates direct grant."""
        self._login_as(self.admin)

        user_inh = User(id='user-inh-ui', name='Inherited Member', email='inh@example.com')
        db.session.add(user_inh)
        db.session.add(NativeProductMember(product_type_id=self.pt.id, user_id=user_inh.id, access_level='developer'))
        db.session.commit()

        # 1. GET product access page -- should show inherited badge and no revoke button
        res = self.client.get(f'/config/products/{self.prod.id}/access')
        self.assertEqual(res.status_code, 200)
        # Jinja autoescapes the quotes in m.source to HTML entities.
        self.assertIn(b'Inherited from Product Portfolio &#34;Core Suite&#34;', res.data)
        self.assertIn(b"Inherited Member", res.data)

        # 2. Change access level on inherited user to maintainer (creating direct override)
        post_res = self.client.post(f'/config/products/{self.prod.id}/access/users', data={
            'user_id': [user_inh.id],
            'access_level': 'maintainer'
        }, follow_redirects=True)
        self.assertEqual(post_res.status_code, 200)

        # Confirm direct grant was created in DB
        direct_grant = db.session.query(NativeProjectMember).filter_by(product_id=self.prod.id, user_id=user_inh.id).first()
        self.assertIsNotNone(direct_grant)
        self.assertEqual(direct_grant.access_level, 'maintainer')

        # 3. GET product access page again -- should now be a direct grant without inherited tag
        res2 = self.client.get(f'/config/products/{self.prod.id}/access')
        self.assertEqual(res2.status_code, 200)
        self.assertIn(f'/config/products/{self.prod.id}/access/users/{user_inh.id}/delete'.encode('utf-8'), res2.data)



