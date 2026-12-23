import unittest
from unittest.mock import patch
import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app
from models import db, User
from models.native import (
    NativeProduct, NativeProject, NativeEngagement, NativeEnvironment,
    NativeProductMember, NativeProjectMember,
    NativeTeam, NativeTeamMember, NativeProductTeam
)
from services.access_service import (
    get_project_access_level, get_product_access_level, get_all_project_access_levels,
    get_all_grantees_for_project
)
from tests import pg_support


class TestProductTypeAccess(unittest.TestCase):
    @patch.dict(os.environ, {
        'FLASK_SECRET_KEY': 'test-secret'
    })
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.client = self.app.test_client()
        self.app_context = self.app.app_context()
        self.app_context.push()
        db.create_all()

        # Regular User
        self.user = User(id='usr-101', name='DevUser', email='dev@example.com')
        self.user.role = 'user'
        db.session.add(self.user)

        # Base Product & Projects hierarchy
        self.pt = NativeProduct(id=1, name="Platform Core")
        self.prod_a = NativeProject(id=10, name="Prod A", prod_type_id=1)
        self.prod_b = NativeProject(id=11, name="Prod B", prod_type_id=1)
        db.session.add_all([self.pt, self.prod_a, self.prod_b])
        db.session.commit()

        # Base Engagements (child assets)
        self.proj_a1 = NativeEngagement(id=100, product_id=10, name="Asset A1")
        self.proj_a2 = NativeEngagement(id=101, product_id=10, name="Asset A2")
        db.session.add_all([self.proj_a1, self.proj_a2])
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    def test_product_type_grant_visible_on_product_with_no_direct_grant(self):
        """NativeProductMember(developer) on Product -> get_project_access_level returns 'developer'."""
        db.session.add(NativeProductMember(product_type_id=self.pt.id, user_id=self.user.id, access_level='developer'))
        db.session.commit()

        lvl_a = get_project_access_level(self.user, self.prod_a.id)
        lvl_b = get_project_access_level(self.user, self.prod_b.id)

        self.assertEqual(lvl_a, 'developer')
        self.assertEqual(lvl_b, 'developer')

    def test_product_grant_elevates_over_product_type_grant(self):
        """Product developer + Project A direct maintainer -> maintainer on Prod A, developer on Prod B."""
        db.session.add(NativeProductMember(product_type_id=self.pt.id, user_id=self.user.id, access_level='developer'))
        db.session.add(NativeProjectMember(product_id=self.prod_a.id, user_id=self.user.id, access_level='maintainer'))
        db.session.commit()

        lvl_a = get_project_access_level(self.user, self.prod_a.id)
        lvl_b = get_project_access_level(self.user, self.prod_b.id)

        self.assertEqual(lvl_a, 'maintainer')
        self.assertEqual(lvl_b, 'developer')

    def test_project_grant_elevates_over_inherited_chain(self):
        """Product developer -> NativeProjectMember(maintainer) on Project -> maintainer."""
        db.session.add(NativeProductMember(product_type_id=self.pt.id, user_id=self.user.id, access_level='developer'))
        db.session.add(NativeProjectMember(product_id=self.prod_a.id, user_id=self.user.id, access_level='maintainer'))
        db.session.commit()

        lvl_a1 = get_project_access_level(self.user, self.prod_a.id)
        lvl_a2 = get_project_access_level(self.user, self.prod_b.id)

        self.assertEqual(lvl_a1, 'maintainer')
        self.assertEqual(lvl_a2, 'developer')

    def test_lower_tier_grant_never_reduces_higher_tier_grant(self):
        """Product owner + Project viewer -> returns 'owner' (additive/max semantics)."""
        db.session.add(NativeProductMember(product_type_id=self.pt.id, user_id=self.user.id, access_level='owner'))
        db.session.add(NativeProjectMember(product_id=self.prod_a.id, user_id=self.user.id, access_level='viewer'))
        db.session.commit()

        lvl_a = get_project_access_level(self.user, self.prod_a.id)
        self.assertEqual(lvl_a, 'owner')

    def test_product_type_team_grant_resolves_across_all_products_under_type(self):
        """ProductTeam(developer) for team -> get_project_access_level returns 'developer' for user in team."""
        team = NativeTeam(id=5, name="Core Infra Team")
        db.session.add(team)
        db.session.add(NativeTeamMember(team_id=team.id, user_id=self.user.id, role='member'))
        db.session.add(NativeProductTeam(product_type_id=self.pt.id, team_id=team.id, access_level='developer'))
        db.session.commit()

        lvl_a = get_project_access_level(self.user, self.prod_a.id)
        lvl_b = get_project_access_level(self.user, self.prod_b.id)

        self.assertEqual(lvl_a, 'developer')
        self.assertEqual(lvl_b, 'developer')

    def test_get_all_product_access_levels_includes_product_type_tier(self):
        """get_all_project_access_levels returns consistent level for Product grant."""
        db.session.add(NativeProductMember(product_type_id=self.pt.id, user_id=self.user.id, access_level='developer'))
        db.session.commit()

        levels = get_all_project_access_levels(self.user)
        self.assertEqual(levels.get(self.prod_a.id), 'developer')
        self.assertEqual(levels.get(self.prod_b.id), 'developer')

    def test_get_all_grantees_for_product_includes_product_type_direct_member(self):
        """get_all_grantees_for_project returns a user who ONLY has a Product-level
        NativeProductMember grant (no NativeProjectMember on the project itself)."""
        db.session.add(NativeProductMember(
            product_type_id=self.pt.id, user_id=self.user.id, access_level='maintainer'
        ))
        db.session.commit()

        grantees = get_all_grantees_for_project(self.prod_a.id)
        grantee_map = dict(grantees)

        self.assertIn(self.user.id, grantee_map,
                      "User with Product-only grant should appear in grantees")
        self.assertEqual(grantee_map[self.user.id], 'maintainer')

    def test_get_all_grantees_for_product_includes_product_type_team_member(self):
        """get_all_grantees_for_project returns a user who ONLY has access via
        NativeProductTeam membership (no direct project grant)."""
        team = NativeTeam(id=9, name="Security Team")
        db.session.add(team)
        db.session.add(NativeTeamMember(team_id=team.id, user_id=self.user.id, role='member'))
        db.session.add(NativeProductTeam(
            product_type_id=self.pt.id, team_id=team.id, access_level='developer'
        ))
        db.session.commit()

        grantees = get_all_grantees_for_project(self.prod_a.id)
        grantee_map = dict(grantees)

        self.assertIn(self.user.id, grantee_map,
                      "User with ProductTeam-only grant should appear in grantees")
        self.assertEqual(grantee_map[self.user.id], 'developer')


if __name__ == '__main__':
    unittest.main()
