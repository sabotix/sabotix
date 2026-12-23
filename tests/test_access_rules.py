import unittest
from unittest.mock import patch
import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app
from models import db, User
from models.native import (
    NativeTeam, NativeTeamMember, NativeProduct, NativeProductMember,
    NativeProjectMember, NativeProductTeam, NativeProject
)
from services.access_service import (
    get_project_access_level, get_product_access_level, get_user_product_access_map,
)
from tests import pg_support


class TestAccessRules(unittest.TestCase):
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
        
        # Users
        self.admin = User(id='kc-admin', name='Admin', email='a@e.com')
        self.admin.role = 'admin'
        
        self.sec_admin = User(id='kc-sec', name='SecAdmin', email='s@e.com')
        self.sec_admin.role = 'sec_admin'
        
        self.regular = User(id='kc-reg', name='Regular', email='r@e.com')
        self.regular.role = 'user'
        
        db.session.add_all([self.admin, self.sec_admin, self.regular])
        db.session.commit()
        
        # Base Project
        self.prod = NativeProduct(id=201, name="Portfolio")
        db.session.add(self.prod)
        self.proj = NativeProject(id=101, prod_type_id=201, name="TestProject")
        db.session.add(self.proj)
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    def test_admin_access(self):
        lvl = get_project_access_level(self.admin, 101)
        self.assertEqual(lvl, 'owner')
        
    def test_sec_admin_fallback(self):
        lvl = get_project_access_level(self.sec_admin, 101)
        self.assertEqual(lvl, 'viewer')
        
    def test_regular_gets_baseline_viewer_access(self):
        """Any authenticated user with no explicit grant defaults to 'viewer' --
        every logged-in user can see every project; elevated levels still
        require a real grant."""
        lvl = get_project_access_level(self.regular, 101)
        self.assertEqual(lvl, 'viewer')
        
    def test_direct_override_access(self):
        override = NativeProjectMember(product_id=101, user_id='kc-reg', access_level='maintainer')
        db.session.add(override)
        db.session.commit()
        
        lvl = get_project_access_level(self.regular, 101)
        self.assertEqual(lvl, 'maintainer')

    def test_team_membership_access(self):
        team = NativeTeam(id=1, name="Devs")
        db.session.add(team)
        
        member = NativeTeamMember(team_id=1, user_id='kc-reg', role='member')
        db.session.add(member)
        
        team_access = NativeProductTeam(product_type_id=201, team_id=1, access_level='developer')
        db.session.add(team_access)
        
        db.session.commit()
        
        lvl = get_project_access_level(self.regular, 101)
        self.assertEqual(lvl, 'developer')


class TestGetUserProductAccessMap(unittest.TestCase):
    """get_user_product_access_map() -- the "is this actually mine" primitive
    behind My Queue / Activity Center / My Security / Developer Profiles.
    Unlike get_all_product_access_levels(), it must have NO admin bypass and
    NO baseline-viewer fallback: it answers "what was this user actually
    granted", not "can this user see this"."""

    @patch.dict(os.environ, {
        'FLASK_SECRET_KEY': 'test-secret'
    })
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app_context = self.app.app_context()
        self.app_context.push()
        db.create_all()

        self.admin = User(id='kc-admin', name='Admin', email='a@e.com')
        self.admin.role = 'admin'
        self.regular = User(id='kc-reg', name='Regular', email='r@e.com')
        self.regular.role = 'user'
        db.session.add_all([self.admin, self.regular])
        db.session.commit()

        from models.native import NativeProduct, NativeProject, NativeProductMember
        self.pt = NativeProduct(id=301, name="Portfolio")
        db.session.add(self.pt); db.session.flush()
        self.prod = NativeProject(id=201, name="Prod", prod_type_id=self.pt.id)
        self.other_prod = NativeProject(id=202, name="Other Prod", prod_type_id=self.pt.id)
        db.session.add_all([self.prod, self.other_prod])
        db.session.commit()
        self.NativeProductMember = NativeProductMember

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    def test_no_grants_means_empty_map_even_for_admin(self):
        """Neither an admin bypass nor a baseline-viewer fallback -- a user
        with zero real grants gets an empty map, full stop."""
        self.assertEqual(get_user_product_access_map(self.regular), {})
        self.assertEqual(get_user_product_access_map(self.admin), {})

    def test_direct_product_grant_is_included(self):
        db.session.add(NativeProjectMember(product_id=201, user_id='kc-reg', access_level='developer'))
        db.session.commit()

        result = get_user_product_access_map(self.regular)
        self.assertEqual(result, {201: 'developer'})

    def test_portfolio_level_grant_cascades_to_every_product_in_it(self):
        db.session.add(self.NativeProductMember(
            product_type_id=301, user_id='kc-reg', access_level='owner',
        ))
        db.session.commit()

        result = get_user_product_access_map(self.regular)
        self.assertEqual(result, {201: 'owner', 202: 'owner'})
