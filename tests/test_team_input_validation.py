"""Team routes: bad input is refused with a flash and nothing is written. Who may grant is unchanged."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app
from models import db, User, NativeTeam
from models.native import (
    NativeTeamMember, NativeProject, NativeProduct, NativeProjectTeam, NativeProductTeam, NativeProjectMember,
)
from tests import pg_support  # noqa: F401  (the conftest points the app at the test schema)


class TestTeamInputValidation(unittest.TestCase):
    @patch.dict(os.environ, {'FLASK_SECRET_KEY': 'test-secret'})
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.app_context = self.app.app_context()
        self.app_context.push()
        db.create_all()

        admin = User(id='admin-user-uuid', name='Admin', email='admin@example.com')
        admin.role = 'admin'
        member = User(id='member-uuid', name='Member', email='member@example.com')
        member.role = 'user'
        db.session.add_all([admin, member])
        self.team = NativeTeam(name='Validation Team')
        self.product_type = NativeProduct(name='Validation PT')
        db.session.add_all([self.team, self.product_type])
        db.session.commit()
        self.project = NativeProject(name='Validation Project', prod_type_id=self.product_type.id)
        db.session.add(self.project)
        db.session.commit()
        self.team_id = self.team.id
        self.project_id = self.project.id
        self.product_type_id = self.product_type.id

        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'admin-user-uuid'

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    # -- helpers ---------------------------------------------------------
    def _post(self, path, data):
        return self.client.post(f'/teams/{self.team_id}/{path}', data=data, follow_redirects=True)

    def _members(self):
        return db.session.query(NativeTeamMember).filter_by(team_id=self.team_id).all()

    def _project_links(self):
        return db.session.query(NativeProjectTeam).filter_by(team_id=self.team_id).all()

    def _type_links(self):
        return db.session.query(NativeProductTeam).filter_by(team_id=self.team_id).all()

    def _flash_has(self, response, text):
        self.assertIn(text, response.get_data(as_text=True))

    # -- members ---------------------------------------------------------
    def test_bad_role_is_refused(self):
        for role in ('superuser', '', 'x' * 500):
            resp = self._post('members', {'user_id': 'member-uuid', 'role': role})
            self.assertEqual(resp.status_code, 200)
            self._flash_has(resp, 'Invalid role.')
        self.assertEqual(self._members(), [])

    def test_bad_role_does_not_change_an_existing_member(self):
        db.session.add(NativeTeamMember(team_id=self.team_id, user_id='member-uuid', role='member'))
        db.session.commit()
        resp = self._post('members', {'user_id': 'member-uuid', 'role': 'root'})
        self._flash_has(resp, 'Invalid role.')
        db.session.expire_all()
        self.assertEqual(self._members()[0].role, 'member')

    def test_unknown_user_is_refused_and_nothing_is_written(self):
        resp = self._post('members', {'user_id': 'no-such-user', 'role': 'member'})
        self.assertEqual(resp.status_code, 200)
        self._flash_has(resp, 'One or more selected users were not found.')
        self.assertEqual(self._members(), [])

    def test_one_unknown_user_refuses_the_whole_request(self):
        resp = self._post('members', {'user_id': ['member-uuid', 'ghost'], 'role': 'member'})
        self._flash_has(resp, 'One or more selected users were not found.')
        self.assertEqual(self._members(), [])

    def test_blank_user_is_required(self):
        resp = self._post('members', {'user_id': '  ', 'role': 'member'})
        self._flash_has(resp, 'User is required.')
        self.assertEqual(self._members(), [])

    def test_valid_member_and_owner_still_work(self):
        self._post('members', {'user_id': 'member-uuid', 'role': 'member'})
        self.assertEqual([m.role for m in self._members()], ['member'])
        self._post('members', {'user_id': ['member-uuid', 'admin-user-uuid'], 'role': 'owner'})
        db.session.expire_all()
        self.assertEqual(sorted((m.user_id, m.role) for m in self._members()),
                         [('admin-user-uuid', 'owner'), ('member-uuid', 'owner')])

    # -- project grants --------------------------------------------------
    def test_project_grant_bad_access_level(self):
        for level in ('god', '', 'v' * 500):
            resp = self._post('products', {'product_id': str(self.project_id), 'access_level': level})
            self.assertEqual(resp.status_code, 200)
            self._flash_has(resp, 'Invalid access level.')
        self.assertEqual(self._project_links(), [])

    def test_project_grant_bad_access_level_keeps_existing_level(self):
        db.session.add(NativeProjectTeam(team_id=self.team_id, product_id=self.project_id, access_level='viewer'))
        db.session.commit()
        resp = self._post('products', {'product_id': str(self.project_id), 'access_level': 'god'})
        self._flash_has(resp, 'Invalid access level.')
        db.session.expire_all()
        self.assertEqual(self._project_links()[0].access_level, 'viewer')

    def test_project_grant_bad_product_id(self):
        for value in ('abc', '1.5', '-3', '0', '²', '9' * 30, '999999999', '1; DROP TABLE n_team'):
            resp = self._post('products', {'product_id': value, 'access_level': 'viewer'})
            self.assertEqual(resp.status_code, 200, value)
            self._flash_has(resp, 'Project not found.')
        self.assertEqual(self._project_links(), [])

    def test_project_grant_missing_product_id(self):
        resp = self._post('products', {'access_level': 'viewer'})
        self._flash_has(resp, 'Project selection is required.')
        self.assertEqual(self._project_links(), [])

    def test_project_grant_valid_and_update_still_work(self):
        self._post('products', {'product_id': str(self.project_id), 'access_level': 'developer'})
        self.assertEqual([l.access_level for l in self._project_links()], ['developer'])
        self._post('products', {'product_id': str(self.project_id), 'access_level': 'maintainer'})
        db.session.expire_all()
        self.assertEqual([l.access_level for l in self._project_links()], ['maintainer'])

    def test_project_unassign_with_bad_id_is_not_a_500(self):
        resp = self._post('products/delete', {'product_id': 'abc'})
        self.assertEqual(resp.status_code, 200)
        self._flash_has(resp, 'Project mapping not found.')

    # -- product type grants ---------------------------------------------
    def test_product_type_grant_bad_access_level(self):
        for level in ('god', '', 'v' * 500):
            resp = self._post('product_types', {'product_type_id': str(self.product_type_id), 'access_level': level})
            self.assertEqual(resp.status_code, 200)
            self._flash_has(resp, 'Invalid access level.')
        self.assertEqual(self._type_links(), [])

    def test_product_type_grant_bad_id(self):
        for value in ('abc', '1.5', '-3', '0', '²', '9' * 30, '999999999'):
            resp = self._post('product_types', {'product_type_id': value, 'access_level': 'viewer'})
            self.assertEqual(resp.status_code, 200, value)
            self._flash_has(resp, 'Product not found.')
        self.assertEqual(self._type_links(), [])

    def test_product_type_grant_missing_id(self):
        resp = self._post('product_types', {'access_level': 'viewer'})
        self._flash_has(resp, 'Product selection is required.')
        self.assertEqual(self._type_links(), [])

    def test_product_type_grant_valid_and_update_still_work(self):
        self._post('product_types', {'product_type_id': str(self.product_type_id), 'access_level': 'viewer'})
        self.assertEqual([l.access_level for l in self._type_links()], ['viewer'])
        self._post('product_types', {'product_type_id': str(self.product_type_id), 'access_level': 'owner'})
        db.session.expire_all()
        self.assertEqual([l.access_level for l in self._type_links()], ['owner'])

    def test_product_type_unassign_with_bad_id_is_not_a_500(self):
        resp = self._post('product_types/delete', {'product_type_id': 'abc'})
        self.assertEqual(resp.status_code, 200)
        self._flash_has(resp, 'Product mapping not found.')

    # -- who may grant ---------------------------------------------------
    def test_team_owner_may_grant_where_they_own_and_plain_member_may_not(self):
        db.session.add(NativeTeamMember(team_id=self.team_id, user_id='member-uuid', role='member'))
        db.session.commit()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'member-uuid'
        self._post('products', {'product_id': str(self.project_id), 'access_level': 'viewer'})
        self.assertEqual(self._project_links(), [])

        member = db.session.get(NativeTeamMember, (self.team_id, 'member-uuid'))
        member.role = 'owner'
        db.session.commit()
        # Owner decision t61 (2026-10-17): a team owner who owns nothing on the project is refused now.
        self._post('products', {'product_id': str(self.project_id), 'access_level': 'viewer'})
        self.assertEqual(self._project_links(), [])

        # Owning the project themselves is what lets a team owner grant on it.
        db.session.add(NativeProjectMember(product_id=self.project_id, user_id='member-uuid', access_level='owner'))
        db.session.commit()
        self._post('products', {'product_id': str(self.project_id), 'access_level': 'viewer'})
        self.assertEqual(len(self._project_links()), 1)


if __name__ == '__main__':
    unittest.main()
