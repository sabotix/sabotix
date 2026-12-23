"""Product access routes and the role change: checked before any write, audited in the same transaction.

- `add_product_type_user` / `add_product_type_team` took `access_level`, `user_id` and `team_id` unchecked: a level
  outside `ACCESS_LEVELS` locked the person out of every Project of the Product, a long one or a text team id was a 500,
  an unknown team a foreign-key 500. They now refuse with the Project panel's fixed messages and write nothing.
- All four Product access routes commit the change and one audit row (human actor) together: a failed audit insert
  rolls the grant or revoke back.
- `update_role` commits the role and its `role_change` row together, the row naming the user by the local id and the
  admin as a human actor; a failed audit insert leaves the role as it was.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support


class _Base(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ["FLASK_SECRET_KEY"] = "test-secret"
        os.environ["DISABLE_SCHEDULER"] = "1"
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.app.config["KEYCLOAK_SERVICE"] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import User, db
        from models.native import NativeAppUser, NativeProductType, NativeTeam
        self.db = db
        self.admin = self._user('pag-admin', 'admin')
        self.member = self._user('pag-member', 'user')
        self.manager = self._user('pag-manager', 'manager')
        db.session.add_all([self.admin, self.member, self.manager])
        db.session.add(NativeAppUser(email=self.admin.email, first_name='a', last_name='', username='pag-admin'))
        self.product = NativeProductType(id=9600, name='pag-product')
        self.team = NativeTeam(id=9601, name='Pag Team')
        db.session.add_all([self.product, self.team])
        db.session.commit()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.admin.id
            sess['_fresh'] = True

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    @staticmethod
    def _user(uid, role):
        from models import User
        user = User(id=uid, name=uid.replace('-', ' ').title(), email=f'{uid}@example.test')
        user.role = role
        return user

    def _fresh(self):
        self.db.session.rollback()
        self.db.session.expire_all()

    def audit_rows(self, *actions):
        from models.dashboard import AuditLog
        self._fresh()
        query = self.db.session.query(AuditLog)
        if actions:
            query = query.filter(AuditLog.action.in_(actions))
        return query.order_by(AuditLog.id).all()

    def flashes(self):
        with self.client.session_transaction() as sess:
            return [message for _, message in sess.pop('_flashes', [])]


class ProductAccessGrantTest(_Base):

    @property
    def users_url(self):
        return f'/config/product-types/{self.product.id}/access/users'

    @property
    def teams_url(self):
        return f'/config/product-types/{self.product.id}/access/teams'

    def members(self):
        from models.native import NativeProductTypeMember
        self._fresh()
        return {(m.user_id, m.access_level) for m in self.db.session.query(NativeProductTypeMember).all()}

    def team_links(self):
        from models.native import NativeProductTypeTeam
        self._fresh()
        return {(t.team_id, t.access_level) for t in self.db.session.query(NativeProductTypeTeam).all()}

    def assert_nothing_written(self):
        self.assertEqual(self.members(), set())
        self.assertEqual(self.team_links(), set())
        self.assertEqual(self.audit_rows(), [])

    def test_an_invalid_level_is_refused_for_users_and_teams(self):
        for level in ('bogus', 'OWNER', 'x' * 40, 'owner; DROP TABLE x'):
            with self.subTest(level=level):
                res = self.client.post(self.users_url, data={'user_id': self.member.id, 'access_level': level})
                self.assertEqual(res.status_code, 302)
                self.assertIn('Choose a valid access level.', self.flashes())
                res = self.client.post(self.teams_url, data={'team_id': str(self.team.id), 'access_level': level})
                self.assertEqual(res.status_code, 302)
                self.assertIn('Choose a valid access level.', self.flashes())
        self.assert_nothing_written()

    def test_a_team_id_that_is_not_a_number_is_refused(self):
        for raw in ('abc', '1.5', '-3', '0', '99999999999999999999'):
            with self.subTest(team_id=raw):
                res = self.client.post(self.teams_url, data={'team_id': raw, 'access_level': 'viewer'})
                self.assertEqual(res.status_code, 302)
                self.assertIn('The selected team does not exist.', self.flashes())
        self.assert_nothing_written()

    def test_an_unknown_team_is_refused(self):
        res = self.client.post(self.teams_url, data={'team_id': '424242', 'access_level': 'viewer'})
        self.assertEqual(res.status_code, 302)
        self.assertIn('The selected team does not exist.', self.flashes())
        self.assert_nothing_written()

    def test_an_unknown_user_is_refused_and_nobody_in_the_request_is_granted(self):
        res = self.client.post(self.users_url, data={'user_id': [self.member.id, 'nobody'], 'access_level': 'viewer'})
        self.assertEqual(res.status_code, 302)
        self.assertIn('The selected user does not exist.', self.flashes())
        res = self.client.post(self.users_url, data={'user_id': 'x' * 300, 'access_level': 'viewer'})
        self.assertEqual(res.status_code, 302)
        self.assertIn('The selected user does not exist.', self.flashes())
        self.assert_nothing_written()

    def test_a_read_only_user_is_refused_and_nobody_in_the_request_is_granted(self):
        res = self.client.post(self.users_url, data={'user_id': [self.member.id, self.manager.id],
                                                     'access_level': 'viewer'})
        self.assertEqual(res.status_code, 302)
        self.assertIn('Pag Manager has a read-only role and cannot be given access.', self.flashes())
        self.assert_nothing_written()

    def test_a_valid_grant_writes_one_row_naming_a_human_actor(self):
        res = self.client.post(self.users_url, data={'user_id': self.member.id, 'access_level': 'maintainer'})
        self.assertEqual(res.status_code, 302)
        self.assertEqual(self.members(), {(self.member.id, 'maintainer')})
        (row,) = self.audit_rows()
        self.assertEqual(row.action, 'grant_product_type_user')
        self.assertEqual((row.user_id, row.actor_type), (self.admin.id, 'human'))
        self.assertEqual(row.target_id, str(self.product.id))
        for text in ('maintainer', self.member.id, 'pag-product'):
            self.assertIn(text, row.detail)

        res = self.client.post(self.users_url, data={'user_id': self.member.id, 'access_level': 'owner'})
        self.assertEqual(self.members(), {(self.member.id, 'owner')})
        self.assertIn('was maintainer', self.audit_rows('grant_product_type_user')[1].detail)

        res = self.client.post(self.teams_url, data={'team_id': str(self.team.id), 'access_level': 'developer'})
        self.assertEqual(self.team_links(), {(self.team.id, 'developer')})
        (team_row,) = self.audit_rows('grant_product_type_team')
        self.assertEqual((team_row.user_id, team_row.actor_type), (self.admin.id, 'human'))
        self.assertIn('Pag Team', team_row.detail)

    def test_a_revoke_writes_one_row_naming_a_human_actor(self):
        self.client.post(self.users_url, data={'user_id': self.member.id, 'access_level': 'owner'})
        self.client.post(self.teams_url, data={'team_id': str(self.team.id), 'access_level': 'viewer'})
        self.client.post(f'{self.users_url}/{self.member.id}/delete')
        self.client.post(f'{self.teams_url}/{self.team.id}/delete')
        self.assertEqual(self.members(), set())
        self.assertEqual(self.team_links(), set())
        for action in ('revoke_product_type_user', 'revoke_product_type_team'):
            (row,) = self.audit_rows(action)
            self.assertEqual((row.user_id, row.actor_type), (self.admin.id, 'human'))
        # Revoking what does not exist writes nothing.
        before = len(self.audit_rows())
        self.client.post(f'{self.users_url}/nobody/delete')
        self.client.post(f'{self.teams_url}/{self.team.id}/delete')
        self.assertEqual(len(self.audit_rows()), before)

    def test_a_failed_audit_insert_rolls_every_grant_and_revoke_back(self):
        def broken_stage(*args, **kwargs):
            raise RuntimeError('audit insert failed')

        with patch('routes.config.log_action', broken_stage):
            with self.assertRaises(RuntimeError):
                self.client.post(self.users_url, data={'user_id': self.member.id, 'access_level': 'viewer'})
            with self.assertRaises(RuntimeError):
                self.client.post(self.teams_url, data={'team_id': str(self.team.id), 'access_level': 'viewer'})
        self.assert_nothing_written()

        self.client.post(self.users_url, data={'user_id': self.member.id, 'access_level': 'viewer'})
        self.client.post(self.teams_url, data={'team_id': str(self.team.id), 'access_level': 'viewer'})
        audited = len(self.audit_rows())
        with patch('routes.config.log_action', broken_stage):
            with self.assertRaises(RuntimeError):
                self.client.post(f'{self.users_url}/{self.member.id}/delete')
            with self.assertRaises(RuntimeError):
                self.client.post(f'{self.teams_url}/{self.team.id}/delete')
        self.assertEqual(self.members(), {(self.member.id, 'viewer')})
        self.assertEqual(self.team_links(), {(self.team.id, 'viewer')})
        self.assertEqual(len(self.audit_rows()), audited)

    def test_a_lost_unique_race_is_a_fixed_message_and_another_integrity_error_is_not_swallowed(self):
        from sqlalchemy.exc import IntegrityError

        class _Orig(Exception):
            def __init__(self, pgcode):
                super().__init__('driver detail that must not be shown')
                self.pgcode = pgcode

        def raising(code):
            def stage(*args, **kwargs):
                raise IntegrityError('INSERT ...', {}, _Orig(code))
            return stage

        with patch('routes.config.log_action', raising('23505')):
            res = self.client.post(self.users_url, data={'user_id': self.member.id, 'access_level': 'viewer'})
        self.assertEqual(res.status_code, 302)
        flashed = ' '.join(self.flashes())
        self.assertIn('Reload the page and try again.', flashed)
        self.assertNotIn('driver detail', flashed)
        self.assert_nothing_written()

        with patch('routes.config.log_action', raising('23503')):
            with self.assertRaises(IntegrityError):
                self.client.post(self.users_url, data={'user_id': self.member.id, 'access_level': 'viewer'})
        self.assert_nothing_written()


class RoleChangeAuditTest(_Base):

    def post_role(self, uid, role):
        return self.client.post(f'/config/users/{uid}/role', data={'role': role})

    def role_of(self, uid):
        from models import User
        self._fresh()
        return self.db.session.get(User, uid).role

    def test_a_role_change_writes_one_row_with_the_local_id_and_a_human_actor(self):
        res = self.post_role(self.member.id, 'po')
        self.assertEqual(res.status_code, 302)
        self.assertEqual(self.role_of(self.member.id), 'po')
        (row,) = self.audit_rows('role_change')
        self.assertEqual(row.target_type, 'user')
        self.assertEqual(row.target_id, self.member.id)
        self.assertNotIn('@', row.target_id)
        self.assertEqual((row.user_id, row.actor_type), (self.admin.id, 'human'))
        self.assertIn("from 'user' to 'po'", row.detail)

    def test_a_person_without_a_name_is_named_by_e_mail_in_the_flash(self):
        """A user row whose name is empty used to read "Updated role for  to ..."; the team routes' fallback applies."""
        nameless = self._user('pag-nameless', 'user')
        nameless.name = None
        self.db.session.add(nameless)
        self.db.session.commit()
        self.assertEqual(self.post_role(nameless.id, 'po').status_code, 302)
        self.assertEqual(self.role_of(nameless.id), 'po')
        self.assertIn('Updated role for pag-nameless@example.test to Product Owner', self.flashes())

    def test_a_failed_audit_insert_leaves_the_role_unchanged(self):
        def broken_stage(*args, **kwargs):
            raise RuntimeError('audit insert failed')

        with patch('routes.config.log_action', broken_stage):
            res = self.post_role(self.member.id, 'po')
        self.assertEqual(res.status_code, 302)
        self.assertIn('Failed to update role.', self.flashes())
        self.assertEqual(self.role_of(self.member.id), 'user')
        self.assertEqual(self.audit_rows(), [])

    def test_an_invalid_role_writes_nothing(self):
        self.post_role(self.member.id, 'root')
        self.assertEqual(self.role_of(self.member.id), 'user')
        self.assertEqual(self.audit_rows(), [])


if __name__ == '__main__':
    unittest.main()
