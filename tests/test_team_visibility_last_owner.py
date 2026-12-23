"""Access-control hygiene on teams and access panels (Opus review notes N4 and N2).

N4 -- a team's page (member names, e-mails, roles, the Projects and Products it can access) is read by admin, sec_admin
and the members of that team (any role), and by nobody else.

N2 -- the last-owner guard (`services/last_owner_guard.py`): a revoke, demote or removal that would leave a Project,
a Product or a team with no owner is refused with a fixed message unless the actor is admin or sec_admin. A refusal
writes nothing and writes no audit row.
"""
import os
import sys
import unittest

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
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db
        from models.native import NativeProduct, NativeProject, NativeTeam, NativeTeamMember
        self.db = db
        self.admin = self._user('lo-admin', 'admin')
        self.sec_admin = self._user('lo-secadmin', 'sec_admin')
        self.alice = self._user('lo-alice', 'user')
        self.bob = self._user('lo-bob', 'user')
        self.carol = self._user('lo-carol', 'user')
        self.outsider = self._user('lo-outsider', 'user')
        db.session.add_all([self.admin, self.sec_admin, self.alice, self.bob, self.carol, self.outsider])
        db.session.add(NativeProduct(id=9700, name='lo-product'))
        db.session.flush()
        db.session.add(NativeProject(id=9701, name='lo-project', prod_type_id=9700))
        self.team = NativeTeam(id=9702, name='lo-team')
        db.session.add(self.team)
        db.session.flush()
        db.session.add_all([
            NativeTeamMember(team_id=9702, user_id=self.alice.id, role='owner'),
            NativeTeamMember(team_id=9702, user_id=self.bob.id, role='member'),
        ])
        db.session.commit()
        self.client = self.app.test_client()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    @staticmethod
    def _user(uid, role):
        from models import User
        user = User(id=uid, name=uid.replace('-', ' ').title(), email=f'{uid}@example.test')
        user.role = role
        return user

    def login(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = user.id
            sess['_fresh'] = True

    def fresh(self):
        self.db.session.rollback()
        self.db.session.expire_all()

    def flashes(self):
        with self.client.session_transaction() as sess:
            return [message for _, message in sess.pop('_flashes', [])]

    def audit_actions(self):
        from models.dashboard import AuditLog
        self.fresh()
        return [row.action for row in self.db.session.query(AuditLog).order_by(AuditLog.id).all()]


class TeamPageVisibilityTest(_Base):

    def page(self, user):
        self.login(user)
        return self.client.get(f'/teams/{self.team.id}')

    def test_a_non_member_is_refused_and_sees_no_member_email(self):
        resp = self.page(self.outsider)
        self.assertEqual(resp.status_code, 302)
        self.assertNotIn('/teams', resp.headers['Location'])
        self.assertNotIn(b'lo-alice@example.test', resp.data)
        self.assertIn('You do not have permission to view this team.', self.flashes())

    def test_a_member_in_any_role_reads_the_page(self):
        for user in (self.bob, self.alice):
            resp = self.page(user)
            self.assertEqual(resp.status_code, 200)
            self.assertIn(b'lo-alice@example.test', resp.data)
            self.assertIn(b'lo-bob@example.test', resp.data)

    def test_a_plain_member_is_not_sent_the_list_of_every_user(self):
        resp = self.page(self.bob)
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn(b'lo-carol@example.test', resp.data)
        self.assertNotIn(b'Add Member', resp.data)

    def test_the_team_owner_still_gets_the_add_member_picker(self):
        resp = self.page(self.alice)
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b'lo-carol@example.test', resp.data)

    def test_admin_and_sec_admin_read_the_page(self):
        for user in (self.admin, self.sec_admin):
            resp = self.page(user)
            self.assertEqual(resp.status_code, 200)
            self.assertIn(b'lo-alice@example.test', resp.data)

    def test_a_non_member_posting_to_a_management_route_gets_one_message_and_the_dashboard(self):
        self.login(self.outsider)
        resp = self.client.post(f'/teams/{self.team.id}/members',
                                data={'user_id': self.carol.id, 'role': 'member'})
        self.assertEqual(resp.status_code, 302)
        self.assertNotIn(f'/teams/{self.team.id}', resp.headers['Location'])
        self.assertEqual(self.flashes(), ['You do not have permission to manage this team.'])

    def test_a_member_who_cannot_manage_goes_back_to_the_team_page(self):
        self.login(self.bob)
        resp = self.client.post(f'/teams/{self.team.id}/members',
                                data={'user_id': self.carol.id, 'role': 'member'})
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp.headers['Location'].endswith(f'/teams/{self.team.id}'))

    def test_the_teams_list_stays_admin_only(self):
        self.login(self.alice)
        resp = self.client.get('/teams')
        self.assertEqual(resp.status_code, 302)

    def test_the_assign_team_picker_on_the_project_panel_still_works_for_a_project_owner(self):
        from models.native import NativeProjectMember, NativeProjectTeam
        self.db.session.add(NativeProjectMember(product_id=9701, user_id=self.outsider.id, access_level='owner'))
        self.db.session.commit()
        self.login(self.outsider)
        panel = self.client.get('/config/products/9701/access?partial=1')
        self.assertEqual(panel.status_code, 200)
        self.assertIn(b'lo-team', panel.data)
        resp = self.client.post('/config/products/9701/access/teams',
                                data={'team_id': str(self.team.id), 'access_level': 'viewer'})
        self.assertEqual(resp.status_code, 302)
        self.fresh()
        self.assertIsNotNone(self.db.session.query(NativeProjectTeam).filter_by(
            product_id=9701, team_id=self.team.id).first())


class ProjectLastOwnerTest(_Base):

    def setUp(self):
        super().setUp()
        from models.native import NativeProjectMember
        self.db.session.add(NativeProjectMember(product_id=9701, user_id=self.alice.id, access_level='owner'))
        self.db.session.commit()
        self.login(self.alice)

    def owners(self):
        from models.native import NativeProjectMember
        self.fresh()
        return {m.user_id for m in self.db.session.query(NativeProjectMember).filter_by(
            product_id=9701, access_level='owner').all()}

    def add_owner(self, user):
        from models.native import NativeProjectMember
        self.db.session.add(NativeProjectMember(product_id=9701, user_id=user.id, access_level='owner'))
        self.db.session.commit()

    def revoke(self, user):
        return self.client.post(f'/config/products/9701/access/users/{user.id}/delete')

    def set_level(self, users, level):
        return self.client.post('/config/products/9701/access/users',
                                data={'user_id': [u.id for u in users], 'access_level': level})

    def test_the_last_owner_cannot_revoke_themselves(self):
        resp = self.revoke(self.alice)
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self.owners(), {self.alice.id})
        self.assertEqual([m for m in self.flashes() if 'no owner' in m],
                         ['This would leave the Project with no owner. Make another user an owner first, '
                          'or ask an administrator.'])
        self.assertNotIn('revoke_project_user', self.audit_actions())

    def test_the_last_owner_cannot_be_demoted(self):
        self.set_level([self.alice], 'developer')
        self.assertEqual(self.owners(), {self.alice.id})
        self.assertNotIn('grant_project_user', self.audit_actions())

    def test_a_non_last_owner_can_be_revoked_and_then_the_remaining_one_is_protected(self):
        self.add_owner(self.bob)
        self.revoke(self.bob)
        self.assertEqual(self.owners(), {self.alice.id})
        self.assertEqual(self.audit_actions().count('revoke_project_user'), 1)
        self.revoke(self.alice)
        self.assertEqual(self.owners(), {self.alice.id})
        self.assertEqual(self.audit_actions().count('revoke_project_user'), 1)

    def test_demoting_every_owner_in_one_request_is_refused(self):
        self.add_owner(self.bob)
        self.set_level([self.alice, self.bob], 'viewer')
        self.assertEqual(self.owners(), {self.alice.id, self.bob.id})

    def test_demoting_one_of_two_owners_works(self):
        self.add_owner(self.bob)
        self.set_level([self.bob], 'viewer')
        self.assertEqual(self.owners(), {self.alice.id})

    def test_a_developer_grant_is_never_affected(self):
        from models.native import NativeProjectMember
        self.db.session.add(NativeProjectMember(product_id=9701, user_id=self.carol.id, access_level='developer'))
        self.db.session.commit()
        self.revoke(self.carol)
        self.fresh()
        self.assertIsNone(self.db.session.query(NativeProjectMember).filter_by(
            product_id=9701, user_id=self.carol.id).first())

    def test_admin_may_remove_the_last_owner(self):
        self.login(self.admin)
        self.revoke(self.alice)
        self.assertEqual(self.owners(), set())
        self.assertEqual(self.audit_actions().count('revoke_project_user'), 1)

    def test_the_helper_exempts_sec_admin(self):
        from services.last_owner_guard import project_would_lose_last_owner
        self.assertFalse(project_would_lose_last_owner(self.sec_admin, 9701, [self.alice.id]))
        self.assertTrue(project_would_lose_last_owner(self.alice, 9701, [self.alice.id]))
        self.assertFalse(project_would_lose_last_owner(self.alice, 9701, [self.carol.id]))


class ProductLastOwnerTest(_Base):

    def setUp(self):
        super().setUp()
        from models.native import NativeProductMember
        self.db.session.add(NativeProductMember(product_type_id=9700, user_id=self.alice.id, access_level='owner'))
        self.db.session.commit()
        self.login(self.alice)

    def owners(self):
        from models.native import NativeProductMember
        self.fresh()
        return {m.user_id for m in self.db.session.query(NativeProductMember).filter_by(
            product_type_id=9700, access_level='owner').all()}

    def add_owner(self, user):
        from models.native import NativeProductMember
        self.db.session.add(NativeProductMember(product_type_id=9700, user_id=user.id, access_level='owner'))
        self.db.session.commit()

    def revoke(self, user):
        return self.client.post(f'/config/product-types/9700/access/users/{user.id}/delete')

    def test_the_last_owner_cannot_revoke_themselves(self):
        resp = self.revoke(self.alice)
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self.owners(), {self.alice.id})
        self.assertIn('This would leave the Product with no owner. Make another user an owner first, '
                      'or ask an administrator.', self.flashes())
        self.assertNotIn('revoke_product_type_user', self.audit_actions())

    def test_the_last_owner_cannot_be_demoted(self):
        self.client.post('/config/product-types/9700/access/users',
                         data={'user_id': [self.alice.id], 'access_level': 'viewer'})
        self.assertEqual(self.owners(), {self.alice.id})
        self.assertNotIn('grant_product_type_user', self.audit_actions())

    def test_a_non_last_owner_can_be_revoked(self):
        self.add_owner(self.bob)
        self.revoke(self.bob)
        self.assertEqual(self.owners(), {self.alice.id})
        self.assertEqual(self.audit_actions().count('revoke_product_type_user'), 1)

    def test_admin_may_remove_the_last_owner(self):
        self.login(self.admin)
        self.revoke(self.alice)
        self.assertEqual(self.owners(), set())

    def test_sec_admin_may_remove_the_last_owner(self):
        self.login(self.sec_admin)
        self.revoke(self.alice)
        self.assertEqual(self.owners(), set())


class TeamLastOwnerTest(_Base):

    def owners(self):
        from models.native import NativeTeamMember
        self.fresh()
        return {m.user_id for m in self.db.session.query(NativeTeamMember).filter_by(
            team_id=9702, role='owner').all()}

    def remove(self, user):
        return self.client.post('/teams/9702/members/delete', data={'user_id': user.id})

    def set_role(self, users, role):
        return self.client.post('/teams/9702/members', data={'user_id': [u.id for u in users], 'role': role})

    def add_owner(self, user):
        from models.native import NativeTeamMember
        row = self.db.session.query(NativeTeamMember).filter_by(team_id=9702, user_id=user.id).first()
        if row is None:
            self.db.session.add(NativeTeamMember(team_id=9702, user_id=user.id, role='owner'))
        else:
            row.role = 'owner'
        self.db.session.commit()

    def test_the_last_team_owner_cannot_remove_themselves(self):
        self.login(self.alice)
        resp = self.remove(self.alice)
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self.owners(), {self.alice.id})
        self.assertIn('This would leave the team with no owner. Make another member an owner first, '
                      'or ask an administrator.', self.flashes())
        self.assertNotIn('remove_team_member', self.audit_actions())

    def test_the_last_team_owner_cannot_be_demoted(self):
        self.login(self.alice)
        self.set_role([self.alice], 'member')
        self.assertEqual(self.owners(), {self.alice.id})
        self.assertNotIn('add_team_member', self.audit_actions())

    def test_a_non_last_owner_can_be_removed_or_demoted(self):
        self.add_owner(self.bob)
        self.login(self.alice)
        self.remove(self.bob)
        self.assertEqual(self.owners(), {self.alice.id})
        self.add_owner(self.carol)
        self.set_role([self.carol], 'member')
        self.assertEqual(self.owners(), {self.alice.id})
        self.assertEqual(self.audit_actions().count('remove_team_member'), 1)
        self.assertEqual(self.audit_actions().count('add_team_member'), 1)

    def test_promoting_to_owner_is_not_a_demotion(self):
        self.login(self.alice)
        self.set_role([self.alice, self.bob], 'owner')
        self.assertEqual(self.owners(), {self.alice.id, self.bob.id})

    def test_admin_may_remove_or_demote_the_last_team_owner(self):
        self.login(self.admin)
        self.set_role([self.alice], 'member')
        self.assertEqual(self.owners(), set())
        self.add_owner(self.alice)
        self.remove(self.alice)
        self.assertEqual(self.owners(), set())

    def test_sec_admin_may_remove_the_last_team_owner(self):
        self.login(self.sec_admin)
        self.remove(self.alice)
        self.assertEqual(self.owners(), set())


class TeamDeactivatedAccountTest(_Base):
    """ACCESS-R6 on teams: a deactivated account is not offered in the picker and is refused as a member."""

    REFUSAL = '%s is deactivated and cannot be given access.'

    def deactivate(self, user):
        from models import User
        self.db.session.get(User, user.id).role = 'deactivated'
        self.db.session.commit()

    def members(self):
        from models.native import NativeTeamMember
        self.fresh()
        return {(m.user_id, m.role) for m in self.db.session.query(NativeTeamMember).filter_by(team_id=9702).all()}

    def test_a_deactivated_account_is_refused_and_nothing_is_written(self):
        self.deactivate(self.carol)
        self.login(self.admin)
        before = self.members()
        audits = self.audit_actions()
        resp = self.client.post('/teams/9702/members',
                                data={'user_id': [self.outsider.id, self.carol.id], 'role': 'member'})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self.flashes(), [self.REFUSAL % self.carol.name])
        self.assertEqual(self.members(), before)
        self.assertEqual(self.audit_actions(), audits)

    def test_a_deactivated_existing_member_cannot_be_given_another_role(self):
        self.deactivate(self.bob)
        self.login(self.admin)
        resp = self.client.post('/teams/9702/members', data={'user_id': [self.bob.id], 'role': 'owner'})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self.flashes(), [self.REFUSAL % self.bob.name])
        self.assertIn((self.bob.id, 'member'), self.members())

    def test_an_active_account_is_still_added(self):
        self.login(self.admin)
        self.client.post('/teams/9702/members', data={'user_id': [self.carol.id], 'role': 'member'})
        self.assertIn((self.carol.id, 'member'), self.members())

    def test_the_picker_lists_active_accounts_only(self):
        self.deactivate(self.carol)
        self.login(self.admin)
        html = self.client.get('/teams/9702').get_data(as_text=True)
        self.assertIn(f'data-user-id="{self.outsider.id}"', html)
        self.assertNotIn(f'data-user-id="{self.carol.id}"', html)


class DeactivatedOwnerIsNotAnOwnerTest(_Base):
    """A deactivated account holds nothing, so it is not the "other owner" the last-owner guard leaves behind: owners
    Alice (deactivated) and Bob, and Bob leaving is refused for a non-admin and allowed for an administrator."""

    def setUp(self):
        super().setUp()
        from models import User
        from models.native import NativeProductMember, NativeProjectMember, NativeTeamMember
        self.db.session.get(User, self.alice.id).role = 'deactivated'
        self.db.session.add_all([
            NativeProjectMember(product_id=9701, user_id=self.alice.id, access_level='owner'),
            NativeProjectMember(product_id=9701, user_id=self.bob.id, access_level='owner'),
            NativeProductMember(product_type_id=9700, user_id=self.alice.id, access_level='owner'),
            NativeProductMember(product_type_id=9700, user_id=self.bob.id, access_level='owner'),
        ])
        bob_member = self.db.session.query(NativeTeamMember).filter_by(team_id=9702, user_id=self.bob.id).one()
        bob_member.role = 'owner'
        self.db.session.commit()

    def kept(self, model, **where):
        self.fresh()
        return self.db.session.query(model).filter_by(**where).count()

    def test_the_owner_sets_leave_out_the_deactivated_account(self):
        from services.last_owner_guard import product_owner_ids, project_owner_ids, team_owner_ids
        self.assertEqual(project_owner_ids(9701), {self.bob.id})
        self.assertEqual(product_owner_ids(9700), {self.bob.id})
        self.assertEqual(team_owner_ids(9702), {self.bob.id})

    def test_bob_cannot_revoke_or_demote_himself_on_the_project(self):
        from models.native import NativeProjectMember
        self.login(self.bob)
        self.client.post(f'/config/products/9701/access/users/{self.bob.id}/delete')
        self.client.post('/config/products/9701/access/users', data={'user_id': [self.bob.id], 'access_level': 'viewer'})
        self.assertEqual(self.kept(NativeProjectMember, product_id=9701, user_id=self.bob.id, access_level='owner'), 1)
        self.assertIn('This would leave the Project with no owner. Make another user an owner first, '
                      'or ask an administrator.', self.flashes())

    def test_bob_cannot_revoke_or_demote_himself_on_the_product(self):
        from models.native import NativeProductMember
        self.login(self.bob)
        self.client.post(f'/config/product-types/9700/access/users/{self.bob.id}/delete')
        self.client.post('/config/product-types/9700/access/users',
                         data={'user_id': [self.bob.id], 'access_level': 'viewer'})
        self.assertEqual(self.kept(NativeProductMember, product_type_id=9700, user_id=self.bob.id,
                                   access_level='owner'), 1)
        self.assertIn('This would leave the Product with no owner. Make another user an owner first, '
                      'or ask an administrator.', self.flashes())

    def test_bob_cannot_remove_or_demote_himself_on_the_team(self):
        from models.native import NativeTeamMember
        self.login(self.bob)
        self.client.post('/teams/9702/members/delete', data={'user_id': self.bob.id})
        self.client.post('/teams/9702/members', data={'user_id': [self.bob.id], 'role': 'member'})
        self.assertEqual(self.kept(NativeTeamMember, team_id=9702, user_id=self.bob.id, role='owner'), 1)
        self.assertIn('This would leave the team with no owner. Make another member an owner first, '
                      'or ask an administrator.', self.flashes())

    def test_an_administrator_may_still_do_it_on_all_three(self):
        from models.native import NativeProductMember, NativeProjectMember, NativeTeamMember
        self.login(self.admin)
        self.client.post(f'/config/products/9701/access/users/{self.bob.id}/delete')
        self.client.post(f'/config/product-types/9700/access/users/{self.bob.id}/delete')
        self.client.post('/teams/9702/members/delete', data={'user_id': self.bob.id})
        self.assertEqual(self.kept(NativeProjectMember, product_id=9701, user_id=self.bob.id), 0)
        self.assertEqual(self.kept(NativeProductMember, product_type_id=9700, user_id=self.bob.id), 0)
        self.assertEqual(self.kept(NativeTeamMember, team_id=9702, user_id=self.bob.id), 0)

    def test_removing_the_deactivated_owner_itself_is_not_blocked(self):
        from models.native import NativeProjectMember
        self.login(self.bob)
        self.client.post(f'/config/products/9701/access/users/{self.alice.id}/delete')
        self.assertEqual(self.kept(NativeProjectMember, product_id=9701, user_id=self.alice.id), 0)


class ProductGrantOrderTest(_Base):
    """add_product_type_user: existence, authorization, validation, then the last-owner guard (as the Project panel)."""

    def test_a_malformed_request_gets_the_validation_message_not_the_guard_message(self):
        from models.native import NativeProductMember
        self.db.session.add(NativeProductMember(product_type_id=9700, user_id=self.alice.id, access_level='owner'))
        self.db.session.commit()
        self.login(self.alice)
        self.client.post('/config/product-types/9700/access/users',
                         data={'user_id': ['no-such-user'], 'access_level': 'viewer'})
        flashes = self.flashes()
        self.assertIn('The selected user does not exist.', flashes)
        self.assertFalse([m for m in flashes if 'no owner' in m])

    def test_the_guard_still_refuses_a_valid_demotion_of_the_last_owner(self):
        from models.native import NativeProductMember
        self.db.session.add(NativeProductMember(product_type_id=9700, user_id=self.alice.id, access_level='owner'))
        self.db.session.commit()
        self.login(self.alice)
        self.client.post('/config/product-types/9700/access/users',
                         data={'user_id': [self.alice.id], 'access_level': 'viewer'})
        self.assertIn('This would leave the Product with no owner. Make another user an owner first, '
                      'or ask an administrator.', self.flashes())


if __name__ == '__main__':
    unittest.main()
