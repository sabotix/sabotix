"""Owner decision t61 (2026-10-17): a team owner grants team access only where they own, at their own level at most.

- A team's `owner` member (a plain `user` role, not admin or sec_admin) may give the team access on a Project
  (`NativeProject`) or a Product (`NativeProduct`) only where they are an owner themselves, and no higher than their own
  level there. The team page offers only those choices. Admin and sec_admin keep full rights.
- The owner level is the top of `ACCESS_LEVELS`, so "at most their own level" cannot refuse anything on top of "must be
  an owner" today; the helper still enforces it (an unknown level is refused too) and is tested directly.
- Every team route that changes data writes its audit row in the same transaction as the change, with the acting user
  named: a failed audit insert rolls the change back.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support


class _TeamGrantTest(unittest.TestCase):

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

        from models import User, db
        from models.native import (
            NativeProduct, NativeProject, NativeProjectMember, NativeProductMember, NativeTeam, NativeTeamMember,
        )
        self.db = db
        self.User = User
        self.admin = self._user('tg-admin', 'admin')
        self.sec_admin = self._user('tg-secadmin', 'sec_admin')
        self.owner = self._user('tg-owner', 'user')
        self.newbie = self._user('tg-newbie', 'user')
        self.other = self._user('tg-other', 'user')
        db.session.add_all([self.admin, self.sec_admin, self.owner, self.newbie, self.other])

        # Product P1 holds Projects A and B; Product P2 is a second portfolio.
        db.session.add_all([NativeProduct(id=9500, name='tg-product-one'), NativeProduct(id=9510, name='tg-product-two')])
        db.session.flush()
        db.session.add_all([
            NativeProject(id=9501, name='tg-project-a', prod_type_id=9500),
            NativeProject(id=9502, name='tg-project-b', prod_type_id=9500),
        ])
        self.team = NativeTeam(id=9520, name='tg-team')
        db.session.add(self.team)
        db.session.flush()
        db.session.add(NativeTeamMember(team_id=9520, user_id=self.owner.id, role='owner'))
        # The team owner owns Project A and Product P2 directly, and nothing else.
        db.session.add(NativeProjectMember(product_id=9501, user_id=self.owner.id, access_level='owner'))
        db.session.add(NativeProductMember(product_type_id=9510, user_id=self.owner.id, access_level='owner'))
        db.session.commit()
        self.client = self.app.test_client()
        self.login(self.owner)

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

    @property
    def base(self):
        return f'/teams/{self.team.id}'

    def _fresh(self):
        self.db.session.rollback()
        self.db.session.expire_all()

    def project_links(self):
        from models.native import NativeProjectTeam
        self._fresh()
        return {(t.product_id, t.access_level) for t in
                self.db.session.query(NativeProjectTeam).filter_by(team_id=self.team.id).all()}

    def product_links(self):
        from models.native import NativeProductTeam
        self._fresh()
        return {(t.product_type_id, t.access_level) for t in
                self.db.session.query(NativeProductTeam).filter_by(team_id=self.team.id).all()}

    def members(self):
        from models.native import NativeTeamMember
        self._fresh()
        return {(m.user_id, m.role) for m in
                self.db.session.query(NativeTeamMember).filter_by(team_id=self.team.id).all()}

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

    def grant_project(self, project_id, level='viewer'):
        return self.client.post(f'{self.base}/products', data={'product_id': str(project_id), 'access_level': level})

    def grant_product(self, product_id, level='viewer'):
        return self.client.post(f'{self.base}/product_types',
                                data={'product_type_id': str(product_id), 'access_level': level})

    def remove_project(self, project_id):
        return self.client.post(f'{self.base}/products/delete', data={'product_id': str(project_id)})

    def remove_product(self, product_id):
        return self.client.post(f'{self.base}/product_types/delete', data={'product_type_id': str(product_id)})

    def seed_links(self):
        """Links an admin made earlier: Project A and B, Product P1 and P2, all at viewer."""
        from models.native import NativeProjectTeam, NativeProductTeam
        self.db.session.add_all([
            NativeProjectTeam(team_id=self.team.id, product_id=9501, access_level='viewer'),
            NativeProjectTeam(team_id=self.team.id, product_id=9502, access_level='viewer'),
            NativeProductTeam(team_id=self.team.id, product_type_id=9500, access_level='viewer'),
            NativeProductTeam(team_id=self.team.id, product_type_id=9510, access_level='viewer'),
        ])
        self.db.session.commit()


class TeamOwnerGrantLimitTest(_TeamGrantTest):

    PROJECT_REFUSAL = "You can only change a team's access on Projects where you are an owner."
    PRODUCT_REFUSAL = "You can only change a team's access on Products where you are an owner."

    def test_owner_grants_a_project_they_own_at_their_own_level_and_below(self):
        for level in ('owner', 'viewer'):
            with self.subTest(level=level):
                res = self.grant_project(9501, level)
                self.assertEqual(res.status_code, 302)
                self.assertEqual(self.project_links(), {(9501, level)})

    def test_a_project_the_owner_does_not_own_is_refused_and_nothing_is_written(self):
        res = self.grant_project(9502, 'viewer')
        self.assertEqual(res.status_code, 302)
        self.assertIn(self.PROJECT_REFUSAL, self.flashes())
        self.assertEqual(self.project_links(), set())
        self.assertEqual(self.audit_rows(), [])

    def test_a_lower_level_on_the_project_is_not_enough(self):
        from models.native import NativeProjectMember
        self.db.session.add(NativeProjectMember(product_id=9502, user_id=self.owner.id, access_level='maintainer'))
        self.db.session.commit()
        for level in ('viewer', 'maintainer', 'owner'):
            self.grant_project(9502, level)
        self.assertEqual(self.project_links(), set())
        self.assertEqual(self.audit_rows(), [])

    def test_the_helper_caps_the_level_and_refuses_an_unknown_one(self):
        from services.access_service import may_grant_team_access
        user = self.db.session.get(self.User, self.owner.id)
        self.assertTrue(may_grant_team_access(user, 'owner', project_id=9501))
        self.assertFalse(may_grant_team_access(user, 'superuser', project_id=9501))
        self.assertFalse(may_grant_team_access(user, 'viewer', project_id=9502))
        with patch('services.access_service.get_user_project_access_map', return_value={9501: 'maintainer'}):
            self.assertFalse(may_grant_team_access(user, 'viewer', project_id=9501))
        with self.assertRaises(ValueError):
            may_grant_team_access(user, 'viewer')

    def test_the_team_page_offers_only_what_the_owner_owns(self):
        html = self.client.get(self.base).get_data(as_text=True)
        self.assertIn('tg-project-a', html)
        self.assertNotIn('tg-project-b', html)
        self.assertIn('tg-product-two', html)
        # SELECTOR-STD-01 P6: the Project picker names the Project's Product as a heading (context), so the Product's
        # name may appear; what must not appear is Product one as something to grant.
        self.assertNotIn('<option value="9500"', html)
        self.assertIn('<option value="9510"', html)

    def test_a_product_the_owner_owns_is_allowed_and_another_is_refused(self):
        self.assertEqual(self.grant_product(9510, 'owner').status_code, 302)
        self.assertEqual(self.product_links(), {(9510, 'owner')})
        self.grant_product(9500, 'viewer')
        self.assertIn(self.PRODUCT_REFUSAL, self.flashes())
        self.assertEqual(self.product_links(), {(9510, 'owner')})

    def test_owning_the_product_covers_its_projects(self):
        """A Product grant cascades to its Projects, which the access map already says."""
        from models.native import NativeProductMember
        self.db.session.add(NativeProductMember(product_type_id=9500, user_id=self.owner.id, access_level='owner'))
        self.db.session.commit()
        self.grant_project(9502, 'developer')
        self.assertEqual(self.project_links(), {(9502, 'developer')})

    def test_updating_and_removing_follow_the_same_rule(self):
        self.seed_links()
        self.grant_project(9502, 'owner')       # update on B: refused
        self.remove_project(9502)               # remove B: refused
        self.grant_product(9500, 'owner')       # update on P1: refused
        self.remove_product(9500)               # remove P1: refused
        self.assertEqual(self.project_links(), {(9501, 'viewer'), (9502, 'viewer')})
        self.assertEqual(self.product_links(), {(9500, 'viewer'), (9510, 'viewer')})
        self.assertEqual(self.audit_rows(), [])

        self.grant_project(9501, 'developer')   # update on A: allowed
        self.grant_product(9510, 'maintainer')  # update on P2: allowed
        self.assertEqual(self.project_links(), {(9501, 'developer'), (9502, 'viewer')})
        self.assertEqual(self.product_links(), {(9500, 'viewer'), (9510, 'maintainer')})
        self.remove_project(9501)
        self.remove_product(9510)
        self.assertEqual(self.project_links(), {(9502, 'viewer')})
        self.assertEqual(self.product_links(), {(9500, 'viewer')})

    def test_the_page_hides_edit_and_remove_for_links_the_owner_may_not_change(self):
        self.seed_links()
        html = self.client.get(self.base).get_data(as_text=True)
        self.assertIn('name="product_id" value="9501"', html)
        self.assertNotIn('name="product_id" value="9502"', html)
        self.assertIn('name="product_type_id" value="9510"', html)
        self.assertNotIn('name="product_type_id" value="9500"', html)

    def test_admin_and_sec_admin_grant_anything(self):
        for user in (self.admin, self.sec_admin):
            with self.subTest(role=user.role):
                self.login(user)
                self.grant_project(9502, 'owner')
                self.grant_product(9500, 'owner')
                self.assertEqual(self.project_links(), {(9502, 'owner')})
                self.assertEqual(self.product_links(), {(9500, 'owner')})
                self.remove_project(9502)
                self.remove_product(9500)
                self.assertEqual(self.project_links(), set())
                self.assertEqual(self.product_links(), set())

    def test_the_team_page_offers_every_choice_to_an_admin(self):
        self.login(self.admin)
        html = self.client.get(self.base).get_data(as_text=True)
        for name in ('tg-project-a', 'tg-project-b', 'tg-product-one', 'tg-product-two'):
            self.assertIn(name, html)


    # An empty grantable set (not None, which is admin = everything) gets a one-line reason instead of a bare picker.
    PROJECT_HINT = 'You can give this team access only to Projects you own, and you own none.'
    PRODUCT_HINT = 'You can give this team access only to Products you own, and you own none.'

    def _make_team_owner(self, user, project_owner=False):
        from models.native import NativeProjectMember, NativeTeamMember
        self.db.session.add(NativeTeamMember(team_id=self.team.id, user_id=user.id, role='owner'))
        if project_owner:
            self.db.session.add(NativeProjectMember(product_id=9501, user_id=user.id, access_level='owner'))
        self.db.session.commit()
        self.login(user)

    def test_a_team_owner_who_owns_nothing_sees_the_hint_on_both_pickers(self):
        self._make_team_owner(self.newbie)
        html = self.client.get(self.base).get_data(as_text=True)
        self.assertIn(self.PROJECT_HINT, html)
        self.assertIn(self.PRODUCT_HINT, html)
        self.assertNotIn('id="productSelect"', html)
        self.assertNotIn('id="productTypeSelect"', html)
        self.assertEqual(self.project_links(), set())

    def test_a_team_owner_who_owns_one_project_sees_that_picker_without_its_hint(self):
        self._make_team_owner(self.other, project_owner=True)
        html = self.client.get(self.base).get_data(as_text=True)
        self.assertNotIn(self.PROJECT_HINT, html)
        self.assertIn('id="productSelect"', html)
        self.assertIn('tg-project-a', html)
        # Owning no Product, the Product picker still says why it is empty.
        self.assertIn(self.PRODUCT_HINT, html)

    def test_the_default_owner_who_owns_both_sees_no_hint(self):
        html = self.client.get(self.base).get_data(as_text=True)
        self.assertNotIn(self.PROJECT_HINT, html)
        self.assertNotIn(self.PRODUCT_HINT, html)

    def test_an_admin_sees_no_hint(self):
        self.login(self.admin)
        html = self.client.get(self.base).get_data(as_text=True)
        self.assertNotIn(self.PROJECT_HINT, html)
        self.assertNotIn(self.PRODUCT_HINT, html)
        self.assertIn('id="productSelect"', html)
        self.assertIn('id="productTypeSelect"', html)


class TeamMembershipAuthorityTest(_TeamGrantTest):
    """TEAM-MEMBER-AUTHORITY (option b): adding a member or changing a role follows the t61 rule.

    A member gets every grant the team holds, so a non-admin team owner may add or promote only while every grant of
    the team is one they could make themselves. Removal never hands out access and stays open.
    """

    REFUSAL = ('Only an administrator can add members to this team or change their roles: it holds access on '
               'Projects or Products you do not own.')
    BAND = 'data-status-band="team-member-outside-authority"'

    def _link_project(self, project_id, level):
        from models.native import NativeProjectTeam
        self.db.session.add(NativeProjectTeam(team_id=self.team.id, product_id=project_id, access_level=level))
        self.db.session.commit()

    def _link_product(self, product_id, level):
        from models.native import NativeProductTeam
        self.db.session.add(NativeProductTeam(team_id=self.team.id, product_type_id=product_id, access_level=level))
        self.db.session.commit()

    def _add(self, user, role='member'):
        return self.client.post(f'{self.base}/members', data={'user_id': user.id, 'role': role})

    def _may(self, user):
        from services.access_service import may_change_team_membership
        self._fresh()
        user = self.db.session.get(self.User, user.id)
        # The helper reads `is_authenticated`, which a real session user has.
        return may_change_team_membership(user, self.team.id)

    def _page(self, user=None):
        if user is not None:
            self.login(user)
        return self.client.get(self.base).get_data(as_text=True)

    def test_a_team_with_no_grants_lets_the_owner_add_and_promote(self):
        self.assertTrue(self._may(self.owner))
        self._add(self.newbie)
        self.assertIn((self.newbie.id, 'member'), self.members())
        self._add(self.newbie, 'owner')
        self.assertIn((self.newbie.id, 'owner'), self.members())
        self.assertEqual(len(self.audit_rows('add_team_member')), 2)

    def test_a_grant_on_a_project_the_owner_owns_allows_the_add_and_writes_one_audit_row(self):
        self._link_project(9501, 'developer')
        self.assertTrue(self._may(self.owner))
        self._add(self.newbie)
        self.assertIn((self.newbie.id, 'member'), self.members())
        rows = self.audit_rows('add_team_member')
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0].user_id, rows[0].actor_type), (self.owner.id, 'human'))

    def test_a_below_owner_grant_the_owner_could_not_make_refuses_add_and_promote_and_writes_nothing(self):
        self._link_project(9501, 'developer')
        self._link_project(9502, 'viewer')
        self.assertFalse(self._may(self.owner))
        before = self.members()
        response = self._add(self.newbie)
        self.assertEqual(response.status_code, 302)
        self.assertIn(self.REFUSAL, self.flashes())
        self.assertEqual(self.members(), before)
        # Promoting the existing owner row is a role change: refused as well, role unchanged.
        self._add(self.owner, 'member')
        self.assertIn(self.REFUSAL, self.flashes())
        self.assertEqual(self.members(), before)
        self.assertEqual(self.audit_rows('add_team_member'), [])

    def test_removal_still_works_when_membership_changes_are_refused(self):
        from models.native import NativeTeamMember
        self.db.session.add(NativeTeamMember(team_id=self.team.id, user_id=self.newbie.id, role='member'))
        self.db.session.commit()
        self._link_project(9502, 'viewer')
        self.assertFalse(self._may(self.owner))
        self.client.post(f'{self.base}/members/delete', data={'user_id': self.newbie.id})
        self.assertEqual(self.members(), {(self.owner.id, 'owner')})
        self.assertEqual(len(self.audit_rows('remove_team_member')), 1)

    def test_a_validation_error_keeps_its_own_message_before_the_authority_check(self):
        self._link_project(9502, 'viewer')
        self.client.post(f'{self.base}/members', data={'user_id': self.newbie.id, 'role': 'boss'})
        self.assertEqual(self.flashes(), ['Invalid role.'])

    def test_an_unauthorised_caller_gets_the_authority_refusal_whatever_the_user_id_is(self):
        # The authority check runs before any user is looked up: a deactivated or unknown id must not show up as
        # its own refusal (or name the user) to a caller who may not change this team's membership.
        from models import User
        self.db.session.get(User, self.newbie.id).role = 'deactivated'
        self.db.session.commit()
        self._link_project(9501, 'developer')
        self._link_project(9502, 'viewer')
        self.assertFalse(self._may(self.owner))
        before = self.members()
        for user_id in (self.newbie.id, self.other.id, 'no-such-user-id'):
            with self.subTest(user_id=user_id):
                response = self.client.post(f'{self.base}/members', data={'user_id': user_id, 'role': 'member'})
                self.assertEqual(response.status_code, 302)
                self.assertEqual(self.flashes(), [self.REFUSAL])
        self.assertEqual(self.members(), before)
        self.assertEqual(self.audit_rows('add_team_member'), [])

    def test_an_authorised_caller_still_gets_the_deactivated_and_not_found_refusals(self):
        from models import User
        self.db.session.get(User, self.newbie.id).role = 'deactivated'
        self.db.session.commit()
        self._link_project(9502, 'viewer')
        self.login(self.admin)
        before = self.members()
        self._add(self.newbie)
        self.assertEqual(self.flashes(), [f'{self.newbie.name} is deactivated and cannot be given access.'])
        self._add(type('Ghost', (), {'id': 'no-such-user-id'}))
        self.assertEqual(self.flashes(), ['One or more selected users were not found.'])
        self.assertEqual(self.members(), before)

    def test_a_team_held_owner_grant_passes_because_the_owner_owns_it_through_the_team(self):
        # Through the team's own `owner` grant the team owner is an owner of Project B (the Project page agrees),
        # so adding a member reaches no further than they already can: not a hole.
        self._link_project(9502, 'owner')
        self.assertTrue(self._may(self.owner))
        self._add(self.newbie, 'owner')
        self.assertIn((self.newbie.id, 'owner'), self.members())

    def test_a_product_grant_is_judged_by_the_owners_ownership_of_that_product(self):
        self._link_product(9510, 'viewer')
        self.assertTrue(self._may(self.owner))
        self._add(self.newbie)
        self.assertIn((self.newbie.id, 'member'), self.members())
        self._link_product(9500, 'viewer')
        self.assertFalse(self._may(self.owner))
        self._add(self.other)
        self.assertIn(self.REFUSAL, self.flashes())
        self.assertNotIn(self.other.id, {uid for uid, _ in self.members()})

    def test_admin_and_sec_admin_are_unaffected(self):
        self._link_project(9502, 'viewer')
        self._link_product(9500, 'developer')
        for user, member in ((self.admin, self.newbie), (self.sec_admin, self.other)):
            self.login(user)
            self.assertTrue(self._may(user))
            self._add(member, 'owner')
            self.assertIn((member.id, 'owner'), self.members())
        self.assertNotIn(self.REFUSAL, self.flashes())

    def test_the_helper_refuses_an_anonymous_user(self):
        from services.access_service import may_change_team_membership
        self.assertFalse(may_change_team_membership(None, self.team.id))

    def test_the_modal_shows_the_band_and_a_disabled_button_only_when_the_owner_is_outside_authority(self):
        # Give the viewing users a locale so the two renders compare in one language.
        for user in (self.owner, self.admin):
            user.locale = 'en'
        self.db.session.commit()
        clean = self._page(self.owner)
        self.assertNotIn(self.BAND, clean)
        self.assertIn('id="teamMemberCheckboxList"', clean)
        self._link_project(9501, 'developer')
        self.assertNotIn(self.BAND, self._page())
        self._link_project(9502, 'viewer')
        refused = self._page()
        self.assertIn(self.BAND, refused)
        self.assertIn(self.REFUSAL, refused)
        self.assertNotIn('id="teamMemberCheckboxList"', refused)
        self.assertRegex(refused, r'<button type="submit"[^>]*\bdisabled\b[^>]*>\s*Add Member\(s\)')
        admin_page = self._page(self.admin)
        self.assertNotIn(self.BAND, admin_page)
        self.assertIn('id="teamMemberCheckboxList"', admin_page)


class TeamAuditTest(_TeamGrantTest):

    def setUp(self):
        super().setUp()
        self.login(self.admin)

    def assert_actor(self, row, user):
        self.assertEqual((row.user_id, row.user_email, row.user_role, row.actor_type),
                         (user.id, user.email, user.role, 'human'))
        self.assertEqual(row.target_id, str(self.team.id))

    def test_member_add_role_change_and_remove_name_users_and_role(self):
        self.client.post(f'{self.base}/members', data={'user_id': [self.newbie.id, self.other.id], 'role': 'member'})
        self.client.post(f'{self.base}/members', data={'user_id': self.newbie.id, 'role': 'owner'})
        self.client.post(f'{self.base}/members/delete', data={'user_id': self.other.id})
        add_first, add_second, removed = self.audit_rows('add_team_member', 'remove_team_member')
        for row in (add_first, add_second, removed):
            self.assert_actor(row, self.admin)
            self.assertEqual(row.target_type, 'team_member')
            self.assertIn('tg-team', row.detail)
        for text in (self.newbie.id, self.other.id, 'role member', 'added 2 user(s)'):
            self.assertIn(text, add_first.detail)
        self.assertIn('role owner', add_second.detail)
        self.assertIn(f'{self.newbie.id} (was member)', add_second.detail)
        self.assertNotIn('added', add_second.detail)
        self.assertEqual(removed.action, 'remove_team_member')
        self.assertIn(self.other.id, removed.detail)
        self.assertIn('role member', removed.detail)
        self.assertEqual(self.members(), {(self.owner.id, 'owner'), (self.newbie.id, 'owner')})

    def test_project_grant_update_and_removal_name_old_and_new_level(self):
        self.grant_project(9501, 'viewer')
        self.grant_project(9501, 'maintainer')
        self.remove_project(9501)
        added, updated, removed = self.audit_rows('add_team_product', 'update_team_product', 'remove_team_product')
        for row in (added, updated, removed):
            self.assert_actor(row, self.admin)
            self.assertEqual(row.target_type, 'product_team')
            self.assertIn('project 9501', row.detail)
        self.assertIn('level viewer', added.detail)
        self.assertIn('was viewer, now maintainer', updated.detail)
        self.assertIn('level was maintainer', removed.detail)

    def test_product_grant_update_and_removal_name_old_and_new_level(self):
        self.grant_product(9500, 'developer')
        self.grant_product(9500, 'owner')
        self.remove_product(9500)
        added, updated, removed = self.audit_rows(
            'add_team_product_type', 'update_team_product_type', 'remove_team_product_type')
        for row in (added, updated, removed):
            self.assert_actor(row, self.admin)
            self.assertEqual(row.target_type, 'product_type_team')
            self.assertIn('9500', row.detail)
        self.assertIn('level developer', added.detail)
        self.assertIn('was developer, now owner', updated.detail)
        self.assertIn('level was owner', removed.detail)

    def test_a_team_owner_is_the_named_actor(self):
        self.login(self.owner)
        self.grant_project(9501, 'viewer')
        (row,) = self.audit_rows('add_team_product')
        self.assert_actor(row, self.owner)

    def test_a_failed_audit_insert_rolls_every_change_back(self):
        self.seed_links()

        def broken_stage(*args, **kwargs):
            raise RuntimeError('audit insert failed')

        before_members = self.members()
        calls = (
            lambda: self.client.post(f'{self.base}/members', data={'user_id': self.newbie.id, 'role': 'member'}),
            lambda: self.client.post(f'{self.base}/members/delete', data={'user_id': self.owner.id}),
            lambda: self.grant_project(9501, 'owner'),
            lambda: self.remove_project(9502),
            lambda: self.grant_product(9500, 'owner'),
            lambda: self.remove_product(9510),
            lambda: self.client.post('/teams', data={'name': 'tg-new-team'}),
        )
        with patch('routes.teams.log_action', broken_stage):
            for call in calls:
                with self.assertRaises(RuntimeError):
                    call()
        self.assertEqual(self.members(), before_members)
        self.assertEqual(self.project_links(), {(9501, 'viewer'), (9502, 'viewer')})
        self.assertEqual(self.product_links(), {(9500, 'viewer'), (9510, 'viewer')})
        from models import NativeTeam
        self.assertIsNone(self.db.session.query(NativeTeam).filter_by(name='tg-new-team').first())
        self.assertEqual(self.audit_rows(), [])

    def test_a_new_grant_is_rolled_back_with_its_audit_row(self):
        def broken_stage(*args, **kwargs):
            raise RuntimeError('audit insert failed')

        with patch('routes.teams.log_action', broken_stage):
            with self.assertRaises(RuntimeError):
                self.grant_project(9502, 'viewer')
            with self.assertRaises(RuntimeError):
                self.grant_product(9500, 'viewer')
        self.assertEqual(self.project_links(), set())
        self.assertEqual(self.product_links(), set())


if __name__ == '__main__':
    unittest.main()
