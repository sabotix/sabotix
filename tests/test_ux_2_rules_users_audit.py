"""UX batch 2 (internal review evidence): M5 auto risk rules, A1 and A2 user management, A3 audit log.

What is pinned: the page heads carry the sidebar's label; the rules page explains how the criteria combine and has no
inline handler; a role is chosen in a select and applied with its own button, Deactivate is a separate form behind an
in-page confirmation, and the server's role route is unchanged; the create-user form describes the roles; the audit
page's filter bar keeps the common fields visible, opens "Advanced" for an old link's id fields, offers Target Type as
a select and says which filters emptied the result.
"""
import os
import re
import unittest
from datetime import datetime, timedelta, timezone

from tests import pg_support


class _PageCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db
        from models.dashboard import AuditLog, User
        self.db = db
        self.AuditLog = AuditLog
        self.User = User

        self.admin = self._user('u-admin', 'Admin User', 'admin@secops.local', 'admin')
        self.member = self._user('u-member', 'Member User', 'member@secops.local', 'user')
        self.gone = self._user('u-gone', 'Gone User', 'gone@secops.local', 'deactivated')
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _user(self, uid, name, email, role):
        user = self.User(id=uid, name=name, email=email)
        user.role = role
        self.db.session.add(user)
        return user

    def _get(self, path):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.admin.id
            sess['_fresh'] = True
        response = self.client.get(path)
        self.assertEqual(response.status_code, 200, path)
        return response.get_data(as_text=True)


class RulesPageTest(_PageCase):

    def test_the_head_is_the_sidebar_label_and_the_subtitle_keeps_the_long_phrase(self):
        html = self._get('/config/rules')
        self.assertRegex(html, r'<h1[^>]*>Auto risk rules</h1>')
        self.assertIn('Define automated policies to pre-approve and accept risk', html)
        self.assertNotIn('Auto Risk Acceptance Rules', html)

    def test_the_criteria_help_says_every_filled_criterion_must_match(self):
        html = self._get('/config/rules')
        self.assertEqual(html.count('A finding must match every criterion you fill in'), 2)   # create and edit modal
        self.assertEqual(html.count('Risk levels from lowest: Low, Medium, Needs Action.'), 2)

    def test_the_target_picker_has_no_inline_handler(self):
        html = self._get('/config/rules')
        self.assertNotIn('onchange=', html)
        self.assertNotIn('toggleTarget(this', html)
        self.assertEqual(len(re.findall(r'data-target-div="', html)), 2)
        self.assertIn("picker.addEventListener('change'", html)
        # The hidden target picker uses the attribute, not a utility class that JS has to remove.
        self.assertRegex(html, r'id="create_target_div" hidden')
        self.assertRegex(html, r'id="edit_target_div" hidden')


class UsersPageTest(_PageCase):

    def test_the_head_is_the_sidebar_label(self):
        html = self._get('/config/users')
        self.assertRegex(html, r'<h1[^>]*>User management</h1>')

    def test_a_role_is_a_select_with_its_own_apply_button_not_a_button_per_role(self):
        html = self._get('/config/users')
        self.assertNotIn('name="role" value="user"', html)
        self.assertNotIn('name="role" value="admin"', html)
        self.assertNotIn('name="role" value="po"', html)
        row = html[html.index('/config/users/u-member/role'):]
        row = row[:row.index('</form>')]
        self.assertIn('<select name="role"', row)
        self.assertIn('<option value="user" selected>', row)
        for role in ('po', 'manager', 'sec_admin', 'admin'):
            self.assertIn(f'<option value="{role}" ', row)
        self.assertNotIn('<option value="deactivated"', row)
        apply_button = re.search(r'<button[^>]*data-role-apply[^>]*>', row).group(0)
        self.assertIn('disabled', apply_button)      # nothing to apply until the select changes

    def test_deactivate_is_its_own_form_and_only_for_a_person_who_is_active(self):
        html = self._get('/config/users')
        member_forms = [m for m in re.findall(r'<form action="/config/users/u-member/role".*?</form>', html, re.S)]
        self.assertEqual(len(member_forms), 2)
        deactivate = [f for f in member_forms if 'value="deactivated"' in f]
        self.assertEqual(len(deactivate), 1)
        self.assertNotIn('<select', deactivate[0])
        self.assertIn('Deactivate', deactivate[0])
        gone_forms = re.findall(r'<form action="/config/users/u-gone/role".*?</form>', html, re.S)
        self.assertEqual(len(gone_forms), 1)           # a deactivated person gets the select (to give a role back)
        self.assertIn('<option value="deactivated" selected disabled>', gone_forms[0])

    def test_admin_and_deactivate_open_an_in_page_confirmation(self):
        html = self._get('/config/users')
        self.assertIn('id="adminRoleConfirmModal"', html)
        self.assertIn('id="deactivateConfirmModal"', html)
        self.assertIn('A deactivated person can no longer use the dashboard.', html)
        self.assertIn('The API tokens they created are not revoked', html)
        self.assertIn("admin: 'adminRoleConfirmModal'", html)
        self.assertIn("deactivated: 'deactivateConfirmModal'", html)
        self.assertNotIn('data-confirm-message="Deactivate', html)
        inline = html[html.index('const modals'):]
        self.assertNotIn('confirm(', inline[:inline.index('</script>')])

    def test_a_deactivated_person_has_a_chip_of_their_own(self):
        html = self._get('/config/users')
        self.assertIn('Deactivated</span>', html)

    def test_the_create_form_describes_every_role(self):
        html = self._get('/config/users')
        help_block = html[html.index('id="createUserRoleHelp"'):]
        help_block = help_block[:help_block.index('</ul>')]
        for text in ('User: sees the Projects', 'Product Owner:', 'Manager: reads every Project and changes nothing.',
                     'Security Admin:', 'Admin: everything a Security Admin does'):
            self.assertIn(text, help_block)
        self.assertIn('aria-describedby="createUserRoleHelp"', html)

    def test_the_role_route_is_unchanged(self):
        # No Keycloak in this test: with a service configured, the route syncs first and keeps the local role on a failure.
        self.app.config['KEYCLOAK_SERVICE'] = None
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.admin.id
            sess['_fresh'] = True
        response = self.client.post('/config/users/u-member/role', data={'role': 'po'})
        self.assertEqual(response.status_code, 302)
        self.db.session.expire_all()
        self.assertEqual(self.User.query.get('u-member').role, 'po')
        self.client.post('/config/users/u-member/role', data={'role': 'deactivated'})
        self.db.session.expire_all()
        self.assertEqual(self.User.query.get('u-member').role, 'deactivated')
        self.client.post('/config/users/u-member/role', data={'role': 'root'})
        self.db.session.expire_all()
        self.assertEqual(self.User.query.get('u-member').role, 'deactivated')      # an unknown role is refused


class AuditPageTest(_PageCase):

    def setUp(self):
        super().setUp()
        now = datetime(2026, 9, 24, 12, 0, 0, tzinfo=timezone.utc)
        for index, (action, target_type) in enumerate((('role_change', 'user'), ('note_add', 'finding'),
                                                       ('settings_update', 'setting'), ('login', None))):
            self.db.session.add(self.AuditLog(
                user_id=self.admin.id, user_name=self.admin.name, user_email=self.admin.email,
                user_role='admin', actor_type='human', action=action, target_type=target_type,
                target_id='1' if target_type else None, detail='seeded', timestamp=now - timedelta(days=index)))
        self.db.session.commit()

    def test_the_head_is_the_sidebar_label(self):
        html = self._get('/config/audit')
        self.assertRegex(html, r'<h1[^>]*>Audit log</h1>')

    def test_the_filter_bar_is_the_shared_one_with_the_common_fields_visible(self):
        html = self._get('/config/audit')
        self.assertIn('filter-bar-card', html)
        form = html[html.index('id="auditFilterForm"'):]
        visible = form[:form.index('<details')]
        for name in ('user', 'action', 'date_from', 'date_to', 'q'):
            self.assertIn(f'name="{name}"', visible)
        advanced = form[form.index('<details'):form.index('</details>')]
        for name in ('actor_type', 'token_query', 'target_type', 'target_id', 'project', 'environment_id'):
            self.assertIn(f'name="{name}"', advanced)

    def test_advanced_is_closed_by_default_and_open_for_an_old_link_with_an_id_field(self):
        self.assertNotRegex(self._get('/config/audit'), r'<details[^>]*id="auditAdvanced"[^>]*\bopen\b')
        self.assertNotRegex(self._get('/config/audit?action=login'), r'<details[^>]*id="auditAdvanced"[^>]*\bopen\b')
        for query in ('target_id=1', 'target_type=user', 'environment_id=3', 'project=x', 'token_query=ci',
                      'actor_type=human'):
            with self.subTest(query=query):
                self.assertRegex(self._get('/config/audit?' + query), r'<details[^>]*id="auditAdvanced"[^>]*\bopen\b')

    def test_target_type_is_a_select_of_the_types_in_the_log(self):
        html = self._get('/config/audit')
        select = html[html.index('id="auditFilterTargetType"'):]
        select = select[:select.index('</select>')]
        self.assertIn('<select id="auditFilterTargetType" name="target_type"', html)
        for value in ('finding', 'setting', 'user'):
            self.assertIn(f'<option value="{value}" >{value}</option>', select)
        self.assertNotIn('<option value="None"', select)

    def test_an_old_link_value_stays_selected_even_when_no_row_has_it(self):
        html = self._get('/config/audit?target_type=gone_type')
        select = html[html.index('id="auditFilterTargetType"'):]
        select = select[:select.index('</select>')]
        self.assertIn('<option value="gone_type" selected>gone_type</option>', select)

    def test_old_query_parameters_still_filter(self):
        html = self._get('/config/audit?target_type=finding&action=note_add')
        self.assertIn('Note Add', html)
        self.assertNotIn('Role Change', html.split('<tbody>')[-1])

    def test_an_empty_result_names_the_active_filters_and_offers_clear(self):
        html = self._get('/config/audit?user=nobody@example.com&target_type=finding')
        self.assertIn('data-audit-filtered-empty', html)
        self.assertIn('No audit entries match these filters', html)
        self.assertIn('User Name / Email: nobody@example.com', html)
        self.assertIn('Target Type: finding', html)
        empty = html[html.index('data-audit-filtered-empty'):]
        self.assertIn('href="/config/audit"', empty)
        # Each chip's remove link drops only its own filter.
        self.assertIn('href="/config/audit?target_type=finding"', empty)
        self.assertRegex(empty, r'href="/config/audit\?user=nobody(%40|@)example\.com"')

    def test_an_empty_log_without_filters_keeps_the_plain_empty_state(self):
        self.db.session.query(self.AuditLog).delete()
        self.db.session.commit()
        html = self._get('/config/audit')
        self.assertIn('No Audit Entries', html)
        self.assertNotIn('data-audit-filtered-empty', html)


if __name__ == '__main__':
    unittest.main()
