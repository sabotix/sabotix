"""INTG-SCM-TAB-RETIRE-01 part D: the Settings > SCM Integration tab is gone.

- Its old address (`/config/settings/scm-integration`, with or without a query string) answers a 301 to Connected
  features `#integration-switches` and a one-line flash, for admin, sec_admin and manager; a person who may not open
  Settings still gets the refusal (not the redirect), and an anonymous request still goes to sign-in.
- The sidebar has no item for it, for any role; the category is not in the sec_admin set, `SETTINGS_META` or the
  category strip; no page links to it; no outbound row points at it.
- The legacy credentials left the generic Settings form (a crafted post writes nothing) and a security administrator
  can no longer clear one: Clear on Connections is the administrator's alone.
- Connected features shows a link to Integrations > Connections (administrators only) to administrators, and the
  same row as text without a link to the security administrator and the manager.
- What's new 0.8.27 tells admin, sec_admin and manager where things went.
"""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

OLD = '/config/settings/scm-integration'
TARGET = '/config/connected-features#integration-switches'
FLASH = 'The SCM Integration tab was retired: its switches are here'
READERS = ('admin', 'sec_admin', 'manager')
LEGACY_KEYS = ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN',
               'AZURE_DEVOPS_TOKEN')


class TabRetiredTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        from tests import pg_support
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)

    def setUp(self):
        from models import SystemSetting, db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        db.session.query(SystemSetting).filter(SystemSetting.key.in_(list(LEGACY_KEYS))).delete(
            synchronize_session=False)
        db.session.commit()

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def client_for(self, role):
        from flask_babel import refresh
        from models import User
        uid = f'intg15d-{role}'
        if self.db.session.get(User, uid) is None:
            user = User(id=uid, name=uid, email=f'{uid}@example.com')
            user.role = role
            self.db.session.add(user)
            self.db.session.commit()
        refresh()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return client

    def stored(self, key):
        from models import SystemSetting
        self.db.session.expire_all()
        row = self.db.session.get(SystemSetting, key)
        return row.value if row else None

    # -- the old address -----------------------------------------------------------------------------------------

    def test_the_old_address_redirects_the_three_roles_to_the_switches_with_a_flash(self):
        for role in READERS:
            for url in (OLD, OLD + '?x=1'):
                with self.subTest(role=role, url=url):
                    response = self.client_for(role).get(url)
                    self.assertEqual(response.status_code, 301)
                    self.assertTrue(response.headers['Location'].endswith(TARGET), response.headers['Location'])
                    self.assertTrue(response.headers['Location'].startswith('/'), 'a same-site path')

    def test_the_flash_is_shown_on_the_page_it_lands_on(self):
        for role in READERS:
            with self.subTest(role=role):
                response = self.client_for(role).get(OLD, follow_redirects=True)
                self.assertEqual(response.status_code, 200)
                html = response.get_data(as_text=True)
                self.assertIn(FLASH, html)
                self.assertIn('Integrations › Connections', html)
                self.assertIn('id="integration-switches"', html)

    def test_a_person_who_may_not_open_settings_is_refused_not_redirected(self):
        for role in ('developer', 'user'):
            with self.subTest(role=role):
                response = self.client_for(role).get(OLD)
                self.assertEqual(response.status_code, 302)
                self.assertNotIn('connected-features', response.headers['Location'])

    def test_anonymous_goes_to_sign_in(self):
        response = self.app.test_client().get(OLD)
        self.assertEqual(response.status_code, 302)
        self.assertNotIn('connected-features', response.headers['Location'])

    def test_the_other_categories_still_render(self):
        for category in ('application', 'scans', 'ai-review', 'advisory', 'siem', 'mail', 'authentication'):
            with self.subTest(category=category):
                self.assertEqual(self.client_for('admin').get(f'/config/settings/{category}').status_code, 200)

    # -- nothing points at it ------------------------------------------------------------------------------------

    def test_the_sidebar_has_no_item_for_the_tab(self):
        from services.navigation import iter_items
        for item in iter_items():
            self.assertNotEqual(dict(item.values).get('category'), 'scm-integration', item.label)
        for role in READERS:
            with self.subTest(role=role):
                html = self.client_for(role).get('/config/connected-features').get_data(as_text=True)
                aside = html.split('</aside>')[0]
                self.assertNotIn('scm-integration', aside)
                self.assertNotIn('SCM integration', aside)

    def test_the_category_is_nowhere_in_the_settings_tables(self):
        from routes.config import SEC_ADMIN_SETTINGS_CATEGORIES, SETTINGS_KEY_CATEGORY, SETTINGS_META
        self.assertNotIn('scm-integration', SEC_ADMIN_SETTINGS_CATEGORIES)
        self.assertNotIn('scm-integration', {row[2] for row in SETTINGS_META})
        self.assertEqual(set(LEGACY_KEYS) & set(SETTINGS_KEY_CATEGORY), set())

    def test_no_page_links_the_tab(self):
        pages = ['/config/connected-features', '/config/integrations/', '/renovate', '/issue-rules/',
                 '/config/vuln-intel'] + [f'/config/settings/{c}' for c in (
                     'application', 'scans', 'ai-review', 'advisory', 'siem', 'mail', 'authentication', 'branding')]
        client = self.client_for('admin')
        for url in pages:
            with self.subTest(url=url):
                response = client.get(url, follow_redirects=True)
                self.assertEqual(response.status_code, 200)
                html = response.get_data(as_text=True)
                self.assertNotIn('scm-integration', html)
                self.assertNotIn('SCM Integration', html)

    def test_no_outbound_row_points_at_the_tab(self):
        from services.outbound_registry import PATHS
        for path in PATHS:
            endpoint, kwargs = path.settings_link
            with self.subTest(path=path.key):
                self.assertNotEqual((endpoint, kwargs.get('category')), ('config.settings', 'scm-integration'))

    # -- the credentials are not the Settings form's, and Clear is the administrator's ----------------------------

    def test_a_crafted_post_through_the_settings_form_writes_no_legacy_key(self):
        client = self.client_for('admin')
        data = {'active_category': 'scm-integration'}
        data.update({key: 'https://example.com/x' if key.endswith('URL') else 'value-x' for key in LEGACY_KEYS})
        client.post('/config/settings/update', data=data)
        for key in LEGACY_KEYS:
            self.assertIsNone(self.stored(key), key)

    def test_a_security_administrator_cannot_clear_a_legacy_setting(self):
        self.app.config['SETTINGS_SERVICE'].set('GITHUB_API_TOKEN', 'ghp_leg15d', is_secret=True)
        response = self.client_for('sec_admin').post('/config/integrations/legacy/GITHUB_API_TOKEN/clear')
        self.assertIn(response.status_code, (302, 403))
        self.assertEqual(self.stored('GITHUB_API_TOKEN'), 'ghp_leg15d')

    def test_an_administrator_still_clears_it(self):
        self.app.config['SETTINGS_SERVICE'].set('GITHUB_API_TOKEN', 'ghp_leg15d2', is_secret=True)
        response = self.client_for('admin').post('/config/integrations/legacy/GITHUB_API_TOKEN/clear')
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.stored('GITHUB_API_TOKEN'), '')

    # -- Connected features: the link to Connections is the administrator's ----------------------------------------

    @staticmethod
    def connections_rows(html):
        """The outbound rows whose settings link is the Connections page (admin) or its text stand-in (others)."""
        rows = re.findall(r'<tr data-outbound="[^"]+".*?</tr>', html, re.S)
        return [row for row in rows if 'data-admin-only-page' in row or 'href="/config/integrations/' in row]

    def test_connected_features_links_connections_to_administrators_only(self):
        admin_html = self.client_for('admin').get('/config/connected-features').get_data(as_text=True)
        admin_rows = self.connections_rows(admin_html)
        self.assertTrue(admin_rows, 'some rows point at Connections')
        for row in admin_rows:
            self.assertIn('href="/config/integrations/', row)
            self.assertNotIn('data-admin-only-page', row)
        for role in ('sec_admin', 'manager'):
            with self.subTest(role=role):
                html = self.client_for(role).get('/config/connected-features').get_data(as_text=True)
                self.assertNotIn('href="/config/integrations', html)
                rows = self.connections_rows(html)
                self.assertEqual(len(rows), len(admin_rows))
                for row in rows:
                    self.assertIn('Set on a page only administrators open', row)
                # The switches (their own section) stay on the page for them.
                self.assertIn('id="integration-switches"', html)

    # -- What's new ------------------------------------------------------------------------------------------------

    def test_whats_new_0_8_27_names_the_retirement_for_the_three_roles(self):
        from services.whats_new import ENTRIES
        (entry,) = [e for e in ENTRIES if e.version == '0.8.27' and 'SCM Integration' in str(e.title)]
        self.assertEqual(set(entry.roles), set(READERS))
        self.assertEqual(entry.link_endpoint, 'config.connected_features')
        self.assertEqual(entry.doc, 'integrations/overview')
        body = str(entry.body)
        for needle in ('Integration switches', 'Legacy settings', 'security administrator', 'no longer clear'):
            self.assertIn(needle, body)


if __name__ == '__main__':
    unittest.main()
