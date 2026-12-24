"""PROFILE-01: the personal Profile page (`/profile/`).

PostgreSQL (`pg_support`), the real app. What is checked:

* The page renders for admin, po and a developer, and shows the signed-in person's own access only (never another
  person's Products, Projects, teams, name or e-mail); long lists are capped with "and N more".
* No input named password, e-mail, username or login_hint (the sign-in rule); the Keycloak link is the account
  console of the realm the app signs in with, and absent when the Keycloak client is not configured.
* `/preferences/` redirects to the page; the language, hint and e-mail notification forms still save and come back to it.
* The sidebar's user block links to it.
"""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support  # noqa: E402


class ProfilePageTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, SESSION_PROTECTION=None)
        self.app.config['CACHE'] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db
        db.create_all()
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.settings.set('DEFAULT_LOCALE', 'en')
        self._seed()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- fixtures ----------------------------------------------------------------------------------------------

    def _seed(self):
        from models import User
        from models.native import (NativeProduct, NativeProject, NativeProjectMember, NativeProductMember,
                                   NativeTeam, NativeTeamMember)
        s = self.db.session
        for uid, role in (('pf-admin', 'admin'), ('pf-po', 'po'), ('pf-dev', 'user'), ('pf-other', 'user')):
            user = User(uid, f'Person {uid}', f'{uid}@example.invalid')
            user.role = role
            user.locale = 'en'
            user.whats_new_dismissed_version = '99.0.0'
            s.add(user)
        portfolio = NativeProduct(name='pf-portfolio')
        other_portfolio = NativeProduct(name='pf-secret-portfolio')
        s.add_all([portfolio, other_portfolio])
        s.flush()
        self.mine = NativeProject(name='pf-mine', prod_type_id=portfolio.id)
        self.theirs = NativeProject(name='pf-secret-project', prod_type_id=other_portfolio.id)
        s.add_all([self.mine, self.theirs])
        s.flush()
        s.add(NativeProjectMember(product_id=self.mine.id, user_id='pf-dev', access_level='developer'))
        s.add(NativeProjectMember(product_id=self.theirs.id, user_id='pf-other', access_level='owner'))
        s.add(NativeProductMember(product_type_id=portfolio.id, user_id='pf-po', access_level='owner'))
        s.add(NativeProductMember(product_type_id=other_portfolio.id, user_id='pf-other', access_level='owner'))
        team = NativeTeam(name='pf-my-team')
        other_team = NativeTeam(name='pf-secret-team')
        s.add_all([team, other_team])
        s.flush()
        s.add(NativeTeamMember(team_id=team.id, user_id='pf-dev', role='owner'))
        s.add(NativeTeamMember(team_id=other_team.id, user_id='pf-other', role='member'))
        s.commit()

    def _client(self, uid):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return client

    def _page(self, uid):
        response = self._client(uid).get('/profile/')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    # -- the page ----------------------------------------------------------------------------------------------

    def test_renders_for_admin_po_and_developer(self):
        for uid in ('pf-admin', 'pf-po', 'pf-dev'):
            with self.subTest(uid=uid):
                html = self._page(uid)
                for marker in ('data-profile-account', 'data-profile-security', 'id="language"', 'id="report-emails"',
                               'id="hints"', f'Person {uid}', f'{uid}@example.invalid'):
                    self.assertIn(marker, html)

    def test_role_label_is_the_users_page_label(self):
        self.assertRegex(self._page('pf-po'), r'data-profile-role>\s*Product Owner\s*<')
        self.assertRegex(self._page('pf-admin'), r'data-profile-role>\s*Admin\s*<')
        self.assertRegex(self._page('pf-dev'), r'data-profile-role>\s*User\s*<')

    def test_developer_sees_own_access_only(self):
        html = self._page('pf-dev')
        self.assertIn('pf-mine', html)
        self.assertRegex(html, r'pf-mine</a>\s*<span[^>]*>\s*<span>Developer</span>')
        self.assertIn('pf-my-team', html)
        self.assertRegex(html, r'pf-my-team</a>\s*<span[^>]*>\s*<span>Owner</span>')
        self.assertIn('data-profile-products-none', html)
        for other in ('pf-secret-project', 'pf-secret-portfolio', 'pf-secret-team', 'pf-other', 'Person pf-other'):
            self.assertNotIn(other, html)

    def test_po_sees_product_grant_with_level(self):
        html = self._page('pf-po')
        self.assertRegex(html, r'pf-portfolio</a>\s*<span[^>]*>\s*<span>Owner</span>')
        self.assertNotIn('pf-secret-portfolio', html)

    def test_long_lists_are_capped(self):
        from models.native import NativeProject, NativeProjectMember
        from services.profile_service import LIST_CAP
        s = self.db.session
        extra = LIST_CAP + 2
        for i in range(extra):
            project = NativeProject(name=f'pf-bulk-{i:02d}', prod_type_id=self.mine.prod_type_id)
            s.add(project)
            s.flush()
            s.add(NativeProjectMember(product_id=project.id, user_id='pf-dev', access_level='viewer'))
        s.commit()
        html = self._page('pf-dev')
        total = extra + 1
        self.assertIn(f'and {total - LIST_CAP} more', html)
        self.assertEqual(len(re.findall(r'href="/project/\d+"', html.split('data-profile-projects>', 1)[1]
                                        .split('</ul>', 1)[0])), LIST_CAP)

    def test_anonymous_goes_to_sign_in(self):
        response = self.app.test_client().get('/profile/')
        self.assertEqual(response.status_code, 302)
        self.assertNotIn('/profile', response.headers['Location'].split('?')[0])

    # -- sign-in and security ----------------------------------------------------------------------------------

    def test_no_identity_input(self):
        for uid in ('pf-admin', 'pf-dev'):
            html = self._page(uid)
            names = re.findall(r'<input[^>]*\sname="([^"]*)"', html)
            self.assertTrue(names)
            for name in names:
                self.assertNotRegex(name.lower(), r'password|e-?mail|username|login_hint|user_?name')
            self.assertNotRegex(html, r'type="(password|email)"')

    def test_account_console_link_is_the_realms(self):
        self.settings.set('KEYCLOAK_URL', 'https://sso.example.invalid/')
        self.settings.set('KEYCLOAK_REALM', 'acme')
        self.settings.set('KEYCLOAK_CLIENT_ID', 'dashboard')
        html = self._page('pf-dev')
        match = re.search(r'<a href="([^"]*)"[^>]*data-account-console-link', html)
        self.assertIsNotNone(match)
        self.assertEqual(match.group(1), 'https://sso.example.invalid/realms/acme/account')
        self.assertIn('rel="noopener noreferrer"', html)
        self.assertIn('Change password, two-step verification and sessions', html)

    def test_no_link_without_a_keycloak_client(self):
        self.settings.set('KEYCLOAK_CLIENT_ID', '')
        html = self._page('pf-dev')
        self.assertNotIn('data-account-console-link', html)
        self.assertIn('data-account-console-unavailable', html)

    # -- preferences move here ---------------------------------------------------------------------------------

    def test_preferences_redirects_to_the_profile_page(self):
        response = self._client('pf-dev').get('/preferences/')
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith('/profile/'))
        self.assertNotIn('#', response.headers['Location'])

    def test_language_form_saves_and_returns(self):
        client = self._client('pf-dev')
        html = self._page('pf-dev')
        self.assertIn('action="/preferences/locale"', html)
        self.assertIn('value="/profile/#language"', html)
        response = client.post('/preferences/locale', data={'locale': 'tr', 'next': '/profile/#language'})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith('/profile/#language'))
        from models import User
        self.assertEqual(self.db.session.get(User, 'pf-dev').locale, 'tr')

    def test_hint_and_notification_forms_save_and_return(self):
        client = self._client('pf-dev')
        response = client.post('/preferences/hints', data={'enabled': 'on', 'frequency': 'weekly',
                                                           'kinds': ['use_case'], 'next': 'https://evil.test/'})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith('/profile/#hints'))
        response = client.post('/preferences/hints/reset')
        self.assertTrue(response.headers['Location'].endswith('/profile/#hints'))
        response = client.post('/preferences/email-notifications', data={'level': 'disabled'})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith('/profile/#email-notifications'))
        from services import hints
        from models import User
        self.assertEqual(hints.preferences(self.db.session.get(User, 'pf-dev')).frequency, 'weekly')

    def test_the_tokens_section_is_included_and_draws_only_for_who_may_create_tokens(self):
        # TOK-SELF-01: templates/profile.html includes partials/my_tokens.html; the section draws nothing while the
        # switch is off (nobody holds a token here), and shows for a developer once SELF_SERVICE_TOKENS_ENABLED is on.
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                               'templates', 'profile.html'), encoding='utf-8') as handle:
            self.assertIn("{% include 'partials/my_tokens.html' %}", handle.read())
        self.settings.set('SELF_SERVICE_TOKENS_ENABLED', 'false')
        for uid in ('pf-admin', 'pf-po', 'pf-dev'):
            with self.subTest(uid=uid, switch='off'):
                html = self._client(uid).get('/profile/').get_data(as_text=True)
                self.assertNotIn('data-my-api-tokens', html)
                self.assertNotIn('My API tokens', html)
        self.settings.set('SELF_SERVICE_TOKENS_ENABLED', 'true')
        html = self._client('pf-dev').get('/profile/').get_data(as_text=True)
        self.assertIn('data-my-api-tokens', html)
        self.assertIn('My API tokens', html)

    # -- the way in --------------------------------------------------------------------------------------------

    def test_the_sidebar_links_to_the_profile(self):
        for uid in ('pf-admin', 'pf-po', 'pf-dev'):
            with self.subTest(uid=uid):
                html = self._client(uid).get('/findings').get_data(as_text=True)
                self.assertRegex(html, r'<a href="/profile/"[^>]*aria-label="Profile"')
                self.assertNotIn('href="/preferences/"', html)


if __name__ == '__main__':
    unittest.main()
