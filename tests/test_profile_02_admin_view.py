"""PROFILE-02 part 3: an administrator's view of another person's profile (`/profile/<user_id>`).

PostgreSQL (`pg_support`), the real app. What is checked:

* admin and sec_admin open another person's identity card and Overview; the Preferences, API tokens and Security
  tabs, the account-console link and the tab bar are not drawn; a band says whose profile it is;
* po, user, developer and manager get the same 404 for an existing and for a missing id (no existence oracle); a
  person's own id goes to `/profile/`;
* each view writes one `profile_viewed` audit row (viewer as the human actor, the person as the target) and a refused
  request or an own-id redirect writes none; `profile_viewed` never shows in the viewer's calendar, counters or feed;
* the feed's links follow the viewer, and the numbers that open the viewer's own lists carry no link;
* the Scorecard section under the Overview (PROFILE-02 follow-up, 0.9.4): the person's own numbers and Projects, and
  the old `/developer/<id>` address redirecting to it with the access rule it always had;
* the entry points (Users page, identity card link), the SIEM event id and the What's new entries with their Turkish.
"""
import os
import sys
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support  # noqa: E402

XSS_NAME = '<script>alert(1)</script>'


class AdminProfileViewTestCase(unittest.TestCase):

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
        self.app.config['SETTINGS_SERVICE'].set('DEFAULT_LOCALE', 'en')
        self._seed()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- fixtures ----------------------------------------------------------------------------------------------

    def _seed(self):
        from models import User
        from models.native import NativeProduct, NativeProject, NativeProjectMember
        s = self.db.session
        people = (('pa-admin', 'admin', 'Ada Admin'), ('pa-secadmin', 'sec_admin', 'Sec Admin Person'),
                  ('pa-po', 'po', 'Pat Owner'), ('pa-user', 'user', 'Una User'), ('pa-dev', 'user', 'Dev Eloper'),
                  ('pa-manager', 'manager', 'Mia Manager'), ('pa-target', 'user', 'Tara Target'),
                  ('pa-xss', 'user', XSS_NAME), ('pa-gone', 'deactivated', 'Gone Person'))
        for uid, role, name in people:
            user = User(uid, name, f'{uid}@example.invalid')
            user.role = role
            user.locale = 'en'
            user.whats_new_dismissed_version = '99.0.0'
            s.add(user)
        portfolio = NativeProduct(name='pa-portfolio')
        s.add(portfolio)
        s.flush()
        self.project = NativeProject(name='pa-project', prod_type_id=portfolio.id)
        s.add(self.project)
        s.flush()
        s.add(NativeProjectMember(product_id=self.project.id, user_id='pa-target', access_level='developer'))
        s.commit()
        # One real action of the person, on the Project the viewing po cannot see.
        self._log('edit_finding', 'pa-target', target_type='product', target_id=self.project.id)

    def _user(self, uid):
        from models import User
        return self.db.session.get(User, uid)

    def _log(self, action, uid, target_type=None, target_id=None):
        from utils.audit import build_audit_entry, human_actor
        entry = build_audit_entry(action, target_type=target_type, target_id=target_id, detail='free text',
                                  actor=human_actor(self._user(uid)))
        entry.timestamp = datetime.now(timezone.utc).replace(tzinfo=None)
        self.db.session.add(entry)
        self.db.session.commit()

    def _client(self, uid):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return client

    def _viewed_rows(self):
        from models.dashboard import AuditLog
        return (self.db.session.query(AuditLog).filter(AuditLog.action == 'profile_viewed')
                .order_by(AuditLog.id).all())

    # -- who may open it -----------------------------------------------------------------------------------------

    def test_admin_and_sec_admin_see_another_persons_overview(self):
        for viewer in ('pa-admin', 'pa-secadmin'):
            with self.subTest(viewer=viewer):
                response = self._client(viewer).get('/profile/pa-target')
                self.assertEqual(response.status_code, 200)
                html = response.get_data(as_text=True)
                for marker in ('data-profile-admin-view', 'data-profile-identity', 'data-profile-open-work',
                               'data-profile-contributions', 'data-profile-calendar', 'data-profile-feed',
                               'data-profile-account', 'data-profile-scorecard', 'Tara Target',
                               'pa-target@example.invalid'):
                    self.assertIn(marker, html)
                self.assertRegex(html, r'data-profile-role>\s*User\s*<')
                # The band says whose profile this is and that the view is audited.
                self.assertIn('data-profile-admin-band', html)
                self.assertIn('You are viewing the profile of Tara Target as an administrator', html)
                self.assertIn('recorded in the audit log', html)

    def test_other_roles_get_404_for_an_existing_and_a_missing_id_alike(self):
        for viewer in ('pa-po', 'pa-user', 'pa-dev', 'pa-manager'):
            with self.subTest(viewer=viewer):
                client = self._client(viewer)
                existing = client.get('/profile/pa-target')
                missing = client.get('/profile/pa-nobody-at-all')
                self.assertEqual((existing.status_code, missing.status_code), (404, 404))
                # No existence oracle: the two answers are the same page.
                self.assertEqual(existing.get_data(), missing.get_data())
                self.assertNotIn(b'Tara Target', existing.get_data())

    def test_a_missing_id_is_404_for_an_administrator_too(self):
        self.assertEqual(self._client('pa-admin').get('/profile/pa-nobody-at-all').status_code, 404)

    def test_the_login_is_required(self):
        response = self.app.test_client().get('/profile/pa-target')
        self.assertIn(response.status_code, (301, 302, 401))
        self.assertEqual(self._viewed_rows(), [])

    def test_own_id_redirects_to_the_profile_for_every_role(self):
        for viewer in ('pa-admin', 'pa-secadmin', 'pa-po', 'pa-user', 'pa-manager'):
            with self.subTest(viewer=viewer):
                response = self._client(viewer).get(f'/profile/{viewer}')
                self.assertEqual(response.status_code, 302)
                self.assertEqual(response.headers['Location'].split('?')[0].rstrip('/').rsplit('/', 1)[-1], 'profile')
                self.assertEqual(response.headers['Location'].split('?')[0].count('//'), 0)
        self.assertEqual(self._viewed_rows(), [], 'looking at oneself is not audited')

    def test_a_deactivated_account_opens_with_its_role_chip(self):
        response = self._client('pa-admin').get('/profile/pa-gone')
        self.assertEqual(response.status_code, 200)
        self.assertRegex(response.get_data(as_text=True), r'data-profile-role>\s*Deactivated\s*<')

    def test_the_name_is_escaped_in_the_band_and_the_card(self):
        html = self._client('pa-admin').get('/profile/pa-xss').get_data(as_text=True)
        self.assertNotIn(XSS_NAME, html)
        self.assertIn('&lt;script&gt;alert(1)&lt;/script&gt;', html)

    # -- what is not shown ---------------------------------------------------------------------------------------

    def test_the_personal_tabs_and_the_console_link_are_not_drawn(self):
        html = self._client('pa-admin').get('/profile/pa-target').get_data(as_text=True)
        for absent in ('id="profile-tabs"', 'data-profile-panel="preferences"', 'data-profile-panel="security"',
                       'data-profile-panel="api-tokens"', 'data-profile-security', 'data-account-console-link',
                       'data-account-console-unavailable', 'id="language"', 'id="report-emails"', 'id="hints"',
                       'id="api-tokens"', 'id="security"', 'data-my-tokens'):
            with self.subTest(absent=absent):
                self.assertNotIn(absent, html)
        # The own page of the same person does carry the tabs (the markers above are the right ones).
        own = self._client('pa-target').get('/profile/').get_data(as_text=True)
        for present in ('id="profile-tabs"', 'data-profile-panel="preferences"', 'data-profile-security', 'id="hints"'):
            with self.subTest(present=present):
                self.assertIn(present, own)

    def test_the_numbers_that_open_the_viewers_own_lists_have_no_link(self):
        # The sidebar links My queue on every page, so the check is on the Open work strip's own cell links.
        viewed = self._client('pa-admin').get('/profile/pa-target').get_data(as_text=True)
        own = self._client('pa-target').get('/profile/').get_data(as_text=True)
        strip = lambda html: html[html.index('data-profile-open-work'):html.index('data-profile-contributions')]  # noqa: E731
        self.assertIn('kpi-link', strip(own))
        self.assertNotIn('kpi-link', strip(viewed))
        self.assertNotIn('Review cases assigned to me', viewed)

    def test_the_text_speaks_about_the_person_not_to_them(self):
        html = self._client('pa-admin').get('/profile/pa-target').get_data(as_text=True)
        for second_person in ('Your actions per day', 'What you did in the last', 'My contributions',
                              'What you can reach'):
            with self.subTest(text=second_person):
                self.assertNotIn(second_person, html)
        self.assertIn('What this person did in the last 30 days', html)

    # -- the feed ------------------------------------------------------------------------------------------------

    def test_the_feed_links_follow_the_viewer(self):
        with self.app.test_request_context():
            from flask import url_for
            project_url = url_for('projects.project_page', project_id=self.project.id)
        html = self._client('pa-admin').get('/profile/pa-target').get_data(as_text=True)
        self.assertIn('data-feed-action="edit_finding"', html)
        self.assertIn(f'href="{project_url}"', html)

    # -- the audit row -------------------------------------------------------------------------------------------

    def test_each_view_writes_one_profile_viewed_row_with_the_viewer_as_actor(self):
        client = self._client('pa-admin')
        client.get('/profile/pa-target')
        rows = self._viewed_rows()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row.actor_type, row.user_id, row.target_type, row.target_id),
                         ('human', 'pa-admin', 'user', 'pa-target'))
        self.assertEqual(row.user_role, "admin")
        client.get('/profile/pa-target')
        self.assertEqual(len(self._viewed_rows()), 2, 'one row per view')
        self._client('pa-secadmin').get('/profile/pa-user')
        last = self._viewed_rows()[-1]
        self.assertEqual((last.user_id, last.user_role, last.target_id), ('pa-secadmin', 'sec_admin', 'pa-user'))

    def test_a_refused_request_writes_no_row(self):
        self._client('pa-po').get('/profile/pa-target')
        self._client('pa-manager').get('/profile/pa-target')
        self._client('pa-admin').get('/profile/pa-nobody-at-all')
        self.assertEqual(self._viewed_rows(), [])

    def test_profile_viewed_never_counts_or_shows_in_the_viewers_feed(self):
        from services import profile_metrics_service as metrics
        self.assertIn('profile_viewed', metrics.NOISE_ACTIONS)
        self._client('pa-admin').get('/profile/pa-target')
        self._client('pa-admin').get('/profile/pa-user')
        self.assertEqual(len(self._viewed_rows()), 2)
        admin = self._user('pa-admin')
        self.assertEqual(metrics.activity_calendar(admin)['total'], 0)
        self.assertEqual(metrics.recent_actions(admin), [])
        for counter in metrics.contribution_counters(admin)['counters'].values():
            self.assertEqual((counter['d30'], counter['d90']), (0, 0))
        html = self._client('pa-admin').get('/profile/').get_data(as_text=True)
        self.assertNotIn('profile_viewed', html)
        self.assertIn('data-profile-feed-empty', html)

    def test_the_siem_event_id_exists_and_is_unique(self):
        from services.siem_service import AUDIT_EVENT_IDS
        self.assertEqual(AUDIT_EVENT_IDS['profile_viewed'], '1020')
        self.assertEqual(len(set(AUDIT_EVENT_IDS.values())), len(AUDIT_EVENT_IDS), 'event ids are unique')

    # -- the entry points ----------------------------------------------------------------------------------------

    def test_the_users_page_links_the_name_to_the_profile(self):
        response = self._client('pa-admin').get('/config/users')
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn('href="/profile/pa-target"', html)
        self.assertIn('data-user-profile-link', html)

    def test_the_identity_card_links_to_the_scorecard_section(self):
        html = self._client('pa-admin').get('/profile/pa-target').get_data(as_text=True)
        self.assertIn('href="#scorecard"', html)
        self.assertIn('id="scorecard"', html)

    # -- the scorecard section -----------------------------------------------------------------------------------

    def test_the_scorecard_section_is_the_persons_own_numbers_under_the_overview(self):
        html = self._client('pa-admin').get('/profile/pa-target').get_data(as_text=True)
        self.assertNotIn('id="profile-tabs"', html)
        self.assertLess(html.index('data-profile-panel="overview"'), html.index('id="scorecard"'))
        section = html.split('id="scorecard"', 1)[1]
        self.assertRegex(section, r'data-scorecard-projects>\s*1\s*<')
        self.assertIn('data-scorecard-grade', section)
        self.assertNotIn('scorecardTrendChart', section)    # no snapshot yet, so no trend card
        self.assertIn('The grade and the numbers of the Projects this person holds', section)
        table = section.split('data-scorecard-projects-table', 1)[1]
        self.assertIn('pa-project', table)
        self.assertIn('chart.umd.min.js', html)

    def test_the_scorecard_of_a_person_with_no_project_is_empty(self):
        html = self._client('pa-admin').get('/profile/pa-user').get_data(as_text=True)
        self.assertRegex(html, r'data-scorecard-projects>\s*0\s*<')
        self.assertIn('data-scorecard-empty', html)
        self.assertIn('No projects assigned to this developer.', html)

    # -- /developer/<id> redirects ---------------------------------------------------------------------------------

    def test_the_old_scorecard_address_redirects_by_who_asks(self):
        # (viewer, id) -> Location; the same two rules as the old page: a person's own, admin and sec_admin anyone's.
        cases = (('pa-admin', 'pa-target', '/profile/pa-target#scorecard'),
                 ('pa-secadmin', 'pa-target', '/profile/pa-target#scorecard'),
                 ('pa-admin', 'pa-gone', '/profile/pa-gone#scorecard'),
                 ('pa-admin', 'pa-admin', '/profile/#scorecard'),
                 ('pa-target', 'pa-target', '/profile/#scorecard'),
                 ('pa-manager', 'pa-manager', '/profile/#scorecard'),
                 ('pa-po', 'pa-po', '/profile/#scorecard'))
        for viewer, target, location in cases:
            with self.subTest(viewer=viewer, target=target):
                response = self._client(viewer).get('/developer/' + target)
                self.assertEqual(response.status_code, 302)
                self.assertEqual(response.headers['Location'], location)

    def test_the_old_scorecard_address_is_404_for_everyone_else_and_for_no_one(self):
        for viewer in ('pa-po', 'pa-user', 'pa-dev', 'pa-manager', 'pa-target'):
            with self.subTest(viewer=viewer):
                client = self._client(viewer)
                existing = client.get('/developer/pa-admin')
                missing = client.get('/developer/pa-nobody-at-all')
                self.assertEqual((existing.status_code, missing.status_code), (404, 404))
                self.assertEqual(existing.get_data(), missing.get_data())
        # An administrator gets a 404 too for an id that is no dashboard user (a number is not one any more).
        for missing in ('pa-nobody-at-all', '1', '\u00b2'):
            with self.subTest(missing=missing):
                self.assertEqual(self._client('pa-admin').get('/developer/' + missing).status_code, 404)
        self.assertEqual(self.app.test_client().get('/developer/pa-target').status_code, 302)    # sign-in first

    def test_following_the_old_address_lands_on_the_scorecard_and_audits_the_view_once(self):
        response = self._client('pa-admin').get('/developer/pa-target', follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('data-profile-scorecard', response.get_data(as_text=True))
        self.assertEqual(len(self._viewed_rows()), 1)
        own = self._client('pa-target').get('/developer/pa-target', follow_redirects=True)
        self.assertIn('data-profile-panel="scorecard"', own.get_data(as_text=True))
        self.assertEqual(len(self._viewed_rows()), 1)    # a person's own scorecard writes no audit row

    # -- What's new ----------------------------------------------------------------------------------------------

    def test_whats_new_has_the_two_092_entries_with_their_turkish(self):
        from flask_babel import force_locale
        from services.whats_new import ENTRIES
        # 0.9.2 carries other entries too (DAST, the issue target preview); these two are the Profile ones.
        titles = ('Your Profile shows your work, not just your settings', "Open another person's profile")
        with self.app.test_request_context():
            entries = [e for e in ENTRIES if e.version == '0.9.2' and str(e.title) in titles]
            self.assertEqual(sorted(str(e.title) for e in entries), sorted(titles))
            everyone = [e for e in entries if str(e.title) == titles[0]]
            admins = [e for e in entries if str(e.title) == titles[1]]
        self.assertEqual((len(everyone), len(admins)), (1, 1))
        self.assertEqual(tuple(admins[0].roles), ('admin', 'sec_admin'))
        self.assertFalse(everyone[0].roles)
        self.assertEqual(everyone[0].link_endpoint, 'profile.index')
        with self.app.test_request_context():
            for entry in entries:
                english = (str(entry.title), str(entry.body))
                with force_locale('tr'):
                    turkish = (str(entry.title), str(entry.body))
                self.assertNotEqual(english[0], turkish[0], english[0])
                self.assertNotEqual(english[1], turkish[1], english[0])
        with self.app.test_request_context(), force_locale('tr'):
            self.assertIn('Genel bakış', str(everyone[0].body))
            self.assertIn('denetim kaydına', str(admins[0].body))

    def test_whats_new_has_the_093_scorecard_entry_with_its_turkish(self):
        from flask_babel import force_locale
        from services.whats_new import ENTRIES
        with self.app.test_request_context():
            entries = [e for e in ENTRIES if e.version == '0.9.4' and e.link_endpoint == 'profile.index']
            self.assertEqual(len(entries), 1)
            entry = entries[0]
            self.assertFalse(entry.roles)
            self.assertEqual(entry.doc, 'you/my-preferences#scorecard')
            english = (str(entry.title), str(entry.body))
            with force_locale('tr'):
                turkish = (str(entry.title), str(entry.body))
        self.assertNotEqual(english[0], turkish[0])
        self.assertNotEqual(english[1], turkish[1])
        self.assertIn('Karne', turkish[1])


if __name__ == '__main__':
    unittest.main()
