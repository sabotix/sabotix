"""RPT-04-F1: a person turns scheduled scan report e-mails off and on themselves (`/preferences/`).

PostgreSQL (`pg_support`), the real app. What is checked:

* The switch writes the person's global `n_user_notification_pref` row so that `recipients` leaves them out, and the
  other two readers (`NotificationService._is_notified` for scan e-mails, `analytics._get_product_contacts` for the
  digests) answer exactly as before; on again restores; a `disabled` row stays `disabled` (nothing written, nothing
  audited, the page says all notifications are off).
* The person's project-level rows are listed under the switch and are never written.
* CSRF; the route has no user-id parameter (another person's preference cannot be changed); the audit row.
"""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support  # noqa: E402

URL = '/preferences/report-emails'


class ReportEmailOptOutTestCase(unittest.TestCase):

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
        from models.native import (NativeEnvironment, NativeProduct, NativeProject, NativeProjectMember)
        from services import scan_report_schedule_service as schedules
        s = self.db.session
        for uid in ('pref-a', 'pref-b'):
            user = User(uid, uid.title(), f'{uid}@example.invalid')
            user.role = 'user'
            user.locale = 'en'
            user.whats_new_dismissed_version = '99.0.0'
            s.add(user)
        portfolio = NativeProduct(name='pref-portfolio')
        s.add(portfolio)
        s.flush()
        self.project = NativeProject(name='pref-app', prod_type_id=portfolio.id)
        self.project2 = NativeProject(name='pref-other', prod_type_id=portfolio.id)
        s.add_all([self.project, self.project2])
        s.flush()
        self.env = NativeEnvironment(name='Tag Release', product_id=self.project.id)
        s.add(self.env)
        s.flush()
        for uid in ('pref-a', 'pref-b'):
            s.add(NativeProjectMember(product_id=self.project.id, user_id=uid, access_level='owner'))
        s.commit()
        from models import User as U
        self.schedule = schedules.create({'environment_id': self.env.id, 'cadence': 'weekly', 'weekday': '0'},
                                         s.get(U, 'pref-a'))
        s.commit()

    def _client(self, uid):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return client

    def _post(self, uid, enabled, **extra):
        data = dict(extra)
        if enabled:
            data['enabled'] = 'on'
        return self._client(uid).post(URL, data=data)

    def _page(self, uid):
        return self._client(uid).get('/profile/').get_data(as_text=True)

    def _rows(self, uid, project_id='any'):
        from models.native import NativeUserNotificationPref as Pref
        self.db.session.expire_all()
        q = self.db.session.query(Pref).filter(Pref.user_id == uid)
        if project_id is None:
            q = q.filter(Pref.product_id.is_(None))
        elif project_id != 'any':
            q = q.filter(Pref.product_id == project_id)
        return [(r.product_id, r.level, r.custom_scan, r.custom_stale, r.custom_reports) for r in q.order_by(Pref.id)]

    def _add_pref(self, uid, project_id=None, **values):
        from models.native import NativeUserNotificationPref as Pref
        self.db.session.add(Pref(user_id=uid, product_id=project_id, **values))
        self.db.session.commit()

    def _recipients(self):
        from services import scan_report_schedule_service as service
        self.db.session.expire_all()
        return service.recipients(self.db.session, self.schedule)

    def _emails(self):
        return self._recipients()['emails']

    def _readers(self, uid):
        """What the other two readers answer for `uid` on the project: scan e-mails, digest/stale contacts."""
        from models import User
        from services.analytics import _get_product_contacts
        from services.notification_service import NotificationService
        self.db.session.expire_all()
        email = self.db.session.get(User, uid).email
        scan = NotificationService._is_notified(self.db.session, uid, self.project.id)
        digest = email in [c['email'] for c in _get_product_contacts(None, self.project.id)]
        return scan, digest

    def _audit(self, action='notification_pref_changed'):
        from models.dashboard import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).filter_by(action=action).order_by(AuditLog.id).all()

    # -- the page ----------------------------------------------------------------------------------------------

    def test_the_page_shows_the_switch_on_by_default_and_no_project_list(self):
        page = self._page('pref-a')
        self.assertIn('E-mail me scheduled scan reports', page)
        self.assertRegex(page, r'id="reportEmailsEnabled"[^>]*\bchecked\b')
        self.assertNotIn('data-report-emails-projects', page)
        self.assertNotIn('data-report-emails-all-off', page)

    def test_the_page_after_turning_off_shows_the_switch_off(self):
        self._post('pref-a', False)
        page = self._page('pref-a')
        self.assertNotRegex(page, r'id="reportEmailsEnabled"[^>]*\bchecked\b')

    # -- off and on --------------------------------------------------------------------------------------------

    def test_off_without_a_row_creates_one_and_the_other_readers_do_not_change(self):
        before = self._readers('pref-a')
        self.assertEqual(before, (True, True))
        self.assertIn('pref-a@example.invalid', self._emails())
        response = self._post('pref-a', False)
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith('/profile/#report-emails'))
        self.assertEqual(self._rows('pref-a'), [(None, 'custom', True, True, False)])
        recipients = self._recipients()
        self.assertNotIn('pref-a@example.invalid', recipients['emails'])
        self.assertIn({'email': 'pref-a@example.invalid', 'reason': 'reports_off'}, recipients['skipped'])
        self.assertEqual(self._readers('pref-a'), before)
        # The other owner is untouched.
        self.assertIn('pref-b@example.invalid', recipients['emails'])
        self.assertEqual(self._rows('pref-b'), [])

    def test_off_on_a_global_or_watch_row_keeps_the_scan_and_stale_decisions(self):
        for level in ('global', 'watch'):
            with self.subTest(level=level):
                self.db.session.rollback()
                from models.native import NativeUserNotificationPref as Pref
                self.db.session.query(Pref).delete()
                self.db.session.commit()
                self._add_pref('pref-a', None, level=level)
                before = self._readers('pref-a')
                self._post('pref-a', False)
                self.assertEqual(self._rows('pref-a'), [(None, 'custom', True, True, False)])
                self.assertNotIn('pref-a@example.invalid', self._emails())
                self.assertEqual(self._readers('pref-a'), before)
                self.assertEqual(before, (True, True))

    def test_off_and_on_on_a_custom_row_change_only_reports(self):
        self._add_pref('pref-a', None, level='custom', custom_scan=False, custom_stale=False, custom_reports=True)
        before = self._readers('pref-a')
        self.assertEqual(before[0], False)
        self._post('pref-a', False)
        self.assertEqual(self._rows('pref-a'), [(None, 'custom', False, False, False)])
        self.assertNotIn('pref-a@example.invalid', self._emails())
        self.assertEqual(self._readers('pref-a'), before)
        self._post('pref-a', True)
        self.assertEqual(self._rows('pref-a'), [(None, 'custom', False, False, True)])
        self.assertIn('pref-a@example.invalid', self._emails())
        self.assertEqual(self._readers('pref-a'), before)

    def test_on_again_restores_the_recipient(self):
        self._post('pref-a', False)
        self.assertNotIn('pref-a@example.invalid', self._emails())
        response = self._post('pref-a', True)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self._rows('pref-a'), [(None, 'custom', True, True, True)])
        self.assertIn('pref-a@example.invalid', self._emails())
        self.assertEqual(self._readers('pref-a'), (True, True))
        self.assertRegex(self._page('pref-a'), r'id="reportEmailsEnabled"[^>]*\bchecked\b')

    def test_on_with_no_row_writes_nothing(self):
        self._post('pref-a', True)
        self.assertEqual(self._rows('pref-a'), [])
        self.assertEqual(self._audit(), [])

    def test_the_failed_schedule_mail_goes_nowhere_after_off(self):
        """`creator_email` reads the same rule (the creator is pref-a)."""
        from services import scan_report_schedule_service as service
        self.assertEqual(service.creator_email(self.db.session, self.schedule), 'pref-a@example.invalid')
        self._post('pref-a', False)
        self.db.session.expire_all()
        self.assertIsNone(service.creator_email(self.db.session, self.schedule))

    # -- disabled ----------------------------------------------------------------------------------------------

    def test_a_disabled_row_stays_disabled_and_the_page_says_all_notifications_are_off(self):
        self._add_pref('pref-a', None, level='disabled', custom_scan=False, custom_stale=False, custom_reports=False)
        before = self._readers('pref-a')
        self.assertEqual(before, (False, False))
        page = self._page('pref-a')
        self.assertIn('data-report-emails-all-off', page)
        self.assertRegex(page, r'id="reportEmailsEnabled"[^>]*\bdisabled\b')
        self.assertNotRegex(page, r'id="reportEmailsEnabled"[^>]*\bchecked\b')
        for enabled in (True, False):
            response = self._post('pref-a', enabled)
            self.assertEqual(response.status_code, 302)
            self.assertEqual(self._rows('pref-a'),
                             [(None, 'disabled', False, False, False)], enabled)
            self.assertEqual(self._readers('pref-a'), before)
        self.assertEqual(self._audit(), [])
        self.assertNotIn('pref-a@example.invalid', self._emails())

    def test_the_flash_after_a_refused_on_says_nothing_changed(self):
        self._add_pref('pref-a', None, level='disabled')
        client = self._client('pref-a')
        page = client.post(URL, data={'enabled': 'on'}, follow_redirects=True).get_data(as_text=True)
        self.assertIn('All your notifications are off, so nothing changed.', page)

    # -- project rows ------------------------------------------------------------------------------------------

    def _grant(self, uid, project, level='developer'):
        from models.native import NativeProjectMember
        self.db.session.add(NativeProjectMember(product_id=project.id, user_id=uid, access_level=level))
        self.db.session.commit()

    def test_project_rows_are_listed_and_never_written(self):
        self._grant('pref-a', self.project2)
        self._add_pref('pref-a', self.project.id, level='custom', custom_reports=False)
        self._add_pref('pref-a', self.project2.id, level='disabled')
        page = self._page('pref-a')
        self.assertIn('data-report-emails-projects', page)
        listed = re.search(r'data-report-emails-projects>(.*?)</ul>', page, re.S).group(1)
        self.assertIn('pref-app', listed)
        self.assertIn('Report e-mails off', listed)
        self.assertIn('pref-other', listed)
        self.assertIn('All notifications off', listed)
        project_rows = self._rows('pref-a', self.project.id) + self._rows('pref-a', self.project2.id)
        self._post('pref-a', False)
        self._post('pref-a', True)
        self.assertEqual(self._rows('pref-a', self.project.id) + self._rows('pref-a', self.project2.id), project_rows)

    def test_a_project_row_still_wins_over_the_switch(self):
        self._add_pref('pref-a', self.project.id, level='custom', custom_reports=False)
        self.assertNotIn('pref-a@example.invalid', self._emails())
        self._post('pref-a', True)       # nothing to switch on globally; the project row still wins
        self.assertNotIn('pref-a@example.invalid', self._emails())

    def test_a_project_row_that_turns_reports_on_is_listed_as_on(self):
        self._add_pref('pref-a', self.project.id, level='custom', custom_reports=True)
        self._post('pref-a', False)
        page = self._page('pref-a')
        listed = re.search(r'data-report-emails-projects>(.*?)</ul>', page, re.S).group(1)
        self.assertIn('Report e-mails on', listed)
        self.assertIn('pref-a@example.invalid', self._emails())

    def test_a_project_the_person_has_no_grant_on_is_not_named(self):
        self._add_pref('pref-a', self.project.id, level='custom', custom_reports=False)
        self._add_pref('pref-a', self.project2.id, level='disabled')      # no grant on pref-other
        page = self._page('pref-a')
        listed = re.search(r'data-report-emails-projects>(.*?)</ul>', page, re.S).group(1)
        self.assertIn('pref-app', listed)
        self.assertNotIn('pref-other', page)
        # A grant given later makes it appear; taking it away hides it again.
        self._grant('pref-a', self.project2)
        self.assertIn('pref-other', self._page('pref-a'))
        from models.native import NativeProjectMember
        self.db.session.query(NativeProjectMember).filter_by(user_id='pref-a', product_id=self.project2.id).delete()
        self.db.session.commit()
        self.assertNotIn('pref-other', self._page('pref-a'))
        # With no visible project row the list is not drawn at all.
        self.db.session.query(NativeProjectMember).filter_by(user_id='pref-a').delete()
        self.db.session.commit()
        self.assertNotIn('data-report-emails-projects', self._page('pref-a'))
        # The hidden rows are still read by the recipient rule (the project row wins): nothing is written here.
        self.assertEqual(len(self._rows('pref-a')), 2)

    def test_an_admin_sees_every_project_row_they_have(self):
        from models import User
        self.db.session.get(User, 'pref-b').role = 'admin'
        self.db.session.commit()
        self._add_pref('pref-b', self.project2.id, level='disabled')      # no grant, but admin
        listed = re.search(r'data-report-emails-projects>(.*?)</ul>', self._page('pref-b'), re.S).group(1)
        self.assertIn('pref-other', listed)

    def test_another_persons_project_rows_are_not_listed(self):
        self._add_pref('pref-b', self.project2.id, level='disabled')
        self.assertNotIn('pref-other', self._page('pref-a'))

    # -- who, CSRF, audit --------------------------------------------------------------------------------------

    def test_no_user_id_parameter_exists_so_another_persons_preference_cannot_change(self):
        self._add_pref('pref-b', None, level='global')
        before = self._rows('pref-b')
        self._post('pref-a', False, user_id='pref-b', user='pref-b', id='pref-b', target='pref-b')
        self.assertEqual(self._rows('pref-b'), before)
        self.assertEqual(self._rows('pref-a'), [(None, 'custom', True, True, False)])
        import inspect
        from routes import preferences
        self.assertEqual(list(inspect.signature(preferences.save_report_emails).parameters), [])

    def test_a_signed_out_request_changes_nothing(self):
        response = self.app.test_client().post(URL, data={})
        self.assertIn(response.status_code, (301, 302, 401, 403))
        self.assertEqual(self._rows('pref-a'), [])

    def test_the_write_needs_a_csrf_token(self):
        self.app.config['WTF_CSRF_ENABLED'] = True
        client = self._client('pref-a')
        self.assertEqual(client.post(URL, data={}).status_code, 400)
        self.assertEqual(self._rows('pref-a'), [])
        self.assertEqual(self._audit(), [])

    def test_the_audit_row_names_the_person_and_no_address(self):
        self._post('pref-a', False)
        rows = self._audit()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row.user_id, row.actor_type, row.target_type, row.target_id),
                         ('pref-a', 'human', 'user', 'pref-a'))
        self.assertIn('reports=off', row.detail)
        self.assertNotIn('@', row.detail)
        self._post('pref-a', True)
        rows = self._audit()
        self.assertEqual(len(rows), 2)
        self.assertIn('reports=on', rows[1].detail)
        self.assertNotIn('@', rows[1].detail)

    def test_repeating_the_same_choice_writes_no_second_audit_row(self):
        self._post('pref-a', False)
        self._post('pref-a', False)
        self.assertEqual(len(self._audit()), 1)

    def test_the_audit_row_and_the_preference_commit_together(self):
        """A failing audit write rolls the preference back."""
        from unittest.mock import patch
        from models import User
        from services import notification_pref_service as service
        user = self.db.session.get(User, 'pref-a')
        with patch('utils.audit.log_action', side_effect=RuntimeError('audit down')):
            with self.assertRaises(RuntimeError):
                service.set_report_emails(user, False)
        self.assertEqual(self._rows('pref-a'), [])

    # -- the pointers ------------------------------------------------------------------------------------------

    def test_the_schedule_form_says_people_can_turn_the_e_mails_off(self):
        page = self._client('pref-a').get(
            f'/reports/scan/schedules/{self.schedule.id}/edit').get_data(as_text=True)
        self.assertIn('data-schedule-recipients-optout', page)

    def test_the_whats_new_entry_is_real(self):
        from services.whats_new import ENTRIES
        entry = [e for e in ENTRIES if e.link_endpoint == 'profile.index' and 'scheduled report' in str(e.title)]
        self.assertEqual(len(entry), 1)
        self.assertEqual(entry[0].version, '0.8.6')
        self.assertEqual(entry[0].icon, 'mail')


if __name__ == '__main__':
    unittest.main()
