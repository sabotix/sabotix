"""RPT-04-F1, on the forms of NOTIF-01: a person turns scheduled scan report e-mails off and on themselves.

The switch became the kind "Reports" of the E-mail notifications card (`POST /preferences/email-notifications`). These
are the guarantees of the old switch that still hold; the new behaviour is in `test_notif_01_preferences.py` and
`test_notif_01_recipients.py`. PostgreSQL (`pg_support`), the real app. What is checked:

* Unticking Reports leaves the person out of `recipients` and `creator_email`, and the scan, late-scan and SLA
  recipients answer exactly as before; ticking it again restores them.
* The general setting never writes a project's own row, and that row wins.
* CSRF; the route has no user-id parameter (another person's setting cannot be changed); the audit row.

Not true any more, on purpose: a `disabled` row can now be changed on the page (Off is one of its three choices), and
a project's own setting is changed there too.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support  # noqa: E402

URL = '/preferences/email-notifications'
EVERYTHING = ('scan', 'stale', 'sla', 'reports')
NO_REPORTS = ('scan', 'stale', 'sla')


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

    def _post(self, uid, kinds, level='custom', **extra):
        return self._client(uid).post(URL, data=dict(extra, level=level, kinds=list(kinds)))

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
        return [(r.product_id, r.level, r.custom_scan, r.custom_stale, r.custom_sla, r.custom_reports)
                for r in q.order_by(Pref.id)]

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
        """Whether `uid` is on the scan, late-scan and SLA recipient lists of the project."""
        from models import User
        from services.analytics import _get_product_contacts
        from services.notification_service import NotificationService
        self.db.session.expire_all()
        email = self.db.session.get(User, uid).email
        lists = (NotificationService._resolve_recipients(self.db.session, self.project),
                 _get_product_contacts(None, self.project.id, kind='stale'),
                 _get_product_contacts(None, self.project.id, kind='sla'))
        return tuple(email in [person['email'] for person in people] for people in lists)

    def _audit(self, action='notification_pref_changed'):
        from models.dashboard import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).filter_by(action=action).order_by(AuditLog.id).all()

    # -- off and on --------------------------------------------------------------------------------------------

    def test_off_without_a_row_creates_one_and_the_other_readers_do_not_change(self):
        before = self._readers('pref-a')
        self.assertEqual(before, (True, True, True))
        self.assertIn('pref-a@example.invalid', self._emails())
        response = self._post('pref-a', NO_REPORTS)
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith('/profile/#email-notifications'))
        self.assertEqual(self._rows('pref-a'), [(None, 'custom', True, True, True, False)])
        recipients = self._recipients()
        self.assertNotIn('pref-a@example.invalid', recipients['emails'])
        self.assertIn({'email': 'pref-a@example.invalid', 'reason': 'reports_off'}, recipients['skipped'])
        self.assertEqual(self._readers('pref-a'), before)
        # The other owner is untouched.
        self.assertIn('pref-b@example.invalid', recipients['emails'])
        self.assertEqual(self._rows('pref-b'), [])

    def test_off_on_a_global_or_watch_row_keeps_the_other_kinds(self):
        for level in ('global', 'watch'):
            with self.subTest(level=level):
                from models.native import NativeUserNotificationPref as Pref
                self.db.session.query(Pref).delete()
                self.db.session.commit()
                self._add_pref('pref-a', None, level=level)
                before = self._readers('pref-a')
                self._post('pref-a', NO_REPORTS)
                self.assertEqual(self._rows('pref-a'), [(None, 'custom', True, True, True, False)])
                self.assertNotIn('pref-a@example.invalid', self._emails())
                self.assertEqual(self._readers('pref-a'), before)
                self.assertEqual(before, (True, True, True))

    def test_off_and_on_on_a_custom_row_change_only_reports(self):
        self._add_pref('pref-a', None, level='custom', custom_scan=False, custom_stale=False, custom_reports=True)
        before = self._readers('pref-a')
        self.assertEqual(before, (False, False, True))
        self._post('pref-a', ['sla'])
        self.assertEqual(self._rows('pref-a'), [(None, 'custom', False, False, True, False)])
        self.assertNotIn('pref-a@example.invalid', self._emails())
        self.assertEqual(self._readers('pref-a'), before)
        self._post('pref-a', ['sla', 'reports'])
        self.assertEqual(self._rows('pref-a'), [(None, 'custom', False, False, True, True)])
        self.assertIn('pref-a@example.invalid', self._emails())
        self.assertEqual(self._readers('pref-a'), before)

    def test_on_with_no_row_writes_nothing(self):
        self._post('pref-a', (), level='global')
        self.assertEqual(self._rows('pref-a'), [])
        self.assertEqual(self._audit(), [])

    def test_the_failed_schedule_mail_goes_nowhere_after_off(self):
        """`creator_email` reads the same rule (the creator is pref-a)."""
        from services import scan_report_schedule_service as service
        self.assertEqual(service.creator_email(self.db.session, self.schedule), 'pref-a@example.invalid')
        self._post('pref-a', NO_REPORTS)
        self.db.session.expire_all()
        self.assertIsNone(service.creator_email(self.db.session, self.schedule))

    # -- project rows ------------------------------------------------------------------------------------------

    def test_the_general_setting_never_writes_a_projects_own_row_and_that_row_wins(self):
        self._add_pref('pref-a', self.project.id, level='custom', custom_reports=False)
        self._add_pref('pref-a', self.project2.id, level='disabled')
        project_rows = self._rows('pref-a')
        self.assertNotIn('pref-a@example.invalid', self._emails())
        self._post('pref-a', NO_REPORTS)
        self._post('pref-a', EVERYTHING)
        self.assertEqual([row for row in self._rows('pref-a') if row[0] is not None], project_rows)
        self.assertNotIn('pref-a@example.invalid', self._emails())

    def test_a_project_row_that_turns_reports_on_wins_too(self):
        self._add_pref('pref-a', self.project.id, level='custom', custom_reports=True)
        self._post('pref-a', NO_REPORTS)
        self.assertIn('pref-a@example.invalid', self._emails())

    # -- who, CSRF, audit --------------------------------------------------------------------------------------

    def test_no_user_id_parameter_exists_so_another_persons_preference_cannot_change(self):
        self._add_pref('pref-b', None, level='global')
        before = self._rows('pref-b')
        self._post('pref-a', NO_REPORTS, user_id='pref-b', user='pref-b', id='pref-b', target='pref-b')
        self.assertEqual(self._rows('pref-b'), before)
        self.assertEqual(self._rows('pref-a'), [(None, 'custom', True, True, True, False)])
        import inspect
        from routes import preferences
        self.assertEqual(list(inspect.signature(preferences.save_email_notifications).parameters), [])

    def test_a_signed_out_request_changes_nothing(self):
        response = self.app.test_client().post(URL, data={'level': 'disabled'})
        self.assertIn(response.status_code, (301, 302, 401, 403))
        self.assertEqual(self._rows('pref-a'), [])

    def test_the_write_needs_a_csrf_token(self):
        self.app.config['WTF_CSRF_ENABLED'] = True
        client = self._client('pref-a')
        self.assertEqual(client.post(URL, data={'level': 'disabled'}).status_code, 400)
        self.assertEqual(self._rows('pref-a'), [])
        self.assertEqual(self._audit(), [])

    def test_the_audit_row_names_the_person_and_no_address(self):
        self._post('pref-a', NO_REPORTS)
        rows = self._audit()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row.user_id, row.actor_type, row.target_type, row.target_id),
                         ('pref-a', 'human', 'user', 'pref-a'))
        self.assertEqual(row.detail, 'scope=global level=custom kinds=scan,stale,sla')
        self._post('pref-a', EVERYTHING)
        rows = self._audit()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1].detail, 'scope=global level=custom kinds=scan,stale,sla,reports')

    def test_repeating_the_same_choice_writes_no_second_audit_row(self):
        self._post('pref-a', NO_REPORTS)
        self._post('pref-a', NO_REPORTS)
        self.assertEqual(len(self._audit()), 1)

    def test_the_audit_row_and_the_preference_commit_together(self):
        """A failing audit write rolls the preference back."""
        from unittest.mock import patch
        from models import User
        from services import notification_pref_service as service
        user = self.db.session.get(User, 'pref-a')
        with patch('utils.audit.log_action', side_effect=RuntimeError('audit down')):
            with self.assertRaises(RuntimeError):
                service.set_global(user, 'custom', NO_REPORTS)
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
