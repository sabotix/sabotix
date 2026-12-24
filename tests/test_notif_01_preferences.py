"""NOTIF-01: a person's own e-mail notification settings: the rule, the writer, migration 275, the routes, the page.

PostgreSQL (`pg_support`), the real app. Who is on which recipient list is `test_notif_01_recipients.py`.
"""
import os
import re
import sys
import unittest

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support, sql_counter  # noqa: E402

GENERAL = '/preferences/email-notifications'
PROJECT = '/preferences/email-notifications/project'
ALL_KINDS = ('scan', 'stale', 'sla', 'reports')


class _Case(unittest.TestCase):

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
        self.addCleanup(self._close)
        db.create_all()
        self.app.config['SETTINGS_SERVICE'].set('DEFAULT_LOCALE', 'en')
        from models import User
        from models.native import NativeProduct, NativeProject, NativeProjectMember, NativeUserNotificationPref
        self.Pref = NativeUserNotificationPref
        s = db.session
        for uid, role in (('dev', 'user'), ('other', 'user'), ('boss', 'admin'), ('mgr', 'manager')):
            user = User(uid, uid.title(), f'{uid}@example.invalid')
            user.role, user.locale, user.whats_new_dismissed_version = role, 'en', '99.0.0'
            s.add(user)
        portfolio = NativeProduct(name='notif-portfolio')
        s.add(portfolio)
        s.flush()
        projects = [NativeProject(name=name, prod_type_id=portfolio.id)
                    for name in ('notif-mine', 'notif-second', 'notif-foreign')]
        s.add_all(projects)
        s.flush()
        self.mine, self.second, self.foreign = [p.id for p in projects]
        for project_id in (self.mine, self.second):
            s.add(NativeProjectMember(product_id=project_id, user_id='dev', access_level='developer'))
        s.commit()

    def _close(self):
        self.db.session.remove()
        self.ctx.pop()

    def user(self, uid='dev'):
        from models import User
        return self.db.session.get(User, uid)

    def client(self, uid='dev'):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return client

    def pref(self, uid, project_id, level, **flags):
        row = self.Pref(user_id=uid, product_id=project_id, level=level, **flags)
        self.db.session.add(row)
        self.db.session.commit()
        return row.id

    def rows(self, uid='dev'):
        """[(project id, level, the ticked kinds)] as stored, oldest first."""
        self.db.session.expire_all()
        return [(r.product_id, r.level, tuple(k for k in ALL_KINDS if getattr(r, f'custom_{k}')))
                for r in self.db.session.query(self.Pref).filter_by(user_id=uid).order_by(self.Pref.id)]

    def audit(self):
        from models.dashboard import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).filter_by(action='notification_pref_changed').order_by(AuditLog.id).all()


class RuleTest(_Case):

    def test_allows(self):
        from services.notification_pref_service import KINDS, allows
        self.assertEqual(KINDS, ALL_KINDS)
        only_sla = self.Pref(level='custom', custom_scan=False, custom_stale=False, custom_sla=True,
                             custom_reports=False)
        nothing = self.Pref(level='custom', custom_scan=False, custom_stale=False, custom_sla=False,
                            custom_reports=False)
        for kind in KINDS + (None,):
            with self.subTest(kind=kind):
                self.assertTrue(allows(None, kind))
                self.assertFalse(allows(self.Pref(level='disabled', custom_scan=True, custom_stale=True,
                                                  custom_sla=True, custom_reports=True), kind))
                for level in ('global', 'watch', 'something-old'):
                    self.assertTrue(allows(self.Pref(level=level, custom_scan=False, custom_stale=False,
                                                     custom_sla=False, custom_reports=False), kind))
                self.assertEqual(allows(only_sla, kind), kind in ('sla', None))
                self.assertEqual(allows(nothing, kind), kind is None)
        with self.assertRaises(ValueError):
            allows(None, 'scans')

    def test_effective_prefs_takes_the_project_row_over_the_general_one_in_one_query(self):
        from services.notification_pref_service import effective_prefs
        self.pref('dev', None, 'disabled')
        self.pref('dev', self.mine, 'watch')
        self.pref('other', None, 'custom', custom_scan=False)
        ids = ['dev', 'other', 'boss']
        with sql_counter.statements(self.db.engine) as seen:
            on_mine = {uid: p.level for uid, p in effective_prefs(self.db.session, ids, self.mine).items()}
        self.assertEqual(len([s for s in seen if 'n_user_notification_pref' in s]), 1, seen)
        self.assertEqual(on_mine, {'dev': 'watch', 'other': 'custom'})
        for project_id in (self.second, None):
            chosen = effective_prefs(self.db.session, ids, project_id)
            self.assertEqual({uid: p.level for uid, p in chosen.items()}, {'dev': 'disabled', 'other': 'custom'})
        self.assertEqual(effective_prefs(self.db.session, [], self.mine), {})


class WriterTest(_Case):

    def test_general_levels(self):
        from services import notification_pref_service as service
        self.assertFalse(service.set_global(self.user(), 'global'))
        self.assertEqual((self.rows(), self.audit()), ([], []))
        self.assertTrue(service.set_global(self.user(), 'custom', ['reports', 'scan']))
        self.assertEqual(self.rows(), [(None, 'custom', ('scan', 'reports'))])
        self.assertFalse(service.set_global(self.user(), 'custom', ['scan', 'reports']))
        self.assertTrue(service.set_global(self.user(), 'disabled', ['scan']))
        self.assertEqual(self.rows(), [(None, 'disabled', ALL_KINDS)])
        self.assertFalse(service.set_global(self.user(), 'disabled'))
        self.assertTrue(service.set_global(self.user(), 'global'))
        self.assertEqual(self.rows(), [(None, 'global', ALL_KINDS)])
        self.assertEqual([row.detail for row in self.audit()],
                         ['scope=global level=custom kinds=scan,reports', 'scope=global level=disabled kinds=-',
                          'scope=global level=global kinds=-'])

    def test_custom_with_everything_is_custom_and_with_nothing_is_allowed(self):
        from services import notification_pref_service as service
        self.assertTrue(service.set_global(self.user(), 'custom', ALL_KINDS))
        self.assertEqual(self.rows(), [(None, 'custom', ALL_KINDS)])
        self.assertTrue(service.set_global(self.user(), 'custom', []))
        self.assertEqual(self.rows(), [(None, 'custom', ())])
        self.assertTrue(self.audit()[-1].detail.endswith('kinds=none'))

    def test_a_watch_general_row_already_means_all(self):
        from services import notification_pref_service as service
        self.pref('dev', None, 'watch')
        self.assertFalse(service.set_global(self.user(), 'global'))
        self.assertEqual(self.audit(), [])

    def test_unknown_values_are_refused_and_write_nothing(self):
        from services import notification_pref_service as service
        for level, kinds in (('watch', []), ('', []), (None, []), ('custom', ['scan', 'chat']), ('global', ['x'])):
            with self.subTest(level=level, kinds=kinds), self.assertRaises(ValueError):
                service.set_global(self.user(), level, kinds)
        for level, kinds in (('all', []), (None, []), ('watch', ['x'])):
            with self.subTest(project=True, level=level), self.assertRaises(ValueError):
                service.set_project(self.user(), self.mine, level, kinds)
        self.assertEqual((self.rows(), self.audit()), ([], []))

    def test_a_project_setting_and_its_removal(self):
        from services import notification_pref_service as service
        self.assertFalse(service.set_project(self.user(), self.mine, 'global'))
        self.assertTrue(service.set_project(self.user(), self.mine, 'watch'))
        self.assertFalse(service.set_project(self.user(), self.mine, 'watch'))
        self.assertEqual(self.rows(), [(self.mine, 'watch', ALL_KINDS)])
        self.assertTrue(service.set_project(self.user(), self.mine, 'custom', ['sla']))
        self.assertEqual(self.rows(), [(self.mine, 'custom', ('sla',))])
        self.assertTrue(service.set_project(self.user(), self.mine, 'global'))
        self.assertEqual(self.rows(), [])
        self.assertEqual([row.detail for row in self.audit()],
                         [f'scope=project:{self.mine} level=watch kinds=-',
                          f'scope=project:{self.mine} level=custom kinds=sla',
                          f'scope=project:{self.mine} level=global kinds=-'])

    def test_a_project_without_a_grant_is_unknown_but_an_old_row_can_go(self):
        from services import notification_pref_service as service
        for project_id in (self.foreign, 999999):
            for level in ('watch', 'custom', 'disabled', 'global'):
                with self.subTest(project=project_id, level=level), self.assertRaises(service.UnknownProject):
                    service.set_project(self.user(), project_id, level)
        self.assertEqual((self.rows(), self.audit()), ([], []))
        self.pref('dev', self.foreign, 'watch')
        with self.assertRaises(service.UnknownProject):
            service.set_project(self.user(), self.foreign, 'disabled')
        self.assertEqual(self.rows(), [(self.foreign, 'watch', ALL_KINDS)])
        self.assertTrue(service.set_project(self.user(), self.foreign, 'global'))
        self.assertEqual(self.rows(), [])
        # An administrator needs no grant, but the project must exist.
        self.assertTrue(service.set_project(self.user('boss'), self.foreign, 'disabled'))
        with self.assertRaises(service.UnknownProject):
            service.set_project(self.user('boss'), 999999, 'disabled')

    def test_twin_rows_of_one_scope_become_one(self):
        from services import notification_pref_service as service
        for project_id in (None, self.mine):
            self.pref('dev', project_id, 'global')
            self.pref('dev', project_id, 'disabled')
        self.pref('dev', self.second, 'disabled')
        # The readers follow the newest of two.
        self.assertEqual(service.effective_prefs(self.db.session, ['dev'], self.mine)['dev'].level, 'disabled')
        self.assertEqual(service.settings_of(self.user()).general.level, 'disabled')
        service.set_global(self.user(), 'custom', ['scan'])
        service.set_project(self.user(), self.mine, 'watch')
        self.assertCountEqual(self.rows(), [(None, 'custom', ('scan',)), (self.mine, 'watch', ALL_KINDS),
                                            (self.second, 'disabled', ALL_KINDS)])
        self.pref('dev', self.mine, 'disabled')
        service.set_project(self.user(), self.mine, 'global')
        self.assertNotIn(self.mine, [row[0] for row in self.rows()])

    def test_nobody_elses_row_moves(self):
        from services import notification_pref_service as service
        self.pref('other', None, 'custom', custom_scan=False)
        self.pref('other', self.mine, 'disabled')
        before = self.rows('other')
        service.set_global(self.user(), 'disabled')
        service.set_project(self.user(), self.mine, 'disabled')
        service.set_project(self.user(), self.mine, 'global')
        self.assertEqual(self.rows('other'), before)

    def test_a_failing_audit_write_rolls_the_project_setting_back(self):
        from unittest.mock import patch
        from services import notification_pref_service as service
        user = self.user()
        with patch('utils.audit.log_action', side_effect=RuntimeError('audit down')):
            with self.assertRaises(RuntimeError):
                service.set_project(user, self.mine, 'disabled')
        self.assertEqual(self.rows(), [])


class MigrationTest(_Case):

    NAME = '275_notification_pref_sla'

    def _old_shape(self):
        self.db.session.remove()
        with self.db.engine.begin() as conn:
            conn.execute(text('ALTER TABLE n_user_notification_pref DROP COLUMN IF EXISTS custom_sla'))

    def _insert(self, uid, level, scan, stale, reports):
        with self.db.engine.begin() as conn:            # the previous release's INSERT: it never names custom_sla
            conn.execute(text('INSERT INTO n_user_notification_pref (user_id, level, custom_scan, custom_stale, '
                              'custom_reports) VALUES (:u, :l, :sc, :st, :r)'),
                         {'u': uid, 'l': level, 'sc': scan, 'st': stale, 'r': reports})

    def test_it_adds_the_column_and_keeps_late_scan_mail_on_once(self):
        from services.migration_service import _migrate_275_notification_pref_sla as migrate
        self._old_shape()
        self._insert('dev', 'custom', True, False, False)
        self._insert('other', 'custom', False, True, True)
        self._insert('boss', 'disabled', False, False, False)
        self.assertTrue(migrate(self.app))
        self.assertEqual(self.rows('dev'), [(None, 'custom', ('scan', 'stale', 'sla'))])
        self.assertEqual(self.rows('other'), [(None, 'custom', ('stale', 'sla', 'reports'))])
        self.assertEqual(self.rows('boss'), [(None, 'disabled', ('sla',))])
        with self.db.engine.connect() as conn:
            column = conn.execute(text(
                "SELECT data_type, is_nullable, column_default FROM information_schema.columns WHERE table_schema = "
                "current_schema() AND table_name = 'n_user_notification_pref' AND column_name = 'custom_sla'")).one()
        self.assertEqual(tuple(column), ('boolean', 'NO', 'true'))
        # The old pod still inserts without the column.
        self._insert('mgr', 'custom', True, True, True)
        self.assertEqual(self.rows('mgr'), [(None, 'custom', ALL_KINDS)])

        # A person's own later choice survives a second run, which takes no lock and writes nothing.
        from services import notification_pref_service as service
        service.set_global(self.user(), 'custom', ['scan'])
        self.db.session.remove()
        with sql_counter.statements(self.db.engine) as seen:
            self.assertFalse(migrate(self.app))
        self.assertFalse([s for s in seen if not s.lstrip().upper().startswith('SELECT')], seen)
        self.assertEqual(self.rows('dev'), [(None, 'custom', ('scan',))])

    def test_a_built_schema_needs_nothing_and_keeps_its_rows(self):
        from services.migration_service import _migrate_275_notification_pref_sla as migrate
        self.pref('dev', None, 'custom', custom_stale=False)
        self.db.session.remove()
        self.assertFalse(migrate(self.app))
        self.assertEqual(self.rows(), [(None, 'custom', ('scan', 'sla', 'reports'))])

    def test_it_is_listed_and_recorded_once(self):
        import inspect
        from services import migration_service
        source = inspect.getsource(migration_service)
        self.assertEqual(source.count(f"('{self.NAME}', _migrate_{self.NAME})"), 1)
        migration_service.run_migrations(self.app)
        with self.db.engine.connect() as conn:
            recorded = conn.execute(text("SELECT count(*) FROM migration_history WHERE name = :n"),
                                    {'n': self.NAME}).scalar()
        self.assertEqual(recorded, 1)


class RouteTest(_Case):

    def test_the_general_form(self):
        client = self.client()
        response = client.post(GENERAL, data={'level': 'custom', 'kinds': ['scan', 'sla'], 'user_id': 'other'})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith('/profile/#email-notifications'))
        self.assertEqual(self.rows(), [(None, 'custom', ('scan', 'sla'))])
        self.assertEqual(self.rows('other'), [])
        self.assertEqual(self.audit()[0].user_id, 'dev')
        for data in ({}, {'level': 'watch'}, {'level': 'custom', 'kinds': ['nope']}):
            self.assertEqual(client.post(GENERAL, data=data).status_code, 400, data)
        self.assertEqual(self.rows(), [(None, 'custom', ('scan', 'sla'))])

    def test_the_project_form(self):
        client = self.client()
        response = client.post(PROJECT, data={'project_id': self.mine, 'level': 'disabled'})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith('/profile/#email-notifications'))
        self.assertEqual(self.rows(), [(self.mine, 'disabled', ALL_KINDS)])
        self.assertEqual(client.post(PROJECT, data={'project_id': self.mine, 'level': 'x'}).status_code, 400)
        for project_id in (self.foreign, 999999, '', 'abc', '-1', '9' * 30):
            self.assertEqual(client.post(PROJECT, data={'project_id': project_id, 'level': 'disabled'}).status_code,
                             404, project_id)
        self.assertEqual(self.rows(), [(self.mine, 'disabled', ALL_KINDS)])
        client.post(PROJECT, data={'project_id': self.mine, 'level': 'global'})
        self.assertEqual(self.rows(), [])

    def test_the_old_address_is_gone_and_signing_in_and_csrf_are_needed(self):
        self.assertIn(self.client().post('/preferences/report-emails').status_code, (404, 405))
        self.app.config['WTF_CSRF_ENABLED'] = True
        for path in (GENERAL, PROJECT):
            data = {'level': 'disabled', 'project_id': self.mine}
            self.assertEqual(self.client().post(path, data=data).status_code, 400, path)
        self.app.config['WTF_CSRF_ENABLED'] = False
        for path in (GENERAL, PROJECT):
            self.assertIn(self.app.test_client().post(path, data=data).status_code, (301, 302, 401, 403), path)
        self.assertEqual(self.rows(), [])

    def test_a_demo_visitor_changes_nothing(self):
        from unittest.mock import patch
        with patch.dict(os.environ, {'DEMO_SHARED_ACCOUNT': 'mgr@example.invalid'}):
            for path in (GENERAL, PROJECT):
                self.client('mgr').post(path, data={'level': 'disabled', 'project_id': self.mine})
        self.assertEqual((self.rows('mgr'), self.audit()), ([], []))


class PageTest(_Case):

    def page(self, uid='dev', query=''):
        response = self.client(uid).get('/profile/' + query)
        self.assertEqual(response.status_code, 200)
        page = response.get_data(as_text=True)
        return page[page.index('id="email-notifications"'):page.index('id="hints"')]

    def form(self, card, which):
        return re.search(r'<form(?:(?!<form).)*data-notification-form="%s".*?</form>' % which, card, re.S).group(0)

    def checked(self, form, name):
        return [re.search(r'value="([^"]+)"', tag).group(1) for tag in re.findall(r'<input[^>]*>', form)
                if f'name="{name}"' in tag and ' checked' in tag]

    def test_a_new_person_sees_all_and_no_project_setting(self):
        card = self.page()
        self.assertIn('id="report-emails"', card)                   # the old address still lands here
        self.assertEqual(self.checked(self.form(card, 'general'), 'level'), ['global'])
        self.assertEqual(self.checked(self.form(card, 'general'), 'kinds'), list(ALL_KINDS))
        self.assertIn('data-notification-no-projects', card)
        self.assertIn('data-notifications-always', card)
        self.assertNotIn('<fieldset', card)
        self.assertNotIn('multiple', card)
        # Nothing is preselected for a project, and only the person's own ones are offered.
        project_form = self.form(card, 'project')
        self.assertEqual(self.checked(project_form, 'level'), [])
        self.assertIn('notif-second', project_form)
        self.assertNotIn('notif-foreign', card)

    def test_every_control_has_a_label(self):
        card = self.page()
        for tag in re.findall(r'<input[^>]*type="(?:radio|checkbox)"[^>]*>', card):
            control = re.search(r'id="([^"]+)"', tag).group(1)
            self.assertEqual(card.count(f'for="{control}"'), 1, control)
            self.assertEqual(card.count(f'id="{control}"'), 1, control)

    def test_the_stored_settings_are_shown(self):
        self.pref('dev', None, 'custom', custom_scan=False, custom_sla=False)
        self.pref('dev', self.mine, 'custom', custom_stale=False, custom_sla=False, custom_reports=False)
        self.pref('dev', self.second, 'disabled')
        self.pref('dev', self.foreign, 'watch')                      # no grant: not named, but removable
        card = self.page()
        self.assertEqual(self.checked(self.form(card, 'general'), 'level'), ['custom'])
        self.assertEqual(self.checked(self.form(card, 'general'), 'kinds'), ['stale', 'reports'])
        listed = re.search(r'data-notification-projects>(.*?)</ul>', card, re.S).group(1)
        rows = listed.split('</li>')
        self.assertIn('notif-mine', rows[0])
        self.assertIn('Scan results', rows[0])
        self.assertNotIn('Reports', rows[0])
        self.assertIn('notif-second', rows[1])
        self.assertIn('Off', rows[1])
        self.assertIn(f'#{self.foreign}', rows[2])
        self.assertNotIn('notif-foreign', card)
        self.assertNotIn('notify_project', rows[2])
        self.assertEqual(listed.count('name="level" value="global"'), 3)

    def test_notify_project_opens_the_form_filled_in(self):
        self.pref('dev', self.mine, 'custom', custom_scan=False)
        form = self.form(self.page(query=f'?notify_project={self.mine}'), 'project')
        self.assertRegex(form, r'<option value="%d"[^>]* selected>' % self.mine)
        self.assertEqual(self.checked(form, 'level'), ['custom'])
        self.assertEqual(self.checked(form, 'kinds'), ['stale', 'sla', 'reports'])
        form = self.form(self.page(query=f'?notify_project={self.second}'), 'project')
        self.assertEqual(self.checked(form, 'level'), ['global'])
        for ignored in (self.foreign, 999999, 'abc'):
            card = self.page(query=f'?notify_project={ignored}')
            self.assertNotIn('notif-foreign', card)
            self.assertEqual(self.checked(self.form(card, 'project'), 'level'), [])

    def test_a_manager_sees_the_reports_choice_only(self):
        self.pref('mgr', None, 'custom', custom_scan=False)
        card = self.page('mgr')
        self.assertIn('data-notifications-reports-only', card)
        self.assertNotIn('data-notification-form="project"', card)
        boxes = [tag for tag in re.findall(r'<input[^>]*name="kinds"[^>]*>', card) if 'type="checkbox"' in tag]
        self.assertEqual(len(boxes), 1)
        self.assertIn('value="reports"', boxes[0])
        # The kinds that are not shown go back as they are, so saving here loses nothing if the role changes.
        hidden = re.findall(r'<input type="hidden" name="kinds" value="(\w+)">', card)
        self.assertEqual(hidden, ['stale', 'sla'])

    def test_a_person_without_a_project_gets_a_sentence_instead_of_a_picker(self):
        card = self.page('other')
        self.assertIn('data-notification-no-access', card)
        self.assertNotIn('data-status-band', card)               # a band is a notice about the installation
        self.assertNotIn('data-notification-form="project"', card)

    def test_the_project_page_links_to_the_setting_except_for_a_manager(self):
        link = f'/profile/?notify_project={self.mine}#email-notifications'
        for uid, shown in (('dev', True), ('boss', True), ('mgr', False)):
            with self.subTest(uid=uid):
                page = self.client(uid).get(f'/project/{self.mine}', follow_redirects=True).get_data(as_text=True)
                self.assertEqual(link in page, shown)
                self.assertEqual('data-project-notifications-link' in page, shown)

    def test_the_turkish_page(self):
        self.user().locale = 'tr'
        self.db.session.commit()
        self.assertIn('E-posta bildirimleri', self.page())


if __name__ == '__main__':
    unittest.main()
