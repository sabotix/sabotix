"""RPT-04 part 3: the scan report schedule routes, form, list and entry points.

PostgreSQL (`pg_support`), the real app, real grants (the RPT-01 route tests' world). What is checked:

* K1: admin, sec_admin and a project's owners (a project grant or a portfolio grant) open the form, create, edit,
  turn on and off and delete; a maintainer, developer, viewer, a user with no grant and the owner of another project
  do none of it (the app's redirect on the form, 404 on a schedule's own routes as for a missing one, review 088), on
  every endpoint, and nothing changes. The list shows an owner their own
  projects' schedules only; without an owner grant it is empty, and an empty scope reads nothing.
* The environment must belong to the project in the URL (404), and a schedule whose environment moved to another
  project is not editable (404).
* Every write needs a CSRF token, goes through the service and is audited with the person as actor; create answers
  303 to the list. A refusal (a second weekly schedule, a single run) shows on the form with the choices kept.
* The time the pages state is the timetable's (`send_time()`, which reads `clock()` once the job is registered).
* The report list and page name a scheduled report's schedule; the project page offers Schedule to an owner only.
* Run now (plan 3.3 item 7): the same K1 matrix and CSRF; the queued row names the person, `origin='scheduled'` and the
  schedule; the slot does not move; the request form's pending limit and rate limit apply (one shared bucket); a
  schedule the dispatch would refuse (environment moved, scanner deleted) is refused with the dispatch's reason.
* An `unchanged` report: the list's chip, the detail page's band linking the previous ready report of the schedule,
  no download; a scheduled report's page lists the addresses its e-mail went to.
"""
import datetime as dt
import html
import os
import re
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support  # noqa: E402

ALLOWED = ('rpt-admin', 'rpt-secadmin', 'rpt-owner', 'rpt-po-owner')
DENIED = ('rpt-maint', 'rpt-dev', 'rpt-viewer', 'rpt-stranger', 'rpt-owner2')


def _escaped(text):
    """`text` as Jinja prints a plain string (a flash): markupsafe's escaping, `'` as `&#39;`."""
    from markupsafe import escape
    return str(escape(text))


class _Base(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, SESSION_PROTECTION=None)
        cache = self.app.config.get('CACHE')
        if cache:
            cache.clear()
        with self.app.app_context():
            from models import db
            self.app.config['SETTINGS_SERVICE'].set('DEFAULT_LOCALE', 'en')
            self.world(db)

    def tearDown(self):
        with self.app.app_context():
            from models import db
            db.session.remove()

    # -- data ----------------------------------------------------------------------------------------------------

    def world(self, db):
        """Two portfolios. P1 (portfolio 1) has environments E1 and E1b, P2 (portfolio 2) has E2; a Fortify stream on
        E1 and E2. Grants on P1: owner, maintainer, developer, viewer; an owner of portfolio 1; an owner of P2. One
        weekly schedule on E1 (S1, made by the P1 owner) and one on E2 (S2, made by the P2 owner)."""
        from models.dashboard import User
        from models.native import (NativeEnvironment, NativeProduct, NativeProductMember, NativeProject,
                                   NativeProjectMember, NativeScanTool, NativeTest)
        from services import scan_report_schedule_service as schedules
        s = db.session
        for uid, role in (('rpt-admin', 'admin'), ('rpt-secadmin', 'sec_admin'), ('rpt-owner', 'user'),
                          ('rpt-po-owner', 'po'), ('rpt-maint', 'user'), ('rpt-dev', 'user'),
                          ('rpt-viewer', 'user'), ('rpt-stranger', 'user'), ('rpt-owner2', 'user')):
            user = User(id=uid, name=uid.replace('-', ' ').title(), email=f'{uid}@example.com')
            user.role = role
            user.locale = 'en'
            s.add(user)
        portfolio1, portfolio2 = NativeProduct(name='rpt-portfolio-1'), NativeProduct(name='rpt-portfolio-2')
        s.add_all([portfolio1, portfolio2])
        s.flush()
        p1 = NativeProject(name='rpt-project-one', prod_type_id=portfolio1.id)
        p2 = NativeProject(name='rpt-project-two', prod_type_id=portfolio2.id)
        s.add_all([p1, p2])
        s.flush()
        e1 = NativeEnvironment(name='Release', product_id=p1.id, project_id=None)
        e1b = NativeEnvironment(name='Staging', product_id=p1.id, project_id=None)
        e2 = NativeEnvironment(name='Other Release', product_id=p2.id, project_id=None)
        s.add_all([e1, e1b, e2])
        s.flush()
        tool = NativeScanTool(name='Fortify Scan', category='sast')
        s.add(tool)
        s.flush()
        for env in (e1, e2):
            s.add(NativeTest(environment_id=env.id, scan_tool_id=tool.id, title='Fortify Scan',
                             branch_tag='release/1.0', scan_date=dt.date(2026, 10, 1)))
        for uid, level in (('rpt-owner', 'owner'), ('rpt-maint', 'maintainer'), ('rpt-dev', 'developer'),
                           ('rpt-viewer', 'viewer')):
            s.add(NativeProjectMember(product_id=p1.id, user_id=uid, access_level=level))
        s.add(NativeProductMember(product_type_id=portfolio1.id, user_id='rpt-po-owner', access_level='owner'))
        s.add(NativeProjectMember(product_id=p2.id, user_id='rpt-owner2', access_level='owner'))
        s.commit()
        self.p1, self.p2 = p1.id, p2.id
        self.e1, self.e1b, self.e2 = e1.id, e1b.id, e2.id
        self.tool = tool.id
        now = dt.datetime(2026, 10, 5, 6, 0, tzinfo=dt.timezone.utc)
        self.s1 = schedules.create({'environment_id': e1.id, 'cadence': 'weekly', 'weekday': '0', 'language': 'en'},
                                   s.get(User, 'rpt-owner'), now=now).id
        self.s2 = schedules.create({'environment_id': e2.id, 'cadence': 'weekly', 'weekday': '0', 'language': 'en'},
                                   s.get(User, 'rpt-owner2'), now=now).id

    def client_as(self, uid):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return client

    def form(self, environment_id=None, **overrides):
        data = {'environment_id': str(environment_id or self.e1), 'cadence': 'monthly', 'weekday': '0',
                'day_of_month': '1', 'run': 'latest', 'states': ['open', 'fixed'], 'min_severity': 'Low',
                'detail': '1', 'language': 'en', 'classification': '', 'prepared_for': 'ACME', 'title': ''}
        data.update(overrides)
        return data

    def new_url(self, project_id=None):
        return f'/reports/scan/project/{project_id or self.p1}/schedules/new'

    def schedule(self, schedule_id):
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReportSchedule
            row = db.session.get(NativeScanReportSchedule, schedule_id)
            if row is None:
                return None
            return {'enabled': row.enabled, 'cadence': row.cadence, 'weekday': row.weekday,
                    'day_of_month': row.day_of_month, 'options': dict(row.options), 'project_id': row.project_id,
                    'environment_id': row.environment_id, 'created_by_id': row.created_by_id}

    def count_schedules(self):
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReportSchedule
            return db.session.query(NativeScanReportSchedule).count()

    def audits(self, action):
        with self.app.app_context():
            from models import db
            from models.dashboard import AuditLog
            return [(a.actor_type, a.user_id, a.target_type, a.target_id)
                    for a in db.session.query(AuditLog).filter(AuditLog.action == action).order_by(AuditLog.id)]

    def assertDenied(self, response):
        """The app's usual answer to a missing grant: a redirect to the dashboard with a flash."""
        from urllib.parse import urlparse
        self.assertEqual(response.status_code, 302, response.status_code)
        self.assertEqual(urlparse(response.headers['Location']).path, '/', response.headers['Location'])

    def assertHidden(self, response):
        """Review 088: a report or schedule the caller may not open answers exactly as a missing one, 404."""
        self.assertEqual(response.status_code, 404, response.status_code)


# -- K1 ---------------------------------------------------------------------------------------------------------

class ScheduleAccessTest(_Base):

    def test_admin_sec_admin_and_owners_reach_every_endpoint(self):
        for uid in ALLOWED:
            with self.subTest(user=uid):
                client = self.client_as(uid)
                self.assertEqual(client.get(self.new_url()).status_code, 200)
                self.assertEqual(client.get(f'{self.new_url()}?environment_id={self.e1}').status_code, 200)
                posted = client.post(self.new_url(), data=self.form())
                self.assertEqual(posted.status_code, 303, posted.get_data(as_text=True)[:500])
                self.assertTrue(posted.headers['Location'].endswith('/reports/scan/schedules'))
                with self.app.app_context():
                    from models import db
                    from models.native import NativeScanReportSchedule
                    created = (db.session.query(NativeScanReportSchedule.id)
                               .filter_by(environment_id=self.e1, cadence='monthly').scalar())
                self.assertEqual(client.get(f'/reports/scan/schedules/{self.s1}/edit').status_code, 200)
                edited = client.post(f'/reports/scan/schedules/{self.s1}/edit', data=self.form(cadence='weekly',
                                                                                               weekday='2'))
                self.assertEqual(edited.status_code, 303, edited.get_data(as_text=True)[:500])
                self.assertEqual(self.schedule(self.s1)['weekday'], 2)
                self.assertEqual(client.post(f'/reports/scan/schedules/{self.s1}/disable').status_code, 303)
                self.assertFalse(self.schedule(self.s1)['enabled'])
                self.assertEqual(client.post(f'/reports/scan/schedules/{self.s1}/enable').status_code, 303)
                self.assertTrue(self.schedule(self.s1)['enabled'])
                self.assertEqual(client.post(f'/reports/scan/schedules/{created}/delete').status_code, 303)
                self.assertIsNone(self.schedule(created))
                self.assertEqual(client.get('/reports/scan/schedules').status_code, 200)

    def test_maintainer_developer_viewer_and_strangers_reach_none(self):
        before, s1 = self.count_schedules(), self.schedule(self.s1)
        for uid in DENIED:
            with self.subTest(user=uid):
                client = self.client_as(uid)
                self.assertDenied(client.get(self.new_url()))
                self.assertDenied(client.get(f'{self.new_url()}?environment_id={self.e1}'))
                self.assertDenied(client.post(self.new_url(), data=self.form()))
                self.assertHidden(client.get(f'/reports/scan/schedules/{self.s1}/edit'))
                self.assertHidden(client.post(f'/reports/scan/schedules/{self.s1}/edit',
                                              data=self.form(cadence='weekly', weekday='3')))
                self.assertHidden(client.post(f'/reports/scan/schedules/{self.s1}/disable'))
                self.assertHidden(client.post(f'/reports/scan/schedules/{self.s1}/enable'))
                self.assertHidden(client.post(f'/reports/scan/schedules/{self.s1}/delete'))
        self.assertEqual(self.count_schedules(), before)
        self.assertEqual(self.schedule(self.s1), s1)
        for action in ('scan_report_schedule_updated', 'scan_report_schedule_enabled',
                       'scan_report_schedule_disabled', 'scan_report_schedule_deleted'):
            self.assertEqual(self.audits(action), [], action)

    def test_an_owner_of_one_project_reaches_nothing_of_another(self):
        client = self.client_as('rpt-owner')
        self.assertDenied(client.get(self.new_url(self.p2)))
        self.assertDenied(client.post(self.new_url(self.p2), data=self.form(self.e2)))
        self.assertHidden(client.get(f'/reports/scan/schedules/{self.s2}/edit'))
        self.assertHidden(client.post(f'/reports/scan/schedules/{self.s2}/disable'))
        self.assertHidden(client.post(f'/reports/scan/schedules/{self.s2}/delete'))
        self.assertIsNotNone(self.schedule(self.s2))

    def test_an_unknown_schedule_is_404_for_a_user_and_for_admin(self):
        self.assertHidden(self.client_as('rpt-owner').get('/reports/scan/schedules/999999/edit'))
        self.assertEqual(self.client_as('rpt-admin').get('/reports/scan/schedules/999999/edit').status_code, 404)
        self.assertEqual(self.client_as('rpt-admin').post('/reports/scan/schedules/999999/delete').status_code, 404)

    def test_the_owner_list_shows_their_projects_only(self):
        def listed(uid):
            body = self.client_as(uid).get('/reports/scan/schedules').get_data(as_text=True)
            return {sid for sid in (self.s1, self.s2) if f'data-scan-report-schedule-row="{sid}"' in body}
        self.assertEqual(listed('rpt-owner'), {self.s1})
        self.assertEqual(listed('rpt-po-owner'), {self.s1})
        self.assertEqual(listed('rpt-owner2'), {self.s2})
        self.assertEqual(listed('rpt-admin'), {self.s1, self.s2})
        self.assertEqual(listed('rpt-secadmin'), {self.s1, self.s2})

    def test_without_an_owner_grant_the_list_is_empty(self):
        for uid in ('rpt-maint', 'rpt-dev', 'rpt-viewer', 'rpt-stranger'):
            with self.subTest(user=uid):
                response = self.client_as(uid).get('/reports/scan/schedules')
                self.assertEqual(response.status_code, 200)
                body = response.get_data(as_text=True)
                self.assertNotIn('data-scan-report-schedule-row', body)
                self.assertNotIn('data-scan-report-schedule-list', body)
                self.assertNotIn('data-schedule-new', body)          # no project to pick either

    def test_an_empty_scope_reads_nothing_and_is_not_no_restriction(self):
        from routes.reports import _schedule_rows
        from services.scope_options_service import options_for
        with self.app.app_context():
            from models import db, User
            with patch.object(db.session, 'query', side_effect=AssertionError('an empty scope must not query')):
                self.assertEqual(_schedule_rows([]), ([], 0))
            rows, total = _schedule_rows(None)
            self.assertEqual(total, 2)
            # the "New schedule" picker is `options_for(user, 'report')`: every Project for the staff, the owned ones
            # for an owner, and nothing (not "no restriction") for a person who owns none
            admin = db.session.get(User, 'rpt-admin')
            self.assertEqual({p.id for p in options_for(admin, 'report', kind='project').projects}, {self.p1, self.p2})
            stranger = db.session.get(User, 'rpt-stranger')
            self.assertTrue(options_for(stranger, 'report', kind='project').empty)
            self.assertEqual([r.id for r in _schedule_rows([self.p2])[0]], [self.s2])

    def test_the_new_schedule_picker_offers_the_projects_the_person_owns(self):
        def offered(uid):
            body = self.client_as(uid).get('/reports/scan/schedules').get_data(as_text=True)
            select = re.search(r'<select[^>]*name="project_id".*?</select>', body, re.S).group(0)
            return {int(v) for v in re.findall(r'<option value="(\d+)"', select)}
        self.assertEqual(offered('rpt-owner'), {self.p1})
        self.assertEqual(offered('rpt-admin'), {self.p1, self.p2})

    def test_the_project_picker_goes_to_the_projects_form_which_checks_access(self):
        # require_offered: the picker route allows an offered Project and redirects to its form.
        response = self.client_as('rpt-owner').get(f'/reports/scan/schedules/new?project_id={self.p1}')
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers['Location'].endswith(self.new_url(self.p1)))
        # An existing Project the person does not own is refused with 403.
        forbidden = self.client_as('rpt-owner').get(f'/reports/scan/schedules/new?project_id={self.p2}')
        self.assertEqual(forbidden.status_code, 403)
        # An unknown Project is 404.
        self.assertEqual(self.client_as('rpt-owner').get('/reports/scan/schedules/new?project_id=99999').status_code, 404)
        bare = self.client_as('rpt-owner').get('/reports/scan/schedules/new')
        self.assertTrue(bare.headers['Location'].endswith('/reports/scan/schedules'))


# -- the form and its writes ------------------------------------------------------------------------------------

class ScheduleFormTest(_Base):

    def test_an_environment_of_another_project_is_404(self):
        admin = self.client_as('rpt-admin')
        self.assertEqual(admin.get(f'{self.new_url()}?environment_id={self.e2}').status_code, 404)
        before = self.count_schedules()
        self.assertEqual(admin.post(self.new_url(), data=self.form(self.e2)).status_code, 404)
        self.assertEqual(self.client_as('rpt-owner').post(self.new_url(), data=self.form(self.e2)).status_code, 404)
        self.assertEqual(self.count_schedules(), before)

    def test_a_schedule_whose_environment_moved_is_not_editable(self):
        with self.app.app_context():
            from models import db
            from models.native import NativeEnvironment
            db.session.get(NativeEnvironment, self.e1).product_id = self.p2
            db.session.commit()
        admin = self.client_as('rpt-admin')
        self.assertEqual(admin.get(f'/reports/scan/schedules/{self.s1}/edit').status_code, 404)
        self.assertEqual(admin.post(f'/reports/scan/schedules/{self.s1}/edit', data=self.form()).status_code, 404)
        self.assertEqual(self.schedule(self.s1)['project_id'], self.p1)
        # It can still be turned off or deleted.
        self.assertEqual(admin.post(f'/reports/scan/schedules/{self.s1}/disable').status_code, 303)
        self.assertFalse(self.schedule(self.s1)['enabled'])

    def test_every_write_needs_a_csrf_token(self):
        self.app.config['WTF_CSRF_ENABLED'] = True
        before, s1 = self.count_schedules(), self.schedule(self.s1)
        client = self.client_as('rpt-owner')
        self.assertEqual(client.post(self.new_url(), data=self.form()).status_code, 400)
        self.assertEqual(client.post(f'/reports/scan/schedules/{self.s1}/edit', data=self.form()).status_code, 400)
        for action in ('disable', 'enable', 'delete'):
            self.assertEqual(client.post(f'/reports/scan/schedules/{self.s1}/{action}').status_code, 400, action)
        self.assertEqual(self.count_schedules(), before)
        self.assertEqual(self.schedule(self.s1), s1)

    def test_create_writes_the_row_audits_the_person_and_answers_303(self):
        response = self.client_as('rpt-owner').post(self.new_url(), data=self.form(
            cadence='monthly', day_of_month='15', scan_tool_id=str(self.tool), run='current', language='tr',
            compliance='1'))
        self.assertEqual(response.status_code, 303, response.get_data(as_text=True)[:500])
        self.assertTrue(response.headers['Location'].endswith('/reports/scan/schedules'))
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReportSchedule
            row = (db.session.query(NativeScanReportSchedule).order_by(NativeScanReportSchedule.id.desc()).first())
            self.assertEqual((row.environment_id, row.project_id, row.scan_tool_id, row.cadence, row.day_of_month,
                              row.weekday, row.enabled, row.created_by_id),
                             (self.e1, self.p1, self.tool, 'monthly', 15, None, True, 'rpt-owner'))
            self.assertEqual((row.options['run'], row.options['language'], row.options['prepared_for'],
                              row.options['states'], row.options['compliance']),
                             ('current', 'tr', 'ACME', ['open', 'fixed'], True))
            self.assertIsNotNone(row.next_run_at)
            new_id = row.id
        self.assertIn(('human', 'rpt-owner', 'scan_report_schedule', str(new_id)),
                      self.audits('scan_report_schedule_created'))

    def test_edit_disable_enable_and_delete_are_audited_with_the_person(self):
        client = self.client_as('rpt-po-owner')
        self.assertEqual(client.post(f'/reports/scan/schedules/{self.s1}/edit',
                                     data=self.form(cadence='weekly', weekday='4')).status_code, 303)
        for action in ('disable', 'enable', 'delete'):
            self.assertEqual(client.post(f'/reports/scan/schedules/{self.s1}/{action}').status_code, 303, action)
        expected = ('human', 'rpt-po-owner', 'scan_report_schedule', str(self.s1))
        for action in ('updated', 'disabled', 'enabled', 'deleted'):
            self.assertEqual(self.audits(f'scan_report_schedule_{action}'), [expected], action)
        self.assertIsNone(self.schedule(self.s1))

    def test_a_second_weekly_schedule_is_refused_on_the_form(self):
        before = self.count_schedules()
        response = self.client_as('rpt-owner').post(self.new_url(), data=self.form(cadence='weekly', weekday='3'))
        self.assertEqual(response.status_code, 400)
        body = response.get_data(as_text=True)
        self.assertIn('data-scan-report-schedule-error', body)
        self.assertIn('This environment already has a weekly schedule for this scanner.', body)
        self.assertIn('value="ACME"', body)                                 # the choices are kept
        self.assertRegex(body, r'<option value="3" selected>')
        self.assertEqual(self.count_schedules(), before)
        self.assertEqual(self.audits('scan_report_schedule_created')[2:], [])

    def test_a_single_run_and_a_bad_day_are_refused_on_the_form(self):
        before = self.count_schedules()
        client = self.client_as('rpt-owner')
        for overrides, message in (({'run': 'import:1'}, 'A schedule reports the latest run or the current state'),
                                   ({'day_of_month': '30'}, 'A monthly report needs a day of the month from 1 to 28.'),
                                   ({'states': []}, 'Choose at least one finding state.')):
            with self.subTest(overrides=overrides):
                response = client.post(self.new_url(), data=self.form(**overrides))
                self.assertEqual(response.status_code, 400)
                self.assertIn(html.escape(message, quote=False), response.get_data(as_text=True))
        self.assertEqual(self.count_schedules(), before)

    def test_an_unexpected_error_shows_a_reference_not_its_text(self):
        with patch('services.scan_report_schedule_service.create',
                   side_effect=RuntimeError('secret-sql-text')):
            response = self.client_as('rpt-owner').post(self.new_url(), data=self.form())
        self.assertEqual(response.status_code, 500)
        body = response.get_data(as_text=True)
        self.assertNotIn('secret-sql-text', body)
        self.assertIn('The schedule could not be saved.', body)
        self.assertIn('correlation ID', body)

    def test_the_form_offers_no_single_run_and_both_day_fields(self):
        body = self.client_as('rpt-owner').get(f'{self.new_url()}?environment_id={self.e1}').get_data(as_text=True)
        self.assertNotIn('optgroup', body)
        self.assertNotIn('import:', body)
        self.assertIn('<option value="latest" selected>', body)
        self.assertIn('value="current"', body)
        self.assertIn('name="compliance"', body)                             # the shared options block
        self.assertIn('data-schedule-cadence', body)
        self.assertIn('data-schedule-day="weekly"', body)
        self.assertIn('data-schedule-day="monthly"', body)
        self.assertIn('name="day_of_month"', body)
        self.assertNotIn('<option value="29"', body)
        self.assertIn(f'action="{self.new_url()}"', body)

    def test_the_request_form_keeps_its_single_runs(self):
        """The options block moved into a partial; the request form still offers one chosen run."""
        from models import db
        from models.native import NativeTest, NativeTestImport
        with self.app.app_context():
            test = db.session.query(NativeTest).filter_by(environment_id=self.e1).first()
            imp = NativeTestImport(test_id=test.id, created=dt.datetime(2026, 10, 1, 9, 0), status='ok',
                                   findings_parsed=0)
            db.session.add(imp)
            db.session.commit()
            imp_id = imp.id
        body = self.client_as('rpt-owner').get(f'/reports/scan/project/{self.p1}/new?environment_id={self.e1}')\
            .get_data(as_text=True)
        self.assertIn('<optgroup label="A single run">', body)
        self.assertIn(f'value="import:{imp_id}"', body)
        self.assertIn('A single run fixes the scanner too.', body)
        self.assertIn('name="regulatory_context"', body)

    def test_the_recipient_preview_is_the_services_answer(self):
        from models import db
        from models.native import NativeUserNotificationPref
        with self.app.app_context():
            db.session.add(NativeUserNotificationPref(user_id='rpt-po-owner', product_id=self.p1, level='disabled'))
            db.session.commit()
        body = self.client_as('rpt-owner').get(f'/reports/scan/schedules/{self.s1}/edit').get_data(as_text=True)
        start = body.index('data-schedule-recipients')
        section = body[start:body.index('card-footer', start)]
        self.assertIn('rpt-owner@example.com', section)
        self.assertIn('rpt-po-owner@example.com', section)                  # listed as left out, with the reason
        self.assertIn('turned notifications off for this project', section)
        for outsider in ('rpt-dev@', 'rpt-maint@', 'rpt-viewer@', 'rpt-admin@', 'rpt-owner2@'):
            self.assertNotIn(outsider, section)
        recipients = section[section.index('data-schedule-recipient-list'):section.index('data-schedule-skipped-list')]
        self.assertNotIn('rpt-po-owner@example.com', recipients)
        # A new schedule is previewed with the viewer as its creator: an admin without a grant is on it.
        new = self.client_as('rpt-admin').get(f'{self.new_url()}?environment_id={self.e1b}').get_data(as_text=True)
        self.assertIn('rpt-admin@example.com', new[new.index('data-schedule-recipients'):])

    def test_the_time_stated_is_the_timetables(self):
        from datetime import time
        from routes.reports import _schedule_send_clock
        from services import schedule
        from services import scan_report_schedule_service as schedules
        with self.app.app_context():
            expected = (schedule.clock(schedules.JOB_ID) if schedules.JOB_ID in schedule.TIMETABLE
                        else schedules.send_time().strftime('%H:%M'))
            self.assertEqual(_schedule_send_clock(), expected)
        with patch('services.scan_report_schedule_service.send_time', return_value=time(9, 5)):
            form = self.client_as('rpt-owner').get(f'/reports/scan/schedules/{self.s1}/edit').get_data(as_text=True)
            listing = self.client_as('rpt-owner').get('/reports/scan/schedules').get_data(as_text=True)
        for body in (form, listing):
            self.assertIn('09:05', body)
            self.assertIn('Turkey time', body)


# -- entry points and the report pages --------------------------------------------------------------------------

class ScheduleEntryPointTest(_Base):

    def test_the_project_page_offers_schedule_to_an_owner_only(self):
        from flask import url_for
        with self.app.test_request_context():
            link = html.escape(url_for('reports.scan_report_schedule_new', project_id=self.p1))
        for uid, shown in (('rpt-owner', True), ('rpt-admin', True), ('rpt-maint', False), ('rpt-viewer', False)):
            with self.subTest(user=uid):
                response = self.client_as(uid).get(f'/project/{self.p1}')
                self.assertEqual(response.status_code, 200)
                self.assertEqual(f'href="{link}"' in response.get_data(as_text=True), shown)

    def test_the_sidebar_marks_the_schedules_page(self):
        from flask import url_for
        with self.app.test_request_context():
            schedules_link, reports_link = url_for('reports.scan_report_schedules'), url_for('reports.scan_reports')
        body = self.client_as('rpt-dev').get('/reports/scan/schedules').get_data(as_text=True)
        # NAV-01 part 2 (K3): flat entries of the Analytics section.
        self.assertRegex(body, r'<a href="%s"\s+class="nav-item active" aria-current="page">'
                         % re.escape(schedules_link))
        self.assertRegex(body, r'<a href="%s"\s+class="nav-item ">' % re.escape(reports_link))

    def test_a_scheduled_report_names_its_schedule(self):
        from models import db
        from models.native import NativeScanReport
        with self.app.app_context():
            rows = []
            for schedule_id in (self.s1, None):
                row = NativeScanReport(report_no=NativeScanReport.next_report_no(db.session), revision=1,
                                       environment_id=self.e1, project_id=self.p1, language='en',
                                       options={'run': 'latest', 'states': ['open'], 'min_severity': 'Low',
                                                'detail': True, 'appendix_b': False},
                                       status='queued', requested_by_id=None, origin='scheduled',
                                       schedule_id=schedule_id)
                db.session.add(row)
                db.session.commit()
                rows.append(row.id)
        live, orphan = rows
        client = self.client_as('rpt-owner')
        listing = client.get('/reports/scan/').get_data(as_text=True)
        self.assertIn(f'href="/reports/scan/schedules/{self.s1}/edit" data-scan-report-schedule-link="{self.s1}">'
                      'Schedule (weekly)</a>', listing)
        self.assertIn('Schedule (deleted)', listing)
        detail = client.get(f'/reports/scan/{live}/').get_data(as_text=True)
        self.assertIn(f'data-scan-report-schedule-link="{self.s1}"', detail)
        self.assertIn('Schedule (deleted)', client.get(f'/reports/scan/{orphan}/').get_data(as_text=True))


# -- Run now ----------------------------------------------------------------------------------------------------

class ScheduleRunNowTest(_Base):

    def setUp(self):
        super().setUp()
        with self.app.app_context():
            from models import db
            from models.native import NativeTest, NativeTestImport
            for env in (self.e1, self.e2):          # a scan run, so "latest run of each scanner" has something
                test = db.session.query(NativeTest).filter_by(environment_id=env).first()
                db.session.add(NativeTestImport(test_id=test.id, created=dt.datetime(2026, 10, 1, 9, 0),
                                                status='ok', findings_parsed=0))
            db.session.commit()

    def run_url(self, schedule_id=None):
        return f'/reports/scan/schedules/{schedule_id or self.s1}/run-now'

    def reports(self):
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            return [(r.requested_by_id, r.origin, r.schedule_id, r.status, r.environment_id, r.project_id)
                    for r in db.session.query(NativeScanReport).order_by(NativeScanReport.id)]

    def next_run_at(self, schedule_id):
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReportSchedule
            return db.session.get(NativeScanReportSchedule, schedule_id).next_run_at

    def test_admin_sec_admin_and_owners_queue_a_report_of_the_schedule(self):
        slot = self.next_run_at(self.s1)
        for uid in ALLOWED:
            with self.subTest(user=uid):
                response = self.client_as(uid).post(self.run_url())
                self.assertEqual(response.status_code, 303)
                self.assertTrue(response.headers['Location'].endswith('/reports/scan/schedules'))
                self.assertEqual(self.reports()[-1], (uid, 'scheduled', self.s1, 'queued', self.e1, self.p1))
        self.assertEqual(len(self.reports()), len(ALLOWED))
        self.assertEqual(self.next_run_at(self.s1), slot)                   # the slot does not move
        requested = [a for a in self.audits('scan_report_requested')]
        self.assertEqual([(a[0], a[1], a[2]) for a in requested],
                         [('human', uid, 'environment') for uid in ALLOWED])

    def test_maintainer_developer_viewer_and_strangers_are_refused(self):
        for uid in DENIED:
            with self.subTest(user=uid):
                self.assertHidden(self.client_as(uid).post(self.run_url()))
        self.assertHidden(self.client_as('rpt-owner').post(self.run_url(self.s2)))   # another project's schedule
        self.assertEqual(self.reports(), [])
        self.assertEqual(self.audits('scan_report_requested'), [])

    def test_an_unknown_schedule_is_404_like_a_hidden_one(self):
        self.assertHidden(self.client_as('rpt-owner').post(self.run_url(999999)))
        self.assertEqual(self.client_as('rpt-admin').post(self.run_url(999999)).status_code, 404)
        self.assertEqual(self.reports(), [])

    def test_run_now_needs_a_csrf_token(self):
        self.app.config['WTF_CSRF_ENABLED'] = True
        self.assertEqual(self.client_as('rpt-owner').post(self.run_url()).status_code, 400)
        self.assertEqual(self.reports(), [])

    def test_the_success_flash_names_the_report(self):
        page = self.client_as('rpt-owner').post(self.run_url(), follow_redirects=True).get_data(as_text=True)
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            report_no = db.session.query(NativeScanReport.report_no).scalar()
        self.assertIn(_escaped(f"Report {report_no} is queued. When it is ready, the schedule's recipients get "
                               'the e-mail.'), page)

    def test_the_pending_limit_of_the_request_form_applies(self):
        from services.scan_report_jobs import SCAN_REPORT_MAX_PENDING_PER_USER
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReport
            for _ in range(SCAN_REPORT_MAX_PENDING_PER_USER):
                db.session.add(NativeScanReport(report_no=NativeScanReport.next_report_no(db.session), revision=1,
                                                environment_id=self.e1, project_id=self.p1, language='en',
                                                options={'run': 'latest', 'states': ['open'], 'min_severity': 'Low'},
                                                status='queued', requested_by_id='rpt-owner'))
                db.session.commit()
        before = self.reports()
        response = self.client_as('rpt-owner').post(self.run_url(), follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(f'You already have {SCAN_REPORT_MAX_PENDING_PER_USER} reports waiting.',
                      response.get_data(as_text=True))
        self.assertEqual(self.reports(), before)
        # Someone else is not held up by it.
        self.assertEqual(self.client_as('rpt-po-owner').post(self.run_url()).status_code, 303)
        self.assertEqual(len(self.reports()), len(before) + 1)

    def test_the_rate_limit_is_shared_with_the_request_form(self):
        owner = self.client_as('rpt-owner')
        request_form = f'/reports/scan/project/{self.p1}/new'
        codes = [owner.post(request_form, data={'environment_id': str(self.e2)}).status_code for _ in range(3)]
        self.assertEqual(codes, [404, 404, 404])
        self.assertEqual(owner.post(self.run_url()).status_code, 429)
        self.assertEqual(self.reports(), [])
        self.assertEqual(self.client_as('rpt-admin').post(self.run_url()).status_code, 303)

    def test_a_schedule_whose_environment_moved_is_refused_with_the_dispatch_reason(self):
        with self.app.app_context():
            from models import db
            from models.native import NativeEnvironment
            db.session.get(NativeEnvironment, self.e1).product_id = self.p2
            db.session.commit()
        response = self.client_as('rpt-admin').post(self.run_url(), follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('The environment was moved to another project; no report was made.',
                      response.get_data(as_text=True))
        self.assertEqual(self.reports(), [])

    def test_a_schedule_whose_scanner_was_deleted_is_refused_with_the_dispatch_reason(self):
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReportSchedule
            row = db.session.get(NativeScanReportSchedule, self.s1)
            row.options = dict(row.options, scan_tool_id=self.tool)     # what `ON DELETE SET NULL` leaves behind
            row.scan_tool_id = None
            db.session.commit()
        response = self.client_as('rpt-owner').post(self.run_url(), follow_redirects=True)
        self.assertIn(_escaped("The schedule's scanner no longer exists; no report was made."),
                      response.get_data(as_text=True))
        self.assertEqual(self.reports(), [])

    def test_an_unexpected_error_shows_a_reference_not_its_text(self):
        with patch('services.scan_report_schedule_service.run_now', side_effect=RuntimeError('secret-sql-text')):
            response = self.client_as('rpt-owner').post(self.run_url(), follow_redirects=True)
        body = response.get_data(as_text=True)
        self.assertNotIn('secret-sql-text', body)
        self.assertIn('The report could not be queued.', body)
        self.assertIn('correlation ID', body)

    def test_the_list_offers_run_now_on_every_row(self):
        with self.app.app_context():
            from models import db
            from models.native import NativeScanReportSchedule
            db.session.get(NativeScanReportSchedule, self.s2).enabled = False
            db.session.commit()
        body = self.client_as('rpt-admin').get('/reports/scan/schedules').get_data(as_text=True)
        for schedule_id in (self.s1, self.s2):
            self.assertIn(f'<form method="POST" action="{self.run_url(schedule_id)}" class="m-0" '
                          f'data-schedule-run-now="{schedule_id}">', body)
        self.assertIn('name="csrf_token"', body)


# -- the unchanged state and the recipients on the report pages -------------------------------------------------

class UnchangedReportPageTest(_Base):

    def add_report(self, status, *, schedule_id=None, recipients=None):
        from models import db
        from models.native import NativeScanReport
        with self.app.app_context():
            row = NativeScanReport(report_no=NativeScanReport.next_report_no(db.session), revision=1,
                                   environment_id=self.e1, project_id=self.p1, language='en',
                                   options={'run': 'latest', 'states': ['open'], 'min_severity': 'Low',
                                            'detail': True, 'appendix_b': False},
                                   status=status, requested_by_id=None,
                                   origin='scheduled' if schedule_id else 'manual', schedule_id=schedule_id,
                                   recipients=recipients)
            db.session.add(row)
            db.session.commit()
            return row.id, row.report_no

    def test_the_detail_page_links_the_report_that_still_holds(self):
        old_id, _old_no = self.add_report('ready', schedule_id=self.s1)
        previous_id, previous_no = self.add_report('ready', schedule_id=self.s1)
        unchanged_id, _ = self.add_report('unchanged', schedule_id=self.s1)
        body = self.client_as('rpt-owner').get(f'/reports/scan/{unchanged_id}/').get_data(as_text=True)
        start = body.index('data-status-band="scan-report-unchanged"')
        band = body[start:body.index('class="row g-3"', start)]
        self.assertIn('Nothing has changed since the last scheduled report, so no new PDF was made.', band)
        self.assertIn(f'Current report: {previous_no}', band)
        self.assertIn(f'href="/reports/scan/{previous_id}/"', band)
        self.assertNotIn(f'href="/reports/scan/{old_id}/"', band)
        self.assertIn('data-scan-report-status-chip="unchanged"', body)
        self.assertNotIn('data-scan-report-download', body)

    def test_an_unchanged_report_still_has_no_download(self):
        unchanged_id, _ = self.add_report('unchanged', schedule_id=self.s1)
        client = self.client_as('rpt-owner')
        for action in ('download', 'preview'):
            response = client.get(f'/reports/scan/{unchanged_id}/{action}')
            self.assertEqual(response.status_code, 409, action)
            self.assertEqual(response.get_json()['status'], 'unchanged')

    def test_the_list_shows_the_unchanged_chip(self):
        unchanged_id, _ = self.add_report('unchanged', schedule_id=self.s1)
        body = self.client_as('rpt-owner').get('/reports/scan/').get_data(as_text=True)
        row = body[body.index(f'data-scan-report-row="{unchanged_id}"'):]
        row = row[:row.index('</tr>')]
        self.assertIn('data-scan-report-status-chip="unchanged"', row)
        self.assertIn('<span>Unchanged</span>', row)
        self.assertNotIn('/download', row)

    def test_a_scheduled_report_lists_its_recipients(self):
        sent_id, _ = self.add_report('ready', schedule_id=self.s1,
                                     recipients=['rpt-owner@example.com', 'rpt-po-owner@example.com'])
        unsent_id, _ = self.add_report('queued', schedule_id=self.s1)
        manual_id, _ = self.add_report('ready')
        client = self.client_as('rpt-po-owner')
        body = client.get(f'/reports/scan/{sent_id}/').get_data(as_text=True)
        start = body.index('data-scan-report-recipients')
        section = body[start:body.index('</dd>', start)]
        self.assertIn('<li class="text-break">rpt-owner@example.com</li>', section)
        self.assertIn('<li class="text-break">rpt-po-owner@example.com</li>', section)
        unsent = client.get(f'/reports/scan/{unsent_id}/').get_data(as_text=True)
        self.assertIn('data-scan-report-recipients>—</dd>', unsent)
        # A template's own text is not escaped by `_()`; a flash (a plain str) is.
        self.assertIn("the schedule's recipients get an e-mail when it is ready", unsent)
        self.assertNotIn('data-scan-report-recipients', client.get(f'/reports/scan/{manual_id}/').get_data(as_text=True))
        # K1 still holds: a developer of the project opens none of it.
        self.assertHidden(self.client_as('rpt-dev').get(f'/reports/scan/{sent_id}/'))


if __name__ == '__main__':
    unittest.main()
