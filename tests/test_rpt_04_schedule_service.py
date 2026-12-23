"""RPT-04 part 1: `services/scan_report_schedule_service.py`: the slot arithmetic, the checks, the single writer with
its audit rows, and the recipients rule. PostgreSQL (the disposable test database); no mail, no queue, no dispatch.

Turkey time is UTC+3 all year, so the 07:45 send time is 04:45 UTC.
"""
import os
import sys
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support  # noqa: E402


def utc(*args):
    return datetime(*args, tzinfo=timezone.utc)


class NextSlotTestCase(unittest.TestCase):
    """Pure arithmetic: no database."""

    def slot(self, cadence, weekday, day, after):
        from services.scan_report_schedule_service import next_slot
        return next_slot(cadence, weekday, day, after)

    def test_the_send_time_is_0745_in_turkey_which_is_0445_utc(self):
        # 2026-10-05 is a Monday.
        self.assertEqual(self.slot('weekly', 0, None, utc(2026, 10, 5, 0, 0)), datetime(2026, 10, 5, 4, 45))

    def test_weekly_before_and_after_the_time_on_the_day(self):
        self.assertEqual(self.slot('weekly', 0, None, utc(2026, 10, 5, 4, 44, 59)), datetime(2026, 10, 5, 4, 45))
        self.assertEqual(self.slot('weekly', 0, None, utc(2026, 10, 5, 4, 46)), datetime(2026, 10, 12, 4, 45))

    def test_a_slot_exactly_at_after_is_not_after(self):
        self.assertEqual(self.slot('weekly', 0, None, utc(2026, 10, 5, 4, 45)), datetime(2026, 10, 12, 4, 45))
        self.assertEqual(self.slot('monthly', None, 1, utc(2026, 10, 1, 4, 45)), datetime(2026, 11, 1, 4, 45))

    def test_weekly_other_weekdays(self):
        monday = utc(2026, 10, 5, 6, 0)
        self.assertEqual(self.slot('weekly', 2, None, monday), datetime(2026, 10, 7, 4, 45))
        self.assertEqual(self.slot('weekly', 6, None, monday), datetime(2026, 10, 11, 4, 45))
        # Sunday asked on a Sunday after the time: the next Sunday.
        self.assertEqual(self.slot('weekly', 6, None, utc(2026, 10, 11, 12, 0)), datetime(2026, 10, 18, 4, 45))

    def test_the_weekday_is_the_turkish_one(self):
        # 2026-10-04 22:00 UTC is already Monday 01:00 in Turkey: Monday's slot is that morning, not next week's.
        self.assertEqual(self.slot('weekly', 0, None, utc(2026, 10, 4, 22, 0)), datetime(2026, 10, 5, 4, 45))

    def test_a_naive_after_is_utc(self):
        self.assertEqual(self.slot('weekly', 0, None, datetime(2026, 10, 5, 0, 0)),
                         self.slot('weekly', 0, None, utc(2026, 10, 5, 0, 0)))

    def test_an_aware_after_in_another_zone_is_converted(self):
        from zoneinfo import ZoneInfo
        local = datetime(2026, 10, 5, 8, 0, tzinfo=ZoneInfo('Europe/Istanbul'))   # 05:00 UTC, after the slot
        self.assertEqual(self.slot('weekly', 0, None, local), datetime(2026, 10, 12, 4, 45))

    def test_monthly_day_28_and_the_year_end(self):
        self.assertEqual(self.slot('monthly', None, 28, utc(2026, 10, 5, 0, 0)), datetime(2026, 10, 28, 4, 45))
        self.assertEqual(self.slot('monthly', None, 28, utc(2026, 10, 28, 5, 0)), datetime(2026, 11, 28, 4, 45))
        self.assertEqual(self.slot('monthly', None, 28, utc(2026, 12, 28, 5, 0)), datetime(2027, 1, 28, 4, 45))

    def test_monthly_first_of_the_month_is_the_turkish_date(self):
        # 2026-09-30 21:30 UTC is 2026-10-01 00:30 in Turkey: the slot is 2026-10-01 04:45 UTC.
        self.assertEqual(self.slot('monthly', None, 1, utc(2026, 9, 30, 21, 30)), datetime(2026, 10, 1, 4, 45))

    def test_monthly_in_february(self):
        self.assertEqual(self.slot('monthly', None, 28, utc(2027, 2, 1, 0, 0)), datetime(2027, 2, 28, 4, 45))
        self.assertEqual(self.slot('monthly', None, 28, utc(2027, 2, 28, 5, 0)), datetime(2027, 3, 28, 4, 45))

    def test_the_time_comes_from_the_timetable_when_it_has_the_job(self):
        from services import scan_report_schedule_service as service
        with patch.object(service.timetable, 'TIMETABLE', {service.JOB_ID: object()}), \
                patch.object(service.timetable, 'clock', return_value='09:10'):
            self.assertEqual(service.next_slot('weekly', 0, None, utc(2026, 10, 5, 0, 0)),
                             datetime(2026, 10, 5, 6, 10))

    def test_refusals(self):
        from utils.errors import AdminInputError
        bad = [('weekly', None, None), ('weekly', 7, None), ('weekly', -1, None), ('weekly', True, None),
               ('weekly', '1', None), ('monthly', None, None), ('monthly', None, 0), ('monthly', None, 29),
               ('monthly', None, 31), ('daily', 0, 1), (None, 0, 1)]
        for cadence, weekday, day in bad:
            with self.subTest(cadence=cadence, weekday=weekday, day=day):
                with self.assertRaises(AdminInputError):
                    self.slot(cadence, weekday, day, utc(2026, 10, 5))


class ScheduleServiceTestCase(unittest.TestCase):

    def setUp(self):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db
        from services.migration_service import run_migrations
        run_migrations(self.app)
        self._seed()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- fixtures ----------------------------------------------------------

    def _user(self, uid, email='', role='user'):
        from models import User
        user = User(uid, uid.title(), email if email != '' else f'{uid}@example.invalid')
        user.role = role
        self.db.session.add(user)
        self.db.session.flush()
        return user

    def _seed(self):
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool, NativeTest
        s = self.db.session
        self.portfolio = NativeProduct(name='rpt04-portfolio')
        s.add(self.portfolio)
        s.flush()
        self.project = NativeProject(name='rpt04-app', prod_type_id=self.portfolio.id)
        self.other_project = NativeProject(name='rpt04-other', prod_type_id=self.portfolio.id)
        s.add_all([self.project, self.other_project])
        s.flush()
        self.env = NativeEnvironment(name='Tag Release', product_id=self.project.id)
        self.env2 = NativeEnvironment(name='Staging', product_id=self.project.id)
        self.foreign_env = NativeEnvironment(name='Elsewhere', product_id=self.other_project.id)
        self.tool = NativeScanTool(name='Fortify')
        self.idle_tool = NativeScanTool(name='Never ran here')
        s.add_all([self.env, self.env2, self.foreign_env, self.tool, self.idle_tool])
        s.flush()
        s.add(NativeTest(environment_id=self.env.id, scan_tool_id=self.tool.id, title='stream'))
        self.creator = self._user('creator', role='owner')
        # The creator may open the project's reports (an owner grant), as the schedule page requires; review 086 R1
        # keeps them a recipient only while that holds.
        from models.native import NativeProjectMember
        s.add(NativeProjectMember(product_id=self.project.id, user_id='creator', access_level='owner'))
        s.commit()

    def _form(self, **overrides):
        form = {'environment_id': self.env.id, 'cadence': 'weekly', 'weekday': '0'}
        form.update(overrides)
        return form

    def _create(self, **overrides):
        from services import scan_report_schedule_service as service
        return service.create(self._form(**overrides), self.creator, now=utc(2026, 10, 5, 6, 0))

    def _audit(self, action):
        from models.dashboard import AuditLog
        self.db.session.expire_all()
        return self.db.session.query(AuditLog).filter_by(action=action).all()

    # -- validate ----------------------------------------------------------

    def test_a_weekly_form_is_checked_and_normalised(self):
        from services import scan_report_schedule_service as service
        checked = service.validate(self._form(weekday='3', states=['open'], min_severity='High', language='tr',
                                              title='  Weekly  '), language='en')
        self.assertEqual((checked['cadence'], checked['weekday'], checked['day_of_month']), ('weekly', 3, None))
        self.assertEqual((checked['environment_id'], checked['project_id'], checked['scan_tool_id']),
                         (self.env.id, self.project.id, None))
        options = checked['options']
        self.assertEqual((options['run'], options['states'], options['min_severity'], options['language'],
                          options['title']), ('latest', ['open'], 'High', 'tr', 'Weekly'))
        self.assertIsNone(options['test_import_id'])

    def test_a_monthly_form_and_the_forms_language_default(self):
        from services import scan_report_schedule_service as service
        checked = service.validate(self._form(cadence='monthly', weekday='', day_of_month='28', run='current'),
                                   language='tr')
        self.assertEqual((checked['weekday'], checked['day_of_month']), (None, 28))
        self.assertEqual((checked['options']['run'], checked['options']['language']), ('current', 'tr'))

    def test_a_scanner_stream_is_kept(self):
        from services import scan_report_schedule_service as service
        checked = service.validate(self._form(scan_tool_id=str(self.tool.id)))
        self.assertEqual(checked['scan_tool_id'], self.tool.id)
        self.assertEqual(checked['options']['scan_tool_id'], self.tool.id)

    def test_validate_refuses(self):
        from services import scan_report_schedule_service as service
        from services.scan_report_service import ScanReportError
        from utils.errors import AdminInputError
        cases = [
            ('a single run', {'run': 'import'}, AdminInputError),
            ('a chosen import', {'test_import_id': '5'}, AdminInputError),
            ('day 29', {'cadence': 'monthly', 'day_of_month': '29'}, AdminInputError),
            ('day 0', {'cadence': 'monthly', 'day_of_month': '0'}, AdminInputError),
            ('no day', {'cadence': 'monthly'}, AdminInputError),
            ('weekday 7', {'weekday': '7'}, AdminInputError),
            ('no weekday', {'weekday': ''}, AdminInputError),
            ('not a number', {'weekday': 'monday'}, AdminInputError),
            ('daily', {'cadence': 'daily'}, AdminInputError),
            ('no environment', {'environment_id': ''}, AdminInputError),
            ('unknown environment', {'environment_id': '999999'}, AdminInputError),
            ('environment of another project', {'project_id': str(self.other_project.id)}, AdminInputError),
            ('unknown scanner', {'scan_tool_id': '999999'}, AdminInputError),
            ('scanner without a stream here', {'scan_tool_id': str(self.idle_tool.id)}, ScanReportError),
            ('no state', {'states': []}, ScanReportError),
            ('unknown severity', {'min_severity': 'Huge'}, ScanReportError),
        ]
        for label, overrides, error in cases:
            with self.subTest(label):
                with self.assertRaises(error):
                    service.validate(self._form(**overrides))

    def test_the_environment_may_be_given_for_an_edit(self):
        from services import scan_report_schedule_service as service
        checked = service.validate({'cadence': 'weekly', 'weekday': 1}, environment=self.env2)
        self.assertEqual((checked['environment_id'], checked['project_id']), (self.env2.id, self.project.id))

    def test_a_second_schedule_of_the_same_cadence_and_stream_is_refused(self):
        from services import scan_report_schedule_service as service
        from utils.errors import AdminInputError
        first = self._create()
        with self.assertRaises(AdminInputError):
            service.validate(self._form(weekday='4'))
        # Its own row is not a duplicate when it is edited; another cadence, stream or environment is free.
        service.validate(self._form(weekday='4'), exclude_id=first.id)
        service.validate(self._form(cadence='monthly', day_of_month='1'))
        service.validate(self._form(scan_tool_id=str(self.tool.id)))
        service.validate(self._form(environment_id=self.env2.id))

    # -- the writer --------------------------------------------------------

    def test_create_writes_the_row_the_next_slot_and_one_audit_row(self):
        from models.native import NativeScanReportSchedule
        row = self._create(weekday='2', classification='Confidential')
        self.db.session.expire_all()
        stored = self.db.session.get(NativeScanReportSchedule, row.id)
        self.assertTrue(stored.enabled)
        self.assertEqual((stored.cadence, stored.weekday, stored.day_of_month), ('weekly', 2, None))
        self.assertEqual((stored.environment_id, stored.project_id, stored.created_by_id),
                         (self.env.id, self.project.id, 'creator'))
        self.assertEqual(stored.next_run_at, datetime(2026, 10, 7, 4, 45))
        self.assertEqual(stored.options['classification'], 'Confidential')
        audit = self._audit('scan_report_schedule_created')
        self.assertEqual(len(audit), 1)
        self.assertEqual((audit[0].target_type, audit[0].target_id, audit[0].actor_type),
                         ('scan_report_schedule', str(row.id), 'human'))
        self.assertIn('Tag Release', audit[0].detail)

    def test_the_unique_index_is_the_second_defence(self):
        from models.native import NativeScanReportSchedule
        from services import scan_report_schedule_service as service
        from utils.errors import AdminInputError
        first = self._create()
        checked = service.validate(self._form(weekday='4'), exclude_id=first.id)   # what a racing request had seen
        with patch.object(service, 'validate', return_value=checked):
            with self.assertRaises(AdminInputError):
                service.create(self._form(weekday='4'), self.creator)
        self.assertEqual(self.db.session.query(NativeScanReportSchedule).count(), 1)
        self.assertEqual(len(self._audit('scan_report_schedule_created')), 1)

    def test_a_refused_create_leaves_nothing_behind(self):
        from models.native import NativeScanReportSchedule
        from utils.errors import AdminInputError
        with self.assertRaises(AdminInputError):
            self._create(cadence='monthly', day_of_month='30')
        self.assertEqual(self.db.session.query(NativeScanReportSchedule).count(), 0)
        self.assertEqual(self._audit('scan_report_schedule_created'), [])

    def test_update_recomputes_the_slot_clears_the_error_and_audits(self):
        from services import scan_report_schedule_service as service
        row = self._create()
        row.last_error, row.last_error_i18n = 'The environment is not active.', {'msgid': 'x', 'params': {}}
        self.db.session.commit()
        editor = self._user('editor', role='admin')
        self.db.session.commit()
        service.update(row, self._form(cadence='monthly', weekday='', day_of_month='15'), editor,
                       now=utc(2026, 10, 20, 6, 0))
        self.db.session.expire_all()
        self.assertEqual((row.cadence, row.weekday, row.day_of_month), ('monthly', None, 15))
        self.assertEqual(row.next_run_at, datetime(2026, 11, 15, 4, 45))
        self.assertEqual((row.updated_by_id, row.created_by_id), ('editor', 'creator'))
        self.assertIsNone(row.last_error)
        self.assertIsNone(row.last_error_i18n)
        self.assertEqual(len(self._audit('scan_report_schedule_updated')), 1)

    def test_update_keeps_the_environment_and_refuses_a_duplicate(self):
        from services import scan_report_schedule_service as service
        from utils.errors import AdminInputError
        weekly = self._create()
        self._create(cadence='monthly', weekday='', day_of_month='1')
        with self.assertRaises(AdminInputError):
            service.update(weekly, self._form(cadence='monthly', weekday='', day_of_month='2'), self.creator)
        self.db.session.expire_all()
        self.assertEqual(weekly.cadence, 'weekly')
        # A posted environment_id of another environment does not move the schedule.
        service.update(weekly, self._form(environment_id=self.env2.id, weekday='5'), self.creator)
        self.assertEqual(weekly.environment_id, self.env.id)

    def test_disabling_keeps_the_slot_and_enabling_moves_a_passed_one(self):
        from services import scan_report_schedule_service as service
        row = self._create()                                   # next slot 2026-10-12 04:45 UTC
        slot = row.next_run_at
        service.set_enabled(row, False, self.creator, now=utc(2026, 10, 6))
        self.assertFalse(row.enabled)
        self.assertEqual(row.next_run_at, slot)
        self.assertEqual(len(self._audit('scan_report_schedule_disabled')), 1)
        # Enabled again before the slot: the slot stays.
        service.set_enabled(row, True, self.creator, now=utc(2026, 10, 7))
        self.assertTrue(row.enabled)
        self.assertEqual(row.next_run_at, slot)
        # Off over its slot, on again later: the next slot after now, nothing late.
        service.set_enabled(row, False, self.creator, now=utc(2026, 10, 8))
        service.set_enabled(row, True, self.creator, now=utc(2026, 10, 14, 9, 0))
        self.assertEqual(row.next_run_at, datetime(2026, 10, 19, 4, 45))
        self.assertEqual(len(self._audit('scan_report_schedule_enabled')), 2)

    def test_delete_audits_and_keeps_the_reports(self):
        from models.native import NativeScanReport, NativeScanReportSchedule
        from services import scan_report_schedule_service as service
        row = self._create()
        schedule_id = row.id
        report = NativeScanReport(report_no=NativeScanReport.next_report_no(self.db.session),
                                  environment_id=self.env.id, project_id=self.project.id, origin='scheduled',
                                  schedule_id=schedule_id, status='ready')
        self.db.session.add(report)
        self.db.session.flush()
        row.last_report_id = report.id
        self.db.session.commit()
        report_id = report.id
        service.delete(row, self.creator)
        self.db.session.expire_all()
        self.assertIsNone(self.db.session.get(NativeScanReportSchedule, schedule_id))
        kept = self.db.session.get(NativeScanReport, report_id)
        self.assertEqual((kept.schedule_id, kept.origin), (None, 'scheduled'))
        audit = self._audit('scan_report_schedule_deleted')
        self.assertEqual((len(audit), audit[0].target_id), (1, str(schedule_id)))

    def test_deleting_the_environment_deletes_its_schedules_and_the_project_the_rest(self):
        """The lifecycle coverage guard lists both columns; this is the behaviour behind it."""
        from models.native import NativeScanReportSchedule
        from services.finding_deletion_service import delete_environments, delete_product
        self._create()
        self._create(environment_id=self.env2.id)
        self.db.session.commit()
        delete_environments(self.db.session, [self.env.id])
        self.db.session.commit()
        self.assertEqual([r.environment_id for r in self.db.session.query(NativeScanReportSchedule)],
                         [self.env2.id])
        delete_product(self.db.session, self.project.id)
        self.db.session.commit()
        self.assertEqual(self.db.session.query(NativeScanReportSchedule).count(), 0)

    # -- recipients --------------------------------------------------------

    def _grant(self, uid, level='owner', email='', pref=None, project_pref=None):
        from models.native import NativeProjectMember, NativeUserNotificationPref
        self._user(uid, email=email)
        self.db.session.add(NativeProjectMember(product_id=self.project.id, user_id=uid, access_level=level))
        for product_id, values in ((None, pref), (self.project.id, project_pref)):
            if values:
                self.db.session.add(NativeUserNotificationPref(user_id=uid, product_id=product_id, **values))
        self.db.session.flush()

    def _recipients(self, row=None):
        from services import scan_report_schedule_service as service
        self.db.session.commit()
        row = row or self._create()
        return service.recipients(self.db.session, row)

    def test_owners_and_the_creator_receive_and_nobody_else(self):
        from models.native import NativeProjectMember
        self._grant('owner-a', 'owner')
        self._grant('maint', 'maintainer')
        self._grant('dev', 'developer')
        self._grant('view', 'viewer')
        self._user('admin-no-grant', role='admin')
        # An owner grant on the portfolio counts, like `project_scope_at_level` says.
        from models.native import NativeProductMember
        self._user('portfolio-owner')
        self.db.session.add(NativeProductMember(product_type_id=self.portfolio.id, user_id='portfolio-owner',
                                                access_level='owner'))
        # An owner of another project does not.
        self._user('other-owner')
        self.db.session.add(NativeProjectMember(product_id=self.other_project.id, user_id='other-owner',
                                                access_level='owner'))
        result = self._recipients()
        self.assertEqual(result['emails'], ['creator@example.invalid', 'owner-a@example.invalid',
                                            'portfolio-owner@example.invalid'])
        self.assertEqual(result['skipped'], [])

    def test_an_owner_through_a_team_receives(self):
        from models.native import NativeProjectTeam, NativeTeam, NativeTeamMember
        self._user('team-owner')
        self._user('team-dev')
        team = NativeTeam(name='rpt04-team')
        self.db.session.add(team)
        self.db.session.flush()
        self.db.session.add_all([NativeTeamMember(team_id=team.id, user_id='team-owner'),
                                 NativeProjectTeam(product_id=self.project.id, team_id=team.id,
                                                   access_level='owner')])
        other = NativeTeam(name='rpt04-team-dev')
        self.db.session.add(other)
        self.db.session.flush()
        self.db.session.add_all([NativeTeamMember(team_id=other.id, user_id='team-dev'),
                                 NativeProjectTeam(product_id=self.project.id, team_id=other.id,
                                                   access_level='developer')])
        self.assertEqual(self._recipients()['emails'], ['creator@example.invalid', 'team-owner@example.invalid'])

    def test_the_creator_is_a_recipient_once(self):
        from services import scan_report_schedule_service as service
        row = self._create()
        self.db.session.commit()
        self.assertEqual(service.recipients(self.db.session, row)['emails'], ['creator@example.invalid'])
        # A database from before migration 219 (LOGIN-07-F2), whose unique index on lower(email) refuses this twin.
        from sqlalchemy import text
        self.db.session.execute(text('DROP INDEX IF EXISTS uq_dashboard_user_email_lower'))
        self.db.session.commit()
        self._grant('creator-again', 'owner', email='CREATOR@example.invalid')       # the same address, other case
        self.db.session.commit()
        self.assertEqual(len(service.recipients(self.db.session, row)['emails']), 1)

    def test_opt_outs_leave_and_the_projects_preference_beats_the_global_one(self):
        self._grant('off', pref={'level': 'disabled'})
        self._grant('reports-off', pref={'level': 'custom', 'custom_reports': False})
        self._grant('reports-on', pref={'level': 'custom', 'custom_reports': True})
        self._grant('watching', pref={'level': 'watch'})
        self._grant('global-level', pref={'level': 'global'})
        self._grant('project-off', pref={'level': 'watch'}, project_pref={'level': 'disabled'})
        self._grant('project-on', pref={'level': 'disabled'}, project_pref={'level': 'watch'})
        self._grant('project-reports-off', project_pref={'level': 'custom', 'custom_reports': False})
        self._grant('global-reports-off', pref={'level': 'custom', 'custom_reports': False})
        result = self._recipients()
        self.assertEqual(result['emails'], sorted([
            'creator@example.invalid', 'reports-on@example.invalid', 'watching@example.invalid',
            'global-level@example.invalid', 'project-on@example.invalid']))
        reasons = {entry['email']: entry['reason'] for entry in result['skipped']}
        self.assertEqual(reasons, {
            'off@example.invalid': 'notifications_disabled',
            'reports-off@example.invalid': 'reports_off',
            'project-off@example.invalid': 'notifications_disabled',
            'project-reports-off@example.invalid': 'reports_off',
            'global-reports-off@example.invalid': 'reports_off',
        })

    def test_the_creator_can_opt_out_too(self):
        from models.native import NativeUserNotificationPref
        self.db.session.add(NativeUserNotificationPref(user_id='creator', product_id=None, level='disabled'))
        result = self._recipients()
        self.assertEqual(result['emails'], [])
        self.assertEqual(result['skipped'], [{'email': 'creator@example.invalid', 'reason': 'notifications_disabled'}])

    def test_a_user_without_an_address_is_skipped_by_name(self):
        from models import User
        self._grant('no-mail', 'owner')
        self.db.session.get(User, 'no-mail').email = None
        result = self._recipients()
        self.assertEqual(result['emails'], ['creator@example.invalid'])
        self.assertEqual(result['skipped'], [{'email': 'No-Mail', 'reason': 'no_email'}])

    def test_a_deleted_creator_leaves_the_owners(self):
        self._grant('owner-a', 'owner')
        row = self._create()
        self.db.session.commit()
        with self.db.engine.begin() as conn:
            from sqlalchemy import text
            conn.execute(text("DELETE FROM dashboard_user WHERE id = 'creator'"))
        self.db.session.expire_all()
        self.assertEqual(self._recipients(row)['emails'], ['owner-a@example.invalid'])

    def test_no_grants_and_no_creator_means_nobody(self):
        from models.native import NativeScanReportSchedule
        self._drop_creator_grant()
        row = NativeScanReportSchedule(environment_id=self.env.id, project_id=self.project.id, cadence='weekly',
                                       weekday=0, options={})
        self.db.session.add(row)
        self.db.session.commit()
        from services import scan_report_schedule_service as service
        self.assertEqual(service.recipients(self.db.session, row), {'emails': [], 'skipped': []})

    def _drop_creator_grant(self):
        from models.native import NativeProjectMember
        self.db.session.query(NativeProjectMember).filter_by(user_id='creator').delete()
        self.db.session.commit()

    def test_a_creator_who_lost_the_grant_receives_nothing(self):
        # Review 086 R1: the creator receives the report e-mails only while they may still open the report.
        from services import scan_report_schedule_service as service
        self._grant('owner-a', 'owner')
        row = self._create()
        self._drop_creator_grant()
        result = service.recipients(self.db.session, row)
        self.assertEqual(result['emails'], ['owner-a@example.invalid'])
        self.assertEqual(result['skipped'], [{'email': 'creator@example.invalid', 'reason': 'no_access'}])
        self.assertIsNone(service.creator_email(self.db.session, row))

    def test_a_creator_with_a_lower_grant_receives_nothing(self):
        from models.native import NativeProjectMember
        from services import scan_report_schedule_service as service
        row = self._create()
        self._drop_creator_grant()
        self.db.session.add(NativeProjectMember(product_id=self.project.id, user_id='creator',
                                                access_level='maintainer'))
        self.db.session.commit()
        self.assertEqual(service.recipients(self.db.session, row)['emails'], [])
        self.assertIsNone(service.creator_email(self.db.session, row))

    def test_an_admin_creator_without_a_grant_still_receives(self):
        from models import User
        from services import scan_report_schedule_service as service
        row = self._create()
        self._drop_creator_grant()
        self.db.session.get(User, 'creator').role = 'admin'
        self.db.session.commit()
        self.assertEqual(service.recipients(self.db.session, row)['emails'], ['creator@example.invalid'])
        self.assertEqual(service.creator_email(self.db.session, row), 'creator@example.invalid')

    def test_deactivated_people_receive_nothing(self):
        # Review 086 R1: neither a deactivated owner nor a deactivated creator.
        from models import User
        from services import scan_report_schedule_service as service
        self._grant('owner-a', 'owner')
        self._grant('owner-gone', 'owner')
        row = self._create()
        self.db.session.get(User, 'owner-gone').role = 'deactivated'
        self.db.session.get(User, 'creator').role = 'deactivated'
        self.db.session.commit()
        result = service.recipients(self.db.session, row)
        self.assertEqual(result['emails'], ['owner-a@example.invalid'])
        self.assertEqual(sorted((e['email'], e['reason']) for e in result['skipped']),
                         [('creator@example.invalid', 'deactivated'), ('owner-gone@example.invalid', 'deactivated')])
        self.assertIsNone(service.creator_email(self.db.session, row))

    def test_the_recipients_level_is_the_level_the_report_endpoints_need(self):
        """One rule: who is e-mailed is who can open the report."""
        from routes.reports import SCAN_REPORT_ACCESS_LEVEL
        from services.scan_report_schedule_service import RECIPIENT_ACCESS_LEVEL
        self.assertEqual(RECIPIENT_ACCESS_LEVEL, SCAN_REPORT_ACCESS_LEVEL)


if __name__ == '__main__':
    unittest.main()
