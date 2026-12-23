"""OPS-02 part B, user decision S4: the weekly reports' day and time are settings on the Mail settings page.

A save lands in whichever worker served it, while the scheduler lives in one worker of one pod, so a save cannot
reschedule a cron job. The reports are one job that checks every five minutes whether a report's day and time have
come this week (Turkey time), and claims the week before it sends: a change applies from the next check, this week
if the new time is still ahead, and a report goes out at most once a week. Plan:
internal plan OPS-02.
"""
import os
import sys
import unittest
from datetime import datetime, time, timedelta, timezone
from unittest.mock import patch
from zoneinfo import ZoneInfo

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import setting_registry as registry
from services.setting_registry import SettingValueError, parse

IST = ZoneInfo('Europe/Istanbul')
UTC = timezone.utc
MANAGER_DAY, MANAGER_TIME = 'WEEKLY_MANAGER_REPORT_DAY', 'WEEKLY_MANAGER_REPORT_TIME'
DEV_DAY, DEV_TIME = 'WEEKLY_DEVELOPER_REPORT_DAY', 'WEEKLY_DEVELOPER_REPORT_TIME'
KEYS = (MANAGER_DAY, MANAGER_TIME, DEV_DAY, DEV_TIME)
REPORTS = ('weekly_manager_report', 'weekly_developer_report')


class ReportScheduleSettingsTest(unittest.TestCase):
    """The four settings, as the registry validates them."""

    def test_the_defaults_are_todays_schedule(self):
        self.assertEqual({key: registry.default_of(key) for key in KEYS},
                         {MANAGER_DAY: 'mon', MANAGER_TIME: '05:00', DEV_DAY: 'mon', DEV_TIME: '08:00'})

    def test_they_are_one_admin_only_section_of_the_mail_page(self):
        self.assertEqual(registry.REPORT_SCHEDULE_PAGE[0], 'mail')
        specs = registry.specs_in(registry.REPORT_SCHEDULE_PAGE)
        self.assertEqual([spec.key for spec in specs], list(KEYS))
        self.assertEqual({spec.edit_role for spec in specs}, {'admin'})
        self.assertTrue(all(str(spec.help) for spec in specs))

    def test_the_day_is_a_day_of_the_week(self):
        for key in (MANAGER_DAY, DEV_DAY):
            spec = registry.spec_for(key)
            self.assertEqual(spec.choices, ('mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'))
            self.assertEqual(parse(spec, 'fri'), 'fri')
            for bad in ('monday', 'Mon', '1', ''):
                with self.subTest(key=key, value=bad), self.assertRaises(SettingValueError):
                    parse(spec, bad)

    def test_the_time_is_24_hour_and_never_in_the_clock_change_hours(self):
        """01:00-02:59 is when zones with daylight saving change their clocks (plan section 2.6.3)."""
        for key in (MANAGER_TIME, DEV_TIME):
            spec = registry.spec_for(key)
            for raw, value in (('05:00', '05:00'), ('5:00', '05:00'), (' 12:30 ', '12:30'), ('00:30', '00:30'),
                               ('00:59', '00:59'), ('03:00', '03:00'), ('23:59', '23:59')):
                with self.subTest(key=key, value=raw):
                    self.assertEqual(parse(spec, raw), value)
            for bad in ('01:00', '1:15', '02:59', '24:00', '05:60', '5', '0500', '05:00:00', 'x', ''):
                with self.subTest(key=key, value=bad), self.assertRaises(SettingValueError):
                    parse(spec, bad)

    def test_the_reports_are_checked_every_five_minutes_as_the_help_says(self):
        from services import schedule
        start = datetime(2026, 10, 5, 7, 58, tzinfo=IST)
        fires = schedule.fire_times('weekly_reports_job', start, start + timedelta(hours=1))
        self.assertEqual({(later - earlier).total_seconds() for earlier, later in zip(fires, fires[1:])}, {300.0})
        self.assertEqual(fires[0], datetime(2026, 10, 5, 8, 0, tzinfo=IST), 'the default 08:00 is a check')
        self.assertIn('five minutes', str(registry.spec_for(MANAGER_TIME).help))

    def test_the_refusal_names_the_clock_change_hours(self):
        with self.assertRaises(SettingValueError) as refused:
            parse(registry.spec_for(MANAGER_TIME), '02:30')
        self.assertIn('01:00', str(refused.exception))
        self.assertIn('02:59', str(refused.exception))


class _WeeklyCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        from tests.test_ops_02_claims import scheduler_app
        cls.app, _ = scheduler_app()
        cls.app.config['WTF_CSRF_ENABLED'] = False

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db, ScheduledJobClaim, ScheduledJobRun, SystemSetting
        self.db = db
        db.session.query(ScheduledJobClaim).filter(ScheduledJobClaim.job_name.in_(REPORTS)).delete(
            synchronize_session=False)
        db.session.query(ScheduledJobRun).delete()
        db.session.query(SystemSetting).filter(SystemSetting.key.in_(KEYS + ('ENABLE_DEV_REPORTS',))).delete(
            synchronize_session=False)
        db.session.commit()
        # A Monday weeks ahead of the real clock: runs are stamped with the real time, and a run recorded after a
        # report's time counts as that week's report.
        today = datetime.now(IST).date()
        self.monday = today - timedelta(days=today.weekday()) + timedelta(weeks=3)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def set(self, **values):
        from models import SystemSetting
        for key, value in values.items():
            self.db.session.merge(SystemSetting(key=key, value=value))
        self.db.session.commit()

    def at(self, day, hour, minute, second=0):
        """Turkey time, `day` days after the test's Monday."""
        return datetime.combine(self.monday + timedelta(days=day), time(hour, minute, second), tzinfo=IST)

    def check(self, when):
        """One run of the reports' five-minute check at `when`: (manager reports sent, developer report runs)."""
        from services.report_service import ReportService
        with patch('services.job_claim_service.utc_now', return_value=when.astimezone(UTC)), \
                patch.object(ReportService, 'send_weekly_report', autospec=True, return_value=True) as manager, \
                patch.object(ReportService, 'send_all_developer_reports', autospec=True,
                             return_value=True) as developer:
            job = self.app.apscheduler.get_job('weekly_reports_job')
            self.assertIsNotNone(job, 'weekly_reports_job is registered')
            job.func()
        return manager.call_count, developer.call_count


class WeeklyReportJobTest(_WeeklyCase):

    def test_by_default_the_reports_go_out_on_monday_at_0500_and_0800_once_a_week(self):
        self.assertEqual(self.check(self.at(0, 4, 55)), (0, 0))
        self.assertEqual(self.check(self.at(0, 5, 0, 1)), (1, 0))
        self.assertEqual(self.check(self.at(0, 5, 5)), (0, 0), 'the week is claimed')
        self.assertEqual(self.check(self.at(0, 8, 0, 1)), (0, 1))
        self.assertEqual(self.check(self.at(0, 8, 5)), (0, 0))
        self.assertEqual(self.check(self.at(7, 5, 0, 1)), (1, 0), 'next week')

    def test_a_new_day_and_time_apply_from_the_next_check_without_a_restart(self):
        self.set(**{MANAGER_DAY: 'wed', MANAGER_TIME: '14:30'})
        self.assertEqual(self.check(self.at(0, 5, 0, 1)), (0, 0))
        self.assertEqual(self.check(self.at(2, 14, 25)), (0, 0))
        self.assertEqual(self.check(self.at(2, 14, 30, 1)), (1, 0))

    def test_the_developer_report_follows_its_own_settings(self):
        self.set(**{DEV_DAY: 'fri', DEV_TIME: '09:15'})
        self.assertEqual(self.check(self.at(0, 8, 0, 1)), (0, 0))
        self.assertEqual(self.check(self.at(4, 9, 15, 1)), (0, 1))

    def test_a_report_goes_out_at_most_an_hour_late_otherwise_next_week(self):
        """The same grace a late cron run has (CRON_MISFIRE_GRACE_SECONDS): a scheduler that was down at the time
        still sends within the hour. Later than that the week is left out: a deploy, or a change to a time that has
        passed, does not send a report in the middle of the week."""
        self.assertEqual(self.check(self.at(0, 5, 59)), (1, 0))
        self.assertEqual(self.check(self.at(7, 6, 0, 1)), (0, 0))
        self.assertEqual(self.check(self.at(9, 12, 0)), (0, 0))
        self.assertEqual(self.check(self.at(14, 5, 0, 1)), (1, 0))

    def test_a_report_an_older_version_sent_without_the_claim_is_not_sent_again(self):
        """A deploy in the hour after a report's time: the old version sent it and recorded the run, but took no
        claim (the claims came with OPS-02). The new version sees the run and claims the week instead."""
        from models import ScheduledJobClaim, ScheduledJobRun
        due = self.at(0, 5, 0).astimezone(UTC).replace(tzinfo=None)
        self.db.session.add(ScheduledJobRun(job_name='weekly_manager_report', started_at=due + timedelta(seconds=5),
                                            finished_at=due + timedelta(seconds=20), status='success'))
        self.db.session.commit()
        self.assertEqual(self.check(self.at(0, 5, 20)), (0, 0))
        self.db.session.expire_all()
        claim = self.db.session.get(ScheduledJobClaim, 'weekly_manager_report')
        self.assertEqual(claim.last_run_date, self.monday)

    def test_an_unreadable_stored_value_is_the_default(self):
        self.set(**{MANAGER_DAY: 'funday', MANAGER_TIME: '25:99'})
        self.assertEqual(self.check(self.at(0, 5, 0, 1)), (1, 0))

    def test_a_run_is_recorded_only_when_a_report_is_due(self):
        from models import ScheduledJobRun
        for minute in (0, 5, 10, 15):
            self.check(self.at(1, 10, minute))
        self.assertEqual(self.db.session.query(ScheduledJobRun).count(), 0)


class MailPageTest(_WeeklyCase):

    def setUp(self):
        super().setUp()
        from models import User
        self.admin = self.db.session.get(User, 'ops02b-admin')
        if self.admin is None:
            self.admin = User(id='ops02b-admin', name='Admin', email='admin@ops02b.test')
            self.admin.role = 'admin'
            self.db.session.add(self.admin)
            self.db.session.commit()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.admin.id
            sess['_fresh'] = True

    def page(self, now):
        with patch('services.job_claim_service.utc_now', return_value=now.astimezone(UTC)):
            response = self.client.get('/config/settings/mail')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_the_page_has_the_schedule_and_the_next_runs_follow_the_settings(self):
        """"Next scheduled run" read the scheduler's in-memory job, which only the worker running the scheduler has:
        on the other workers it was missing (plan section 2.10). It comes from the settings now."""
        self.set(**{MANAGER_DAY: 'thu', MANAGER_TIME: '06:30', 'ENABLE_DEV_REPORTS': 'true'})
        html = self.page(datetime(2026, 10, 5, 12, 0, tzinfo=IST))      # a Monday, after 08:00
        self.assertIn('Weekly report schedule', html)
        for key in KEYS:
            self.assertIn(f'name="{key}"', html)
        for key in (MANAGER_TIME, DEV_TIME):
            self.assertIn(f'id="reg-{key}" name="{key}" type="time"', html)
        self.assertIn('<option value="thu" selected>Thursday</option>', html)
        self.assertIn('Thu, Oct 8, 06:30 +03', html)
        self.assertIn('Mon, Oct 12, 08:00 +03', html)

    def test_a_time_in_the_clock_change_hours_is_refused(self):
        from models import SystemSetting
        response = self.client.post('/config/settings/registry/save', data={
            'group': 'mail|Weekly report schedule', MANAGER_TIME: '01:30', f'original__{MANAGER_TIME}': '05:00'},
            follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.db.session.expire_all()
        self.assertIsNone(self.db.session.get(SystemSetting, MANAGER_TIME))
        self.assertIn('01:00', response.get_data(as_text=True))

    def test_a_saved_time_is_what_the_next_check_uses(self):
        response = self.client.post('/config/settings/registry/save', data={
            'group': 'mail|Weekly report schedule', MANAGER_DAY: 'tue', f'original__{MANAGER_DAY}': 'mon',
            MANAGER_TIME: '07:45', f'original__{MANAGER_TIME}': '05:00'})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.check(self.at(0, 5, 0, 1)), (0, 0))
        self.assertEqual(self.check(self.at(1, 7, 45, 1)), (1, 0))


if __name__ == '__main__':
    unittest.main()
