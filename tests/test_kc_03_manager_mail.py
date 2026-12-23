"""KC-03 part 2: a manager's mail is the weekly manager report and nothing else.

PostgreSQL (`pg_support`), the real app, mail through `services.email_service.send_with_timeout` (patched, BUG-08).

* `drop_read_only_role_emails`: managers out, everybody else in the same order, case ignored.
* The funnel (`email_service._send_by_locale`): a manager is dropped whatever put the address on the list (a scan
  notification's Product contact, a digest's recipient list); a list of managers only is "sent" (True), not a failure
  the caller retries; an empty list stays False. The AI review result mail and the scheduled scan report mail go
  through it too.
* The senders outside the funnel: the developer weekly report, the scheduled scan report's recipient list
  (`recipients`, `creator_email`).
* The weekly manager report ADDS the manager-role users to `MANAGER_REPORT_RECIPIENTS`, minus an opted-out person and a
  deactivated one, one address once.
* Non-managers are unchanged in every path.
"""
import os
import sys
import unittest
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support  # noqa: E402


class _MailCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True)
        self.app.config['CACHE'] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        from models import db
        self.db = db
        self.addCleanup(db.session.remove)
        db.create_all()
        self._users()
        self.settings = self.app.config['SETTINGS_SERVICE']
        for key, value in {'APP_MODE': 'production', 'DEFAULT_LOCALE': 'en', 'MAIL_SERVER': 'smtp.example.invalid',
                           'MAIL_USERNAME': 'secops@example.invalid', 'MAIL_PASSWORD': 'x'}.items():
            self.settings.set(key, value)
        from services.branding_service import BrandingService
        BrandingService.invalidate_cache()
        self.sent = []
        patcher = patch('services.email_service.send_with_timeout',
                        side_effect=lambda mail, msg, timeout=None: self.sent.append(msg))
        patcher.start()
        self.addCleanup(patcher.stop)

    def _users(self):
        from models import User
        rows = (('mgr', 'Mgr@Example.invalid', 'manager'),
                ('mgr-off', 'mgr-off@example.invalid', 'manager'),
                ('mgr-gone', 'mgr-gone@example.invalid', 'deactivated'),
                ('dev', 'dev@example.invalid', 'user'),
                ('boss', 'boss@example.invalid', 'admin'))
        for uid, email, role in rows:
            user = User(uid, uid, email)
            user.role = role
            user.locale = 'en'
            self.db.session.add(user)
        self.db.session.commit()

    def _recipients_sent(self):
        return sorted(r for m in self.sent for r in m.recipients)


class DropFilterTest(_MailCase):

    def test_managers_go_everyone_else_stays_in_order(self):
        from services.user_identity import drop_read_only_role_emails
        emails = ['dev@example.invalid', 'mgr@example.invalid', 'outsider@example.invalid', 'BOSS@example.invalid',
                  'MGR-off@example.invalid']
        self.assertEqual(drop_read_only_role_emails(emails),
                         ['dev@example.invalid', 'outsider@example.invalid', 'BOSS@example.invalid'])

    def test_nothing_to_drop_returns_the_list_unchanged(self):
        from services.user_identity import drop_read_only_role_emails
        self.assertEqual(drop_read_only_role_emails([]), [])
        self.assertEqual(drop_read_only_role_emails(None), [])
        self.assertEqual(drop_read_only_role_emails(['', None, 'dev@example.invalid']), ['', None, 'dev@example.invalid'])

    def test_a_deactivated_manager_is_not_a_manager_row(self):
        # The filter drops the read-only role only; a deactivated account is the other readers' business.
        from services.user_identity import drop_read_only_role_emails
        self.assertEqual(drop_read_only_role_emails(['mgr-gone@example.invalid']), ['mgr-gone@example.invalid'])

    def _allow_case_only_twins(self):
        # Since migration 219 the database refuses two rows that differ only by case; an older one may still hold them.
        from sqlalchemy import text
        self.db.session.execute(text('DROP INDEX IF EXISTS uq_dashboard_user_email_lower'))
        self.db.session.commit()

    def _add_users(self, rows):
        from models import User
        self._allow_case_only_twins()
        for uid, email, role in rows:
            user = User(uid, uid, email)
            user.role = role
            user.locale = 'en'
            self.db.session.add(user)
        self.db.session.commit()

    def test_the_combined_filter_drops_managers_and_deactivated_accounts_in_one_select(self):
        from services.user_identity import drop_unmailable_role_emails
        from tests import sql_counter

        emails = ['dev@example.invalid', 'mgr@example.invalid', 'MGR-GONE@example.invalid', 'boss@example.invalid',
                  '', None]
        with sql_counter.statements(self.db.engine, kinds=('select',)) as seen:
            kept = drop_unmailable_role_emails(emails)
        self.assertEqual(kept, ['dev@example.invalid', 'boss@example.invalid', '', None])
        self.assertEqual(len(seen), 1)

    def test_a_case_only_twin_pair_of_a_manager_and_a_deactivated_account_is_dropped(self):
        from services.user_identity import (
            drop_deactivated_role_emails, drop_read_only_role_emails, drop_unmailable_role_emails)
        self._add_users([('twin-m', 'Twin@example.invalid', 'manager'),
                         ('twin-d', 'twin@example.invalid', 'deactivated'),
                         ('act-m', 'Act@example.invalid', 'manager'),
                         ('act-u', 'act@example.invalid', 'user')])
        pair = ['twin@example.invalid', 'act@example.invalid']
        # Run one after the other the two filters each see a twin that is not in their role set, so the pair passes both.
        self.assertEqual(drop_deactivated_role_emails(drop_read_only_role_emails(pair)), pair)
        # One set of roles: every twin of the pair cannot receive the mail. A twin with an active role keeps it.
        self.assertEqual(drop_unmailable_role_emails(pair), ['act@example.invalid'])

    def test_the_two_older_names_still_filter_their_own_role(self):
        from services.user_identity import drop_deactivated_role_emails, drop_read_only_role_emails
        emails = ['mgr@example.invalid', 'mgr-gone@example.invalid', 'dev@example.invalid']
        self.assertEqual(drop_read_only_role_emails(emails), ['mgr-gone@example.invalid', 'dev@example.invalid'])
        self.assertEqual(drop_deactivated_role_emails(emails), ['mgr@example.invalid', 'dev@example.invalid'])


class FunnelTest(_MailCase):

    def _scan_notification(self, emails):
        from services.email_service import send_scan_notification
        users = [{'email': e, 'name': e.split('@')[0], 'role': 'Developer'} for e in emails]
        scans = [{'scan_info': {'tool': 'Trivy', 'date': datetime(2026, 10, 1, 8, 0), 'engagement': 'Tag Release',
                                'branch': 'main', 'build_id': '12'},
                  'stats': {'new': 1, 'active': 3, 'critical': 0, 'high': 1, 'closed': 0},
                  'findings': [], 'closed_findings': []}]
        return send_scan_notification(users, 7, 'contoso', scans)

    def test_a_manager_product_contact_gets_no_scan_notification(self):
        self.assertTrue(self._scan_notification(['mgr@example.invalid', 'dev@example.invalid',
                                                 'outsider@example.invalid']))
        self.assertEqual(self._recipients_sent(), ['dev@example.invalid', 'outsider@example.invalid'])

    def test_a_list_of_managers_only_is_sent_not_failed(self):
        self.assertTrue(self._scan_notification(['mgr@example.invalid', 'mgr-off@example.invalid']))
        self.assertEqual(self.sent, [])

    def test_the_digest_recipients_lose_the_manager_too(self):
        from services.email_service import send_scan_stream_queue_digest
        streams = [{'product': 'p', 'environment': 'e', 'label': 'l', 'active_findings': 1, 'waiting': False}]
        self.assertTrue(send_scan_stream_queue_digest(['boss@example.invalid', 'mgr@example.invalid'], streams, 1))
        self.assertEqual(self._recipients_sent(), ['boss@example.invalid'])

    def test_a_list_of_deactivated_accounts_only_is_sent_not_failed(self):
        self.assertTrue(self._scan_notification(['mgr-gone@example.invalid']))
        self.assertEqual(self.sent, [])

    def test_a_case_only_twin_pair_of_a_manager_and_a_deactivated_account_gets_no_scan_notification(self):
        self._add_twin_pair()
        self.assertTrue(self._scan_notification(['twin@example.invalid', 'dev@example.invalid']))
        self.assertEqual(self._recipients_sent(), ['dev@example.invalid'])

    def _add_twin_pair(self):
        from models import User
        from sqlalchemy import text
        self.db.session.execute(text('DROP INDEX IF EXISTS uq_dashboard_user_email_lower'))
        self.db.session.commit()
        for uid, email, role in (('twin-m', 'Twin@example.invalid', 'manager'),
                                 ('twin-d', 'twin@example.invalid', 'deactivated')):
            user = User(uid, uid, email)
            user.role = role
            user.locale = 'en'
            self.db.session.add(user)
        self.db.session.commit()

    def test_non_managers_are_unchanged(self):
        self.assertTrue(self._scan_notification(['dev@example.invalid', 'boss@example.invalid']))
        self.assertEqual(self._recipients_sent(), ['boss@example.invalid', 'dev@example.invalid'])

    def test_an_empty_list_is_still_a_failure(self):
        from services.email_service import _send_by_locale
        build = MagicMock()
        self.assertFalse(_send_by_locale(MagicMock(), [], build, 'nothing'))
        self.assertFalse(_send_by_locale(MagicMock(), ['', None], build, 'blank'))
        build.assert_not_called()

    def test_the_ai_review_result_mail_drops_a_manager_trigger_and_grant(self):
        from services import ai_review_service
        finding = SimpleNamespace(id=9, title='A finding', test=SimpleNamespace(
            environment=SimpleNamespace(product=SimpleNamespace(id=5))))
        with patch('services.access_service.get_all_grantees_for_product',
                   return_value=[('mgr-off', 'developer'), ('dev', 'developer')]), \
                patch('flask.render_template', return_value='<p>x</p>'):
            ai_review_service._send_result_email(self.app, finding, 'false_p', 'agree', 'because', 'mgr@example.invalid',
                                                'Mgr', 'contoso', False)
        self.assertEqual(self._recipients_sent(), ['dev@example.invalid'])


class ScheduledScanReportTest(_MailCase):

    def setUp(self):
        super().setUp()
        patcher = patch('services.scan_report_schedule_service.get_all_grantees_for_project',
                        return_value=[('mgr', 'owner'), ('dev', 'owner'), ('boss', 'owner')])
        patcher.start()
        self.addCleanup(patcher.stop)
        self.schedule = SimpleNamespace(project_id=1, created_by_id=None)

    def test_recipients_skip_the_manager_and_say_why(self):
        from services import scan_report_schedule_service as schedules
        result = schedules.recipients(self.db.session, self.schedule)
        self.assertEqual(result['emails'], ['boss@example.invalid', 'dev@example.invalid'])
        self.assertEqual(result['skipped'], [{'email': 'Mgr@Example.invalid', 'reason': schedules.SKIP_READ_ONLY_ROLE}])

    def test_a_manager_creator_gets_no_failure_mail(self):
        from services import scan_report_schedule_service as schedules
        self.assertIsNone(schedules.creator_email(self.db.session, SimpleNamespace(project_id=1, created_by_id='mgr')))
        self.assertEqual(schedules.creator_email(self.db.session, SimpleNamespace(project_id=1, created_by_id='dev')),
                         'dev@example.invalid')

    def test_the_sender_drops_a_manager_even_when_given_the_address(self):
        from services.email_service import send_scheduled_scan_report
        report = SimpleNamespace(report_no='SR-1', id=1, schedule_id=None, schedule=None, status='ready')
        with patch('services.email_service.render_template', return_value='<p>x</p>'), \
                patch('services.email_service.scan_report_page_url', return_value='https://secops.example/r/1'):
            self.assertTrue(send_scheduled_scan_report(report, ['mgr@example.invalid', 'dev@example.invalid'], 'ready'))
        self.assertEqual(self._recipients_sent(), ['dev@example.invalid'])


class DeveloperReportTest(_MailCase):

    def test_a_manager_with_a_stored_grant_gets_no_developer_report(self):
        from models.native import NativeProduct, NativeProject
        from services.findings_service import FindingsService
        from services.report_service import ReportService
        portfolio = NativeProduct(name='Portfolio')
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name='some-project', prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.commit()
        self.settings.set('ENABLE_DEV_REPORTS', 'true')
        self.app.config['DOJO_SERVICE'] = FindingsService(self.db.session)
        service = ReportService()
        # The access map ignores a manager's grants (part 1); this pins that the mail does too if one slips through.
        with patch('services.access_service.get_user_product_access_map', return_value={project.id: 'developer'}), \
                patch.object(service, 'generate_developer_report', return_value=b'%PDF-fake'), \
                patch('services.report_service.render_template', return_value='<p>x</p>'):
            service.send_all_developer_reports()
        recipients = [a.lower() for a in self._recipients_sent()]
        self.assertIn('dev@example.invalid', recipients)
        self.assertIn('boss@example.invalid', recipients)
        self.assertNotIn('mgr@example.invalid', recipients)
        self.assertNotIn('mgr-off@example.invalid', recipients)


class WeeklyManagerReportTest(_MailCase):

    def _prefs(self, user_id, **kw):
        from models.native import NativeUserNotificationPref
        self.db.session.add(NativeUserNotificationPref(user_id=user_id, product_id=None, **kw))
        self.db.session.commit()

    def _recipients(self, configured=''):
        from services.report_service import manager_report_recipients
        return manager_report_recipients(configured)

    def test_the_manager_role_is_added_to_the_setting(self):
        self.assertEqual(self._recipients('outsider@example.invalid, boss@example.invalid'),
                         ['outsider@example.invalid', 'boss@example.invalid', 'mgr-off@example.invalid',
                          'Mgr@Example.invalid'])

    def test_one_address_once_whatever_its_case(self):
        self.assertEqual(self._recipients('MGR@example.invalid, mgr@EXAMPLE.invalid'),
                         ['MGR@example.invalid', 'mgr-off@example.invalid'])

    def test_an_opted_out_manager_gets_nothing(self):
        self._prefs('mgr-off', level='disabled')
        self.assertEqual(self._recipients(), ['Mgr@Example.invalid'])
        self._prefs('mgr', level='custom', custom_reports=False)
        self.assertEqual(self._recipients(), [])

    def test_a_project_level_opt_out_does_not_count(self):
        from models.native import NativeProduct, NativeProject, NativeUserNotificationPref
        portfolio = NativeProduct(name='P')
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name='proj', prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.flush()
        self.db.session.add(NativeUserNotificationPref(user_id='mgr', product_id=project.id, level='disabled'))
        self.db.session.commit()
        self.assertIn('Mgr@Example.invalid', self._recipients())

    def test_a_deactivated_person_is_dropped_even_from_the_setting(self):
        self.assertEqual(self._recipients('mgr-gone@example.invalid, dev@example.invalid'),
                         ['dev@example.invalid', 'mgr-off@example.invalid', 'Mgr@Example.invalid'])

    def test_a_person_in_the_setting_who_opted_out_is_dropped(self):
        self._prefs('dev', level='disabled')
        self.assertNotIn('dev@example.invalid', self._recipients('dev@example.invalid'))

    def test_the_report_goes_to_the_managers_and_only_there(self):
        from services.report_service import ReportService
        self.settings.set('MANAGER_REPORT_RECIPIENTS', 'outsider@example.invalid')
        self._prefs('mgr-off', level='disabled')
        with patch.object(ReportService, 'manager_report_context', return_value={}), \
                patch.object(ReportService, 'render_manager_pdf', return_value=b'%PDF-fake'), \
                patch('services.report_service.render_template', return_value='<p>x</p>'):
            ok, text, count = ReportService().send_weekly_report(return_details=True)
        self.assertTrue(ok, text)
        self.assertEqual(count, 2)
        self.assertEqual(self._recipients_sent(), ['Mgr@Example.invalid', 'outsider@example.invalid'])

    def test_no_setting_and_no_manager_is_still_an_error(self):
        from services.report_service import ReportService
        self.db.session.query(__import__('models').User).filter_by(role='manager').update({'role': 'user'})
        self.db.session.commit()
        self.settings.set('MANAGER_REPORT_RECIPIENTS', '')
        ok, text, count = ReportService().send_weekly_report(return_details=True)
        self.assertFalse(ok)
        self.assertIn('No manager report recipients', text)
        self.assertEqual(self.sent, [])


if __name__ == '__main__':
    unittest.main()
