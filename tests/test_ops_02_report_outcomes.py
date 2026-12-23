"""OPS-02 R11: the weekly report senders tell the scheduled job what went out.

Both senders catch their own send failures, so `job_run` saw no exception and recorded every run as a success: a
developer report run in which all 33 sends failed was green on the Job Health panel. Given the job's `JobOutcome`,
they now count each send, so every send failing reads as a failed run and some failing as a partial one.
"""
import os
import sys
import unittest
from datetime import date
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class _ReportCase(unittest.TestCase):

    def setUp(self):
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, CACHE=None)
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        from services.settings_service import SettingsService
        self.db = db
        db.create_all()
        settings = SettingsService()
        for key, value in {'MAIL_SERVER': 'smtp.example.com', 'MAIL_PORT': '587', 'MAIL_USE_TLS': 'true',
                           'MAIL_USERNAME': 'secops@example.com', 'MAIL_PASSWORD': 'p', 'APP_MODE': 'production',
                           'ENABLE_DEV_REPORTS': 'true'}.items():
            settings.set(key, value)
        self.app.config['SETTINGS_SERVICE'] = settings
        self.settings = settings

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    @staticmethod
    def failing_for(*addresses):
        def send(mail, msg, timeout=None):
            if set(msg.recipients) & set(addresses):
                raise ConnectionError('smtp said no')
        return send

    def outcome(self):
        from services.job_health_service import JobOutcome
        return JobOutcome()


class ManagerReportOutcomeTest(_ReportCase):

    def send(self, failing=()):
        from services.report_service import ReportService
        outcome = self.outcome()
        service = ReportService()
        with patch('services.report_service.group_emails_by_locale',
                   return_value={'en': ['en@example.com'], 'tr': ['tr@example.com']}), \
                patch.object(service, 'manager_report_context', return_value={}), \
                patch.object(service, 'render_manager_pdf', return_value=b'%PDF-fake'), \
                patch('services.email_service.send_with_timeout', side_effect=self.failing_for(*failing)):
            result = service.send_weekly_report(is_scheduled=True, outcome=outcome)
        return result, outcome

    def test_every_language_sent_is_a_success(self):
        result, outcome = self.send()
        self.assertTrue(result)
        self.assertEqual((outcome.succeeded, outcome.failed, outcome.status(False)), (2, 0, 'success'))

    def test_the_second_language_failing_is_partial(self):
        result, outcome = self.send(failing=('tr@example.com',))
        self.assertFalse(result)
        self.assertEqual((outcome.succeeded, outcome.failed, outcome.status(False)), (1, 1, 'partial'))

    def test_a_failing_first_language_does_not_stop_the_second(self):
        """WEEKLY-LANG-ISOLATE: the first group's send raises, the second group still gets the report."""
        from models.dashboard import AuditLog
        from services.report_service import ReportService
        outcome = self.outcome()
        service = ReportService()
        calls = []

        def send(mail, msg, timeout=None):
            calls.append(list(msg.recipients))
            if 'en@example.com' in msg.recipients:
                raise ConnectionError('smtp said no')

        with patch('services.report_service.group_emails_by_locale',
                   return_value={'en': ['en@example.com'], 'tr': ['tr@example.com']}), \
                patch.object(service, 'manager_report_context', return_value={}), \
                patch.object(service, 'render_manager_pdf', return_value=b'%PDF-fake'), \
                patch('services.email_service.send_with_timeout', side_effect=send):
            result = service.send_weekly_report(is_scheduled=True, outcome=outcome)
        self.assertFalse(result)
        self.assertEqual(calls, [['en@example.com'], ['tr@example.com']])
        self.assertEqual((outcome.succeeded, outcome.failed, outcome.status(False)), (1, 1, 'partial'))
        row = AuditLog.query.filter_by(action='weekly_report_failed').order_by(AuditLog.id.desc()).first()
        self.assertIn('Languages sent: tr', row.detail)
        self.assertIn('Languages failed: en', row.detail)
        self.assertNotIn('smtp said no', row.detail)

    def test_a_language_whose_pdf_could_not_be_built_does_not_stop_the_other(self):
        from models.dashboard import AuditLog
        from services.report_service import ReportService
        outcome = self.outcome()
        service = ReportService()
        calls = []
        with patch('services.report_service.group_emails_by_locale',
                   return_value={'en': ['en@example.com'], 'tr': ['tr@example.com']}), \
                patch.object(service, 'manager_report_context', return_value={}), \
                patch.object(service, 'render_manager_pdf', side_effect=[None, b'%PDF-fake']), \
                patch('services.email_service.send_with_timeout',
                      side_effect=lambda mail, msg, timeout=None: calls.append(list(msg.recipients))):
            result = service.send_weekly_report(is_scheduled=True, outcome=outcome)
        self.assertFalse(result)
        self.assertEqual(calls, [['tr@example.com']])
        self.assertEqual((outcome.succeeded, outcome.failed, outcome.status(False)), (1, 1, 'partial'))
        row = AuditLog.query.filter_by(action='weekly_report_failed').order_by(AuditLog.id.desc()).first()
        self.assertIn('Languages sent: tr', row.detail)
        self.assertIn('Languages failed: en', row.detail)

    def test_nothing_sent_is_a_failed_run(self):
        result, outcome = self.send(failing=('en@example.com', 'tr@example.com'))
        self.assertFalse(result)
        self.assertEqual((outcome.succeeded, outcome.failed, outcome.status(False)), (0, 2, 'failed'))

    def test_no_recipients_is_nothing_to_send(self):
        from services.report_service import ReportService
        self.settings.set('MANAGER_REPORT_RECIPIENTS', '')
        outcome = self.outcome()
        self.assertFalse(ReportService().send_weekly_report(is_scheduled=True, outcome=outcome))
        self.assertEqual((outcome.skipped, outcome.status(False)), (1, 'success'))

    def test_no_smtp_account_is_a_failed_run(self):
        from services.report_service import ReportService
        self.settings.set('MAIL_USERNAME', '')
        outcome = self.outcome()
        self.assertFalse(ReportService().send_weekly_report(is_scheduled=True, outcome=outcome))
        self.assertEqual(outcome.status(False), 'failed')

    def setUp(self):
        super().setUp()
        self.settings.set('MANAGER_REPORT_RECIPIENTS', 'en@example.com, tr@example.com')


class DeveloperReportOutcomeTest(_ReportCase):

    def setUp(self):
        super().setUp()
        from models.dashboard import User
        from models.native import NativeProduct, NativeProject, NativeProjectMember
        suffix = self.id().rsplit('.', 1)[-1][-20:]
        portfolio = NativeProduct(name=f'ops02-portfolio-{suffix}')
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name=f'ops02-project-{suffix}', prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.flush()
        # Only this test's developers: the report goes to every developer the database knows.
        for model in (NativeProjectMember,):
            self.db.session.query(model).delete()
        self.db.session.query(User).filter(User.id.like('ops02-dev-%')).delete(synchronize_session=False)
        self.devs = []
        for n in (1, 2):
            dev = User(id=f'ops02-dev-{n}', name=f'Dev {n}', email=f'dev{n}@example.com')
            dev.role = 'user'
            self.db.session.add(dev)
            self.db.session.flush()
            self.db.session.add(NativeProjectMember(product_id=project.id, user_id=dev.id, access_level='developer'))
            self.devs.append(dev.email)
        self.db.session.commit()
        findings = MagicMock()
        findings.get_findings_for_product.return_value = [
            {'severity': 'High', 'date': date.today(), 'sla_expiration_date': None}]
        self.app.config['DOJO_SERVICE'] = findings

    def send(self, failing=(), pdf=b'%PDF-fake'):
        from services.report_service import ReportService
        outcome = self.outcome()
        service = ReportService()
        with patch.object(service, 'generate_developer_report', return_value=pdf), \
                patch('services.email_service.send_with_timeout', side_effect=self.failing_for(*failing)):
            service.send_all_developer_reports(outcome=outcome)
        return outcome

    def test_every_report_sent_is_a_success(self):
        outcome = self.send()
        self.assertEqual((outcome.succeeded, outcome.failed, outcome.status(False)), (2, 0, 'success'))

    def test_one_developer_failing_is_partial(self):
        outcome = self.send(failing=('dev2@example.com',))
        self.assertEqual((outcome.succeeded, outcome.failed, outcome.status(False)), (1, 1, 'partial'))

    def test_every_send_failing_is_a_failed_run(self):
        outcome = self.send(failing=tuple(self.devs))
        self.assertEqual((outcome.succeeded, outcome.failed, outcome.status(False)), (0, 2, 'failed'))

    def test_a_report_that_could_not_be_built_is_a_failure(self):
        outcome = self.send(pdf=None)
        self.assertEqual((outcome.failed, outcome.status(False)), (2, 'failed'))

    def test_reports_switched_off_is_nothing_to_send(self):
        self.settings.set('ENABLE_DEV_REPORTS', 'false')
        outcome = self.send()
        self.assertEqual((outcome.succeeded, outcome.failed, outcome.status(False)), (0, 0, 'success'))


if __name__ == '__main__':
    unittest.main()
