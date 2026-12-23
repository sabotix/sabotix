"""RPT-01 part 3: the e-mail to the person who requested a scan report (K3, plan 5.8 item 5).

One recipient, the requester, in their own language (I18N-07); a link to the report page and nothing of the report
itself: no attachment, no finding, no count. A failed send does not touch the report (it stays `ready`); the next sweep
tries once more, and then the page shows `notify_error`.

The Turkish strings come from a small test catalog (tests/test_i18n_notifications.py's pattern), so the real gettext
path is what is checked and a wording change in the real catalog does not break these tests.
"""
import os
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support

T0 = datetime(2026, 10, 7, 12, 0, 0)
DASHBOARD = 'https://dash.example.com'

TEST_TR = {
    'Scan report ready: %(report_no)s': 'Tarama raporu hazır: %(report_no)s',
    'Scan report could not be generated: %(report_no)s': 'Tarama raporu üretilemedi: %(report_no)s',
    'Scan report %(report_no)s is ready': 'Tarama raporu %(report_no)s hazır',
    'Open the report page': 'Rapor sayfasını açın',
}


def compile_test_catalog(directory):
    from babel.messages.catalog import Catalog
    from babel.messages.mofile import write_mo
    catalog = Catalog(locale='tr')
    for msgid, msgstr in TEST_TR.items():
        catalog.add(msgid, msgstr)
    path = os.path.join(directory, 'tr', 'LC_MESSAGES')
    os.makedirs(path)
    with open(os.path.join(path, 'messages.mo'), 'wb') as f:
        write_mo(f, catalog)


class ScanReportMailTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.catalog_dir = tempfile.mkdtemp(prefix='rpt01-mail-')
        compile_test_catalog(cls.catalog_dir)
        cls.app.extensions['babel'].translation_directories.append(cls.catalog_dir)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.catalog_dir, True)

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        from flask_babel import get_domain
        get_domain().cache.clear()
        from models import db
        from models.dashboard import AuditLog, User
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanReport
        self.db = db
        self.addCleanup(db.session.remove)
        db.session.query(NativeScanReport).delete()
        db.session.query(AuditLog).filter(AuditLog.target_type == 'scan_report').delete()
        db.session.commit()
        self.env = db.session.query(NativeEnvironment).filter_by(name='Release').first()
        if self.env is None:
            portfolio = NativeProduct(name='Payments')
            db.session.add(portfolio)
            db.session.flush()
            project = NativeProject(name='payments-gateway', prod_type_id=portfolio.id)
            db.session.add(project)
            db.session.flush()
            self.env = NativeEnvironment(name='Release', product_id=project.id)
            db.session.add(self.env)
            for uid, email, locale in (('tr-user', 'ayse@example.com', 'tr'), ('en-user', 'bob@example.com', 'en'),
                                       ('no-mail', None, 'en')):
                user = User(uid, uid, email)
                user.locale = locale
                db.session.add(user)
            db.session.commit()
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.settings.set('APP_MODE', 'production')
        self.settings.set('DEFAULT_LOCALE', 'en')
        self.settings.set('DASHBOARD_URL', DASHBOARD)
        from services.branding_service import BrandingService
        BrandingService.invalidate_cache()

        import services
        from tests.test_rpt_01_scan_report_jobs import FakeReportService
        self.service = FakeReportService()
        for patcher in (patch.dict(sys.modules, {'services.scan_report_service': self.service}),
                        patch.object(services, 'scan_report_service', self.service, create=True)):
            patcher.start()
            self.addCleanup(patcher.stop)

        self.sent = []
        self.smtp_down = False

        def send(mail, message, timeout=None):
            if self.smtp_down:
                raise ConnectionError('smtp down')
            self.sent.append(message)
        patcher = patch('services.email_service.send_with_timeout', side_effect=send)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _site(self):
        from services.branding_service import BrandingService
        return BrandingService.get_site_name()

    def _report(self, requester='en-user', requested_at=T0):
        from models.native import NativeScanReport
        report = NativeScanReport(report_no=NativeScanReport.next_report_no(self.db.session, requested_at),
                                  environment_id=self.env.id, project_id=self.env.product_id, language='en',
                                  requested_by_id=requester, requested_at=requested_at, options={})
        self.db.session.add(report)
        self.db.session.commit()
        return report.id, report.report_no

    def _row(self, report_id):
        from models.native import NativeScanReport
        self.db.session.expire_all()
        return self.db.session.get(NativeScanReport, report_id)

    def _process(self, report_id, moment=T0):
        from services import scan_report_jobs
        return scan_report_jobs.process_report(report_id, 'worker-a', clock=lambda: moment)

    # --- language, link, content -----------------------------------------------------------------------------

    def test_each_requester_gets_the_mail_in_their_own_language(self):
        tr_id, tr_no = self._report('tr-user')
        en_id, en_no = self._report('en-user')
        self.assertEqual(self._process(tr_id), 'ready')
        self.assertEqual(self._process(en_id), 'ready')
        tr, en = self.sent
        self.assertEqual(tr.recipients, ['ayse@example.com'])
        self.assertEqual(tr.subject, f'[{self._site()}] Tarama raporu hazır: {tr_no}')
        self.assertIn(f'Tarama raporu {tr_no} hazır', tr.html)
        self.assertIn('Rapor sayfasını açın', tr.html)
        self.assertEqual(en.recipients, ['bob@example.com'])
        self.assertEqual(en.subject, f'[{self._site()}] Scan report ready: {en_no}')
        self.assertIn(f'Scan report {en_no} is ready', en.html)
        self.assertIn('Open the report page', en.html)

    def test_the_mail_links_to_the_report_page_and_carries_nothing_of_the_report(self):
        from tests.test_rpt_01_scan_report_jobs import FINDING_TITLE
        report_id, report_no = self._report()
        self.assertEqual(self._process(report_id), 'ready')
        (message,) = self.sent
        self.assertIn(f'href="{DASHBOARD}/reports/scan/{report_id}/"', message.html)
        self.assertEqual(message.attachments, [], 'never the PDF (K3)')
        self.assertNotIn(FINDING_TITLE, message.html)
        self.assertNotIn('%PDF', message.html)
        self.assertIn(self._site(), message.html)
        self.assertIn('Payments', message.html)
        self.assertIn('payments-gateway', message.html)
        self.assertIn('Release', message.html)
        row = self._row(report_id)
        self.assertEqual((row.notified_at, row.notify_attempts, row.notify_error), (T0, 1, None))
        from models.dashboard import AuditLog
        (entry,) = self.db.session.query(AuditLog).filter_by(action='scan_report_notified').all()
        self.assertEqual((entry.actor_type, entry.user_name), ('system', 'scan_report_jobs'))

    def test_a_failed_report_mail_says_why(self):
        from services import scan_report_jobs
        report_id, report_no = self._report()
        with patch.object(scan_report_jobs, 'SCAN_REPORT_MAX_FILE_BYTES', 10):
            self.service.pdf = b'x' * 11
            self.assertEqual(self._process(report_id), 'failed')
        (message,) = self.sent
        self.assertEqual(message.subject, f'[{self._site()}] Scan report could not be generated: {report_no}')
        self.assertIn('Narrow the scope and request it again.', message.html)
        self.assertIn(f'{DASHBOARD}/reports/scan/{report_id}/', message.html)
        self.assertEqual(message.attachments, [])

    # --- a failed send -----------------------------------------------------------------------------------------

    def test_an_smtp_failure_keeps_the_report_ready_and_the_next_sweep_tries_once_more(self):
        from services import scan_report_jobs
        report_id, _ = self._report()
        self.smtp_down = True
        self.assertEqual(self._process(report_id), 'ready')
        row = self._row(report_id)
        self.assertEqual((row.status, row.notified_at, row.notify_attempts), ('ready', None, 1))
        self.assertTrue(row.notify_error)
        self.assertTrue(row.pdf_sha256)

        from services import email_service
        with patch.object(email_service, 'send_scan_report_ready',
                          wraps=email_service.send_scan_report_ready) as sender:
            stats = scan_report_jobs.run_sweep(clock=lambda: T0 + timedelta(minutes=1))
            self.assertEqual(sender.call_count, 1, 'the one retry')
            self.assertEqual((stats['notified'], stats['notify_failed']), (0, 1))
            row = self._row(report_id)
            self.assertEqual((row.status, row.notified_at, row.notify_attempts), ('ready', None, 2))
            self.assertTrue(row.notify_error)

            self.smtp_down = False
            scan_report_jobs.run_sweep(clock=lambda: T0 + timedelta(minutes=2))
            self.assertEqual(sender.call_count, 1, 'no third e-mail')
        self.assertFalse(scan_report_jobs.has_work(self.db.session, now=T0 + timedelta(minutes=3)))
        self.assertEqual(self._row(report_id).status, 'ready')

    def test_a_retry_that_goes_through_records_the_mail(self):
        from services import scan_report_jobs
        report_id, _ = self._report()
        self.smtp_down = True
        self._process(report_id)
        self.smtp_down = False
        stats = scan_report_jobs.run_sweep(clock=lambda: T0 + timedelta(minutes=1))
        self.assertEqual(stats['notified'], 1)
        row = self._row(report_id)
        self.assertEqual((row.notified_at, row.notify_error, row.notify_attempts), (T0 + timedelta(minutes=1), None, 2))
        self.assertEqual(len(self.sent), 1)

    def test_send_failure_returns_false_not_none(self):
        from services.email_service import send_scan_report_ready
        report_id, _ = self._report()
        self.assertEqual(self._process(report_id), 'ready')
        self.smtp_down = True
        self.assertIs(send_scan_report_ready(self._row(report_id), True), False)

    # --- nobody to tell, and outside production ------------------------------------------------------------------

    def test_a_requester_without_an_address_gets_nothing_and_is_not_retried(self):
        from services import scan_report_jobs
        report_id, _ = self._report('no-mail')
        self.assertEqual(self._process(report_id), 'ready')
        self.assertEqual(self.sent, [])
        row = self._row(report_id)
        self.assertEqual(row.notify_attempts, scan_report_jobs.SCAN_REPORT_NOTIFY_MAX_ATTEMPTS)
        self.assertTrue(row.notify_error)
        self.assertFalse(scan_report_jobs.has_work(self.db.session, now=T0 + timedelta(minutes=1)))

    def test_outside_production_the_mail_is_suppressed_and_counts_as_sent(self):
        from services.email_service import send_scan_report_ready
        self.settings.set('APP_MODE', 'development')
        report_id, _ = self._report()
        self.assertEqual(self._process(report_id), 'ready')
        self.assertEqual(self.sent, [])
        self.assertEqual(self._row(report_id).notified_at, T0)
        self.assertIs(send_scan_report_ready(self._row(report_id), True), True)


if __name__ == '__main__':
    unittest.main()
