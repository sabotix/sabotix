"""I18N-07: notification e-mails reach each recipient in their own language.

A notification is built by the scheduler or during another user's request, so the active locale is not the
recipient's. Every `send_*` groups its recipients by `dashboard_user.locale` (default language for unknown addresses
or no choice) and sends one message per language, built under `force_locale`.

These tests compile a small test catalog (tests' own translations of a few msgids) into a temporary directory and add
it to the app's translation directories (a later directory overrides an earlier one), so the real gettext path is
what is checked and the assertions do not change when a wording in the real catalog does. The real catalog's
completeness is tests/test_i18n_catalog.py's job.
"""
import logging
import os
import shutil
import sys
import tempfile
import unittest
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support

#: msgid -> the test catalog's Turkish. Only what the assertions look for.
TEST_TR = {
    'New Scan Results (%(tools)s): %(product)s': 'Yeni tarama sonuçları (%(tools)s): %(product)s',
    'New Security Scan Results': 'Yeni Güvenlik Taraması Sonuçları',
    'Risk Acceptance needs your approval: %(name)s': 'Risk kabulü onayınızı bekliyor: %(name)s',
    'Risk Acceptance Approved: %(name)s': 'Risk kabulü onaylandı: %(name)s',
    # PDF reports: the Turkish letters xhtml2pdf must draw with DejaVu Sans, read back with pypdf.
    'Executive Summary': 'Yönetici Özeti ğüşıöçİ',
    'Weekly Manager Report': 'Haftalık Yönetici Raporu',
    'Developer Security Report': 'Geliştirici Güvenlik Raporu ğüşıöçİ',
    'Weekly Security Action Items — %(name)s': 'Haftalık güvenlik işleri — %(name)s',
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


class _AppCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.catalog_dir = tempfile.mkdtemp(prefix='i18n07-')
        self.addCleanup(shutil.rmtree, self.catalog_dir, True)
        compile_test_catalog(self.catalog_dir)
        babel = self.app.extensions['babel']
        babel.translation_directories.append(self.catalog_dir)
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        from flask_babel import get_domain
        get_domain().cache.clear()
        from models import db
        from models.dashboard import User
        self.db = db
        self.addCleanup(db.session.remove)
        for uid, email, locale in (('tr-user', 'Ayse@Example.com', 'tr'), ('en-user', 'bob@example.com', 'en'),
                                   ('no-choice', 'carol@example.com', None)):
            user = User(id=uid, name=uid, email=email)
            user.locale = locale
            db.session.add(user)
        db.session.commit()
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.settings.set('APP_MODE', 'production')
        self.settings.set('DEFAULT_LOCALE', 'en')
        from services.branding_service import BrandingService
        BrandingService.invalidate_cache()
        self.sent = []
        patcher = patch('services.email_service.send_with_timeout',
                        side_effect=lambda mail, msg, timeout=None: self.sent.append(msg))
        patcher.start()
        self.addCleanup(patcher.stop)

    def _site(self):
        from services.branding_service import BrandingService
        return BrandingService.get_site_name()


class GroupByLocaleTest(_AppCase):

    def test_recipients_are_grouped_by_their_language(self):
        from services.locale_service import group_emails_by_locale
        self.assertEqual(group_emails_by_locale([]), {})
        self.assertEqual(group_emails_by_locale(['', '  ', None]), {})
        self.assertEqual(
            group_emails_by_locale(['bob@example.com', 'ayse@example.com', 'stranger@example.com',
                                    'carol@example.com']),
            {'en': ['bob@example.com', 'stranger@example.com', 'carol@example.com'], 'tr': ['ayse@example.com']})

    def test_the_default_language_takes_the_unknown_and_undecided(self):
        from services.locale_service import group_emails_by_locale
        self.settings.set('DEFAULT_LOCALE', 'tr')
        from services.branding_service import BrandingService
        BrandingService.invalidate_cache()
        self.assertEqual(group_emails_by_locale(['stranger@example.com', 'carol@example.com', 'bob@example.com']),
                         {'tr': ['stranger@example.com', 'carol@example.com'], 'en': ['bob@example.com']})


class ScanNotificationTest(_AppCase):

    def _send(self, emails):
        from services.email_service import send_scan_notification
        users = [{'email': e, 'name': e.split('@')[0], 'role': 'Developer'} for e in emails]
        scans = [{'scan_info': {'tool': 'Trivy', 'date': datetime(2026, 9, 30, 8, 0), 'engagement': 'Tag Release',
                                'branch': 'main', 'build_id': '12'},
                  'stats': {'new': 1, 'active': 3, 'critical': 0, 'high': 1, 'closed': 0},
                  'findings': [], 'closed_findings': []}]
        return send_scan_notification(users, 7, 'contoso', scans)

    def test_each_language_gets_its_own_message(self):
        self.assertTrue(self._send(['Ayse@Example.com', 'bob@example.com', 'stranger@example.com']))
        by_recipients = {tuple(m.recipients): m for m in self.sent}
        self.assertEqual(set(by_recipients), {('Ayse@Example.com',), ('bob@example.com', 'stranger@example.com')})
        tr = by_recipients[('Ayse@Example.com',)]
        en = by_recipients[('bob@example.com', 'stranger@example.com')]
        self.assertEqual(tr.subject, f'[{self._site()}] Yeni tarama sonuçları (Trivy): contoso')
        self.assertIn('Yeni Güvenlik Taraması Sonuçları', tr.html)
        self.assertEqual(en.subject, f'[{self._site()}] New Scan Results (Trivy): contoso')
        self.assertIn('New Security Scan Results', en.html)
        self.assertIn('30 Eyl 2026', tr.html, 'dates with month names follow the language')
        self.assertIn('Sep 30, 2026', en.html)

    def test_one_language_one_message_as_before(self):
        self.assertTrue(self._send(['bob@example.com', 'carol@example.com']))
        (msg,) = self.sent
        self.assertEqual(msg.recipients, ['bob@example.com', 'carol@example.com'])

    def test_a_failed_group_makes_the_send_false_and_says_which(self):
        def fail_for_turkish(mail, msg, timeout=None):
            if 'Ayse@Example.com' in msg.recipients:
                raise ConnectionError('smtp down')
            self.sent.append(msg)
        with patch('services.email_service.send_with_timeout', side_effect=fail_for_turkish), \
                self.assertLogs('services.email_service', level=logging.WARNING) as logs:
            self.assertFalse(self._send(['Ayse@Example.com', 'bob@example.com']))
        self.assertEqual([m.recipients for m in self.sent], [['bob@example.com']])
        self.assertTrue(any('tr' in line and 'en' in line for line in logs.output), logs.output)


class RiskAcceptanceTest(_AppCase):

    def test_the_requesters_language_does_not_leak_to_the_approver(self):
        from flask_babel import force_locale
        from services.email_service import send_risk_acceptance_decided, send_risk_acceptance_requested
        ra = SimpleNamespace(id=5, name='RA-5', reason='r', expiration_date=None, created_at=datetime(2026, 9, 30),
                             description='d', justification='j')
        with force_locale('tr'):   # a Turkish user's request is the active locale
            self.assertTrue(send_risk_acceptance_requested(['bob@example.com'], ra, 2, 'ayse@example.com', 'Ayse'))
        (msg,) = self.sent
        self.assertEqual(msg.subject, f'[{self._site()}] Risk Acceptance needs your approval: RA-5')
        self.sent.clear()
        with force_locale('en'):
            self.assertTrue(send_risk_acceptance_decided('Ayse@Example.com', ra, 'approved', 2,
                                                         approver_email='bob@example.com', approver_name='Bob'))
        (msg,) = self.sent
        self.assertEqual(msg.subject, f'[{self._site()}] Risk kabulü onaylandı: RA-5')



def pdf_text(data):
    import io
    from pypdf import PdfReader
    return '\n'.join(page.extract_text() or '' for page in PdfReader(io.BytesIO(data)).pages)


class _ReportCase(_AppCase):

    def setUp(self):
        super().setUp()
        for key, value in {'MAIL_SERVER': 'smtp.example.com', 'MAIL_USERNAME': 'secops@example.com',
                           'MAIL_PASSWORD': 'p', 'ENABLE_DEV_REPORTS': 'true'}.items():
            self.settings.set(key, value)


class ManagerReportTest(_ReportCase):

    def test_one_language_one_pdf(self):
        from services.report_service import ReportService
        self.settings.set('MANAGER_REPORT_RECIPIENTS', 'bob@example.com,carol@example.com')
        with patch('services.report_service.pisa.CreatePDF', wraps=__import__('xhtml2pdf.pisa', fromlist=['CreatePDF']).CreatePDF) as create:
            self.assertTrue(ReportService().send_weekly_report())
        self.assertEqual(create.call_count, 1)
        (msg,) = self.sent
        self.assertEqual(msg.recipients, ['bob@example.com', 'carol@example.com'])


class DeveloperReportTest(_ReportCase):

    def test_each_developer_reads_their_report_in_their_language(self):
        from datetime import date, timedelta
        from unittest.mock import MagicMock
        from models.native import NativeProduct, NativeProject, NativeProjectMember
        from services.report_service import ReportService
        portfolio = NativeProduct(name='i18n07-portfolio')
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name='i18n07-project', prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.flush()
        for uid in ('tr-user', 'en-user'):
            self.db.session.add(NativeProjectMember(product_id=project.id, user_id=uid, access_level='developer'))
        self.db.session.commit()
        findings = MagicMock()
        findings.get_findings_for_product.return_value = [
            {'severity': 'High', 'title': 'Old SQLi', 'date': date.today() - timedelta(days=40),
             'sla_expiration_date': date.today() - timedelta(days=3)}]
        self.app.config['DOJO_SERVICE'] = findings
        ReportService().send_all_developer_reports()
        by_recipient = {m.recipients[0]: m for m in self.sent}
        self.assertEqual(set(by_recipient), {'Ayse@Example.com', 'bob@example.com'})
        tr, en = by_recipient['Ayse@Example.com'], by_recipient['bob@example.com']
        self.assertEqual(tr.subject, f'[{self._site()}] Haftalık güvenlik işleri — tr-user')
        self.assertEqual(en.subject, f'[{self._site()}] Weekly Security Action Items — en-user')
        self.assertIn('Geliştirici Güvenlik Raporu ğüşıöçİ', pdf_text(tr.attachments[0].data))
        self.assertIn('Developer Security Report', pdf_text(en.attachments[0].data))


if __name__ == '__main__':
    unittest.main()
