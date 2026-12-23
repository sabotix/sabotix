"""I18N-06 priority 1: text the finding page builds in Python, in Turkish.

I18N-03 translated the templates; these strings come from services and stayed
English on a Turkish page: the Threat Analysis block (threat_assessment_service),
the AI assessment label and reason code, the state chip, the verification label,
the SLA status text and the workbench dates.

Each case below names the English the page printed before and the Turkish it
prints now. The English page must still show the English exactly (dates
excepted: they follow CLDR, as the template dates already did).
"""
import html
import os
import re
import sys
import unittest
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support


def _text(page):
    """Visible text, unescaped, whitespace collapsed; scripts dropped."""
    body = page[page.find('<body'):]
    body = re.sub(r'<script\b.*?</script>', ' ', body, flags=re.S | re.I)
    return ' '.join(html.unescape(re.sub(r'<[^>]+>', ' ', body)).split())


class FindingPageCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from models import db, User
        from models.dashboard import AIReview
        from models.native import (
            NativeProduct, NativeProject, NativeEnvironment, NativeTest, NativeScanTool,
            NativeFinding, NativeVulnIntel,
        )
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['CACHE'] = None
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db

        self.tr = User(id='i18n06-tr', name='Ayşe', email='tr@i18n06.test')
        self.tr.role, self.tr.locale = 'admin', 'tr'
        self.en = User(id='i18n06-en', name='Ada', email='en@i18n06.test')
        self.en.role, self.en.locale = 'admin', 'en'
        db.session.add_all([self.tr, self.en])

        portfolio = NativeProduct(name='Payments Portfolio')
        db.session.add(portfolio); db.session.flush()
        project = NativeProject(name='payments-api', prod_type_id=portfolio.id)
        db.session.add(project); db.session.flush()
        env = NativeEnvironment(product_id=project.id, name='Tag Release')
        db.session.add(env); db.session.flush()

        def test_for(tool_name):
            tool = NativeScanTool(name=tool_name)
            db.session.add(tool); db.session.flush()
            t = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title=tool_name, scan_date=date.today())
            db.session.add(t); db.session.flush()
            return t

        snyk, semgrep = test_for('Snyk Scan'), test_for('Semgrep')
        zap, gitleaks = test_for('ZAP Scan'), test_for('Gitleaks Scan')
        found = date.today() - timedelta(days=5)
        common = dict(date=found, duplicate=False, out_of_scope=False, risk_accepted=False)

        def finding(test, **kw):
            values = dict(common, active=True, false_p=False)
            values.update(kw)
            f = NativeFinding(test_id=test.id, **values)
            db.session.add(f); db.session.flush()
            return f

        self.sca = finding(snyk, title='CVE-2026-1000 in openssl', severity='High', cve='CVE-2026-1000',
                           component_name='openssl', component_version='3.0.1',
                           sla_expiration_date=date.today() - timedelta(days=3))
        db.session.add(NativeVulnIntel(cve='CVE-2026-1000', epss_score=0.02, kev_listed=False))
        self.sca_no_intel = finding(snyk, title='CVE-2026-2000 in zlib', severity='Medium', cve='CVE-2026-2000',
                                    component_name='zlib', component_version='1.2.11')
        self.sast = finding(semgrep, title='SQL injection', severity='High', cwe='89', tags=['sast'],
                            file_path='app/db.py', line=10)
        self.dast = finding(zap, title='Reflected XSS', severity='Medium', file_path='https://app.test/login')
        self.secret = finding(gitleaks, title='AWS key', severity='High', file_path='conf/app.env', line=3)
        self.licence = finding(snyk, title='GPL-3.0', severity='Low', tags=['license'],
                               component_name='readline', component_version='8.1')
        self.fp = finding(snyk, title='CVE-2026-3000 in bash', severity='Low', cve='CVE-2026-3000',
                          component_name='bash', component_version='5.1', active=False, false_p=True)
        self.fixed = finding(snyk, title='CVE-2026-4000 in curl', severity='Low', cve='CVE-2026-4000',
                             component_name='curl', component_version='7.1', active=False,
                             mitigated=datetime.now(timezone.utc).replace(tzinfo=None))
        self.verified = finding(snyk, title='CVE-2026-5000 in libxml2', severity='Low', cve='CVE-2026-5000',
                                component_name='libxml2', component_version='2.9', verified=True,
                                verified_source='import')
        db.session.add(AIReview(finding_id=self.sca.id, status_type='AUTO_TRIAGE', user_email='ai@test',
                                verdict='flagged', reason_code='advisory_package_mismatch', confidence=0.9))
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def page(self, user, path):
        from flask_babel import refresh
        refresh()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id)
            sess['_fresh'] = True
        resp = self.client.get(path)
        self.assertEqual(resp.status_code, 200, f'{path}: {resp.status_code}')
        return resp.get_data(as_text=True)

    def assert_both(self, finding, cases):
        """cases: (english, turkish) pairs, each visible on the page."""
        path = f'/finding/{finding.id}'
        en, tr = _text(self.page(self.en, path)), _text(self.page(self.tr, path))
        for english, turkish in cases:
            with self.subTest(finding=finding.title, english=english):
                self.assertIn(english, en)
                self.assertIn(turkish, tr)
                self.assertNotIn(english, tr)


class TestThreatBlockInTurkish(FindingPageCase):

    def test_package_with_low_exploitation_pressure(self):
        self.assert_both(self.sca, [
            ('Threat Analysis', 'Tehdit analizi'),
            ('Low exploitation pressure', 'Düşük istismar baskısı'),
            ('EPSS 2.0% · not in CISA KEV', "EPSS 2.0% · CISA KEV'de değil"),
            ('Not listed', 'Listede değil'),
            ('Not provided by the scanner', 'Tarayıcı sağlamadı'),
        ])

    def test_package_without_intel(self):
        self.assert_both(self.sca_no_intel, [
            ('No threat intel yet', 'Henüz tehdit istihbaratı yok'),
            ('CVE-2026-2000 has no EPSS or KEV record in the live feed. It may be too new to be scored.',
             'CVE-2026-2000 için canlı beslemede EPSS ya da KEV kaydı yok. Puanlanmak için çok yeni olabilir.'),
        ])

    def test_sast(self):
        self.assert_both(self.sast, [
            ('in first-party code', 'Kendi kodunuzda'),
            ('#3 in the CWE Top 25 (2024)', 'CWE Top 25 listesinde 3. sırada (2024)'),
            ('Fix at app/db.py:10', 'app/db.py:10 konumunda düzeltin'),
            ('EPSS and CISA KEV score published CVEs; they do not apply to your own code.',
             "EPSS ve CISA KEV yayımlanmış CVE'leri puanlar; kendi kodunuza uygulanmaz."),
        ])

    def test_dast(self):
        self.assert_both(self.dast, [
            ('Observed on a running application', 'Çalışan bir uygulamada gözlendi'),
            ('No CVE assigned, so EPSS and CISA KEV do not apply.',
             'CVE atanmamış, bu yüzden EPSS ve CISA KEV uygulanmaz.'),
            ('Fix the reported endpoint', 'Bildirilen uç noktayı düzeltin'),
        ])

    def test_secret(self):
        self.assert_both(self.secret, [
            ('Treat the credential as compromised', 'Kimlik bilgisini ele geçirilmiş sayın'),
            ('Rotate the credential first, then remove it from git history.',
             'Önce kimlik bilgisini yenileyin, sonra git geçmişinden kaldırın.'),
        ])

    def test_licence(self):
        self.assert_both(self.licence, [
            ('A policy finding, not a vulnerability. No SLA, EPSS, KEV or AI review.',
             'Bir politika bulgusu, zafiyet değil. SLA, EPSS, KEV ya da AI incelemesi yok.'),
            ('Check against the open-source policy: keep, replace or accept.',
             'Açık kaynak politikasına göre değerlendirin: koruyun, değiştirin ya da kabul edin.'),
        ])

    def test_evidence_rows_keep_raw_data_attributes(self):
        tr = self.page(self.tr, f'/finding/{self.sca.id}')
        self.assertIn('data-evidence="CISA KEV"', tr)
        self.assertIn('data-evidence="CVSS v3"', tr)


class TestLabelsInTurkish(FindingPageCase):

    def test_ai_assessment_and_reason_code(self):
        self.assert_both(self.sca, [
            ('AI: Likely false positive', 'AI: Muhtemelen yanlış pozitif'),
            ('Advisory Package Mismatch', 'Güvenlik duyurusu paket uyuşmazlığı'),
        ])

    def test_state_chip(self):
        for finding, english, turkish in ((self.fp, 'False positive', 'Yanlış pozitif'),
                                          (self.fixed, 'Fixed', 'Giderildi'),
                                          (self.sca, 'Open', 'Açık')):
            with self.subTest(state=english):
                en = self.page(self.en, f'/finding/{finding.id}')
                tr = self.page(self.tr, f'/finding/{finding.id}')
                chip = r'data-finding-state="[a-z_]+">\s*<span[^>]*></span>\s*(.*?)\s*</'
                self.assertEqual(re.search(chip, en, re.S).group(1), english)
                self.assertEqual(re.search(chip, tr, re.S).group(1), turkish)

    def test_verification_label(self):
        from services.verification_service import verification_state
        from models.native import NativeFinding

        def row(page):
            block = re.search(r'<div[^>]*data-verification-row.*?</div>', page, re.S).group(0)
            return _text('<body>' + block)

        english = verification_state(self.db.session.get(NativeFinding, self.verified.id))['label']
        self.assertTrue(english.startswith('Verified'))
        en = row(self.page(self.en, f'/finding/{self.verified.id}'))
        tr = row(self.page(self.tr, f'/finding/{self.verified.id}'))
        self.assertIn(english, en)
        self.assertNotIn('Verified', tr)
        self.assertIn('Doğrulandı', tr)

    def test_the_finding_json_export_label_stays_english(self):
        from services.ai_review_service import describe_ai_assessment
        with self.app.test_request_context():
            from flask_babel import force_locale
            with force_locale('tr'):
                self.assertEqual(describe_ai_assessment('AUTO_TRIAGE', 'flagged')['label'], 'Likely false positive')


class TestWorkbenchInTurkish(FindingPageCase):

    def test_sla_text_and_dates(self):
        from utils.helpers import calculate_sla_status
        from babel.dates import format_skeleton
        sla = calculate_sla_status(self.sca.date, 'High', self.sca.sla_expiration_date,
                                   product_id=self.sca.test.environment.product_id)['label']
        found = datetime.combine(self.sca.date, datetime.min.time())
        en = _text(self.page(self.en, '/findings'))
        tr = _text(self.page(self.tr, '/findings'))
        self.assertIn(sla, en)
        self.assertNotIn(sla, tr)
        self.assertIn(format_skeleton('yMMMd', found, locale='en'), en)
        self.assertIn(format_skeleton('yMMMd', found, locale='tr'), tr)

    def test_sla_label_covers_every_server_text(self):
        from flask_babel import force_locale
        from services.locale_service import sla_label
        with self.app.test_request_context(), force_locale('tr'):
            self.assertEqual(sla_label('3d overdue'), 'Süresi 3 gün geçti')
            self.assertEqual(sla_label('1d left'), '1 gün kaldı')
            for raw in ('Expiring today', 'SLA disabled', 'SLA unknown', 'No SLA deadline', 'Compliant', 'Breached'):
                with self.subTest(raw=raw):
                    self.assertNotEqual(sla_label(raw), raw)
            self.assertEqual(sla_label('something new'), 'something new')
        with self.app.test_request_context(), force_locale('en'):
            for raw in ('3d overdue', '1d left', 'Expiring today', 'SLA disabled', 'Compliant'):
                self.assertEqual(sla_label(raw), raw)


if __name__ == '__main__':
    unittest.main()
