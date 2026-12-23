"""AUD-01 part 3: the "What you get" panel of the report request forms, the Report menu link, the hint, the What's new
entry and the guide page that tell people what a scan report is evidence for in an audit.

PostgreSQL (`pg_support`), the real app and templates. What is checked: the panel is on the four forms (environment,
comparison, project, product); its control list is `compliance_mapping.EVIDENCE` and nothing else (a patched list
changes the panel); the sentence on origin and integrity follows whether a signing certificate is set (no key is opened,
no setting is added); the Turkish panel; the project page's Report menu links the guide, only for those who see the
menu; the hint, the What's new entry and the guide page exist in both languages; the panel costs at most one SELECT.
"""
import html
import os
import re
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support  # noqa: E402

GUIDE = 'notifications/using-reports-in-an-audit'
GUIDE_HREF_EN = '/docs/en/notifications/using-reports-in-an-audit.html'
SEALED_EN = "A PDF is electronically sealed with your organisation's own certificate."
UNSEALED_EN = 'No signing certificate is set, so a PDF is not sealed.'
NOT_QUALIFIED_EN = 'It is not a qualified electronic seal.'


class _Base(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        for key in ('SCAN_REPORT_SIGNING_PKCS12', 'SCAN_REPORT_SIGNING_PASSWORD'):
            os.environ.pop(key, None)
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

    def world(self, db):
        from models.dashboard import User
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        s = db.session
        for uid, role, locale in (('a1-admin', 'admin', 'en'), ('a1-admin-tr', 'admin', 'tr'), ('a1-none', 'user', 'en')):
            user = User(id=uid, name=uid, email=f'{uid}@example.com')
            user.role = role
            user.locale = locale
            s.add(user)
        portfolio = NativeProduct(name='a1-portfolio')
        s.add(portfolio)
        s.flush()
        project = NativeProject(name='a1-project', prod_type_id=portfolio.id)
        s.add(project)
        s.flush()
        env = NativeEnvironment(name='A-ci', product_id=project.id, project_id=None, type='ci_cd')
        s.add(env)
        s.commit()
        self.portfolio, self.project, self.env = portfolio.id, project.id, env.id

    def client_as(self, uid):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return client

    def seal_on(self):
        """A signing key is installed: the row is all `is_configured` reads (it opens no key)."""
        with self.app.app_context():
            from models import db
            from models.dashboard import SystemSetting
            db.session.add(SystemSetting(key='SCAN_REPORT_SIGNING_PKCS12', value='not-a-real-key', is_secret=True))
            db.session.commit()

    @property
    def urls(self):
        return {
            'environment': f'/reports/scan/project/{self.project}/new?environment_id={self.env}',
            'comparison': f'/reports/scan/project/{self.project}/delta/new?environment_id={self.env}',
            'project': f'/reports/scan/project/{self.project}/summary/new',
            'product': f'/reports/scan/portfolio/{self.portfolio}/new',
        }

    def page(self, kind, uid='a1-admin'):
        response = self.client_as(uid).get(self.urls[kind])
        self.assertEqual(response.status_code, 200, (kind, response.status_code))
        return response.get_data(as_text=True)

    @staticmethod
    def panel(page):
        """The panel's own markup, unescaped, one string."""
        match = re.search(r'<section[^>]*data-what-you-get.*?</section>', page, re.S)
        assert match, 'the What you get panel is missing'
        return html.unescape(re.sub(r'\s+', ' ', match.group(0)))


class PanelTest(_Base):

    def test_the_panel_is_on_the_four_forms(self):
        for kind in self.urls:
            with self.subTest(form=kind):
                text = self.panel(self.page(kind))
                self.assertIn('What you get', text)
                self.assertIn(GUIDE_HREF_EN, text)
                self.assertIn('Using reports in an audit', text)
                self.assertIn('not an audit result', text)

    def test_the_panel_says_what_the_report_is_not(self):
        text = self.panel(self.page('environment'))
        self.assertIn('An ISO 27001 certification, a PCI DSS ASV external scan (11.3.2) or a penetration test '
                      '(PCI DSS 11.4).', text)
        for claim in ('compliant', 'certified', 'passes'):
            self.assertNotIn(claim, text.lower())

    def test_the_control_list_is_the_evidence_list(self):
        from services.compliance_mapping import EVIDENCE
        expected = [f'{scheme}:{code}' for scheme, code in EVIDENCE]
        self.assertGreaterEqual(len(expected), 8)
        for kind in self.urls:
            with self.subTest(form=kind):
                page = self.page(kind)
                self.assertEqual(re.findall(r'data-evidence="([^"]+)"', page), expected)
        text = self.panel(self.page('environment'))
        for needle in ('PCI DSS 11.3.1', 'ISO/IEC 27001 A.8.8', 'ISO/IEC 27001 A.8.29', 'SOC 2 CC7.1',
                       'NIST SP 800-53 RA-5', 'NIST SP 800-53 SI-2', 'KVKK (Law No. 6698), Article 12'):
            self.assertIn(needle, text)

    def test_the_panel_has_no_second_copy_of_the_list(self):
        rows = (('soc2', 'CC7.1'),)
        with patch('services.scan_report_audit.EVIDENCE', rows):
            page = self.page('product')
        self.assertEqual(re.findall(r'data-evidence="([^"]+)"', page), ['soc2:CC7.1'])
        text = self.panel(page)
        self.assertNotIn('RA-5', text)
        self.assertNotIn('11.3.1', text)

    def test_unsealed_sentence_without_a_certificate(self):
        for kind in self.urls:
            with self.subTest(form=kind):
                page = self.page(kind)
                text = self.panel(page)
                self.assertIn('data-what-you-get-seal="unsealed"', page)
                self.assertIn(UNSEALED_EN, text)
                self.assertIn('it does not show who issued it', text)
                self.assertNotIn(SEALED_EN, text)

    def test_sealed_sentence_with_a_certificate_and_it_is_not_qualified(self):
        self.seal_on()
        for kind in self.urls:
            with self.subTest(form=kind):
                page = self.page(kind)
                text = self.panel(page)
                self.assertIn('data-what-you-get-seal="sealed"', page)
                self.assertIn(SEALED_EN, text)
                self.assertIn(NOT_QUALIFIED_EN, text)
                self.assertIn('A Word or CSV file is not sealed.', text)
                self.assertNotIn(UNSEALED_EN, text)

    def test_the_panel_opens_no_key(self):
        self.seal_on()
        with patch('services.scan_report_signing.load_configured', side_effect=AssertionError('key opened')), \
                patch('services.scan_report_signing.certificate_status', side_effect=AssertionError('key opened')):
            self.assertIn('data-what-you-get-seal="sealed"', self.page('environment'))

    def test_a_failing_setting_read_says_unsealed_and_the_form_still_opens(self):
        with patch('services.scan_report_signing.is_configured', side_effect=RuntimeError('boom')):
            page = self.page('environment')
        self.assertIn('data-what-you-get-seal="unsealed"', page)

    def test_turkish(self):
        self.seal_on()
        for kind in self.urls:
            with self.subTest(form=kind):
                text = self.panel(self.page(kind, uid='a1-admin-tr'))
                self.assertIn('Ne alırsınız', text)
                self.assertIn('Raporları denetimde kullanma', text)
                self.assertIn('/docs/tr/notifications/using-reports-in-an-audit.html', text)
                self.assertIn('Nitelikli elektronik mühür değildir.', text)
                self.assertIn('ASV dış taraması (11.3.2)', text)
                self.assertNotIn('What you get', text)
        self.assertIn('Geliştirme ve kabulde güvenlik testi', self.panel(self.page('product', uid='a1-admin-tr')))

    def test_the_panel_costs_at_most_one_select(self):
        from models import db
        from tests import sql_counter
        with self.app.app_context():
            engine = db.engine
        measured = {}
        for kind in self.urls:
            with self.subTest(form=kind):
                client = self.client_as('a1-admin')
                client.get(self.urls[kind])                                   # warm the settings and the session
                with sql_counter.statements(engine, kinds=('select', 'with')) as with_panel:
                    self.assertEqual(client.get(self.urls[kind]).status_code, 200)
                with patch('routes.reports._what_you_get', return_value=None):
                    with sql_counter.statements(engine, kinds=('select', 'with')) as without:
                        self.assertEqual(client.get(self.urls[kind]).status_code, 200)
                measured[kind] = (len(with_panel), len(without))
                self.assertLessEqual(len(with_panel) - len(without), 1, (kind, len(with_panel), len(without)))
        print('AUD-01 panel SELECTs (with, without):', measured)


class MenuTest(_Base):

    def test_the_project_report_menu_links_the_guide(self):
        response = self.client_as('a1-admin').get(f'/project/{self.project}')
        self.assertEqual(response.status_code, 200)
        page = response.get_data(as_text=True)
        self.assertIn('data-project-report-menu', page)
        match = re.search(r'<a href="([^"]+)"[^>]*data-report-menu-audit-guide', page)
        self.assertIsNotNone(match)
        self.assertEqual(match.group(1), GUIDE_HREF_EN)

    def test_the_link_is_in_the_menu_only(self):
        response = self.client_as('a1-none').get(f'/project/{self.project}')
        # A user with no grant may not open the project, so no menu and no link come with the answer.
        self.assertNotIn('data-report-menu-audit-guide', response.get_data(as_text=True))

    def test_the_menu_link_in_turkish(self):
        page = self.client_as('a1-admin-tr').get(f'/project/{self.project}').get_data(as_text=True)
        match = re.search(r'<a href="([^"]+)"[^>]*data-report-menu-audit-guide', page)
        self.assertIsNotNone(match)
        self.assertEqual(match.group(1), '/docs/tr/notifications/using-reports-in-an-audit.html')
        self.assertIn('Raporları denetimde kullanma', html.unescape(page))


class HintAndEntryTest(_Base):

    def test_the_hint_names_a_real_page_and_the_guide(self):
        from services import hints
        endpoints = {rule.endpoint for rule in self.app.url_map.iter_rules()}
        hint, = [h for h in hints.HINTS if h.key == 'reports-audit-use']
        self.assertEqual(hint.endpoint, 'reports.scan_report_new')
        self.assertIn(hint.endpoint, endpoints)
        self.assertEqual((hint.kind, hint.doc), ('use_case', GUIDE))
        self.assertIsNone(hint.link_endpoint)
        sprite = Path(self.app.root_path, 'static/icons/lucide.svg').read_text()
        self.assertIn(f'id="{hint.icon}"', sprite)

    def test_the_whats_new_entry(self):
        from flask_babel import force_locale
        from services import whats_new
        endpoints = {rule.endpoint for rule in self.app.url_map.iter_rules()}
        with self.app.test_request_context(), force_locale('en'):
            entries = [e for e in whats_new.ENTRIES if e.doc == GUIDE]
        # AUD-01 parts 1-3 (0.8.25) and the evidence pack of part 6 (0.8.26, c4381386) both point at the guide page
        self.assertEqual(sorted(e.version for e in entries), ['0.8.25', '0.8.26'])
        entry, = [e for e in entries if e.version == '0.8.25']
        self.assertEqual(entry.version, '0.8.25')
        self.assertEqual(set(entry.roles), {'admin', 'sec_admin', 'po', 'user'})
        self.assertIn(entry.link_endpoint, endpoints)

    def test_the_guide_page_is_in_both_languages_and_both_navs(self):
        root = Path(self.app.root_path, 'userdocs')
        for lang, title in (('en', 'Using reports in an audit'), ('tr', 'Raporları denetimde kullanma')):
            page = root / 'content' / lang / (GUIDE + '.md')
            self.assertTrue(page.is_file(), page)
            self.assertIn(f'title: {title}', page.read_text(encoding='utf-8'))
            self.assertIn(GUIDE + '.md', (root / f'mkdocs.{lang}.yml').read_text(encoding='utf-8'))

    def test_the_guide_page_names_the_evidence_list(self):
        from services.compliance_mapping import EVIDENCE
        text = Path(self.app.root_path, 'userdocs/content/en/notifications/using-reports-in-an-audit.md').read_text()
        for scheme, code in EVIDENCE:
            with self.subTest(code=f'{scheme}:{code}'):
                # PCI "6.3.1", ISO "A.8.8", SOC 2 "CC7.1", NIST "RA-5" and "SI-2", KVKK "Article 12".
                self.assertIn(code, text)


if __name__ == '__main__':
    unittest.main()
