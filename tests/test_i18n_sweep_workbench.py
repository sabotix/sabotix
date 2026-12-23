"""I18N-03: the workbench, finding, RA/FP, dashboard and metrics pages in Turkish.

The acceptance check: on a Turkish page, no upper-cased element may still show an
English msgid that has a Turkish translation. CSS `text-transform: uppercase`
applies Turkish rules under `lang="tr"`, so an untranslated "Severity" renders as
"SEVERİTY" (the ANALYTİCS class of bug). Identifiers that stay English carry
`lang="en"` and are skipped.
"""
import os
import re
import sys
import unittest
from datetime import date, timedelta
from html.parser import HTMLParser
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support

ROOT = Path(__file__).resolve().parent.parent
PO = ROOT / 'translations' / 'tr' / 'LC_MESSAGES' / 'messages.po'
VOID = {'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta',
        'source', 'track', 'wbr'}
UPPER_CLASSES = {'u', 'text-uppercase', 'nav-section-title', 'search-category-header', 'badge-sev'}


def _translated_msgids():
    """Plain English msgids whose Turkish differs: the ones that must not survive."""
    from babel.messages.pofile import read_po
    with open(PO, 'rb') as f:
        catalog = read_po(f)
    out = set()
    for m in catalog:
        if not m.id or not isinstance(m.id, str) or not m.string:
            continue
        if '%(' in m.id or '<' in m.id or m.string.strip().lower() == m.id.strip().lower():
            continue
        out.add(m.id.replace('%%', '%').strip())
    return out


class _UpperCaseText(HTMLParser):
    """Collects text shown inside an upper-cased, non-lang="en" context."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack = []          # (tag, upper, english)
        self.found = []

    def _state(self):
        return self.stack[-1][1:] if self.stack else (False, False)

    def handle_starttag(self, tag, attrs):
        if tag in VOID:
            return
        attrs = dict(attrs)
        upper, english = self._state()
        classes = set((attrs.get('class') or '').split())
        style = (attrs.get('style') or '').replace(' ', '').lower()
        if classes & UPPER_CLASSES or 'text-transform:uppercase' in style or tag == 'th':
            upper = True
        if attrs.get('lang') == 'en':
            english = True
        elif attrs.get('lang'):
            english = False
        self.stack.append((tag, upper, english))

    def handle_endtag(self, tag):
        if tag in VOID:
            return
        # Tolerate unclosed <p>/<li>: pop back to the matching tag.
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                return

    def handle_data(self, data):
        upper, english = self._state()
        text = ' '.join(data.split())
        if upper and not english and text:
            self.found.append(text)


def upper_cased_english(html, msgids):
    parser = _UpperCaseText()
    body = html[html.find('<body'):]
    body = re.sub(r'<script\b.*?</script>', '', body, flags=re.S | re.I)
    parser.feed(body)
    return sorted({t for t in parser.found if t in msgids})


class SweepPagesTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.msgids = _translated_msgids()

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from models import db, User
        from models.native import (
            NativeProduct, NativeProject, NativeEnvironment, NativeTest, NativeScanTool,
            NativeFinding, NativeFalsePositive, NativeFalsePositiveFinding,
            NativeRiskAcceptance, NativeRiskAcceptanceFinding,
        )
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['CACHE'] = None
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db

        self.admin_tr = User(id='admin-tr', name='Ayşe', email='tr@sweep.test')
        self.admin_tr.role = 'admin'
        self.admin_tr.locale = 'tr'
        self.admin_en = User(id='admin-en', name='Ada', email='en@sweep.test')
        self.admin_en.role = 'admin'
        self.admin_en.locale = 'en'
        db.session.add_all([self.admin_tr, self.admin_en])

        portfolio = NativeProduct(name='Payments Portfolio')
        db.session.add(portfolio); db.session.flush()
        self.project = NativeProject(name='payments-api', prod_type_id=portfolio.id)
        db.session.add(self.project); db.session.flush()
        env = NativeEnvironment(product_id=self.project.id, name='Tag Release')
        db.session.add(env); db.session.flush()
        tool = NativeScanTool(name='Trivy Scan')
        db.session.add(tool); db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title='Trivy Scan',
                          scan_date=date.today())
        db.session.add(test); db.session.flush()

        common = dict(test_id=test.id, date=date.today() - timedelta(days=5), duplicate=False,
                      out_of_scope=False, component_name='openssl', component_version='3.0.1')
        self.open_finding = NativeFinding(title='CVE-2026-1000 in openssl', severity='High',
                                          active=True, false_p=False, risk_accepted=False,
                                          cve='CVE-2026-1000', **common)
        self.fp_finding = NativeFinding(title='Test fixture secret', severity='Medium',
                                        active=False, false_p=True, risk_accepted=False, **common)
        self.ra_finding = NativeFinding(title='Old libxml2', severity='Low', active=False,
                                        false_p=False, risk_accepted=True, **common)
        db.session.add_all([self.open_finding, self.fp_finding, self.ra_finding]); db.session.flush()

        fp = NativeFalsePositive(name='Fixture secrets', justification='Test data only.')
        db.session.add(fp); db.session.flush()
        db.session.add(NativeFalsePositiveFinding(false_positive_id=fp.id, finding_id=self.fp_finding.id))
        self.ra = NativeRiskAcceptance(name='Legacy XML parser', status='approved', proof='Isolated host.')
        db.session.add(self.ra); db.session.flush()
        db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=self.ra.id, finding_id=self.ra_finding.id))
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _get(self, user, path):
        # setUp keeps an app context open; its `g` caches the locale
        # (Flask-Babel) across requests.
        from flask_babel import refresh
        refresh()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user.id)
            sess['_fresh'] = True
        resp = self.client.get(path)
        self.assertEqual(resp.status_code, 200, f'{path}: {resp.status_code}')
        return resp.get_data(as_text=True)

    def pages(self):
        f = self.open_finding.id
        return ['/', '/findings', '/triage', '/my-queue', '/review-queue', f'/finding/{f}',
                f'/finding/{self.fp_finding.id}', f'/finding/{self.ra_finding.id}',
                f'/finding/{f}/edit', '/risk-acceptances/', '/risk-acceptances/?status=approved',
                '/risk-acceptances/new', f'/risk-acceptances/{self.ra.id}/edit', '/false-positives/',
                '/metrics/posture', '/metrics/flow', '/metrics/operations', '/brief']


class TestTurkishPages(SweepPagesTestCase):

    def test_no_upper_cased_english_on_turkish_pages(self):
        for path in self.pages():
            with self.subTest(path=path):
                html = self._get(self.admin_tr, path)
                self.assertIn('<html lang="tr">', html)
                self.assertEqual(upper_cased_english(html, self.msgids), [])

    def test_table_headers_are_translated(self):
        html = self._get(self.admin_tr, '/findings')
        self.assertIn('Önem derecesi', html)
        self.assertNotIn('<span>Severity</span>', html)
        self.assertIn('Bulgu çalışma alanı', html)

    def test_finding_page_reads_in_turkish(self):
        html = self._get(self.admin_tr, f'/finding/{self.open_finding.id}')
        self.assertIn('Teknik bağlam', html)
        self.assertIn('Bu zafiyet nasıl çözülür', html)
        self.assertIn('kayıtlı düzeltilmiş sürüm yok', html)
        self.assertIn('Durumu değiştir', html)

    def test_severity_values_stay_raw_in_forms(self):
        html = self._get(self.admin_tr, f'/finding/{self.open_finding.id}/edit')
        self.assertIn('<option value="High" selected>Yüksek</option>', html)
        self.assertNotIn('value="Yüksek"', html)

    def test_detector_sees_a_planted_offender(self):
        """Guard the guard: an untranslated upper-cased msgid is reported."""
        html = '<body><table><thead><tr><th>Severity</th></tr></thead></table><span class="u" lang="en">Severity</span></body>'
        self.assertEqual(upper_cased_english(html, self.msgids), ['Severity'])


class TestEnglishPagesUnchanged(SweepPagesTestCase):

    def test_english_pages_render_in_english(self):
        for path in self.pages():
            with self.subTest(path=path):
                html = self._get(self.admin_en, path)
                self.assertIn('<html lang="en">', html)
                self.assertNotIn('Önem derecesi', html)

    def test_english_wording_kept(self):
        self.assertIn('Showing <span class="fw-bold text-dark">1–1</span> of <span class="fw-bold text-dark">1</span> findings',
                      self._get(self.admin_en, '/findings'))
        self.assertIn('How to Resolve This Vulnerability', self._get(self.admin_en, f'/finding/{self.open_finding.id}'))


if __name__ == '__main__':
    unittest.main()
