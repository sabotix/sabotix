"""I18N-05 part 2: the configuration pages render in English and Turkish, with stored values kept raw.

parsers, parser form, auto risk acceptance rules, projects, SLA, No-Fix dashboard, prioritization engines. Each page
is rendered with rows in it (so the loops run), in both languages; the form values and the confirmation texts that
moved out of inline `confirm()` are checked where they matter.
"""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"

from tests import pg_support


class ConfigPagesTranslationTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from models import db, User
        from models.dashboard import AutoRiskAcceptanceRule
        from models.native import NativeParserDefinition, NativePrioritizationEngine, NativeProduct, NativeProject
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['SESSION_PROTECTION'] = None
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.admin = User(id='i5b-admin', name='Admin', email='admin@i5b.test'); self.admin.role = 'admin'
        portfolio = NativeProduct(name='i5b-portfolio')
        db.session.add_all([self.admin, portfolio])
        db.session.flush()
        self.project = NativeProject(name='i5b-project', prod_type_id=portfolio.id, dedup_enabled=True,
                                     dedup_scope='environment')
        self.engine = NativePrioritizationEngine(name='i5b-engine', weights={'severity': 35},
                                                 risk_thresholds={'urgent': 700, 'needs_action': 450})
        self.parser = NativeParserDefinition(name='i5b-parser', file_format='json', findings_path='$.items[*]',
                                             field_mappings={'title': 'name'}, severity_mapping={'5': 'Critical'})
        rule = AutoRiskAcceptanceRule(rule_name='i5b-rule', target_type='global', max_severity='Low',
                                      max_risk_level='needs_action')
        db.session.add_all([self.project, self.engine, self.parser, rule])
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _get(self, path, locale):
        from models import User
        user = self.db.session.get(User, self.admin.id)
        user.locale = locale
        self.db.session.commit()
        # One app context spans the test, so Flask-Babel's locale sits on `g` from the first
        # request; without this every later request keeps its language.
        from flask_babel import refresh
        refresh()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.admin.id
            sess['_fresh'] = True
        resp = self.client.get(path)
        self.assertEqual(resp.status_code, 200, (path, locale))
        return resp.get_data(as_text=True)

    def _pages(self):
        return ('/config/parsers', '/config/parsers/new', f'/config/parsers/{self.parser.id}/edit', '/config/rules',
                '/config/products', '/config/sla', '/config/no-fix-auto-ra', '/config/prioritization-engines',
                f'/config/prioritization-engines/{self.engine.id}/edit')

    def test_every_page_renders_in_english_and_turkish(self):
        for path in self._pages():
            for locale in ('en', 'tr'):
                with self.subTest(path=path, locale=locale):
                    self._get(path, locale)

    def test_no_inline_confirm_is_left(self):
        for path in self._pages():
            with self.subTest(path):
                self.assertNotIn('return confirm(', self._get(path, 'tr'))

    def test_form_values_stay_raw(self):
        rules = self._get('/config/rules', 'tr')
        for value in ('global', 'product', 'project', 'Critical', 'needs_action'):
            self.assertIn(f'<option value="{value}"', rules)
        products = self._get('/config/products', 'tr')
        for value in ('environment', 'none', 'very_high'):
            self.assertIn(f'<option value="{value}"', products)
        sla = self._get('/config/sla', 'tr')
        self.assertIn('<option value="product-type"', sla)
        self.assertIn('name="sla_critical"', sla)

    def test_the_english_view_keeps_its_words(self):
        rules = self._get('/config/rules', 'en')
        self.assertIn('Auto risk rules', rules)
        self.assertIn('Critical & Below', rules)
        self.assertRegex(rules, re.compile(r'>\s*Global\s*<'))               # the rule's scope, as before
        engines = self._get('/config/prioritization-engines', 'en')
        self.assertIn('Sev: 35%, Exp: 25%, Crit: 20%', engines)          # %% in the msgid prints one %
        self.assertIn('Weights (Must sum to 100%)', engines)
        products = self._get('/config/products', 'en')
        self.assertIn('0 members', products)
        self.assertIn('>environment<', products.replace(' ', '').replace('\n', ''))


if __name__ == '__main__':
    unittest.main()
