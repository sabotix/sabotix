"""UX-3 (audit 2026-10-22, M1 M2 A9 M3 M4 M6 M7): one page head, the sidebar's title, a short Create Project form.

The first class reads the templates as text (no app, no database): each Management / Administration page opens with
`ui.page_head`, its title is the sidebar's label (`services/navigation.py`), and the pieces the audit named are gone
(`text-dark` headings, inline `onchange`, `style="display:none"`, Bootstrap severity colours). The second class posts
to the routes with an admin and checks that a Project made from the short Create form, and an SLA override posted
under either field name, still store what they always did.
"""
import os
import re
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support

TEMPLATES = Path(__file__).resolve().parent.parent / 'templates'

#: template -> the sidebar label its page title must be (services/navigation.py carries the same msgid).
PAGE_TITLES = {
    'config/products.html': 'Project management',
    'config/sla.html': 'SLA overrides',
    'config/prioritization_engines.html': 'Prioritization',
    'config/parsers.html': 'Parsers',               # NAV-01 K8: was "Universal parsers"
    'teams/list.html': 'Team management',
    'config/api_tokens.html': 'API tokens',
    'config/job_health.html': 'Job health',
    'config/no_fix_auto_ra_dashboard.html': 'Awaiting-fix acceptances',
    'config/scan_streams.html': 'Scan streams',
    'config/scan_coverage.html': 'Scan coverage',
    'config/vuln_intel.html': 'Vuln intelligence',
    'config/package_registries.html': 'Package registries',
}

#: pages whose title is not a sidebar label (a record's name, an edit page, a page NAV-01 took out of the menu) but
#: still open with page_head.
OTHER_HEADS = ('teams/detail.html', 'config/edit_prioritization_engine.html', 'config.html')


def read(name):
    return (TEMPLATES / name).read_text(encoding='utf-8')


class PageHeadTemplateTest(unittest.TestCase):

    def test_every_page_opens_with_the_page_head_macro(self):
        for name in list(PAGE_TITLES) + list(OTHER_HEADS):
            with self.subTest(name):
                src = read(name)
                self.assertIn('ui.page_head(', src)
                self.assertIsNone(re.search(r'<h1\b', src), 'a hand-written <h1> is back')
                self.assertNotIn('dashboard-title', src)
                self.assertIsNone(re.search(r'<h3 class="fw-bold mb-1', src), 'the old <h3> page title is back')

    def test_the_title_is_the_sidebar_label(self):
        # NAV-01: the sidebar's labels live in its registry.
        sidebar = (TEMPLATES.parent / 'services' / 'navigation.py').read_text(encoding='utf-8')
        for name, label in PAGE_TITLES.items():
            with self.subTest(name):
                self.assertIn("lazy_gettext('%s')" % label, sidebar, 'not a sidebar label')
                self.assertRegex(read(name), r"ui\.page_head\(\s*_\('%s'\)" % re.escape(label))
                self.assertIn("{% block title %}{{ _('" + label + "') }}", read(name))

    def test_no_title_case_drift_in_the_heads(self):
        for name in list(PAGE_TITLES) + list(OTHER_HEADS):
            with self.subTest(name):
                match = re.search(r"ui\.page_head\(\s*_\('([^']+)'\)", read(name))
                if match is None:
                    continue  # the title is data (a team's name)
                title = match.group(1)
                words = [w for w in title.split(' ')[1:] if w[:1].isupper() and not w.isupper()]
                self.assertEqual(words, [], title)

    def test_headings_do_not_use_text_dark(self):
        for name in ('config/api_tokens.html', 'config/job_health.html', 'config/no_fix_auto_ra_dashboard.html',
                     'config/scan_coverage.html', 'config/vuln_intel.html'):
            with self.subTest(name):
                for line in read(name).split('\n'):
                    if 'text-dark' in line:
                        # a badge on a light background keeps its dark text
                        self.assertTrue('bg-light' in line or 'bg-warning' in line, line.strip())

    def test_products_filter_is_a_filter_bar_without_auto_submit(self):
        src = read('config/products.html')
        self.assertIn('ui.filter_bar(', src)
        self.assertNotIn('onchange', src)
        self.assertIn('type="submit"', src)

    def test_create_project_asks_only_what_a_new_project_needs(self):
        src = read('config/products.html')
        create = src[src.index('id="createProductModal"'):src.index('id="editProductModal"')]
        edit = src[src.index('id="editProductModal"'):]
        for name in ('name', 'description', 'prod_type_id', 'dedup_enabled'):
            # SELECTOR-STD-01 P10: the Product is ui.scope_select(..., name='prod_type_id'), so its name is a macro argument.
            self.assertTrue('name="%s"' % name in create or "name='%s'" % name in create, name)
        for name in ('dedup_scope', 'ai_review_enabled',
                     'grading_enabled', 'criticality', 'internet_accessible', 'user_records', 'external_audience',
                     'revenue'):
            self.assertNotIn('name="%s"' % name, create, name)
            self.assertIn('name="%s"' % name, edit, name)
        self.assertIn('checked', create[create.index('name="dedup_enabled"'):][:200])
        # every grading and AI input on Edit has its help line
        for field in ('edit_ai_review', 'edit_grading_enabled', 'edit_criticality', 'edit_internet_accessible',
                      'edit_user_records', 'edit_external_audience', 'edit_revenue', 'edit_dedup_scope'):
            tail = edit[edit.index('id="%s"' % field):]
            self.assertIn('form-text', tail[:700], field)

    def test_sla_page_uses_severity_tokens_and_no_inline_handlers(self):
        src = read('config/sla.html')
        for old in ('text-danger" style="width', 'badge-dot', 'onchange=', 'style="display:none"'):
            self.assertNotIn(old, src, old)
        self.assertEqual(src.count('ui.severity_chip('), 9)
        self.assertEqual(src.count('name="target_id"'), 2)
        self.assertNotIn('name="product_type_id"', src)
        self.assertIn("addEventListener('change', updateOverrideForm)", src)

    def test_every_weight_and_cutoff_explains_itself(self):
        for name in ('config/prioritization_engines.html', 'config/edit_prioritization_engine.html'):
            src = read(name)
            for field in ('w_severity', 'w_exploit', 'w_criticality', 'w_data_classification', 'w_compliance',
                          'w_environment', 'w_has_auth', 'w_ext', 'w_net', 't_urgent', 't_needs_action',
                          't_medium'):
                with self.subTest(name=name, field=field):
                    tail = src[src.index('name="%s"' % field):]
                    self.assertIn('form-text', tail[:420])
            # the live sum sits beside the weights heading, before the first weight input
            self.assertLess(src.index('id="weightTotal"'), src.index('name="w_severity"'))
            self.assertLess(src.index('id="weightStatus"'), src.index('name="w_severity"'))
            self.assertEqual(src.count("score 0–1000"), 3)


class _RouteTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ['DISABLE_SCHEDULER'] = '1'
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['CACHE'] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import User, db
        from models.native import NativeAppUser, NativeProduct
        self.db = db
        admin = User(id='ux3admin', name='ux3admin', email='ux3admin@example.test')
        admin.role = 'admin'
        db.session.add(admin)
        db.session.add(NativeAppUser(email=admin.email, first_name='ux3', last_name='', username='ux3admin'))
        self.portfolio = NativeProduct(name='ux3-portfolio')
        db.session.add(self.portfolio)
        db.session.commit()
        # A saved form may start a background re-score; this file is about the forms.
        self.recompute = patch('utils.priority_recompute.trigger_priority_recompute')
        self.recompute.start()
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = admin.id
            sess['_fresh'] = True

    def tearDown(self):
        self.recompute.stop()
        self.db.session.remove()
        self.ctx.pop()


class CreateProjectTest(_RouteTest):

    def test_the_short_create_form_stores_the_defaults_the_long_one_did(self):
        from models.native import NativeProject
        res = self.client.post('/config/products', data={
            'action': 'create', 'name': 'ux3-short', 'description': 'd', 'prod_type_id': str(self.portfolio.id),
            'dedup_enabled': '1'})
        self.assertEqual(res.status_code, 302)
        self.db.session.expire_all()
        project = self.db.session.query(NativeProject).filter_by(name='ux3-short').one()
        self.assertTrue(project.dedup_enabled)
        self.assertEqual(project.dedup_scope, 'environment')
        self.assertFalse(project.dedup_delete_enabled)
        self.assertEqual(project.dedup_max_duplicates, 0)
        self.assertIsNone(project.ai_review_enabled)
        self.assertEqual(project.criticality, 'none')
        self.assertTrue(project.grading_enabled)
        self.assertFalse(project.internet_accessible)
        self.assertFalse(project.external_audience)

    def test_the_route_still_takes_the_long_form(self):
        from models.native import NativeProject
        self.client.post('/config/products', data={
            'action': 'create', 'name': 'ux3-long', 'dedup_enabled': '1', 'dedup_scope': 'product',
            'ai_review_enabled': '0', 'criticality': 'high',
            'internet_accessible': '1'})
        self.db.session.expire_all()
        project = self.db.session.query(NativeProject).filter_by(name='ux3-long').one()
        self.assertEqual((project.dedup_scope, project.ai_review_enabled,
                          project.criticality, project.internet_accessible), ('product', False, 'high', True))

    def test_the_pages_render_with_their_new_heads(self):
        for path, title in (('/config/products', 'Project management'), ('/config/sla', 'SLA overrides'),
                            ('/config/prioritization-engines', 'Prioritization'), ('/teams', 'Team management'),
                            ('/config/api-tokens', 'API tokens'), ('/config/job-health', 'Job health')):
            with self.subTest(path):
                res = self.client.get(path)
                self.assertEqual(res.status_code, 200)
                self.assertRegex(res.get_data(as_text=True), r'<h1[^>]*>\s*%s\s*</h1>' % re.escape(title))


class SlaTargetFieldTest(_RouteTest):

    def overrides(self):
        from models.native import SLAProductConfig, SLAProjectConfig
        self.db.session.expire_all()
        return (sorted((r.product_type_id, r.severity, r.days) for r in self.db.session.query(SLAProductConfig)),
                sorted((r.product_id, r.severity, r.days) for r in self.db.session.query(SLAProjectConfig)))

    def test_target_id_and_the_old_names_both_store_the_override(self):
        from models.native import NativeProject
        project = NativeProject(name='ux3-sla', prod_type_id=self.portfolio.id)
        self.db.session.add(project)
        self.db.session.commit()
        pid, tid = project.id, self.portfolio.id
        self.client.post('/config/sla/product-type', data={'target_id': str(tid), 'severity': 'High', 'days': '12'})
        self.client.post('/config/sla/product', data={'target_id': str(pid), 'severity': 'Low', 'days': '40'})
        self.assertEqual(self.overrides(), ([(tid, 'High', 12)], [(pid, 'Low', 40)]))
        self.client.post('/config/sla/product-type', data={'product_type_id': str(tid), 'severity': 'Medium',
                                                           'days': '20'})
        self.client.post('/config/sla/product', data={'product_id': str(pid), 'severity': 'Critical', 'days': '3'})
        portfolio, projects = self.overrides()
        self.assertIn((tid, 'Medium', 20), portfolio)
        self.assertIn((pid, 'Critical', 3), projects)


if __name__ == '__main__':
    unittest.main()
