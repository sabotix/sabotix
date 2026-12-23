"""DASH-01: the Projects home page's "Mitigated 30d" counts the last 30 days, and no Product name is built into the code.

* The KPI card and the table column count findings mitigated within 30 days; the all-time `stats['mitigated']`
  (the mitigation rate, snapshots and reports are built on it) is unchanged.
* `/products` applies the Projects page's rule: an excluded Product is not listed, a Project kept by INCLUDED_PROJECTS
  keeps its Product card with only the kept Projects, and a Product named like the old hard-coded ones is listed when
  nothing excludes it. The code default of EXCLUDED_TYPES is an empty list.
* Migration 231 seeds EXCLUDED_TYPES once, only when the row is missing and the Product exists.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from flask import template_rendered

from tests import pg_support

# The names the code used to treat specially; they appear here only as test data.
OLD_NAMES = ('Research and Development', 'jane-doe', 'Trivy Products')


class _Base(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['CACHE'] = None
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self._cleanup)
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db
        self.db = db
        from models.dashboard import User
        self.admin = User(id='admin-dash01', name='Admin', email='admin-dash01@example.com')
        self.admin.role = 'admin'
        db.session.add(self.admin)
        db.session.commit()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = self.admin.id

    def _cleanup(self):
        self.db.session.remove()
        self.db.drop_all()
        self.ctx.pop()

    def _setting(self, key, value):
        from models import SystemSetting
        self.db.session.merge(SystemSetting(key=key, value=value))
        self.db.session.commit()

    def _get(self, path):
        """GET `path`; (response, the context the page was rendered with)."""
        captured = []

        def record(sender, template, context, **extra):
            captured.append(context)

        template_rendered.connect(record, self.app)
        try:
            response = self.client.get(path)
        finally:
            template_rendered.disconnect(record, self.app)
        self.assertEqual(response.status_code, 200)
        return response, captured[0]


class MitigatedThirtyDaysTestCase(_Base):

    def _project_with_findings(self, name, mitigated_days_ago):
        from models.native import (NativeProduct, NativeProject, NativeEnvironment, NativeTest, NativeScanTool,
                                   NativeFinding)
        portfolio = NativeProduct(name=f'Portfolio {name}')
        tool = NativeScanTool(name=f'Trivy Scan {name}')
        self.db.session.add_all([portfolio, tool])
        self.db.session.flush()
        project = NativeProject(name=name, prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(name='env', product_id=project.id)
        self.db.session.add(env)
        self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title='t', scan_date=date.today())
        self.db.session.add(test)
        self.db.session.flush()
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        for index, days in enumerate(mitigated_days_ago):
            self.db.session.add(NativeFinding(
                test_id=test.id, title=f'{name}-closed-{index}', severity='High', date=date.today(),
                active=False, mitigated=now - timedelta(days=days), false_p=False, duplicate=False,
                out_of_scope=False, risk_accepted=False))
        # An open finding counts for neither figure.
        self.db.session.add(NativeFinding(
            test_id=test.id, title=f'{name}-open', severity='High', date=date.today(), active=True,
            false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False))
        self.db.session.commit()
        return project.id

    def test_the_card_counts_ten_days_ago_and_not_forty(self):
        project_id = self._project_with_findings('alpha', [10, 40])
        _, context = self._get('/')
        self.assertEqual(context['stats']['mitigated_30d'], 1)
        row = next(p for p in context['products'] if p['info']['id'] == project_id)
        self.assertEqual(row['stats']['mitigated_30d'], 1)

    def test_the_all_time_count_and_the_rate_keep_their_meaning(self):
        project_id = self._project_with_findings('beta', [10, 40])
        _, context = self._get('/')
        row = next(p for p in context['products'] if p['info']['id'] == project_id)
        self.assertEqual(row['stats']['mitigated'], 2)
        self.assertEqual(context['stats']['mitigated'], 2)
        # 2 closed of 3 findings: the rate is still built on the all-time count.
        self.assertEqual(row['stats']['rate'], round(2 / 3 * 100, 1))

    def test_a_finding_just_inside_and_just_outside_the_window(self):
        project_id = self._project_with_findings('gamma', [29.9, 30.1])
        _, context = self._get('/')
        row = next(p for p in context['products'] if p['info']['id'] == project_id)
        self.assertEqual(row['stats']['mitigated_30d'], 1)

    def test_the_page_header_says_30_days(self):
        self._project_with_findings('delta', [1])
        response, _ = self._get('/')
        html = response.get_data(as_text=True)
        self.assertGreaterEqual(html.count('Mitigated 30d'), 2)  # the card and the table header

    def test_the_project_page_stats_carry_both_counts(self):
        project_id = self._project_with_findings('epsilon', [10, 40])
        from services.findings_service import FindingsService
        stats = FindingsService(self.db.session).get_project_stats(project_id)
        self.assertEqual((stats['mitigated'], stats['mitigated_30d']), (2, 1))


class ProductsPageTestCase(_Base):

    def _portfolio(self, name, *projects):
        from models.native import NativeProduct, NativeProject
        portfolio = NativeProduct(name=name)
        self.db.session.add(portfolio)
        self.db.session.flush()
        for project in projects:
            self.db.session.add(NativeProject(name=project, prod_type_id=portfolio.id))
        self.db.session.commit()
        return portfolio

    def _listed(self):
        _, context = self._get('/products')
        return {p['name']: [pr['name'] for pr in p['projects']] for p in context['products']}

    def test_the_old_hard_coded_names_are_listed_when_nothing_excludes_them(self):
        for name in OLD_NAMES:
            self._portfolio(name)
        self._portfolio('Platform', 'platform-api')
        listed = self._listed()
        for name in OLD_NAMES:
            self.assertIn(name, listed)
        self.assertEqual(listed['Platform'], ['platform-api'])

    def test_an_excluded_product_is_not_listed(self):
        self._portfolio(OLD_NAMES[0], 'rnd-lab')
        self._portfolio('Platform', 'platform-api')
        self._setting('EXCLUDED_TYPES', OLD_NAMES[0])
        listed = self._listed()
        self.assertNotIn(OLD_NAMES[0], listed)
        self.assertIn('Platform', listed)

    def test_an_excluded_empty_product_is_not_listed(self):
        self._portfolio(OLD_NAMES[1])
        self._setting('EXCLUDED_TYPES', OLD_NAMES[1])
        self.assertNotIn(OLD_NAMES[1], self._listed())

    def test_included_projects_keep_the_project_and_its_product_card(self):
        self._portfolio(OLD_NAMES[0], 'rnd-lab', 'rnd-kept')
        self._portfolio('Platform', 'platform-api')
        self._setting('EXCLUDED_TYPES', OLD_NAMES[0])
        self._setting('INCLUDED_PROJECTS', 'rnd-kept')
        listed = self._listed()
        self.assertEqual(listed[OLD_NAMES[0]], ['rnd-kept'])
        self.assertEqual(listed['Platform'], ['platform-api'])

    def test_the_products_page_and_the_projects_page_agree(self):
        self._portfolio(OLD_NAMES[0], 'rnd-lab', 'rnd-kept')
        self._portfolio('Platform', 'platform-api')
        self._setting('EXCLUDED_TYPES', OLD_NAMES[0])
        self._setting('INCLUDED_PROJECTS', 'rnd-kept')
        _, home = self._get('/')
        home_projects = {p['info']['name'] for p in home['products']}
        listed = self._listed()
        on_products_page = {name for names in listed.values() for name in names}
        self.assertEqual(home_projects, on_products_page)


class ExcludedTypesDefaultTestCase(_Base):

    def test_the_code_default_is_an_empty_list(self):
        from services.project_policy_service import ProjectPolicyService
        self.assertEqual(ProjectPolicyService.DEFAULT_EXCLUDED_TYPES, [])
        with patch.dict(os.environ, {'EXCLUDED_TYPES': ''}):
            excluded, included = ProjectPolicyService.get_exclusion_settings(
                self.app.config['SETTINGS_SERVICE'])
        self.assertEqual((excluded, included), ([], []))

    def test_no_product_name_is_left_in_the_code(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        offenders = []
        for folder in ('services', 'routes', 'templates', 'utils', 'models'):
            for current, _, files in os.walk(os.path.join(root, folder)):
                for name in files:
                    if not name.endswith(('.py', '.html')):
                        continue
                    path = os.path.join(current, name)
                    with open(path, encoding='utf-8') as handle:
                        text = handle.read()
                    # Migration 231 keeps the one name it preserves, in a comment-marked constant.
                    if name == 'migration_service.py':
                        text = text.replace("preserved_name = 'Research and Development'", '')
                    for old in OLD_NAMES:
                        if old in text:
                            offenders.append((os.path.relpath(path, root), old))
        with open(os.path.join(root, 'app.py'), encoding='utf-8') as handle:
            app_text = handle.read()
        offenders += [('app.py', old) for old in OLD_NAMES if old in app_text]
        self.assertEqual(offenders, [])


class Migration231TestCase(_Base):

    NAME = OLD_NAMES[0]

    def setUp(self):
        super().setUp()
        from services.migration_service import _migrate_231_seed_excluded_types_default
        self.migrate = _migrate_231_seed_excluded_types_default
        patcher = patch.dict(os.environ, {'EXCLUDED_TYPES': ''})
        patcher.start()
        self.addCleanup(patcher.stop)

    def _row(self):
        from models import SystemSetting
        self.db.session.rollback()
        self.db.session.expire_all()
        row = self.db.session.get(SystemSetting, 'EXCLUDED_TYPES')
        return None if row is None else row.value

    def _product(self, name):
        from models.native import NativeProduct
        self.db.session.add(NativeProduct(name=name))
        self.db.session.commit()

    def test_it_is_recorded_after_229(self):
        from services.migration_service import _migration_list
        names = [name for name, _ in _migration_list()]
        self.assertGreater(names.index('231_seed_excluded_types_default'), names.index(
            '229_issue_groups_and_issue_link_group_id'))
        # 230 (PROD-05, the licence ledger) joined dev in 0.8.12 and runs between them.
        self.assertGreater(names.index('230_licence_project_slot_and_usage'), names.index(
            '229_issue_groups_and_issue_link_group_id'))
        self.assertGreater(names.index('231_seed_excluded_types_default'), names.index(
            '230_licence_project_slot_and_usage'))

    def test_it_seeds_when_the_row_is_missing_and_the_product_exists(self):
        self._product(self.NAME)
        self.assertIsNone(self._row())
        self.migrate(self.app)
        self.assertEqual(self._row(), self.NAME)
        # The stored form is the one the settings page writes for a list.
        self.assertEqual(self.app.config['SETTINGS_SERVICE'].get_list('EXCLUDED_TYPES'), [self.NAME])

    def test_it_seeds_nothing_without_the_product(self):
        self._product('Platform')
        self.migrate(self.app)
        self.assertIsNone(self._row())

    def test_it_leaves_a_saved_value_alone(self):
        self._product(self.NAME)
        self._setting('EXCLUDED_TYPES', 'Platform')
        self.migrate(self.app)
        self.assertEqual(self._row(), 'Platform')

    def test_it_leaves_a_value_saved_after_the_first_run_alone_on_a_second_run(self):
        self._product(self.NAME)
        self.migrate(self.app)
        self.assertEqual(self._row(), self.NAME)
        self._setting('EXCLUDED_TYPES', 'Platform,Other')
        self.migrate(self.app)
        self.assertEqual(self._row(), 'Platform,Other')

    def test_a_second_run_is_a_no_op(self):
        self._product(self.NAME)
        self.migrate(self.app)
        from models import SystemSetting
        first = self.db.session.get(SystemSetting, 'EXCLUDED_TYPES')
        stamp = first.updated_at
        self.db.session.rollback()
        self.migrate(self.app)
        self.db.session.expire_all()
        second = self.db.session.get(SystemSetting, 'EXCLUDED_TYPES')
        self.assertEqual((second.value, second.updated_at), (self.NAME, stamp))
        count = self.db.session.query(SystemSetting).filter_by(key='EXCLUDED_TYPES').count()
        self.assertEqual(count, 1)

    def test_it_seeds_nothing_over_an_environment_value(self):
        self._product(self.NAME)
        with patch.dict(os.environ, {'EXCLUDED_TYPES': 'Platform'}):
            self.migrate(self.app)
        self.assertIsNone(self._row())


if __name__ == '__main__':
    unittest.main()
