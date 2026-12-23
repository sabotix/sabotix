"""PARSE-03 — the new scanners in coverage, and the OpenVAS v2 alias against production's rows.

Coverage (organizer decision, 2026-09-29): Nuclei, Burp, Nessus and OpenVAS
count as DAST. Checkov and KICS get their own category, "IaC", so a
Checkov-only project does not read as SAST-covered. IaC is never a gap on its
own, and a project with no IaC stream shows exactly the figures it showed before
IaC existed.
"""
import os
import re
import sys
import unittest
from datetime import date
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support

BEFORE_IAC = ['SAST', 'SCA', 'DAST', 'Secrets', 'SBOM']
PARSE03_CATEGORY = {
    'Checkov Scan': 'IaC', 'KICS Scan': 'IaC',
    'Nuclei Scan': 'DAST', 'Burp Scan': 'DAST', 'Tenable Scan': 'DAST',
    'OpenVAS Parser': 'DAST', 'OpenVAS Parser v2': 'DAST',
}


class CoverageMappingTests(unittest.TestCase):
    def test_every_parse03_name_and_alias_has_a_category(self):
        from services.coverage_service import SCAN_TYPE_CATEGORY
        for name, category in PARSE03_CATEGORY.items():
            with self.subTest(name=name):
                self.assertEqual(SCAN_TYPE_CATEGORY.get(name), category)

    def test_iac_is_a_category_but_never_a_critical_gap(self):
        from services import coverage_service as cov
        self.assertEqual(cov.CATEGORIES, BEFORE_IAC + ['IaC'])
        self.assertNotIn('IaC', cov.CRITICAL_GAP_CATEGORIES)


class CoverageFiguresTests(unittest.TestCase):
    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['CACHE'] = None
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db
        self.db = db
        from services import coverage_service
        self.cov = coverage_service

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _project(self, name, tools, status='ok'):
        from models.native import NativeEnvironment, NativeProject, NativeScanTool, NativeTest, NativeTestImport
        project = NativeProject(name=name)
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(name='Production', product_id=project.id)
        self.db.session.add(env)
        self.db.session.flush()
        for tool_name in tools:
            tool = self.db.session.query(NativeScanTool).filter_by(name=tool_name).first()
            if tool is None:
                tool = NativeScanTool(name=tool_name)
                self.db.session.add(tool)
                self.db.session.flush()
            test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title=tool_name, scan_date=date.today())
            self.db.session.add(test)
            self.db.session.flush()
            self.db.session.add(NativeTestImport(test_id=test.id, status=status))
        self.db.session.commit()
        return project

    def _figures(self):
        matrix = self.cov.get_scan_coverage_matrix(self.db.session, raise_errors=True)
        summary = self.cov.get_scan_coverage_summary(self.db.session, matrix=matrix)
        rows = {row['name']: {cat: row['category_status'][cat]['status'] for cat in BEFORE_IAC}
                for row in matrix}
        categories = {row['name']: {cat: row['categories'][cat] for cat in BEFORE_IAC} for row in matrix}
        gaps = sorted((g['name'], tuple(g['missing_categories']))
                      for g in self.cov.get_coverage_gaps_for_products(self.db.session))
        return matrix, summary, rows, categories, gaps

    def test_a_project_without_iac_shows_the_figures_it_showed_before_iac(self):
        self._project('covered', ['Trivy Scan', 'Gitleaks Scan', 'Semgrep'])
        self._project('sca-only', ['Trivy Scan'])
        self._project('dast-only', ['ZAP Scan'])
        matrix, summary, rows, categories, gaps = self._figures()
        with mock.patch.object(self.cov, 'CATEGORIES', list(BEFORE_IAC)):
            _m, before_summary, before_rows, before_categories, before_gaps = self._figures()
        self.assertEqual(summary, before_summary)
        self.assertEqual(rows, before_rows)
        self.assertEqual(categories, before_categories)
        self.assertEqual(gaps, before_gaps)
        self.assertEqual(self.cov.display_categories(matrix), BEFORE_IAC)
        for row in matrix:
            self.assertEqual(row['category_status']['IaC']['status'], 'not_applicable')
            self.assertFalse(row['has_custom'])

    def test_a_checkov_only_project_is_not_sast_covered(self):
        self._project('iac-only', ['Checkov Scan'])
        matrix, _summary, rows, _categories, gaps = self._figures()
        row = matrix[0]
        self.assertEqual(rows['iac-only']['SAST'], 'not_applicable')
        self.assertEqual(row['category_status']['IaC']['status'], 'current')
        self.assertIs(row['categories']['IaC'], True)
        self.assertFalse(row['has_custom'])
        # IaC does not fill the critical categories either.
        self.assertEqual([(name, set(missing)) for name, missing in gaps], [('iac-only', {'Secrets', 'SCA'})])

    def test_adding_an_iac_stream_changes_no_other_figure(self):
        project = self._project('covered', ['Trivy Scan', 'Gitleaks Scan'])
        _m, before_summary, before_rows, _c, before_gaps = self._figures()
        from models.native import NativeEnvironment, NativeScanTool, NativeTest, NativeTestImport
        env = self.db.session.query(NativeEnvironment).filter_by(product_id=project.id).one()
        for name in ('Checkov Scan', 'KICS Scan'):
            tool = NativeScanTool(name=name)
            self.db.session.add(tool)
            self.db.session.flush()
            test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title=name, scan_date=date.today())
            self.db.session.add(test)
            self.db.session.flush()
            self.db.session.add(NativeTestImport(test_id=test.id, status='ok'))
        self.db.session.commit()
        matrix, summary, rows, _c, gaps = self._figures()
        self.assertEqual(summary, before_summary)
        self.assertEqual(rows, before_rows)
        self.assertEqual(gaps, before_gaps)
        self.assertEqual(matrix[0]['category_status']['IaC']['tools'], ['Checkov Scan', 'KICS Scan'])
        self.assertEqual(self.cov.display_categories(matrix), BEFORE_IAC + ['IaC'])

    def test_iac_counts_when_an_admin_expects_it(self):
        self._project('sca-only', ['Trivy Scan'])
        with mock.patch.object(self.cov, 'get_expected_categories', return_value=['SCA', 'IaC']):
            matrix = self.cov.get_scan_coverage_matrix(self.db.session, raise_errors=True)
            summary = self.cov.get_scan_coverage_summary(self.db.session, matrix=matrix)
        self.assertEqual(matrix[0]['category_status']['IaC']['status'], 'none')
        self.assertEqual(self.cov.display_categories(matrix), BEFORE_IAC + ['IaC'])
        self.assertEqual(summary['display_ratio'], '1/2')

    def test_the_web_and_infrastructure_scanners_count_as_dast(self):
        for name in ('Nuclei Scan', 'Burp Scan', 'Tenable Scan', 'OpenVAS Parser', 'OpenVAS Parser v2'):
            self._project(f'p-{name}', [name])
        _m, _s, rows, _c, _g = self._figures()
        for name in ('Nuclei Scan', 'Burp Scan', 'Tenable Scan', 'OpenVAS Parser', 'OpenVAS Parser v2'):
            with self.subTest(scanner=name):
                self.assertEqual(rows[f'p-{name}']['DAST'], 'current')

    # -- the pages ------------------------------------------------------------

    def _admin(self):
        from flask import g
        from models import User
        admin = User(id='admin-p03', name='Admin', email='admin@p03.test')
        admin.role = 'admin'
        self.db.session.add(admin)
        self.db.session.commit()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = admin.id
            sess['_fresh'] = True

    def _header_cells(self, body, table_marker):
        table = body[body.index(table_marker):]
        thead = table[:table.index('</thead>')]
        return [re.sub(r'<[^>]+>', '', cell).strip() for cell in re.findall(r'<th[^>]*>(.*?)</th>', thead, re.S)]

    def test_the_pages_show_iac_only_when_present(self):
        self._project('covered', ['Trivy Scan', 'Gitleaks Scan'])
        self._admin()
        for url, marker in (('/config/scan-coverage', '<table'), ('/metrics/operations?coverage=all', 'id="coverageTable"')):
            with self.subTest(url=url):
                res = self.client.get(url)
                self.assertEqual(res.status_code, 200, res.data[:300])
                headers = self._header_cells(res.data.decode(), marker)
                self.assertNotIn('IaC', headers)
                self.assertTrue(all(cat in headers for cat in ('SAST', 'SCA', 'DAST', 'SBOM')), headers)

        self._project('infra', ['Checkov Scan'])
        for url, marker in (('/config/scan-coverage', '<table'), ('/metrics/operations?coverage=all', 'id="coverageTable"')):
            with self.subTest(url=url, iac=True):
                body = self.client.get(url).data.decode()
                headers = self._header_cells(body, marker)
                self.assertEqual(headers.count('IaC'), 1, headers)
                self.assertEqual(headers.index('IaC'), headers.index('SBOM') + 1)
                row = re.search(r'<tr[^>]*>\s*<td[^>]*>\s*<a[^>]*>\s*infra\s*</a>.*?</tr>', body, re.S)
                self.assertIsNotNone(row, 'no row for the IaC project')
                self.assertEqual(len(re.findall(r'<td', row.group(0))), len(headers))


class OpenVasV2AliasTests(unittest.TestCase):
    """Production holds "OpenVAS Parser" (65) and "OpenVAS Parser v2" (66) as
    separate rows, neither with tests (read-only check, 2026-09-29)."""

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db
        self.db = db
        from models.native import NativeScanTool
        self.main = NativeScanTool(name='OpenVAS Parser')
        self.v2 = NativeScanTool(name='OpenVAS Parser v2')
        db.session.add_all([self.main, self.v2])
        db.session.commit()
        from services import scanner_catalog_service as catalog
        self.catalog = catalog
        catalog.ensure_defaults(db.session)
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def test_the_v2_spelling_resolves_to_the_openvas_row_when_v2_has_no_history(self):
        tool = self.catalog.resolve_scanner(self.db.session, 'OpenVAS Parser v2')
        self.assertEqual(tool.id, self.main.id)
        self.assertEqual(tool.parser_key, 'OpenVAS Parser')
        self.assertEqual(tool.aliases, ['OpenVAS Parser v2'])

    def test_a_v2_row_with_history_is_not_silently_merged(self):
        from models.native import NativeEnvironment, NativeProject, NativeTest
        project = NativeProject(name='infra')
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(name='Production', product_id=project.id)
        self.db.session.add(env)
        self.db.session.flush()
        self.db.session.add(NativeTest(environment_id=env.id, scan_tool_id=self.v2.id, title='old'))
        self.db.session.commit()
        with self.assertRaises(self.catalog.AliasHasOwnHistory):
            self.catalog.resolve_scanner(self.db.session, 'OpenVAS Parser v2')


if __name__ == '__main__':
    unittest.main()
