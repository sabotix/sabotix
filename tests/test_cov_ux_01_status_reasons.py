"""COV-UX-01: the scan coverage page says why a cell reads as it does, per environment, and has a legend.

COV-UX-01-F1: no "Why?" link under the cells. The status badge of a Partial, Missing, Unverified, Failed or Stale cell
is the button that opens the reason; Current and N/A cells have no trigger, and N/A is explained once, in the legend."""
import os
import sys
import re
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support


class CoverageReasonsTest(unittest.TestCase):
    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        from models import db, User
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['SESSION_PROTECTION'] = None
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        self.db = db
        db.create_all()
        admin = User(id='covux-admin', name='Admin', email='admin@covux.test')
        admin.role, admin.locale = 'admin', 'en'
        admin.whats_new_dismissed_version = '99.0.0'
        db.session.add(admin)
        db.session.commit()
        self.addCleanup(db.session.remove)
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'covux-admin'
            sess['_fresh'] = True

    def _scan(self, env, tool_name, status='ok', days_ago=0):
        from models.native import NativeScanTool, NativeTest, NativeTestImport
        db = self.db
        tool = db.session.query(NativeScanTool).filter_by(name=tool_name).first()
        if tool is None:
            tool = NativeScanTool(name=tool_name)
            db.session.add(tool)
            db.session.flush()
        when = datetime.now(timezone.utc) - timedelta(days=days_ago)
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title=tool_name, scan_date=when.date())
        db.session.add(test)
        db.session.flush()
        db.session.add(NativeTestImport(test_id=test.id, status=status, created=when))
        db.session.commit()

    def _project(self, name, env_names):
        from models.native import NativeEnvironment, NativeProject
        project = NativeProject(name=name)
        self.db.session.add(project)
        self.db.session.flush()
        envs = [NativeEnvironment(name=n, product_id=project.id) for n in env_names]
        self.db.session.add_all(envs)
        self.db.session.commit()
        return project, envs

    def _devops_dd_dashboard(self):
        """The owner's case: Development has SCA and secrets scans, Tag Release only Fortify."""
        project, (dev, tag) = self._project('example-dashboard', ['Development', 'Tag Release'])
        for tool in ('Trivy Scan', 'Dependency Check Scan', 'Gitleaks Scan'):
            self._scan(dev, tool)
        self._scan(tag, 'Fortify Scan')
        return project

    def _matrix(self, project, **kw):
        from services.coverage_service import get_scan_coverage_matrix
        return get_scan_coverage_matrix(self.db.session, product_ids=[project.id], raise_errors=True, **kw)[0]

    def test_a_partial_cell_names_both_environments(self):
        project = self._devops_dd_dashboard()
        sca = self._matrix(project)['category_status']['SCA']
        self.assertEqual(sca['status'], 'partial')
        by_name = {d['name']: d for d in sca['env_detail']}
        self.assertEqual(list(by_name), ['Development', 'Tag Release'])
        self.assertEqual(by_name['Development']['status'], 'current')
        self.assertIn('Trivy Scan', by_name['Development']['tools'])
        self.assertIsNotNone(by_name['Development']['last_success_at'])
        self.assertEqual(by_name['Tag Release']['status'], 'none')
        self.assertEqual(by_name['Tag Release']['tools'], [])
        # the existing per-environment map is still there
        self.assertEqual(sorted(sca['env_statuses'].values()), ['current', 'none'])

    def test_the_page_explains_the_partial_cell_and_has_a_legend(self):
        self._devops_dd_dashboard()
        resp = self.client.get('/config/scan-coverage')
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertIn('data-coverage-why="partial"', html)
        self.assertIn('Current in Development; No scan in Tag Release.', html)
        self.assertIn('Tag Release: no scan', html)
        self.assertIn('Development: Current (', html)
        self.assertIn('Trivy Scan', html)
        # an N/A cell has no sentence of its own: the one sentence is in the legend (checked below)
        self.assertNotIn('DAST is not among the expected categories', html)
        # the legend: one line per status, built from the same chip macro as the cells
        self.assertIn('data-coverage-legend', html)
        legend = self._legend(html)
        for line in ('A verified scan of this category finished within the last 30 days.',
                     'The newest verified scan is older than 30 days.',
                     'The project has several environments and they differ',
                     'No verified scan exists, and the latest attempt was refused or incomplete.',
                     'Only imports from before the completeness check exist (legacy)',
                     'The category is expected by the coverage policy, and no scan of it exists.',
                     'The category is not among the expected categories, and no scan of it exists.'):
            self.assertIn(line, legend)
        self.assertEqual(legend.count('class="chip'), 7)
        # the N/A line names the setting that decides it, like the Missing line does
        na_line = legend[legend.index('The category is not among the expected categories'):]
        self.assertIn('COVERAGE_EXPECTED_CATEGORIES', na_line[:400])
        self.assertIn('data-coverage-policy-link', na_line[:400])
        # the legend's chips are not buttons
        self.assertNotIn('data-coverage-why-trigger', legend)

    def test_a_single_environment_stale_cell_gives_its_date_and_age(self):
        project, (env,) = self._project('solo', ['Production'])
        self._scan(env, 'Trivy Scan', days_ago=45)
        self.assertEqual(self._matrix(project)['category_status']['SCA']['status'], 'stale')
        html = self.client.get('/config/scan-coverage').get_data(as_text=True)
        self.assertIn('data-coverage-why="stale"', html)
        self.assertIn('is older than 30 days.', html)
        self.assertNotIn('data-coverage-envs', html)       # one environment: no list

    def test_the_statement_count_does_not_grow_with_environments(self):
        """The per-environment detail is built from the runs the aggregation already holds: no statement per
        environment (nor per cell) is added."""
        from tests import sql_counter
        small, small_envs = self._project('two-envs', ['A', 'B'])
        big, big_envs = self._project('five-envs', ['A', 'B', 'C', 'D', 'E'])
        for env in small_envs + big_envs:
            self._scan(env, 'Trivy Scan')

        def count(project):
            with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
                row = self._matrix(project)
            self.assertEqual(len(row['category_status']['SCA']['env_detail']), len(project_envs[project.id]))
            return len(seen)

        project_envs = {small.id: small_envs, big.id: big_envs}
        count(small)                                       # settings are read once, so the two counts compare alike
        self.assertEqual(count(small), count(big))

    def _legacy_scan(self, env, tool_name):
        """A legacy scan: a test with no import row at all (from before the completeness check)."""
        from models.native import NativeScanTool, NativeTest
        tool = self.db.session.query(NativeScanTool).filter_by(name=tool_name).first()
        if tool is None:
            tool = NativeScanTool(name=tool_name)
            self.db.session.add(tool)
            self.db.session.flush()
        self.db.session.add(NativeTest(environment_id=env.id, scan_tool_id=tool.id, title=tool_name,
                                       scan_date=datetime.now(timezone.utc).date()))
        self.db.session.commit()

    def _every_status_page(self):
        """One page with a Partial, Missing, Unverified, Failed and Stale cell, and N/A cells (DAST...)."""
        self._devops_dd_dashboard()                                      # SCA/Secrets Partial
        self._project('empty', ['Production'])                            # SCA/Secrets Missing
        _, (stale_env,) = self._project('old', ['Production'])
        self._scan(stale_env, 'Trivy Scan', days_ago=45)                  # SCA Stale
        _, (legacy_env,) = self._project('legacy', ['Production'])
        self._legacy_scan(legacy_env, 'Trivy Scan')                       # SCA Unverified
        _, (failed_env,) = self._project('refused', ['Production'])
        self._scan(failed_env, 'Trivy Scan', status='incomplete')          # SCA Failed
        resp = self.client.get('/config/scan-coverage')
        self.assertEqual(resp.status_code, 200)
        return resp.get_data(as_text=True)

    def _legend(self, html):
        start = html.index('data-coverage-legend-card')
        return html[start:html.index('<script>', start)]

    def _cells(self, html):
        """The matrix's table body, split into one list of cell HTML per row."""
        body = html[html.index('<tbody>'):html.index('</tbody>')]
        return [re.findall(r'<td class="text-center">(.*?)</td>', row, re.S) for row in body.split('<tr>')[1:]]

    def test_no_why_link_under_the_cells(self):
        html = self._every_status_page()
        matrix = html[html.index('<table'):html.index('data-coverage-legend-card')]
        self.assertNotIn('Why?', matrix)
        self.assertNotIn('<summary', matrix)
        self.assertNotIn('<details', matrix)
        # nor does the legend send the reader to a "Why?" link that no longer exists
        self.assertNotIn('Why?', self._legend(html))

    def test_a_status_with_a_reason_is_a_button_that_points_at_its_popover(self):
        html = self._every_status_page()
        triggers = re.findall(r'<button type="button" class="cov-trigger" aria-expanded="false" '
                              r'aria-controls="(cov-why-[\w-]+)" data-coverage-why-trigger>(.*?)</button>', html, re.S)
        labels = set()
        for panel_id, inner in triggers:
            self.assertEqual(html.count('id="%s"' % panel_id), 1)         # the target exists, once
            self.assertRegex(html, r'id="%s" data-coverage-why="\w+" hidden>' % panel_id)
            self.assertIn('class="chip', inner)
            labels.add(re.sub(r'<[^>]+>', '', inner).strip())
        self.assertEqual(len({pid for pid, _ in triggers}), len(triggers))  # ids are unique
        self.assertEqual(labels, {'Partial', 'Missing', 'Unverified', 'Failed', 'Stale'})
        self.assertEqual(len(re.findall(r'data-coverage-why="', html)), len(triggers))

    def test_current_and_n_a_cells_have_no_trigger_and_no_popover(self):
        project, (env,) = self._project('fresh', ['Production'])           # SCA Current
        self._scan(env, 'Trivy Scan')
        html = self.client.get('/config/scan-coverage').get_data(as_text=True)
        by_status = {}
        for row in self._cells(html):
            for cell in row:
                text = re.sub(r'<[^>]+>', ' ', cell)
                for status in ('Current', 'N/A'):
                    if re.search(r'\b%s\b' % re.escape(status), text):
                        by_status.setdefault(status, []).append(cell)
        self.assertTrue(by_status.get('N/A'))
        self.assertTrue(by_status.get('Current'))
        for status, cells in by_status.items():
            for cell in cells:
                self.assertNotIn('<button', cell, status)
                self.assertNotIn('data-coverage-why', cell, status)
                self.assertNotIn('aria-controls', cell, status)
        # nothing in the cells says what N/A means, the legend does
        matrix = html[html.index('<table'):html.index('data-coverage-legend-card')]
        self.assertNotIn('not among the expected categories', matrix)

    def test_the_popover_texts_are_the_ones_the_why_link_opened(self):
        html = self._every_status_page()
        self.assertRegex(html, r'data-coverage-why="none" hidden>\s*SCA is expected by the coverage policy, and no environment has a scan of it\.')
        self.assertIn('The last successful scan, ', html)
        self.assertIn('is older than 30 days.', html)
        self.assertIn('Only imports from before the completeness check exist (legacy), so none is verified as a complete scan.', html[:html.index('data-coverage-legend-card')])
        self.assertIn('The latest attempt was refused or incomplete (incomplete) on ', html)
        self.assertIn('Current in Development; No scan in Tag Release.', html)

    def test_the_script_is_listeners_not_inline_handlers(self):
        html = self._every_status_page()
        self.assertIn("addEventListener('keydown'", html)
        self.assertIn("event.key === 'Escape'", html)
        self.assertNotRegex(html[html.index('<table'):html.index('data-coverage-legend-card')], r'\sonclick=')

    def test_turkish_page_has_no_neden_link_and_the_legend_explains_na(self):
        from models import User
        User.query.filter_by(id='covux-admin').update({'locale': 'tr'})
        self.db.session.commit()
        html = self._every_status_page()
        matrix = html[html.index('<table'):html.index('data-coverage-legend-card')]
        self.assertNotIn('Neden?', matrix)
        legend = self._legend(html)
        self.assertIn('Kategori beklenen kategoriler arasında değil ve taraması yok.', legend)
        self.assertIn('Her ortamı görmek için rozete basın.', legend)
        self.assertNotIn('Neden?', legend)


if __name__ == '__main__':
    unittest.main()
