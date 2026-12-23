"""Scan coverage shows one row per scan stream, named after the tool.

Dev, 2026-09-24: the panel listed the five most recent *imports*. The OWASP
Dependency Check stream imported twice and took two identical rows, a stream
that had not imported lately fell off entirely, and the manual Semgrep stream
appeared as "Manual Scan (Semgrep)" -- its stream identity, not a tool name.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support


class StreamCoverageTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ['DISABLE_SCHEDULER'] = '1'
        from app import create_app
        from services.migration_service import run_migrations

        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        run_migrations(self.app)
        from models import db
        self.db = db

        from models.native import (NativeEnvironment, NativeProduct, NativeProject,
                                   NativeScanTool)
        pt = NativeProduct(name='Type COV')
        self.db.session.add(pt); self.db.session.flush()
        self.project = NativeProject(name='Prod COV', prod_type_id=pt.id)
        self.db.session.add(self.project); self.db.session.flush()
        self.env = NativeEnvironment(name='dev', product_id=self.project.id)
        self.db.session.add(self.env); self.db.session.flush()
        self.dc = NativeScanTool(name='Dependency Check Scan')
        self.trivy = NativeScanTool(name='Trivy Scan')
        self.semgrep = NativeScanTool(name='Semgrep')
        self.db.session.add_all([self.dc, self.trivy, self.semgrep])
        self.db.session.commit()
        self.now = datetime(2026, 9, 24, 12, 0, 0)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _import(self, tool, title, *, service='app', tags=None, days_ago=0):
        from models.native import NativeTest, NativeTestImport
        test = NativeTest(environment_id=self.env.id, scan_tool_id=tool.id,
                          title=title, service=service, branch_tag='dev', tags=tags or [])
        self.db.session.add(test); self.db.session.flush()
        imp = NativeTestImport(test_id=test.id, created=self.now - timedelta(days=days_ago))
        self.db.session.add(imp); self.db.session.commit()
        return imp

    def _coverage(self):
        from services.findings_service import FindingsService
        return FindingsService(self.db.session).get_stream_coverage(
            self.project.id, environment_id=self.env.id)

    def test_a_stream_that_imported_twice_is_one_row_showing_its_latest_import(self):
        self._import(self.dc, 'OWASP Dependency Check', days_ago=1)
        latest = self._import(self.dc, 'OWASP Dependency Check', days_ago=0)

        rows = self._coverage()

        self.assertEqual([r['id'] for r in rows], [latest.id])

    def test_a_stream_that_has_not_imported_lately_still_appears(self):
        quiet = self._import(self.trivy, 'Trivy Code Scan', days_ago=40)
        for day in range(25):
            self._import(self.dc, 'OWASP Dependency Check', days_ago=day)

        rows = self._coverage()

        self.assertIn(quiet.id, [r['id'] for r in rows],
                      'a stream older than the 20 newest imports vanished from coverage')
        self.assertEqual(len(rows), 2)

    def test_streams_of_one_tool_stay_apart_by_title(self):
        self._import(self.trivy, 'Trivy Code Scan')
        self._import(self.trivy, 'Trivy Container Scan')

        names = sorted(r['display_name'] for r in self._coverage())

        self.assertEqual(names, ['Trivy Code Scan', 'Trivy Container Scan'])

    def test_a_manual_scan_is_named_after_its_tool_and_flagged_manual(self):
        self._import(self.semgrep, 'Manual Scan (Semgrep)', service='manual-scan',
                     tags=['manual-scan', 'manual-scan-job-12'])
        self._import(self.dc, 'OWASP Dependency Check')

        rows = {r['display_name']: r for r in self._coverage()}

        self.assertIn('Semgrep', rows)
        self.assertTrue(rows['Semgrep']['is_manual_scan'])
        self.assertFalse(rows['OWASP Dependency Check']['is_manual_scan'])
        self.assertNotIn('Manual Scan (Semgrep)', rows)

    def test_the_project_page_renders_coverage_per_stream(self):
        from html import unescape
        from models.dashboard import User

        self._import(self.dc, 'OWASP Dependency Check', days_ago=1)
        self._import(self.dc, 'OWASP Dependency Check', days_ago=0)
        self._import(self.semgrep, 'Manual Scan (Semgrep)', service='manual-scan',
                     tags=['manual-scan'])
        admin = User(id='covadmin', name='Admin', email='covadmin@test.com')
        admin.role = 'admin'
        self.db.session.add(admin); self.db.session.commit()

        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = str(admin.id)
            sess['_fresh'] = True
        html = unescape(client.get(
            f'/project/{self.project.id}?environment_id={self.env.id}').get_data(as_text=True))

        panel = html[html.index('Scan coverage'):html.index("Each scan stream by its latest import.")]
        self.assertEqual(panel.count('OWASP Dependency Check'), 1)
        self.assertIn('Semgrep', panel)
        self.assertEqual(panel.count('data-run-scan-badge'), 1)   # RUNSCAN-02: the "Run scan" badge, once
        self.assertNotIn('Manual Scan (Semgrep)', panel)

    def test_the_panel_shows_the_five_most_recent_streams_and_names_their_environment(self):
        from html import unescape
        from models.dashboard import User
        from models.native import NativeEnvironment

        for n in range(7):
            self._import(self.trivy, f'Stream {n}', days_ago=n)
        other = NativeEnvironment(name='Tag Release', product_id=self.project.id)
        self.db.session.add(other); self.db.session.commit()
        admin = User(id='covadmin2', name='Admin', email='covadmin2@test.com')
        admin.role = 'admin'
        self.db.session.add(admin); self.db.session.commit()

        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = str(admin.id)
            sess['_fresh'] = True
        html = unescape(client.get(f'/project/{self.project.id}').get_data(as_text=True))

        panel = html[html.index('Scan coverage'):html.index('every import is under History.')]
        shown = [n for n in range(7) if f'Stream {n}' in panel]
        self.assertEqual(shown, [0, 1, 2, 3, 4], 'expected the five newest streams, newest first')
        self.assertIn('The 5 most recently imported of 7 scan streams', html)
        # No environment filter: each row says which environment it belongs to.
        self.assertEqual(panel.count('>dev</div>'), 5)


if __name__ == '__main__':
    unittest.main()
