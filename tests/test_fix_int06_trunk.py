"""INT-06 trunk (cloud/int-06-trunk): the organizer decisions on the A/B review that the review probes do not pin.

F4: the sibling findings of a prompt come only from findings whose own place (Environment, Project, portfolio) has AI review
on; a sibling of ANOTHER Project with AI on stays; a place switched off at any level sends nothing; the scan reads past the
refused ones, to a cap, so ten refused siblings do not hide a visible one.
"""
import os
import unittest
from datetime import date

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import ai_review_service as ars
from tests import pg_support
from tests import sql_counter

CVE = 'CVE-2026-4444'


class SiblingScope(unittest.TestCase):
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
        from models.native import NativeScanTool
        self.db = db
        self.tool = NativeScanTool(name='Trivy')
        db.session.add(self.tool)
        db.session.flush()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _place(self, name, *, portfolio_ai=None, project_ai=None, environment_ai=None):
        from models.native import NativeEngagement, NativeEnvironment, NativeProduct, NativeProject, NativeTest
        db = self.db
        portfolio = NativeProduct(name=f'Portfolio {name}', ai_review_enabled=portfolio_ai)
        db.session.add(portfolio)
        db.session.flush()
        project = NativeProject(name=f'Project {name}', prod_type_id=portfolio.id, ai_review_enabled=project_ai)
        db.session.add(project)
        db.session.flush()
        legacy = NativeEngagement(name=f'Legacy {name}', product_id=project.id)
        db.session.add(legacy)
        db.session.flush()
        environment = NativeEnvironment(name=f'Env {name}', project_id=legacy.id, product_id=project.id,
                                        ai_review_enabled=environment_ai)
        db.session.add(environment)
        db.session.flush()
        test = NativeTest(environment_id=environment.id, scan_tool_id=self.tool.id, scan_date=date.today(),
                          commit_hash='0f1e2d3c4b5a')
        db.session.add(test)
        db.session.flush()
        return test

    def _finding(self, test, component):
        from models.native import NativeFinding
        finding = NativeFinding(test_id=test.id, title=component, severity='High', date=date.today(),
                                file_path='package-lock.json', line=0, active=True, cve=CVE,
                                component_name=component, component_version='1.0.0')
        self.db.session.add(finding)
        self.db.session.flush()
        return finding

    def _siblings(self, finding):
        evidence = ars._dependency_identity_and_evidence(finding)
        return sorted(item['component'] for item in evidence['same_cve_findings'])

    def test_a_sibling_of_another_project_with_ai_review_on_stays(self):
        mine = self._finding(self._place('mine'), 'lib-mine')
        self._finding(self._place('other', project_ai=True), 'lib-other-project')
        self.assertEqual(self._siblings(mine), ['lib-other-project'])

    def test_a_project_switched_off_sends_nothing(self):
        mine = self._finding(self._place('mine'), 'lib-mine')
        self._finding(self._place('off', project_ai=False), 'lib-of-the-disabled-project')
        self.assertEqual(self._siblings(mine), [])

    def test_a_portfolio_switched_off_sends_nothing(self):
        mine = self._finding(self._place('mine'), 'lib-mine')
        self._finding(self._place('off', portfolio_ai=False), 'lib-of-the-disabled-portfolio')
        self.assertEqual(self._siblings(mine), [])

    def test_an_environment_forced_on_inside_a_disabled_portfolio_stays_like_its_own_gate(self):
        """The sibling walk is the finding's own walk: the nearest switch wins, as it does for the finding itself."""
        mine = self._finding(self._place('mine'), 'lib-mine')
        self._finding(self._place('forced', portfolio_ai=False, environment_ai=True), 'lib-forced-on')
        self.assertEqual(self._siblings(mine), ['lib-forced-on'])

    def test_refused_siblings_do_not_hide_a_visible_one(self):
        mine = self._finding(self._place('mine'), 'lib-mine')
        visible = self._finding(self._place('visible'), 'lib-visible')
        off = self._place('off', project_ai=False)
        for number in range(15):
            self._finding(off, f'lib-off-{number}')
        # The newest ten by id are all refused; the visible one is older than every one of them.
        self.assertEqual(self._siblings(mine), ['lib-visible'])

    def test_a_sibling_whose_place_cannot_be_walked_is_left_out(self):
        mine = self._finding(self._place('mine'), 'lib-mine')
        orphan = self._finding(self._place('orphan'), 'lib-orphan')
        orphan.test.environment.product_id = None
        self.db.session.flush()
        self.db.session.expire_all()
        self.assertEqual(self._siblings(mine), [])

    def test_unplaced_siblings_are_one_log_line(self):
        mine = self._finding(self._place('mine'), 'lib-mine')
        for number in range(3):
            orphan = self._finding(self._place(f'orphan{number}'), f'lib-orphan-{number}')
            orphan.test.environment.product_id = None
        self.db.session.flush()
        self.db.session.expire_all()
        with self.assertLogs(ars.logger, level='WARNING') as logs:
            self.assertEqual(self._siblings(mine), [])
        lines = [line for line in logs.output if 'same-CVE' in line or 'cannot resolve AI scope' in line]
        self.assertEqual(len(lines), 1, logs.output)
        self.assertIn('3 same-CVE', lines[0])

    def test_the_scope_walk_costs_no_query_per_candidate(self):
        """Test, environment, project and portfolio come with the candidates: the number of queries does not grow with
        the number of same-CVE findings."""
        mine = self._finding(self._place('mine'), 'lib-mine')

        def queries():
            self.db.session.flush()
            self.db.session.expire_all()
            with sql_counter.statements(self.db.engine) as seen:
                ars._dependency_identity_and_evidence(mine)
            return len(seen)

        for number in range(2):
            self._finding(self._place(f'a{number}'), f'lib-a-{number}')
        few = queries()
        for number in range(6):
            self._finding(self._place(f'b{number}'), f'lib-b-{number}')
        self.assertEqual(queries(), few)


if __name__ == '__main__':
    unittest.main()
