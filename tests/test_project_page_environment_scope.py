"""The Project page and the agent export take an Environment only from the Project in the address (review R12D-05).

R12D-05 (Medium, found in the INTG-12 part D review, older than that part): `project_page` read `?environment_id=`
(or the legacy `?engagement_id=`) and used it without checking that the Environment belongs to the Project in the
URL. `require_product_access('viewer')` checks the Project only, so a person with a viewer grant on Project A could
send an Environment id of Project B and read B's Linked Issues rows (finding title, severity, issue number and
address), and the scan history, coverage and counts that read the same value.

The fix keeps the id only when that Environment's `product_id` is the Project in the address (one query,
`routes.projects._environment_in_project`); anything else is "no Environment": the whole Project is shown, an old
bookmark keeps working, and nothing about the other Environment is revealed, not even its name.
"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support

B_FINDING = 'Confidential finding of project B'
B_ENV = 'b-env-confidential'
B_TOOL = 'BConfidentialScanner'
B_REF = 'secret/group-b'
A_FINDING_ONE = 'Visible finding in A env one'
A_FINDING_TWO = 'Visible finding in A env two'


class ProjectPageEnvironmentScopeTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        cache = self.app.config.get('CACHE')
        if cache:
            cache.clear()
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self._pop)

        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import db, User, IssueLink
        from models.native import (NativeAppUser, NativeEnvironment, NativeFinding, NativeProduct, NativeProject,
                                   NativeProjectMember, NativeScanTool, NativeTest, NativeTestImport)
        self.db = db

        viewer = User(id='viewer', name='Viewer', email='viewer@test.com')
        viewer.role = 'user'
        db.session.add(viewer)
        db.session.flush()
        db.session.add(NativeAppUser(email='viewer@test.com', first_name='Viewer', last_name='', username='viewer'))

        portfolio = NativeProduct(name='Scope portfolio')
        db.session.add(portfolio)
        db.session.flush()
        project_a = NativeProject(name='scope-project-a', prod_type_id=portfolio.id)
        project_b = NativeProject(name='scope-project-b', prod_type_id=portfolio.id)
        db.session.add_all([project_a, project_b])
        db.session.flush()
        self.project_a, self.project_b = project_a.id, project_b.id
        db.session.add(NativeProjectMember(product_id=self.project_a, user_id='viewer', access_level='viewer'))

        env_one = NativeEnvironment(name='a-env-one', product_id=self.project_a)
        env_two = NativeEnvironment(name='a-env-two', product_id=self.project_a)
        env_b = NativeEnvironment(name=B_ENV, product_id=self.project_b)
        db.session.add_all([env_one, env_two, env_b])
        db.session.flush()
        self.env_one, self.env_two, self.env_b = env_one.id, env_two.id, env_b.id

        tool_a = NativeScanTool(name='AScanner')
        tool_b = NativeScanTool(name=B_TOOL)
        db.session.add_all([tool_a, tool_b])
        db.session.flush()

        def add_finding(env_id, tool, title, issue_ref, number):
            test = NativeTest(environment_id=env_id, scan_tool_id=tool.id, scan_date=date.today())
            db.session.add(test)
            db.session.flush()
            db.session.add(NativeTestImport(test_id=test.id, status='ok'))
            finding = NativeFinding(test_id=test.id, title=title, severity='Critical', date=date.today(),
                                    active=True, verified=False)
            db.session.add(finding)
            db.session.flush()
            db.session.add(IssueLink(finding_id=finding.id, tracker_type='gitlab', issue_number=number,
                                     tracker_project_ref=issue_ref, status='opened', link_state='linked',
                                     issue_url=f'https://gitlab.example.com/{issue_ref}/-/issues/{number}'))

        add_finding(self.env_one, tool_a, A_FINDING_ONE, 'group-a/one', '111')
        add_finding(self.env_two, tool_a, A_FINDING_TWO, 'group-a/two', '222')
        add_finding(self.env_b, tool_b, B_FINDING, B_REF, '777')
        db.session.commit()

    def _pop(self):
        self.db.session.remove()
        self.ctx.pop()

    def _sign_in(self):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'viewer'
            sess['_fresh'] = True

    def get_page(self, query):
        self._sign_in()
        response = self.client.get(f'/project/{self.project_a}?{query}')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def assert_nothing_of_project_b(self, html):
        for needle in (B_FINDING, B_REF, '/issues/777', B_ENV, B_TOOL, f'Environment #{self.env_b}'):
            self.assertNotIn(needle, html, f"{needle!r} of project B reached project A's page")

    def assert_whole_project_a(self, html):
        self.assertIn(A_FINDING_ONE, html)
        self.assertIn(A_FINDING_TWO, html)
        self.assertIn('group-a/one', html)
        self.assertIn('group-a/two', html)

    # -- the bug ----------------------------------------------------------------------------------------------

    def test_r12d_05_another_projects_environment_id_shows_none_of_its_data_on_this_projects_page(self):
        html = self.get_page(f'environment_id={self.env_b}')
        self.assert_nothing_of_project_b(html)
        self.assert_whole_project_a(html)

    def test_the_legacy_engagement_id_parameter_is_checked_the_same_way(self):
        html = self.get_page(f'engagement_id={self.env_b}')
        self.assert_nothing_of_project_b(html)
        self.assert_whole_project_a(html)

    def test_a_foreign_environment_id_with_other_filters_still_shows_nothing_of_b(self):
        html = self.get_page(f'engagement_id={self.env_b}&environment_id={self.env_b}&status=all&sort=age')
        self.assert_nothing_of_project_b(html)

    def test_an_unknown_environment_id_is_ignored_and_the_whole_project_is_shown(self):
        html = self.get_page('environment_id=99999999')
        self.assert_whole_project_a(html)
        self.assertNotIn('Environment #99999999', html)

    # -- the supported use keeps working ----------------------------------------------------------------------

    def test_an_own_environment_id_still_narrows_the_page(self):
        html = self.get_page(f'environment_id={self.env_one}')
        self.assertIn(A_FINDING_ONE, html)
        self.assertIn('group-a/one', html)
        self.assertNotIn(A_FINDING_TWO, html)
        self.assertNotIn('group-a/two', html)
        self.assert_nothing_of_project_b(html)

    def test_an_own_environment_id_in_the_legacy_spelling_still_narrows_the_page(self):
        html = self.get_page(f'engagement_id={self.env_two}')
        self.assertIn(A_FINDING_TWO, html)
        self.assertNotIn(A_FINDING_ONE, html)

    # -- the helper -------------------------------------------------------------------------------------------

    def test_the_helper_keeps_only_an_environment_of_the_project(self):
        from routes.projects import _environment_in_project
        self.assertEqual(_environment_in_project(self.project_a, self.env_one), self.env_one)
        self.assertIsNone(_environment_in_project(self.project_a, self.env_b))
        self.assertIsNone(_environment_in_project(self.project_b, self.env_one))
        self.assertIsNone(_environment_in_project(self.project_a, None))
        self.assertIsNone(_environment_in_project(self.project_a, 0))
        self.assertIsNone(_environment_in_project(self.project_a, 99999999))

    # -- the agent export takes the same parameter -----------------------------------------------------------

    def get_export(self, query):
        self._sign_in()
        response = self.client.get(f'/products/{self.project_a}/findings/export.json?{query}')
        self.assertEqual(response.status_code, 200)
        return response.get_json(), response.get_data(as_text=True)

    def test_the_export_ignores_another_projects_environment_and_echoes_none(self):
        payload, text = self.get_export(f'engagement_id={self.env_b}')
        self.assertIsNone(payload['export_meta']['filters']['engagement_id'])
        self.assertNotIn(B_FINDING, text)
        self.assertIn(A_FINDING_ONE, text)
        self.assertIn(A_FINDING_TWO, text)

    def test_the_export_still_narrows_to_an_own_environment(self):
        payload, text = self.get_export(f'engagement_id={self.env_one}')
        self.assertEqual(payload['export_meta']['filters']['engagement_id'], self.env_one)
        self.assertIn(A_FINDING_ONE, text)
        self.assertNotIn(A_FINDING_TWO, text)


if __name__ == '__main__':
    unittest.main()
