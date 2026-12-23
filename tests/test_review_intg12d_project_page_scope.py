"""Review of INTG-12 part D (branch review/intg12d): the Project page's Linked Issues table and its environment filter.

R12D-05 (adjacent to the part D diff; the finding-issue query is older than part D and part D's new group rows sit in
the same table): `project_page` filters the Linked Issues query by `NativeEnvironment.id == ?environment_id` alone when
an environment is given, without requiring that the environment belongs to the Project in the URL. A person with a
viewer grant on Project A can read the issue links, finding titles and severities of any environment of Project B
by sending B's environment id to A's page. The group rows part D adds are bound to the Project (`G.project_id`) and do
not have this problem; the test pins both. Fixed by `_environment_in_project` (routes/projects.py): a foreign id is
read as no Environment, so A is shown whole and nothing of B.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.test_intg_12_group_readers import _GroupRows


class ProjectPageEnvironmentScopeTest(_GroupRows):

    def other_project_with_issue(self, title):
        """Project B (the viewer has no grant on it): one environment, one finding with a linked issue."""
        from datetime import date
        from models.dashboard import IssueLink
        from models.native import NativeEnvironment, NativeFinding, NativeProject, NativeTest
        project_a = self.db.session.get(NativeProject, self.project_id)
        project = NativeProject(name='intg12d-secret-project', prod_type_id=project_a.prod_type_id)
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(name='b-env', product_id=project.id)
        self.db.session.add(env)
        self.db.session.flush()
        own_test = self.db.session.get(NativeTest, self._test_id)
        test = NativeTest(environment_id=env.id, scan_tool_id=own_test.scan_tool_id, scan_date=date.today())
        self.db.session.add(test)
        self.db.session.flush()
        finding = NativeFinding(test_id=test.id, title=title, severity='Critical', date=date.today(), active=True,
                                verified=False)
        self.db.session.add(finding)
        self.db.session.flush()
        self.db.session.add(IssueLink(finding_id=finding.id, tracker_type='gitlab', issue_number='777',
                                      tracker_project_ref='secret/group-b', status='opened', link_state='linked',
                                      issue_url='https://gitlab.example.com/secret/group-b/-/issues/777'))
        self.db.session.commit()
        return env.id

    def test_r12d_05_another_projects_environment_id_does_not_list_its_issues_on_this_projects_page(self):
        env_b = self.other_project_with_issue('Confidential finding of project B')
        html = self.client_as('intg09c-viewer').get(f'/project/{self.project_id}?environment_id={env_b}').get_data(
            as_text=True)
        self.assertNotIn('Confidential finding of project B', html)
        self.assertNotIn('secret/group-b', html)

    def test_another_projects_environment_id_shows_this_whole_project_and_nothing_of_the_other(self):
        # The R12D-05 fix reads a foreign environment id as "no Environment": this Project is shown whole, so its
        # own group row is listed, and nothing of Project B is.
        env_b = self.other_project_with_issue('Confidential finding of project B')
        group_id, _ids = self.grouped()
        html = self.client_as('intg09c-viewer').get(f'/project/{self.project_id}?environment_id={env_b}').get_data(
            as_text=True)
        self.assertIn(f'data-issue-group="{group_id}"', html)
        self.assertNotIn('Confidential finding of project B', html)
        self.assertNotIn('secret/group-b', html)
        self.assertNotIn('intg12d-secret-project', html)


if __name__ == '__main__':
    unittest.main()
