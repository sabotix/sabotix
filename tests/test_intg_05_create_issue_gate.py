"""INTG-05 follow-up: the Create issue capability asks whether the Project has somewhere to create an issue.

It used to be the legacy GitLab token alone, so an installation with only a Jira, GitHub or Azure DevOps connection (or
a saved GitLab connection without `GITLAB_API_TOKEN`) never saw Create issue on the finding page or the Project page's
bulk bar. Now (`issue_target_service.creation_blockers`, the rule `creation_decision` applies on the server):

- a Project with a binding: allowed when the binding is enabled and its connection is enabled with Issues on, whatever
  the legacy token; else `no_issue_target`;
- a Project without one: unchanged with the legacy GitLab token (and mapping); without it, allowed only when the bridge
  has a target on a usable tracker, else `missing_gitlab_token`;
- the bulk action checks every selected Project.
No request to a tracker is made by the capability.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.intg05_support import BindingCase  # noqa: E402
from tests import sql_counter

BUTTON = 'data-bs-target="#createIssueModal"'


class CreateIssueGateTest(BindingCase):

    def setUp(self):
        super().setUp()
        # The environment's repository sits on the saved GitLab connection's host (a bridge target); tests that mean
        # "nothing to offer" clear it.
        self.fid = self.finding()

    def start_without_token(self):
        # The app stored the environment's token as a setting at boot; the setting wins over the environment.
        self.settings.set('GITLAB_API_TOKEN', '', 'Clear token')
        patcher = patch.dict(os.environ, {'GITLAB_API_TOKEN': ''})
        patcher.start()
        self.addCleanup(patcher.stop)

    def clear_repository(self):
        from models.native import NativeEnvironment
        self.db.session.get(NativeEnvironment, self.environment_id).source_code_management_uri = None
        self.db.session.commit()

    def other_connection(self, provider, *, issues=True, enabled=True):
        auth = {'jira': 'basic_email_token', 'github': 'pat', 'azure_devops': 'pat'}[provider]
        return self.make_connection(name=f'{provider} connection', host=f'{provider}.example.com', provider=provider,
                                    edition='self_hosted', auth_kind=auth, issues=issues, enabled=enabled)

    def single(self, user=None):
        from models.native import NativeFinding
        from services.action_capability_service import ActionCapabilityService
        finding = self.db.session.get(NativeFinding, self.fid)
        return ActionCapabilityService.can_finding_create_issue(self.db.session, user or self.admin, finding,
                                                                project_id=self.project_id)

    def bulk(self, project_ids):
        from services.action_capability_service import ActionCapabilityService
        return ActionCapabilityService.can_bulk_action(self.db.session, self.admin, project_ids, 'create_issue')

    def page(self, who='admin'):
        return self.client_for(self.people[who]).get(f'/finding/{self.fid}').get_data(as_text=True)

    def project_page(self, who='admin'):
        return self.client_for(self.people[who]).get(f'/project/{self.project_id}').get_data(as_text=True)

    # -- a binding is the Project's target, whatever the legacy token ---------------------------------------------

    def test_a_jira_binding_without_the_legacy_token_allows_and_shows_the_button(self):
        self.start_without_token()
        self.clear_repository()
        self.bind('SEC', connection=self.other_connection('jira'))
        decision = self.single()
        self.assertTrue(decision.allowed, decision.reason)
        self.assertEqual(decision.reason_code, 'ok')
        self.assertIn(BUTTON, self.page('admin'))
        self.assertIn(BUTTON, self.page('developer'))

    def test_a_github_binding_without_the_legacy_token_allows(self):
        self.start_without_token()
        self.clear_repository()
        self.bind('octo/app', connection=self.other_connection('github'))
        self.assertTrue(self.single().allowed)
        self.assertIn(BUTTON, self.page('admin'))

    def test_an_azure_devops_binding_without_the_legacy_token_allows(self):
        self.start_without_token()
        self.clear_repository()
        self.bind('Project', connection=self.other_connection('azure_devops'))
        self.assertTrue(self.single().allowed)

    def test_a_saved_gitlab_binding_without_the_legacy_token_allows(self):
        self.start_without_token()
        self.bind('grp/bound')
        self.assertTrue(self.single().allowed)

    def test_the_bulk_bar_shows_for_a_bound_project_without_the_legacy_token(self):
        self.start_without_token()
        self.clear_repository()
        self.bind('SEC', connection=self.other_connection('jira'))
        self.assertTrue(self.bulk([self.project_id]).allowed)
        self.assertIn('onclick="submitBulkAction(\'create_issue\')"', self.project_page())

    def test_a_disabled_binding_refuses_even_with_the_legacy_token(self):
        self.bind('grp/bound', enabled=False)
        decision = self.single()
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, 'no_issue_target')
        self.assertNotIn(BUTTON, self.page('admin'))

    def test_a_connection_with_issues_off_refuses(self):
        self.bind('SEC', connection=self.other_connection('jira', issues=False))
        decision = self.single()
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, 'no_issue_target')
        self.assertNotIn(BUTTON, self.page('admin'))

    def test_a_disabled_connection_refuses(self):
        self.bind('octo/app', connection=self.other_connection('github', enabled=False))
        self.assertEqual(self.single().reason_code, 'no_issue_target')

    def test_the_refusal_names_no_setting_key(self):
        self.bind('grp/bound', enabled=False)
        decision = self.single()
        self.assertNotIn('GITLAB_API_TOKEN', decision.reason)
        self.assertNotIn('_API_TOKEN', decision.reason)

    # -- no binding: the legacy bridge, unchanged -------------------------------------------------------------------

    def test_no_binding_and_no_token_refuses_with_the_old_code(self):
        self.start_without_token()
        self.clear_repository()
        decision = self.single()
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, 'missing_gitlab_token')
        self.assertNotIn(BUTTON, self.page('admin'))

    def test_the_legacy_token_with_the_legacy_mapping_allows_as_before(self):
        from models.dashboard import ProjectMapping
        from models.native import NativeProject
        name = self.db.session.get(NativeProject, self.project_id).name
        self.db.session.add(ProjectMapping(product_name=name, gitlab_path='grp/legacy'))
        self.db.session.commit()
        decision = self.single()
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.reason_code, 'ok')
        self.assertIn(BUTTON, self.page('admin'))
        self.assertTrue(self.bulk([self.project_id]).allowed)

    def test_the_legacy_token_alone_still_allows_a_project_with_no_target(self):
        # Production today: token set, a Project that has neither mapping nor address. Unchanged: allowed.
        self.clear_repository()
        self.assertTrue(self.single().allowed)

    def test_without_the_token_a_saved_gitlab_connection_on_the_repository_host_allows(self):
        self.start_without_token()
        self.assertTrue(self.single().allowed)

    def test_without_the_token_a_legacy_mapping_on_a_jira_connection_allows(self):
        from models.dashboard import ProjectMapping
        from models.native import NativeProject
        self.start_without_token()
        self.clear_repository()
        self.other_connection('jira')
        name = self.db.session.get(NativeProject, self.project_id).name
        self.db.session.add(ProjectMapping(product_name=name, gitlab_path='', tracker_type='jira', project_ref='SEC'))
        self.db.session.commit()
        self.assertTrue(self.single().allowed)

    # -- bulk: every selected Project ----------------------------------------------------------------------------

    def second_project(self):
        from models.native import NativeEnvironment, NativeProject
        first = self.db.session.get(NativeProject, self.project_id)
        project = NativeProject(name='intg05-second', prod_type_id=first.prod_type_id)
        self.db.session.add(project)
        self.db.session.flush()
        self.db.session.add(NativeEnvironment(name='env', product_id=project.id))
        self.db.session.commit()
        return project.id

    def test_the_bulk_action_refuses_when_one_project_has_no_target(self):
        self.start_without_token()
        self.clear_repository()
        self.bind('SEC', connection=self.other_connection('jira'))
        other = self.second_project()
        self.assertTrue(self.bulk([self.project_id]).allowed)
        decision = self.bulk([self.project_id, other])
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, 'missing_gitlab_token')

    def test_the_bulk_action_names_the_project_whose_binding_is_off(self):
        self.bind('grp/bound')
        other = self.second_project()
        from models.native import NativeIssueTrackerBinding
        self.db.session.add(NativeIssueTrackerBinding(project_id=other, connection_id=self.connection.id,
                                                      target_ref='grp/other', enabled=False))
        self.db.session.commit()
        decision = self.bulk([self.project_id, other])
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, 'no_issue_target')
        self.assertIn(str(other), decision.reason)
        self.assertTrue(self.bulk([self.project_id]).allowed)

    def test_the_capability_makes_no_tracker_request(self):
        self.start_without_token()
        self.clear_repository()
        self.bind('SEC', connection=self.other_connection('jira'))
        with patch('requests.sessions.Session.request', side_effect=AssertionError('tracker request')), \
                patch('urllib.request.urlopen', side_effect=AssertionError('tracker request')):
            self.assertTrue(self.single().allowed)
            self.assertTrue(self.bulk([self.project_id]).allowed)

    def test_few_queries_for_a_bound_project(self):
        self.start_without_token()
        self.clear_repository()
        self.bind('SEC', connection=self.other_connection('jira'))
        self.db.session.expire_all()
        with sql_counter.statements(self.db.engine, kinds=('select',)) as selects:
            self.assertTrue(self.bulk([self.project_id]).allowed)
        self.assertLessEqual(len(selects), 4, selects)


if __name__ == '__main__':
    unittest.main()
