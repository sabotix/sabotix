"""INTG-02 part C: where an issue with a finding's details may be opened (K10 a and K11 a, organizer 2026-10-04).

K10: a GitLab issue is created confidential; GitHub's repository is read first, and a public one (or one whose
visibility cannot be read) is refused before anything is created.

K11, the interim rule until INTG-05's binding page: an issue goes only to a target bound to the finding's project
(the administrator's project mapping, or the repository address of one of its environments). The single form offers
the bound targets only, and the server refuses any other; the bulk action skips the findings whose project does not
have the target bound.

INTG-05 part A (K16 a, user 2026-10-04) changed this file on purpose: nobody types a target any more, an
administrator, a `sec_admin` and a project owner included; they bind one in the project's settings instead. The rule
above is now the bridge for a project without a binding (tests/test_intg_05_*.py cover the binding itself).

GitLab is faked at `requests`, GitHub at `urlopen`; nothing leaves the process.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.intg02c_support import (GITLAB_URL, PROJECT, FakeGitLab, FakeSettings, FakeUrlopen,  # noqa: E402
                                   PartCCase)


class ConfidentialityTest(PartCCase):

    def test_a_gitlab_issue_is_created_confidential(self):
        from services.issue_tracker.gitlab import GitLabTrackerService
        gitlab = FakeGitLab().install(self)
        gitlab.projects.add(PROJECT)
        ok, result = GitLabTrackerService().create_issue(PROJECT, 'T', 'B')
        self.assertTrue(ok)
        (create,) = [r for r in gitlab.requests if r[0] == 'POST']
        self.assertIs(create[3]['confidential'], True)

    def _github(self, script):
        from services.issue_tracker.github import GitHubTrackerService
        http = FakeUrlopen(script).install(self)
        return GitHubTrackerService(settings_service=FakeSettings({'GITHUB_API_TOKEN': 'ghp-test'})), http

    def test_no_issue_goes_to_a_public_github_repository(self):
        tracker, http = self._github([(200, {'private': False, 'visibility': 'public'})])
        ok, result = tracker.create_issue('o/public', 'T', 'B')
        self.assertFalse(ok)
        self.assertIn('public GitHub repository', result['error'])
        self.assertEqual(result['error'].error_class, 'target_refused')
        self.assertEqual([r['method'] for r in http.requests], ['GET'])

    def test_a_private_github_repository_takes_the_issue(self):
        tracker, http = self._github([(200, {'private': True, 'visibility': 'private'}),
                                      (201, {'number': 4, 'id': 44, 'html_url': 'https://github.com/o/p/issues/4'})])
        ok, result = tracker.create_issue('o/p', 'T', 'B')
        self.assertTrue(ok)
        self.assertEqual([r['method'] for r in http.requests], ['GET', 'POST'])

    def test_a_repository_that_cannot_be_read_is_refused(self):
        tracker, http = self._github([(404, {'message': 'Not Found'})])
        ok, result = tracker.create_issue('o/unknown', 'T', 'B')
        self.assertFalse(ok)
        self.assertEqual(result['error'].error_class, 'not_found')
        self.assertEqual([r['method'] for r in http.requests], ['GET'])


class BoundTargetsTest(PartCCase):

    ENV_REPOSITORY = f'{GITLAB_URL}/grp/app.git'

    def test_the_environment_repository_and_the_mapping_are_bound(self):
        from models.dashboard import ProjectMapping
        from services.issue_target_service import bound_targets
        pid = self.ensure_project()
        self.assertEqual(bound_targets(pid, 'gitlab'), ['grp/app'])
        self.db.session.add(ProjectMapping(product_name='intg02c-project', gitlab_path='grp/other'))
        self.db.session.commit()
        self.assertEqual(bound_targets(pid, 'gitlab'), ['grp/other', 'grp/app'])
        self.assertEqual(bound_targets(pid, 'jira'), [])

    def test_a_repository_on_another_host_is_not_a_gitlab_target(self):
        from models.native import NativeEnvironment
        from services.issue_target_service import bound_targets
        pid = self.ensure_project()
        self.db.session.add(NativeEnvironment(name='gh', product_id=pid,
                                              source_code_management_uri='https://github.com/acme/web.git'))
        self.db.session.commit()
        self.assertEqual(bound_targets(pid, 'gitlab'), ['grp/app'])
        self.assertEqual(bound_targets(pid, 'github'), ['acme/web'])


class SingleFormTest(PartCCase):

    ENV_REPOSITORY = f'{GITLAB_URL}/{PROJECT}'

    def setUp(self):
        super().setUp()
        from models import User
        from models.native import NativeProjectMember
        self.gitlab = FakeGitLab().install(self)
        self.gitlab.projects.update({PROJECT, 'other/team'})
        pid = self.ensure_project()
        self.developer = User(id='intg02c-dev', name='Dev', email='intg02c-dev@example.com')
        self.developer.role = 'user'
        self.owner = User(id='intg02c-owner', name='Owner', email='intg02c-owner@example.com')
        self.owner.role = 'user'
        self.security = User(id='intg02c-sec', name='Sec', email='intg02c-sec@example.com')
        self.security.role = 'sec_admin'
        self.db.session.add_all([self.developer, self.owner, self.security])
        self.db.session.add(NativeProjectMember(product_id=pid, user_id=self.developer.id, access_level='developer'))
        self.db.session.add(NativeProjectMember(product_id=pid, user_id=self.owner.id, access_level='owner'))
        self.db.session.commit()

    def post(self, user, finding_id, **form):
        client = self.client_for(user)
        data = {'title': 'T', 'description': 'B'}
        data.update(form)
        return client, client.post(f'/finding/{finding_id}/issue', data=data)

    def created(self):
        return [r for r in self.gitlab.requests if r[0] == 'POST']

    def test_a_developer_cannot_type_another_teams_project(self):
        fid = self.finding()
        client, response = self.post(self.developer, fid, tracker_type='gitlab', project_path='other/team')
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.created(), [])
        self.assertIsNone(self.link_of(fid))
        self.assertEqual(self.flashes(client)[0][0], 'danger')

    def test_a_developer_opens_the_issue_in_a_bound_target(self):
        fid = self.finding()
        client, response = self.post(self.developer, fid, issue_target=f'gitlab::{PROJECT}')
        self.assertEqual(response.status_code, 302)
        (create,) = self.created()
        self.assertIn('/projects/grp%2Fapp/issues', create[1])
        self.assertEqual(self.link_of(fid).tracker_project_ref, PROJECT)

    def test_an_owner_and_an_admin_may_not_type_a_target(self):
        # INTG-05 part A (K16 a): was "may type a target"; they bind it in the project's settings instead.
        for user in (self.owner, self.admin):
            fid = self.finding(f'by {user.id}')
            self.post(user, fid, tracker_type='gitlab', project_path='other/team')
            self.assertIsNone(self.link_of(fid), user.id)
        self.assertEqual(self.created(), [])

    def test_the_security_team_binds_instead_of_typing(self):
        # K11, the user's decision of 2026-10-04: sec_admin, without any project grant, may bind a target
        # (INTG-05 part A: `may_bind`, formerly `may_choose_any_target`); typing one is refused (K16 a).
        from services.issue_binding_service import may_bind
        self.assertTrue(may_bind(self.security, self.ensure_project()))
        self.assertFalse(may_bind(self.developer, self.ensure_project()))
        fid = self.finding('by the security team')
        self.post(self.security, fid, tracker_type='gitlab', project_path='other/team')
        self.assertIsNone(self.link_of(fid))

    def test_the_form_offers_a_developer_the_bound_targets_only(self):
        fid = self.finding()
        page = self.client_for(self.developer).get(f'/finding/{fid}').get_data(as_text=True)
        self.assertIn('name="issue_target"', page)
        self.assertIn(f'value="gitlab::{PROJECT}"', page)
        self.assertNotIn('name="project_path"', page)
        # INTG-05 part A (K16 a): the administrator's page has no free path either (was assertIn).
        admin_page = self.client_for(self.admin).get(f'/finding/{fid}').get_data(as_text=True)
        self.assertNotIn('name="project_path"', admin_page)
        self.assertIn(f'value="gitlab::{PROJECT}"', admin_page)

    def test_a_project_with_no_bound_target_offers_none_to_a_developer(self):
        from models.native import NativeEnvironment
        self.ensure_project()
        env = self.db.session.get(NativeEnvironment, self.environment_id)
        env.source_code_management_uri = None
        self.db.session.commit()
        fid = self.finding()
        page = self.client_for(self.developer).get(f'/finding/{fid}').get_data(as_text=True)
        # INTG-05 part A: the sentence names the project's settings now.
        self.assertIn('No issue tracker target is bound to this project.', page)
        self.assertNotIn('name="issue_target"', page)

    def test_the_bulk_action_skips_findings_whose_project_lacks_the_target(self):
        from services.issue_delivery_service import DESTINATION, EVENT_CREATE
        fids = [self.finding('a'), self.finding('b')]
        client = self.client_for(self.developer)
        client.post('/projects/bulk', data={'action': 'create_issue', 'finding_ids': json.dumps(fids),
                                            'project_id': str(self.project_id), 'project_path': 'other/team'})
        self.assertEqual(self.rows(destination=DESTINATION, event_type=EVENT_CREATE), [])
        self.assertTrue(any('not an issue target bound' in message for _c, message in self.flashes(client)))

        client.post('/projects/bulk', data={'action': 'create_issue', 'finding_ids': json.dumps(fids),
                                            'project_id': str(self.project_id), 'project_path': PROJECT})
        rows = self.rows(destination=DESTINATION, event_type=EVENT_CREATE)
        self.assertEqual(sorted(row.aggregate_id for row in rows), sorted(fids))
