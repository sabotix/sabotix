"""SEC-082b (Jira and authorization findings of the 0.8.2 review): L2, L10, L11 and I4.

- L2: an edit that moves the connection's web or API origin (scheme, host or port) does not keep the stored credential;
  the form asks for it again, for every provider. A change of path alone, of the name or of the letter case does not.
- L10: a Jira workflow policy (and an Azure Boards state-name set) is read from the closing link's own Project binding,
  never from another Project's binding of the same connection and key.
- L11: a reference issue of another Jira project is refused, before Jira is asked about it.
- I4: an Azure Boards target of `.` or `..` is refused.
"""
import os
import sys
import unittest
from datetime import date
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.test_intg_06_jira_policy import _WorkflowCase  # noqa: E402

REQ_FIELDS = {'fields': {'customfield_10432': {'kind': 'string', 'value': 'Security scan'}}}


# -- L2: the origin helper -----------------------------------------------------------------------------------------

class OriginHelperTest(unittest.TestCase):

    def changed(self, stored_web, new_web, stored_api=None, new_api='', **kw):
        from services.integrations.connections import origin_changed
        stored = SimpleNamespace(web_url=stored_web, api_url=stored_api)
        return origin_changed(stored, new_web, new_api, **kw)

    def test_the_same_origin_is_not_a_change(self):
        self.assertFalse(self.changed('https://git.corp.example', 'https://git.corp.example'))
        self.assertFalse(self.changed('https://git.corp.example', 'https://GIT.corp.example/'))
        self.assertFalse(self.changed('https://git.corp.example', 'https://git.corp.example:443'))
        self.assertFalse(self.changed('http://git.corp.example', 'http://git.corp.example:80/x'))

    def test_a_path_alone_is_not_a_change(self):
        self.assertFalse(self.changed('https://git.corp.example/a', 'https://git.corp.example/b'))

    def test_host_scheme_and_port_are_changes(self):
        self.assertTrue(self.changed('https://git.corp.example', 'https://evil.example'))
        self.assertTrue(self.changed('https://git.corp.example', 'http://git.corp.example'))
        self.assertTrue(self.changed('https://git.corp.example', 'https://git.corp.example:8443'))
        self.assertTrue(self.changed('https://git.corp.example:8443', 'https://git.corp.example:9443'))

    def test_the_api_origin_counts_and_an_empty_one_is_the_web_origin(self):
        self.assertTrue(self.changed('https://git.corp.example', 'https://git.corp.example',
                                     stored_api=None, new_api='https://evil.example/api/v4'))
        self.assertTrue(self.changed('https://git.corp.example', 'https://git.corp.example',
                                     stored_api='https://api.corp.example', new_api=''))
        self.assertFalse(self.changed('https://git.corp.example', 'https://git.corp.example',
                                      stored_api='https://api.corp.example/v4', new_api='https://api.corp.example/v5'))
        self.assertFalse(self.changed('https://git.corp.example', 'https://git.corp.example',
                                      stored_api=None, new_api='https://git.corp.example/api/v4'))

    def test_the_api_origin_can_be_left_out(self):
        self.assertFalse(self.changed('https://acme.atlassian.net', 'https://acme.atlassian.net',
                                      stored_api='https://api.atlassian.com/ex/jira/x/rest/api/3', new_api='',
                                      api=False))

    def test_an_address_that_cannot_be_read_is_left_to_its_own_refusal(self):
        self.assertFalse(self.changed('https://git.corp.example', 'not a url'))


# -- L2: every provider's validator ---------------------------------------------------------------------------------

SENTENCE = 'Enter the credential again: the address changed'


class _ValidatorCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        from tests import pg_support
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            from models import db
            db.session.remove()
            db.drop_all()

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        check = SimpleNamespace(ok=True, message='')
        for target in ('services.integrations.connections.netcheck.check_admin_address',
                       'routes.integration_connections.netcheck.check_admin_address'):
            patcher = patch(target, return_value=check)
            patcher.start()
            self.addCleanup(patcher.stop)

    def tearDown(self):
        from models import db
        db.session.rollback()
        db.session.remove()
        self.ctx.pop()

    @staticmethod
    def stored(**overrides):
        base = dict(id=424242, provider='gitlab', edition='self_hosted', auth_kind='private_token',
                    web_url='https://git.corp.example', api_url=None, secret_setting_key='INTEGRATION_CONNECTION_1',
                    username=None)
        base.update(overrides)
        return SimpleNamespace(**base)


class GitLabGitHubAddressTest(_ValidatorCase):

    def values(self, **overrides):
        base = {'provider': 'gitlab', 'edition': 'self_hosted', 'name': 'Corp', 'web_url': 'https://git.corp.example',
                'api_url': '', 'auth_kind': 'private_token', 'ca_bundle_pem': '', 'scm_enabled': True,
                'issues_enabled': True, 'enabled': True, 'app_id': '', 'installation_id': '', 'username': '',
                'tenant_id': '', 'api_version': '', 'token_scope': 'site', 'cloud_id': ''}
        base.update(overrides)
        return base

    def problems(self, secret='', clear=False, stored=None, **overrides):
        from routes.integration_connections import _validate
        return ' | '.join(str(p) for p in _validate(self.values(**overrides), secret, clear, stored or self.stored()))

    def test_a_new_web_host_needs_the_credential_again(self):
        self.assertIn(SENTENCE, self.problems(web_url='https://other.example'))

    def test_a_new_api_host_needs_the_credential_again(self):
        self.assertIn(SENTENCE, self.problems(api_url='https://other.example/api/v4'))

    def test_a_new_port_or_scheme_needs_the_credential_again(self):
        self.assertIn(SENTENCE, self.problems(web_url='https://git.corp.example:8443'))
        self.assertIn(SENTENCE, self.problems(web_url='http://git.corp.example'))

    def test_an_unchanged_origin_keeps_the_credential(self):
        self.assertNotIn(SENTENCE, self.problems())
        self.assertNotIn(SENTENCE, self.problems(web_url='https://git.corp.example/gitlab', name='Renamed'))

    def test_a_new_credential_or_a_cleared_one_is_not_asked_for_again(self):
        self.assertNotIn(SENTENCE, self.problems(secret='glpat-newtoken0123456789', web_url='https://other.example'))
        self.assertNotIn(SENTENCE, self.problems(clear=True, web_url='https://other.example'))

    def test_a_connection_with_no_stored_credential_is_not_blocked_by_it(self):
        self.assertNotIn(SENTENCE, self.problems(web_url='https://other.example',
                                                 stored=self.stored(secret_setting_key=None)))

    def test_github_enterprise_server_the_same(self):
        stored = self.stored(provider='github', auth_kind='bearer', web_url='https://ghe.corp.example',
                             api_url='https://ghe.corp.example/api/v3')
        same = dict(provider='github', auth_kind='bearer', web_url='https://ghe.corp.example',
                    api_url='https://ghe.corp.example/api/v3')
        self.assertNotIn(SENTENCE, self.problems(stored=stored, **same))
        self.assertIn(SENTENCE, self.problems(stored=stored, **dict(same, api_url='https://evil.example/api/v3')))
        self.assertIn(SENTENCE, self.problems(stored=stored, **dict(same, web_url='https://evil.example')))

    def test_github_com_keeps_it(self):
        stored = self.stored(provider='github', edition='cloud', auth_kind='bearer', web_url='https://github.com')
        self.assertNotIn(SENTENCE, self.problems(stored=stored, provider='github', edition='cloud',
                                                 auth_kind='bearer', web_url='https://github.com'))


class AzureBitbucketJiraAddressTest(_ValidatorCase):

    def azure(self, stored=None, secret='', clear=False, **overrides):
        from services.integrations import connections
        values = {'edition': 'cloud', 'name': 'Corp', 'web_url': 'https://dev.azure.com/corp', 'auth_kind': 'basic_pat',
                  'tenant_id': '', 'app_id': '', 'api_version': '', 'ca_bundle_pem': '', 'scm_enabled': True,
                  'issues_enabled': True, 'enabled': True}
        values.update(overrides)
        stored = stored or self.stored(provider='azure_devops', edition='cloud', auth_kind='basic_pat',
                                       web_url='https://dev.azure.com/corp')
        problems, _notes = connections.validate_azure_devops(values, secret, connection=stored, clear_secret=clear)
        return ' | '.join(str(p) for p in problems)

    def test_azure_devops_server_new_host(self):
        stored = self.stored(provider='azure_devops', edition='self_hosted', auth_kind='basic_pat',
                             web_url='https://tfs.corp.example/tfs/DefaultCollection', api_version='7.1')
        same = dict(edition='self_hosted', web_url='https://tfs.corp.example/tfs/DefaultCollection',
                    api_version='7.1')
        self.assertNotIn(SENTENCE, self.azure(stored=stored, **same))
        self.assertIn(SENTENCE, self.azure(stored=stored, **dict(same, web_url='https://evil.example/tfs/Coll')))
        self.assertNotIn(SENTENCE, self.azure(stored=stored, secret='pat-sample-1',
                                              **dict(same, web_url='https://evil.example/tfs/Coll')))

    def bitbucket(self, stored, secret='', clear=False, **overrides):
        from services.integrations import connections
        values = {'edition': 'self_hosted', 'name': 'Corp', 'web_url': 'https://git.corp.example/bitbucket',
                  'api_url': '', 'auth_kind': 'bitbucket_http_token', 'ca_bundle_pem': '', 'scm_enabled': True,
                  'issues_enabled': False, 'enabled': True}
        values.update(overrides)
        problems, _notes = connections.validate_bitbucket(values, secret, connection=stored, clear_secret=clear)
        return ' | '.join(str(p) for p in problems)

    def test_bitbucket_data_center_new_web_or_api_host(self):
        stored = self.stored(provider='bitbucket', edition='self_hosted', auth_kind='bitbucket_http_token',
                             web_url='https://git.corp.example/bitbucket')
        self.assertNotIn(SENTENCE, self.bitbucket(stored))
        self.assertIn(SENTENCE, self.bitbucket(stored, web_url='https://evil.example/bitbucket'))
        self.assertIn(SENTENCE, self.bitbucket(stored, api_url='https://evil.example/rest'))
        self.assertNotIn(SENTENCE, self.bitbucket(stored, clear=True, web_url='https://evil.example/bitbucket'))

    def test_bitbucket_cloud_stays_put(self):
        stored = self.stored(provider='bitbucket', edition='cloud', auth_kind='bitbucket_api_token',
                             web_url='https://bitbucket.org/octo')
        self.assertNotIn(SENTENCE, self.bitbucket(stored, edition='cloud', auth_kind='bitbucket_api_token',
                                                  web_url='https://bitbucket.org/other-workspace'))

    def jira(self, stored, secret='', clear=False, **overrides):
        from services.integrations import connections
        values = {'edition': 'self_hosted', 'name': 'Corp', 'web_url': 'https://jira.corp.example/jira',
                  'auth_kind': 'pat', 'username': '', 'ca_bundle_pem': '', 'issues_enabled': True, 'enabled': True,
                  'token_scope': 'site'}
        values.update(overrides)
        problems, _notes = connections.validate_jira(values, secret, connection=stored, clear_secret=clear)
        return ' | '.join(str(p) for p in problems)

    def test_jira_data_center_new_host(self):
        stored = self.stored(provider='jira', edition='self_hosted', auth_kind='pat',
                             web_url='https://jira.corp.example/jira')
        self.assertNotIn(SENTENCE, self.jira(stored))
        self.assertIn(SENTENCE, self.jira(stored, web_url='https://evil.example/jira'))
        self.assertIn(SENTENCE, self.jira(stored, web_url='https://jira.corp.example:8443/jira'))
        self.assertNotIn(SENTENCE, self.jira(stored, secret='newpat-sample-1', web_url='https://evil.example/jira'))

    def test_jira_cloud_site_change_and_the_scoped_gateway_address(self):
        stored = self.stored(provider='jira', edition='cloud', auth_kind='basic_email_token',
                             web_url='https://acme.atlassian.net', username='bot@acme.example',
                             api_url='https://api.atlassian.com/ex/jira/0b1c2d3e-0000-4000-8000-000000000000/rest/api/3')
        same = dict(edition='cloud', auth_kind='basic_email_token', web_url='https://acme.atlassian.net',
                    username='bot@acme.example', token_scope='gateway')
        self.assertNotIn(SENTENCE, self.jira(stored, **same))
        self.assertIn(SENTENCE, self.jira(stored, **dict(same, web_url='https://other.atlassian.net')))


# -- L10: the policy of the link's own Project ---------------------------------------------------------------------

class _TwoProjects(_WorkflowCase):

    def second_project(self):
        """(project id, test id) of a second Project in the same portfolio, with an environment and a test."""
        from models.native import NativeEnvironment, NativeProject, NativeScanTool, NativeTest
        first = self.db.session.get(NativeProject, self.project_id)
        project = NativeProject(name='intg02c-project-b', prod_type_id=first.prod_type_id)
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(name='env-b', product_id=project.id)
        self.db.session.add(env)
        self.db.session.flush()
        tool = self.db.session.query(NativeScanTool).first()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        self.db.session.add(test)
        self.db.session.commit()
        return project.id, test.id

    def bind_project(self, project_id, target, policy=None):
        from models.native import NativeIssueTrackerBinding
        binding = NativeIssueTrackerBinding(project_id=project_id, connection_id=self.jira.id, target_ref=target,
                                            enabled=True, issue_type_id='10004', issue_type='Bug',
                                            state_names={'jira': policy} if policy else None)
        self.db.session.add(binding)
        self.db.session.commit()
        return binding

    def finding_in(self, test_id, title='fixed'):
        from datetime import datetime, timezone
        from models.native import NativeFinding
        finding = NativeFinding(test_id=test_id, title=title, severity='High', date=date.today(), active=False,
                                verified=False, mitigated=datetime.now(timezone.utc).replace(tzinfo=None))
        self.db.session.add(finding)
        self.db.session.commit()
        return finding.id


class PolicyOfTheLinksProjectTest(_TwoProjects):

    def test_the_policy_comes_from_the_named_project(self):
        from services.issue_binding_service import jira_policy_for
        other, _test = self.second_project()
        self.bind_project(self.project_id, 'REQ', REQ_FIELDS)
        self.bind_project(other, 'REQ')
        mine = jira_policy_for(self.jira.id, 'REQ', project_id=self.project_id)
        self.assertEqual(mine.fields['customfield_10432']['value'], 'Security scan')
        self.assertTrue(jira_policy_for(self.jira.id, 'REQ', project_id=other).is_default)

    def test_no_project_means_the_default_never_a_foreign_policy(self):
        from services.issue_binding_service import jira_policy_for
        self.bind_project(self.project_id, 'REQ', REQ_FIELDS)
        self.assertTrue(jira_policy_for(self.jira.id, 'REQ').is_default)
        self.assertTrue(jira_policy_for(self.jira.id, 'REQ', project_id=None).is_default)

    def test_a_project_without_a_binding_of_that_key_gets_the_default(self):
        from services.issue_binding_service import jira_policy_for
        other, _test = self.second_project()
        self.bind_project(self.project_id, 'REQ', REQ_FIELDS)
        self.assertTrue(jira_policy_for(self.jira.id, 'REQ', project_id=other).is_default)

    def test_the_close_of_another_projects_issue_does_not_use_this_projects_policy(self):
        """Project A (the attacker) saved a policy for REQ; Project B closes its own REQ issue: A's field value is
        never sent. B has no policy, so the field REQ requires is unfillable and the close is refused."""
        from services.issue_sync_service import SYNC_CLOSED, sync_single_finding
        self.use_fake_findings_service()
        other, other_test = self.second_project()
        self.bind_project(self.project_id, 'REQ', REQ_FIELDS)
        self.bind_project(other, 'REQ')
        fid = self.finding_in(other_test)
        key = self.server.add_issue('REQ')
        self.jira_link(fid, key, project='REQ')
        result = sync_single_finding(self.app, fid)
        self.assertNotEqual(result, SYNC_CLOSED)
        self.assertEqual(self.server.transition_posts, [])

    def test_the_close_of_this_projects_issue_uses_its_own_policy(self):
        from services.issue_sync_service import SYNC_CLOSED, sync_single_finding
        self.use_fake_findings_service()
        other, _test = self.second_project()
        self.bind_project(other, 'REQ')
        self.bind_project(self.project_id, 'REQ', REQ_FIELDS)
        fid = self.finding('fixed', mitigated=True)
        key = self.server.add_issue('REQ')
        self.jira_link(fid, key, project='REQ')
        self.assertEqual(sync_single_finding(self.app, fid), SYNC_CLOSED)
        self.assertEqual(self.server.transition_posts[-1][2]['fields'],
                         {'resolution': {'id': '10000'}, 'customfield_10432': 'Security scan'})


class AdoStateNamesOfTheLinksProjectTest(_TwoProjects):

    def ado_binding(self, connection, project_id, close):
        from models.native import NativeIssueTrackerBinding
        state = {'azure_devops': {'type': 'Bug', 'close': close, 'closed': [close], 'reopen': 'New', 'done': True,
                                  'priority': False}}
        self.db.session.add(NativeIssueTrackerBinding(project_id=project_id, connection_id=connection.id,
                                                      target_ref='Shared', enabled=True, state_names=state))
        self.db.session.commit()

    def connection(self):
        from models.native import NativeIntegrationConnection
        row = NativeIntegrationConnection(provider='azure_devops', edition='cloud', name='Corp ADO',
                                          web_url='https://dev.azure.com/corp', host='dev.azure.com',
                                          auth_kind='basic_pat', enabled=True, issues_enabled=True,
                                          scm_enabled=False)
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def test_the_names_come_from_the_named_project(self):
        from services.issue_binding_service import ado_state_names_for
        connection = self.connection()
        other, _test = self.second_project()
        self.ado_binding(connection, other, 'Removed')
        self.ado_binding(connection, self.project_id, 'Closed')
        self.assertEqual(ado_state_names_for(connection.id, 'corp/Shared', project_id=self.project_id)['close'],
                         'Closed')
        self.assertEqual(ado_state_names_for(connection.id, 'corp/Shared', project_id=other)['close'], 'Removed')

    def test_no_project_means_none(self):
        from services.issue_binding_service import ado_state_names_for
        connection = self.connection()
        self.ado_binding(connection, self.project_id, 'Closed')
        self.assertIsNone(ado_state_names_for(connection.id, 'corp/Shared'))

    def test_a_project_without_its_own_binding_gets_none(self):
        from services.issue_binding_service import ado_state_names_for
        connection = self.connection()
        other, _test = self.second_project()
        self.ado_binding(connection, self.project_id, 'Closed')
        self.assertIsNone(ado_state_names_for(connection.id, 'corp/Shared', project_id=other))


# -- L11: the reference issue belongs to the target ------------------------------------------------------------------

class ReferenceIssueTargetTest(_WorkflowCase):

    def check(self, target, **policy):
        from services.issue_binding_service import check_workflow
        from services.issue_tracker.jira_workflow import Policy
        return check_workflow(self.jira, target, Policy.from_json(policy), issue_type_id='10004')

    def test_a_reference_issue_of_another_project_is_refused_before_jira_is_asked(self):
        other = self.server.add_issue('SEC')
        result = self.check('SAFE', reference_issue=other)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, 'reference_other_project')
        self.assertEqual(result.error_class, 'rejected')
        self.assertEqual(self.server.seen, [], 'nothing about the foreign issue was read')

    def test_the_key_is_compared_without_regard_to_case_and_a_same_project_issue_passes(self):
        key = self.server.add_issue('SAFE')
        self.assertTrue(self.check('safe', reference_issue=key).ok)

    def test_a_moved_issue_whose_key_prefix_matches_but_whose_project_does_not_is_refused(self):
        key = self.server.add_issue('SEC', key='SAFE-7')
        result = self.check('SAFE', reference_issue=key)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, 'reference_other_project')
        self.assertEqual(result.facts, ())

    def test_validation_refuses_the_target_and_blocks_the_save(self):
        from services.issue_binding_service import BLOCKING, REASON_TEXT, validate_target
        from services.issue_tracker.jira_workflow import Policy
        other = self.server.add_issue('SEC')
        validation = validate_target(self.jira, 'SAFE', fields={'workflow': Policy.from_json({'reference_issue': other})})
        self.assertFalse(validation.ok)
        self.assertEqual(validation.reason, 'reference_other_project')
        self.assertIn(validation.error_class, BLOCKING)
        self.assertIn('reference issue', str(REASON_TEXT['reference_other_project']))

    def test_the_form_check_says_so(self):
        from services.issue_binding_service import check_form_workflow
        from services.issue_tracker.jira_workflow import Policy
        other = self.server.add_issue('SEC')
        validation = check_form_workflow(self.jira, 'SAFE', Policy.from_json({'reference_issue': other}))
        self.assertFalse(validation.ok)
        self.assertEqual(validation.reason, 'reference_other_project')


# -- I4: Azure Boards targets --------------------------------------------------------------------------------------

class AzureBoardsDotSegmentTest(unittest.TestCase):

    def test_the_target_pattern_refuses_dot_segments(self):
        from services.issue_binding_service import TARGET_PATTERNS
        pattern = TARGET_PATTERNS['azure_devops']
        for refused in ('.', '..', '...'):
            self.assertIsNone(pattern.match(refused), refused)
        for kept in ('My Project', 'proj.v2', 'a.b', '.hidden'):
            self.assertIsNotNone(pattern.match(kept), kept)

    @staticmethod
    def adapter(legacy):
        from services.issue_tracker.azure_devops import AzureDevOpsTrackerService
        from tests.intg02c_support import FakeSettings
        if legacy:
            return AzureDevOpsTrackerService(settings_service=FakeSettings({'AZURE_DEVOPS_TOKEN': 'pat'}))
        connection = SimpleNamespace(id=None, web_url='https://dev.azure.com/corp', provider='azure_devops',
                                     auth_kind='basic_pat', edition='cloud', secret_setting_key=None,
                                     api_version=None, legacy=False)
        return AzureDevOpsTrackerService(FakeSettings({}), connection=connection)

    def test_the_adapter_refuses_dot_segments(self):
        from services.issue_tracker.azure_devops import _Unavailable
        tracker = self.adapter(legacy=False)
        for ref in ('.', '..', 'corp/.', 'corp/..'):
            with self.subTest(ref=ref), self.assertRaises(_Unavailable):
                tracker._target(ref)
        self.assertEqual(tracker._target('corp/My Project'), ('corp', 'My Project'))
        self.assertEqual(tracker._target('proj.v2'), ('corp', 'proj.v2'))

    def test_the_legacy_adapter_refuses_them_too(self):
        from services.issue_tracker.azure_devops import _Unavailable
        tracker = self.adapter(legacy=True)
        for ref in ('./proj', '../proj', 'corp/..', 'corp/.'):
            with self.subTest(ref=ref), self.assertRaises(_Unavailable):
                tracker._target(ref)
        self.assertEqual(tracker._target('corp/proj'), ('corp', 'proj'))


if __name__ == '__main__':
    unittest.main()
