"""INTG-03 part C2: the GitLab paths behind the connections.

The C1 characterization files pin that, with the legacy settings alone, every path sends the requests it sent
before. These tests pin what the connections add:

- No GitLab address (no saved connection, no `GITLAB_URL`): GitLab is "not configured" -- nothing is sent (there is
  no `https://gitlab.com` fallback any more), the issue calls answer `not_configured` with a sentence that says so,
  discovery raises, and a manual scan is refused with a sentence.
- A saved connection for the legacy host takes the legacy settings' place: the application's bridge and the issue
  adapter call it with its own credential and header; disabled, it stops the calls instead of falling back.
- Two GitLab instances: a repository is read through the connection of its host, an issue goes to the instance of
  its target and the link names that connection (`issue_link.connection_id`), both instances' repositories are bound
  targets, Renovate reads each instance with its own credential, and with no legacy address and several connections
  the adapter refuses (`ambiguous`) rather than pick one.
- A 3xx is not followed (organizer, C1/A review): the answer is not 200, so nothing is read, and no second request
  goes out with the credential.
- Discovery writes GitLab's project id on the environment (`scm_repository_id`, D11).
- The delivery factory builds a link's saved connection by its key (`gitlab#<id>`).

Requests are recorded at `requests.sessions.Session.send` (`tests/integrations/recorder.py`); nothing leaves the
process.
"""
import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.integrations.recorder import Answer, Recorder
from tests.intg02c_support import PROJECT, PartCCase

LEGACY_TOKEN = 'glpat-test-token'               # PartCCase's GITLAB_API_TOKEN
LEGACY_HOST = 'gitlab.example.com'              # PartCCase's GITLAB_URL host
OTHER_HOST = 'code.other.org'
OTHER_TOKEN = 'glpat-other-inst'
SAVED_TOKEN = 'oauth-' + 'z' * 44               # sent as a Bearer token: the saved connection says so


def _issue(iid, host=OTHER_HOST, path='team/app'):
    return {'iid': iid, 'id': 5000 + iid, 'project_id': 9, 'state': 'opened',
            'web_url': f'https://{host}/{path}/-/issues/{iid}'}


class _Case(PartCCase):

    def setUp(self):
        super().setUp()
        self.rec = Recorder().install(self)

    @property
    def bridge(self):
        return self.app.config['GITLAB_SERVICE']

    def saved(self, name, host, *, token, auth_kind='private_token', enabled=True, scm=True, issues=True):
        from models import SystemSetting
        from models.native import NativeIntegrationConnection
        row = NativeIntegrationConnection(provider='gitlab', edition='self_hosted', name=name, web_url=f'https://{host}',
                                          host=host, auth_kind=auth_kind, enabled=enabled, scm_enabled=scm,
                                          issues_enabled=issues)
        self.db.session.add(row)
        self.db.session.flush()
        row.secret_setting_key = f'INTEGRATION_CONNECTION_{row.id}_SECRET'
        self.db.session.add(SystemSetting(key=row.secret_setting_key, value=token, is_secret=True))
        self.db.session.commit()
        return row

    def no_legacy_address(self):
        """No `GITLAB_URL` setting and none in the environment: the bridge as app.py builds it then."""
        from services.gitlab_service import GitLabService
        self.app.config['SETTINGS_SERVICE'].set('GITLAB_URL', '')
        self.app.config['GITLAB_URL'] = ''
        self.app.config['GITLAB_SERVICE'] = GitLabService(settings_service=self.app.config['SETTINGS_SERVICE'],
                                                          default_url=self.app.config['GITLAB_URL'])

    def environment(self, project_id, uri, name):
        from models.native import NativeEnvironment
        env = NativeEnvironment(name=name, product_id=project_id, source_code_management_uri=uri)
        self.db.session.add(env)
        self.db.session.commit()
        return env


class NotConfiguredTest(_Case):

    def setUp(self):
        super().setUp()
        self.no_legacy_address()

    def test_nothing_is_sent_and_every_path_says_so(self):
        from services.gitlab_service import GitLabNotConfigured
        from services.issue_tracker.registry import get_tracker
        bridge = self.bridge
        self.assertFalse(bridge.is_configured())
        self.assertEqual((bridge.gitlab_url, bridge.api_url), ('', ''))
        with self.assertLogs('services.gitlab_service', level='WARNING'):
            self.assertIsNone(bridge.get_file_content(PROJECT, 'app.py', ref='main'))
            self.assertIsNone(bridge.resolve_ref(PROJECT, 'main'))
            self.assertEqual(bridge.list_repository_tree(PROJECT, 'a' * 40), ([], True))
            self.assertEqual(bridge.get_renovate_mrs(LEGACY_TOKEN, [PROJECT]), [])
        with self.assertRaises(GitLabNotConfigured):
            bridge.list_project_details(LEGACY_TOKEN)

        tracker = get_tracker('gitlab')
        self.assertFalse(tracker.is_configured())
        ok, error = tracker.close_issue(PROJECT, '7')
        self.assertFalse(ok)
        self.assertEqual(error.error_class, 'not_configured')
        self.assertIn('GitLab is not configured', str(error))
        ok, result = tracker.create_issue(PROJECT, 'T', 'B')
        self.assertEqual((ok, result['error'].error_class), (False, 'not_configured'))
        self.assertEqual(tracker.build_issue_url(PROJECT, '7'), '')
        self.assertEqual(self.rec.calls, [])

    def test_a_manual_scan_is_refused_with_a_sentence(self):
        from services import manual_scan_scm_service as scm
        with self.assertRaises(scm.ScmLookupError) as refused:
            scm._gitlab_client(None, host=LEGACY_HOST)
        self.assertIn('GitLab is not configured', str(refused.exception))
        self.assertEqual(self.rec.calls, [])

    def test_several_connections_and_no_legacy_address_is_ambiguous(self):
        from services.issue_tracker.registry import get_tracker
        one = self.saved('One', 'one.example.org', token=OTHER_TOKEN)
        self.saved('Two', 'two.example.org', token=OTHER_TOKEN)
        ok, error = get_tracker('gitlab').close_issue(PROJECT, '7')
        self.assertEqual((ok, error.error_class), (False, 'not_configured'))
        self.assertIn('More than one GitLab connection', str(error))
        self.assertEqual(self.rec.calls, [])
        # A link that names its connection is not ambiguous.
        self.rec.on('PUT', f'/api/v4/projects/{PROJECT.replace("/", "%2F")}/issues/7', Answer(200, _issue(7)))
        self.assertEqual(get_tracker('gitlab', connection_id=one.id).close_issue(PROJECT, '7'), (True, ''))
        self.assertEqual(self.rec.calls[0].host, 'one.example.org')


class SavedConnectionForTheLegacyHostTest(_Case):

    def setUp(self):
        super().setUp()
        self.row = self.saved('Company GitLab', LEGACY_HOST, token=SAVED_TOKEN, auth_kind='bearer')

    def test_the_bridge_and_the_issue_adapter_use_the_saved_connection(self):
        from services.issue_tracker.registry import get_tracker
        raw = f'/api/v4/projects/{PROJECT.replace("/", "%2F")}/repository/files/app.py/raw'
        self.rec.on('GET', raw, Answer(200, 'print(1)\n'))
        self.assertEqual(self.bridge.get_file_content(PROJECT, 'app.py', ref='main'), 'print(1)\n')
        tracker = get_tracker('gitlab')
        self.assertEqual(tracker.connection_id, self.row.id)
        self.rec.on('PUT', f'/api/v4/projects/{PROJECT.replace("/", "%2F")}/issues/7', Answer(200, _issue(7)))
        self.assertEqual(tracker.close_issue(PROJECT, '7'), (True, ''))
        for call in self.rec.calls:
            self.assertEqual(call.host, LEGACY_HOST)
            self.assertTrue(call.credential_is('Authorization', f'Bearer {SAVED_TOKEN}'))

    def test_disabled_it_stops_the_calls_instead_of_falling_back(self):
        from services.issue_tracker.registry import get_tracker
        self.row.enabled = False
        self.db.session.commit()
        with self.assertLogs('services.gitlab_service', level='WARNING'):
            self.assertIsNone(self.bridge.get_file_content(PROJECT, 'app.py', ref='main'))
        ok, error = get_tracker('gitlab').close_issue(PROJECT, '7')
        self.assertEqual((ok, error.error_class), (False, 'not_configured'))
        self.assertEqual(self.rec.calls, [])

    def test_a_redirect_is_not_followed(self):
        raw = f'/api/v4/projects/{PROJECT.replace("/", "%2F")}/repository/files/app.py/raw'
        self.rec.on('GET', raw, Answer(302, '', {'Location': 'https://elsewhere.example.net/steal'}))
        with self.assertLogs('services.integrations.scm.gitlab', level='WARNING'):
            self.assertIsNone(self.bridge.get_file_content(PROJECT, 'app.py', ref='main'))
        (call,) = self.rec.calls
        self.assertEqual(call.options.get('allow_redirects'), False)


class TwoInstancesTest(_Case):

    ENV_REPOSITORY = f'https://{OTHER_HOST}/team/app'

    def setUp(self):
        super().setUp()
        self.other = self.saved('Other GitLab', OTHER_HOST, token=OTHER_TOKEN)

    def test_a_repository_is_read_through_the_connection_of_its_host(self):
        from services.ai_review_service import _read_source_file
        project_id = self.ensure_project()
        repository = self.app.config['FINDINGS_SERVICE'].resolve_repository('intg02c-project')
        self.assertEqual((repository.connection.id, repository.path), (self.other.id, 'team/app'))
        self.assertEqual(self.app.config['FINDINGS_SERVICE'].resolve_gitlab_path('intg02c-project'), 'team/app')
        self.rec.on('GET', '/api/v4/projects/team%2Fapp/repository/files/app.py/raw', Answer(200, 'x = 1\n'))
        self.assertEqual(_read_source_file(self.bridge, repository, 'app.py', 'main'), 'x = 1\n')
        (call,) = self.rec.calls
        self.assertEqual(call.host, OTHER_HOST)
        self.assertTrue(call.credential_is('PRIVATE-TOKEN', OTHER_TOKEN))
        self.assertIsNotNone(project_id)

    def test_both_instances_bind_their_repositories(self):
        from services.issue_target_service import bound_targets, connection_for_target
        project_id = self.ensure_project()
        self.environment(project_id, f'https://{LEGACY_HOST}/grp/app.git', 'legacy env')
        self.assertEqual(bound_targets(project_id, 'gitlab'), ['team/app', 'grp/app'])
        self.assertEqual(connection_for_target(project_id, 'gitlab', 'TEAM/app/').id, self.other.id)
        self.assertTrue(connection_for_target(project_id, 'gitlab', 'grp/app').legacy)
        self.assertIsNone(connection_for_target(project_id, 'gitlab', 'typed/by-hand'))

    def test_an_issue_goes_to_its_targets_instance_and_the_link_names_the_connection(self):
        from services.issue_creation_service import CREATED, create_issue_for_finding
        from services.issue_tracker.registry import get_tracker
        self.use_fake_findings_service()
        fid = self.finding()
        self.rec.on('POST', '/api/v4/projects/team%2Fapp/issues', Answer(201, _issue(3)))
        outcome = create_issue_for_finding(fid, 'team/app', 'gitlab')
        self.assertEqual(outcome.status, CREATED)
        (call,) = self.rec.calls
        self.assertEqual(call.host, OTHER_HOST)
        self.assertTrue(call.credential_is('PRIVATE-TOKEN', OTHER_TOKEN))
        link = self.link_of(fid)
        self.assertEqual((link.connection_id, link.issue_number), (self.other.id, '3'))
        # The link's later calls go to the same instance.
        self.rec.on('PUT', '/api/v4/projects/team%2Fapp/issues/3', Answer(200, _issue(3)))
        self.assertEqual(get_tracker('gitlab', connection_id=link.connection_id).close_issue('team/app', '3'),
                         (True, ''))
        self.assertEqual(self.rec.calls[-1].host, OTHER_HOST)

    def test_a_target_on_the_legacy_host_keeps_no_connection(self):
        from services.issue_creation_service import CREATED, create_issue_for_finding
        self.use_fake_findings_service()
        fid = self.finding()
        self.rec.on('POST', f'/api/v4/projects/{PROJECT.replace("/", "%2F")}/issues',
                    Answer(201, _issue(4, LEGACY_HOST, PROJECT)))
        self.assertEqual(create_issue_for_finding(fid, PROJECT, 'gitlab').status, CREATED)
        (call,) = self.rec.calls
        self.assertEqual(call.host, LEGACY_HOST)
        self.assertTrue(call.credential_is('PRIVATE-TOKEN', LEGACY_TOKEN))
        self.assertIsNone(self.link_of(fid).connection_id)

    def test_the_delivery_factory_builds_a_links_saved_connection(self):
        from services.issue_delivery_service import paced_tracker_factory
        built = []

        def get_tracker(tracker_type, connection_id=None):
            built.append((tracker_type, connection_id))
            return object()
        factory = paced_tracker_factory(get_tracker=get_tracker)
        factory('gitlab')
        factory(f'gitlab#{self.other.id}')
        factory(f'gitlab#{self.other.id}')
        self.assertEqual(built, [('gitlab', None), ('gitlab', self.other.id)])

    def test_renovate_reads_each_instance_with_its_own_credential(self):
        from routes.renovate import RENOVATE_CACHE_KEY, refresh_renovate_cache
        from models.native import NativeFinding, NativeProduct, NativeProject, NativeScanTool, NativeTest
        cache = self.app.config['CACHE']
        if cache is not None:
            cache.delete(RENOVATE_CACHE_KEY)
        for name, uri in (('alpha', f'https://{LEGACY_HOST}/grp/alpha'), ('beta', f'https://{OTHER_HOST}/team/beta')):
            portfolio = NativeProduct(name=f'{name} portfolio')
            self.db.session.add(portfolio)
            self.db.session.flush()
            project = NativeProject(name=name, prod_type_id=portfolio.id)
            self.db.session.add(project)
            self.db.session.flush()
            env = self.environment(project.id, uri, 'env')
            tool = NativeScanTool(name=f'{name} tool')
            self.db.session.add(tool)
            self.db.session.flush()
            test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
            self.db.session.add(test)
            self.db.session.flush()
            self.db.session.add(NativeFinding(test_id=test.id, title=f'{name} finding', severity='High',
                                              date=date.today(), active=True, verified=False))
            self.db.session.commit()
        self.app.config['SETTINGS_SERVICE'].set('RENOVATE_REFRESH_ENABLED', '1')
        self.rec.on('GET', '/api/v4/projects/grp%2Falpha/merge_requests', Answer(200, []))
        self.rec.on('GET', '/api/v4/projects/team%2Fbeta/merge_requests', Answer(200, []))
        self.assertTrue(refresh_renovate_cache(self.app))
        seen = {(call.host, call.path): call for call in self.rec.calls}
        self.assertEqual(sorted(seen), [(OTHER_HOST, '/api/v4/projects/team%2Fbeta/merge_requests'),
                                        (LEGACY_HOST, '/api/v4/projects/grp%2Falpha/merge_requests')])
        self.assertTrue(seen[(LEGACY_HOST, '/api/v4/projects/grp%2Falpha/merge_requests')]
                        .credential_is('PRIVATE-TOKEN', LEGACY_TOKEN))
        self.assertTrue(seen[(OTHER_HOST, '/api/v4/projects/team%2Fbeta/merge_requests')]
                        .credential_is('PRIVATE-TOKEN', OTHER_TOKEN))

    def test_a_manual_scan_on_the_other_host_uses_its_connection(self):
        from services import manual_scan_scm_service as scm
        client = scm._gitlab_client(None, host=OTHER_HOST)
        self.assertIsNot(client, self.bridge)
        self.rec.on('GET', '/api/v4/projects/team%2Fapp/repository/commits', Answer(200, [{'id': 'AB' * 20}]))
        self.assertEqual(client.resolve_ref('team/app', 'main'), 'ab' * 20)
        self.assertTrue(self.rec.calls[0].credential_is('PRIVATE-TOKEN', OTHER_TOKEN))
        self.other.scm_enabled = False
        self.db.session.commit()
        with self.assertRaises(scm.ScmLookupError):
            scm._gitlab_client(None, host=OTHER_HOST)
        self.assertIs(scm._gitlab_client(None, host=LEGACY_HOST), self.bridge)


class DiscoveryRepositoryIdTest(_Case):

    def test_the_import_writes_gitlabs_project_id_on_the_environment(self):
        from models.native import NativeEnvironment
        from services import gitlab_discovery_service as discovery
        from utils.audit import system_actor
        web_url = f'https://{LEGACY_HOST}/team/newapp'
        details = [{'id': 4242, 'path_with_namespace': 'team/newapp', 'namespace_full_path': 'team',
                    'name': 'newapp', 'web_url': web_url, 'default_branch': 'main'}]
        rows = discovery.plan_rows(self.db.session, details)
        discovery.apply_rows(self.db.session, rows, system_actor('INTG-03 C2 test'))
        env = self.db.session.query(NativeEnvironment).filter_by(source_code_management_uri=web_url).one()
        self.assertEqual(env.scm_repository_id, '4242')
        self.assertEqual(self.rec.calls, [])


if __name__ == '__main__':
    unittest.main()
