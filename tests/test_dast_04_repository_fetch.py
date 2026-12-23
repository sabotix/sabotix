"""DAST-04 part 4: OpenAPI documents and plain Kubernetes routing manifests read from a Project's repository (S5), on a
person's request.

- `select_repository_paths` is pure: the fixed names at the root or under the search directories, manifests whose
  name says Ingress or HTTPRoute, Helm templates skipped unread, the file count capped by a constant.
- `fetch_from_repository` resolves the Project's repository the way manual scans and AI review do
  (`resolve_scm_target`: the Environment's address, its host's connection, no embedded credential), resolves the ref
  to a SHA first, lists the tree once, reads the selected files and stores each as a source row with the Project
  (`origin` = the connection's provider, `project_id` set: a high-confidence vote). A templated file, an unreadable
  one and a refused one are skipped with a reason; a cut tree is reported; the same content again is "already
  loaded"; the fetch itself is audited even when nothing is stored.
- GitLab is read through the connection of its host (`IntegrationHttp`, a redirect never followed), GitHub and (since
  DAST-04 part 5, on INTG-08 part C) Bitbucket through their own providers.
- The route is a POST behind CSRF for those who may write rules (K4 a); the Project is asked of the set the Sources
  card's picker draws (`require_offered`: 404 unknown or malformed, 403 for one the picker does not offer), a Project
  whose repository cannot be read is refused with its reason, and it writes no rule. The outbound registry lists the path as ON_DEMAND.

Requests are recorded at `requests.sessions.Session.send` (`tests/integrations/recorder.py`); nothing leaves the
process.
"""
import json
import os
import re
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests.integrations.recorder import Answer, Recorder
from tests.test_dast_04_sources import FIXTURES, fixture
from tests.test_dast_04_suggestions import SuggestionSetup

GITLAB_HOST = 'git.example.com'              # shop-users' Environment: https://git.example.com/shop/users-service
GITLAB_TOKEN = 'glpat-dast04-part4-token'
GITLAB_API = '/api/v4/projects/shop%2Fusers-service'
GITHUB_TOKEN = 'github_pat_dast04part4_' + 'x' * 40
SHA = 'c' * 40
OTHER_SHA = 'd' * 40


class FakeReader:
    """A repository reader for the service tests: a SHA per ref, the tree, the files."""

    def __init__(self, sha=SHA, paths=(), files=None, truncated=False):
        self.sha, self.paths, self.files, self.truncated = sha, list(paths), dict(files or {}), truncated
        self.asked = []

    def resolve_ref(self, repository, ref):
        self.asked.append(('ref', repository, ref))
        return self.sha

    def list_tree(self, repository, sha):
        self.asked.append(('tree', repository, sha))
        return list(self.paths), self.truncated

    def get_file(self, repository, path, sha):
        self.asked.append(('file', repository, path, sha))
        return self.files.get(path)


class SelectPathsTest(unittest.TestCase):
    """Pure function, no database."""

    def test_the_fixed_names_at_the_root_and_under_the_search_directories(self):
        from services.dast_route_sources import select_repository_paths
        paths = ['openapi.yaml', 'swagger.json', 'docs/api/openapi.yml', 'api/v2/swagger.yaml', 'k8s/ingress.yaml',
                 'deploy/prod/public-httproute.yaml', 'manifests/app-ingress.json', 'src/openapi.yaml',
                 'README.md', 'docs/guide.md', 'k8s/deployment.yaml', 'charts/app/templates/ingress.yaml',
                 'chart/templates/httproute.yaml', 'deploy/charts/x/templates/ingress.yaml', '.git/HEAD',
                 'docs/a/b/c/d/e/f/g/openapi.yaml']
        selection = select_repository_paths(paths)
        self.assertEqual(selection.selected, ['api/v2/swagger.yaml', 'deploy/prod/public-httproute.yaml',
                                              'docs/api/openapi.yml', 'k8s/ingress.yaml', 'manifests/app-ingress.json',
                                              'openapi.yaml', 'swagger.json'])
        self.assertEqual(selection.helm, 3)
        self.assertEqual(selection.cut, 0)
        self.assertEqual(selection.matched, 7)

    def test_the_file_count_is_capped_by_a_constant(self):
        from services import dast_route_sources as sources
        paths = [f'k8s/{index:03d}-ingress.yaml' for index in range(sources.REPOSITORY_MAX_FILES + 5)]
        selection = sources.select_repository_paths(paths)
        self.assertEqual(len(selection.selected), sources.REPOSITORY_MAX_FILES)
        self.assertEqual(selection.cut, 5)
        self.assertEqual(selection.matched, sources.REPOSITORY_MAX_FILES + 5)
        self.assertEqual(sources.select_repository_paths([]).selected, [])


class RepositoryFetchSetup(SuggestionSetup):
    """DAST-02's Product plus shop-users with a repository on git.example.com, a saved GitLab connection for that host
    and the request recorder."""

    def setUp(self):
        super().setUp()
        self.rec = Recorder().install(self)
        self.gitlab = self.saved('gitlab', GITLAB_HOST, GITLAB_TOKEN)

    def saved(self, provider, host, secret, **extra):
        from models import SystemSetting
        from models.native import NativeIntegrationConnection
        fields = dict(provider=provider, edition='cloud' if provider in ('github', 'bitbucket') else 'self_hosted',
                      name=f'{provider} {host}', web_url=f'https://{host}', host=host,
                      auth_kind={'github': 'pat', 'bitbucket': 'bitbucket_api_token'}.get(provider, 'private_token'),
                      enabled=True, scm_enabled=True, issues_enabled=False)
        fields.update(extra)
        row = NativeIntegrationConnection(**fields)
        self.db.session.add(row)
        self.db.session.flush()
        row.secret_setting_key = f'INTEGRATION_CONNECTION_{row.id}_SECRET'
        self.db.session.add(SystemSetting(key=row.secret_setting_key, value=secret, is_secret=True))
        self.db.session.commit()
        return row

    def environment(self, project, uri):
        from models.native import NativeEnvironment
        env = NativeEnvironment(name='main', product_id=project.id, source_code_management_uri=uri)
        self.db.session.add(env)
        self.db.session.commit()
        return env

    def fetch(self, project=None, ref='main', reader=None, actor=None):
        from services.dast_route_sources import fetch_from_repository
        result = fetch_from_repository(self.db.session, self.shop.id, (project or self.users_project).id, ref,
                                       actor=actor or self.users['admin'], reader=reader)
        self.db.session.commit()
        return result

    def _sources(self):
        from models.native import NativeDastRouteSource
        self.db.session.expire_all()
        return self.db.session.query(NativeDastRouteSource).order_by(NativeDastRouteSource.id).all()

    def _flashes(self):
        with self.client.session_transaction() as sess:
            return [message for _category, message in sess.get('_flashes', [])]


class FetchServiceTest(RepositoryFetchSetup, unittest.TestCase):

    def test_the_matching_files_are_stored_with_the_project_and_vote_high(self):
        from services import dast_route_sources as sources
        reader = FakeReader(paths=['openapi.yaml', 'docs/swagger.json', 'k8s/ingress.yaml', 'src/openapi.yaml',
                                   'charts/app/templates/ingress.yaml'],
                            files={'openapi.yaml': fixture('openapi-3.0.yaml').decode(),
                                   'docs/swagger.json': fixture('swagger-2.0.json').decode(),
                                   'k8s/ingress.yaml': fixture('ingress-multidoc.yaml').decode()})
        before = self._rule_count()
        result = self.fetch(reader=reader)
        self.assertEqual((result.repository, result.host, result.provider, result.ref, result.sha),
                         ('shop/users-service', GITLAB_HOST, 'gitlab', 'main', SHA))
        self.assertEqual(reader.asked[:2], [('ref', 'shop/users-service', 'main'), ('tree', 'shop/users-service', SHA)])
        self.assertEqual([a[2] for a in reader.asked[2:]], ['docs/swagger.json', 'k8s/ingress.yaml', 'openapi.yaml'])
        self.assertTrue(all(a[3] == SHA for a in reader.asked[2:]))
        self.assertEqual((len(result.stored), result.skipped, result.truncated, result.cut, result.helm),
                         (3, [], False, 0, 1))
        rows = self._sources()
        self.assertEqual([(r.kind, r.origin, r.label, r.project_id) for r in rows], [
            ('openapi', 'gitlab', 'shop/users-service:docs/swagger.json@main', self.users_project.id),
            ('ingress', 'gitlab', 'shop/users-service:k8s/ingress.yaml@main', self.users_project.id),
            ('openapi', 'gitlab', 'shop/users-service:openapi.yaml@main', self.users_project.id),
        ])
        self.assertEqual(rows[0].created_by, 'admin')
        # The Project's own repository is a high-confidence vote (part 3): the OpenAPI server's host is preselected.
        listed = sources.list_sources(self.db.session, self.shop.id)
        self.assertEqual({(s['origin_label'], s['project']) for s in listed}, {('GitLab', 'shop-users')})
        suggestions = self._suggestions()
        high = [(g['host'], r['prefix']) for g in suggestions['groups'] + suggestions['unseen']
                for r in g['rows'] if r['confidence'] == 'high']
        self.assertTrue(high, suggestions)
        self.assertEqual(self._rule_count(), before)
        (audit,) = self._audit('dast_route_source_fetch')
        self.assertEqual((audit.target_type, audit.target_id), ('n_product', str(self.users_project.id)))
        self.assertIn('shop/users-service@main', audit.detail)
        self.assertIn(SHA[:12], audit.detail)
        self.assertIn('3 stored', audit.detail)
        self.assertEqual(len(self._audit('dast_route_source_load')), 3)
        self.assertEqual(self.rec.calls, [])

    def test_a_templated_an_unreadable_and_a_refused_file_are_skipped_with_a_reason(self):
        reader = FakeReader(paths=['openapi.yaml', 'k8s/ingress.yaml', 'docs/swagger.yaml', 'manifests/httproute.yml'],
                            files={'openapi.yaml': fixture('openapi-3.0.yaml').decode(),
                                   'k8s/ingress.yaml': 'kind: Ingress\nmetadata:\n  name: {{ .Values.name }}\n',
                                   'docs/swagger.yaml': 'swagger: "2.0"\npaths: [\n'})
        result = self.fetch(reader=reader)
        self.assertEqual([r.row.label for r in result.stored], ['shop/users-service:openapi.yaml@main'])
        self.assertEqual([(path, code) for path, code, _text in result.skipped],
                         [('docs/swagger.yaml', 'refused'), ('k8s/ingress.yaml', 'templated'),
                          ('manifests/httproute.yml', 'unreadable')])
        refused = next(text for path, code, text in result.skipped if code == 'refused')
        self.assertIn('YAML', refused)
        self.assertEqual(len(self._sources()), 1)
        (audit,) = self._audit('dast_route_source_fetch')
        self.assertIn('3 skipped', audit.detail)

    def test_a_cut_tree_and_no_matching_file_are_reported_and_audited(self):
        reader = FakeReader(paths=['README.md', 'src/app.py'], truncated=True)
        result = self.fetch(reader=reader)
        self.assertEqual((result.stored, result.skipped, result.truncated, result.matched, result.listed),
                         ([], [], True, 0, 2))
        self.assertEqual(self._sources(), [])
        (audit,) = self._audit('dast_route_source_fetch')
        self.assertIn('tree truncated', audit.detail)
        self.assertIn('0 stored', audit.detail)

    def test_the_same_content_again_is_already_loaded_and_a_new_revision_supersedes(self):
        first = FakeReader(paths=['openapi.yaml'], files={'openapi.yaml': fixture('openapi-3.0.yaml').decode()})
        self.fetch(reader=first)
        again = self.fetch(reader=FakeReader(sha=OTHER_SHA, paths=['openapi.yaml'],
                                             files={'openapi.yaml': fixture('openapi-3.0.yaml').decode()}))
        self.assertTrue(again.stored[0].already_loaded)
        self.assertEqual(len(self._sources()), 1)
        revised = self.fetch(reader=FakeReader(sha=OTHER_SHA, paths=['openapi.yaml'], files={
            'openapi.yaml': fixture('openapi-3.0.yaml').decode() + '\n# revised\n'}))
        self.assertFalse(revised.stored[0].already_loaded)
        rows = self._sources()
        self.assertEqual(len(rows), 2)
        self.assertIsNotNone(rows[0].superseded_at)
        self.assertIsNone(rows[1].superseded_at)
        # another ref is its own label, so both stay current
        self.fetch(reader=FakeReader(paths=['openapi.yaml'], files={'openapi.yaml': fixture('openapi-3.1.json').decode()}),
                   ref='release/2')
        self.assertEqual([r.label for r in self._sources() if r.superseded_at is None],
                         ['shop/users-service:openapi.yaml@main', 'shop/users-service:openapi.yaml@release/2'])

    def test_an_unresolvable_ref_and_a_bad_ref_are_refused_before_the_tree_is_asked(self):
        from services.dast_route_sources import DastRouteSourceError
        reader = FakeReader(sha=None, paths=['openapi.yaml'])
        with self.assertRaises(DastRouteSourceError) as refused:
            self.fetch(reader=reader)
        self.assertIn('main', refused.exception.user_message())
        self.assertEqual([a[0] for a in reader.asked], ['ref'])
        for bad in ('', '-x', 'a..b', 'x\\y'):
            with self.assertRaises(DastRouteSourceError):
                self.fetch(reader=FakeReader(), ref=bad)
        self.assertEqual(self._sources(), [])
        self.assertEqual(self._audit('dast_route_source_fetch'), [])

    def test_a_project_without_a_repository_and_an_unknown_host_are_refused_a_credentialled_uri_is_stored_clean(self):
        from services.dast_route_sources import DastRouteSourceError
        with self.assertRaises(DastRouteSourceError) as refused:
            self.fetch(project=self.console, reader=FakeReader())
        self.assertIn('shop-console', refused.exception.user_message())
        self.environment(self.console, 'https://nowhere.example.org/shop/console')
        with self.assertRaises(DastRouteSourceError) as refused:
            self.fetch(project=self.console, reader=FakeReader())
        self.assertIn('nowhere.example.org', refused.exception.user_message())
        # SEC-14b: the credentials never reach the stored address (model validator backstop), so there is nothing a
        # fetch could send or echo.
        env = self.environment(self.gateway, f'https://user:secret@{GITLAB_HOST}/shop/gateway')
        self.assertEqual(env.source_code_management_uri, f'https://{GITLAB_HOST}/shop/gateway')
        self.assertEqual(self._sources(), [])
        self.assertEqual(self.rec.calls, [])

    def test_a_project_of_another_product_is_refused(self):
        from models.native import NativeProduct, NativeProject
        from services.dast_route_service import DastRouteError
        other = NativeProduct(name='other')
        self.db.session.add(other)
        self.db.session.flush()
        project = NativeProject(name='other-api', prod_type_id=other.id)
        self.db.session.add(project)
        self.db.session.commit()
        with self.assertRaises(DastRouteError):
            self.fetch(project=project, reader=FakeReader())

    def test_repository_projects_lists_the_projects_with_an_address_and_whether_it_can_be_read(self):
        from services.dast_route_sources import repository_projects
        self.environment(self.console, 'https://nowhere.example.org/shop/console')
        listed = {p['name']: p for p in repository_projects(self.db.session, self.shop.id)}
        self.assertEqual(set(listed), {'shop-users', 'shop-console'})
        self.assertEqual((listed['shop-users']['id'], listed['shop-users']['repository'],
                          listed['shop-users']['provider_label'], listed['shop-users']['readable']),
                         (self.users_project.id, f'{GITLAB_HOST}/shop/users-service', 'GitLab', True))
        self.assertFalse(listed['shop-console']['readable'])
        self.assertIn('nowhere.example.org', listed['shop-console']['reason'])
        self.assertEqual(self.rec.calls, [])


class GitLabFetchTest(RepositoryFetchSetup, unittest.TestCase):
    """Through the saved connection of the host: `IntegrationHttp`, the connection's own token, no redirect."""

    def test_the_files_are_read_through_the_connection_of_the_host(self):
        self.rec.on('GET', f'{GITLAB_API}/repository/commits', Answer(200, [{'id': SHA.upper()}]))
        self.rec.on('GET', f'{GITLAB_API}/repository/tree', Answer(200, [
            {'type': 'blob', 'path': 'openapi.yaml'}, {'type': 'tree', 'path': 'docs'},
            {'type': 'blob', 'path': 'docs/swagger.json'}, {'type': 'blob', 'path': 'src/openapi.yaml'}]))
        self.rec.on('GET', f'{GITLAB_API}/repository/files/openapi.yaml/raw',
                    Answer(200, fixture('openapi-3.0.yaml').decode()))
        self.rec.on('GET', f'{GITLAB_API}/repository/files/docs%2Fswagger.json/raw',
                    Answer(200, fixture('swagger-2.0.json').decode()))
        result = self.fetch()
        self.assertEqual((result.sha, len(result.stored), result.skipped), (SHA, 2, []))
        self.assertEqual([c.path for c in self.rec.calls], [
            f'{GITLAB_API}/repository/commits', f'{GITLAB_API}/repository/tree',
            f'{GITLAB_API}/repository/files/docs%2Fswagger.json/raw', f'{GITLAB_API}/repository/files/openapi.yaml/raw'])
        self.assertEqual(self.rec.calls[0].params.get('ref_name'), 'main')
        self.assertEqual(self.rec.calls[1].params.get('ref'), SHA)
        for call in self.rec.calls:
            self.assertEqual(call.host, GITLAB_HOST)
            self.assertTrue(call.credential_is('PRIVATE-TOKEN', GITLAB_TOKEN))
            self.assertEqual(call.options.get('allow_redirects'), False)
        for call in self.rec.calls[2:]:
            self.assertEqual(call.params.get('ref'), SHA)
        self.assertEqual([r.origin for r in self._sources()], ['gitlab', 'gitlab'])

    def test_a_redirect_is_not_followed_and_the_file_is_skipped(self):
        self.rec.on('GET', f'{GITLAB_API}/repository/commits', Answer(200, [{'id': SHA}]))
        self.rec.on('GET', f'{GITLAB_API}/repository/tree', Answer(200, [{'type': 'blob', 'path': 'openapi.yaml'}]))
        self.rec.on('GET', f'{GITLAB_API}/repository/files/openapi.yaml/raw',
                    Answer(302, '', {'Location': 'https://elsewhere.example.net/steal'}))
        result = self.fetch()
        self.assertEqual([(path, code) for path, code, _t in result.skipped], [('openapi.yaml', 'unreadable')])
        self.assertEqual(len(self.rec.calls), 3)
        self.assertEqual({c.host for c in self.rec.calls}, {GITLAB_HOST})
        self.assertEqual(self._sources(), [])

    def test_a_disabled_connection_refuses_before_any_request(self):
        from services.dast_route_sources import DastRouteSourceError
        self.gitlab.enabled = False
        self.db.session.commit()
        with self.assertRaises(DastRouteSourceError) as refused:
            self.fetch()
        self.assertIn('disabled', refused.exception.user_message())
        self.assertEqual(self.rec.calls, [])


class OtherProvidersTest(RepositoryFetchSetup, unittest.TestCase):

    def setUp(self):
        super().setUp()
        patcher = patch('services.integrations.scm.github.MIN_INTERVAL_SECONDS', 0)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_a_github_repository_is_read_through_its_own_provider(self):
        self.saved('github', 'github.com', GITHUB_TOKEN)
        self.environment(self.console, 'https://github.com/shop/console')
        self.rec.on('GET', '/repos/shop/console/commits/main', Answer(200, SHA))
        self.rec.on('GET', f'/repos/shop/console/git/trees/{SHA}', Answer(200, {'truncated': False, 'tree': [
            {'type': 'blob', 'path': 'api/openapi.json'}, {'type': 'blob', 'path': 'k8s/public-ingress.yaml'},
            {'type': 'tree', 'path': 'k8s'}]}))
        self.rec.on('GET', '/repos/shop/console/contents/api/openapi.json',
                    Answer(200, fixture('openapi-3.1.json').decode()))
        self.rec.on('GET', '/repos/shop/console/contents/k8s/public-ingress.yaml',
                    Answer(200, fixture('ingress-list.yaml').decode()))
        result = self.fetch(project=self.console)
        self.assertEqual((result.provider, result.repository, result.sha, len(result.stored), result.skipped),
                         ('github', 'shop/console', SHA, 2, []))
        self.assertEqual({c.host for c in self.rec.calls}, {'api.github.com'})
        for call in self.rec.calls:
            self.assertTrue(call.credential_is('Authorization', f'Bearer {GITHUB_TOKEN}'))
        self.assertEqual([c.params.get('ref') for c in self.rec.calls[2:]], [SHA, SHA])
        rows = self._sources()
        self.assertEqual({(r.origin, r.project_id) for r in rows}, {('github', self.console.id)})
        self.assertEqual(sorted(r.label for r in rows), ['shop/console:api/openapi.json@main',
                                                         'shop/console:k8s/public-ingress.yaml@main'])
        from services.dast_route_sources import list_sources
        self.assertEqual({s['origin_label'] for s in list_sources(self.db.session, self.shop.id)}, {'GitHub'})

    def test_a_bitbucket_repository_is_read_through_its_own_provider(self):
        # DAST-04 part 5: INTG-08 part C gave Bitbucket the three reads (`resolve_ref`, `list_tree`, `get_file`).
        from tests.test_intg_08_bitbucket_scm import _no_pacing_and_a_public_address, branch, cloud_entries
        _no_pacing_and_a_public_address(self)
        token = 'ATATT3xFfGF0dast04part5token'
        self.saved('bitbucket', 'bitbucket.org', token, web_url='https://bitbucket.org/shop')
        self.environment(self.console, 'https://bitbucket.org/shop/console')
        base = '/2.0/repositories/shop/console'
        self.rec.on('GET', f'{base}/refs/branches/main', Answer(200, branch('main', SHA)))
        self.rec.on('GET', f'{base}/src/{SHA}/', Answer(200, cloud_entries('openapi.yaml', 'k8s/ingress.yaml',
                                                                            'src/app.py', directories=('k8s',))))
        text = {'Content-Type': 'text/plain'}
        self.rec.on('GET', f'{base}/src/{SHA}/openapi.yaml', Answer(200, fixture('openapi-3.0.yaml').decode(), text))
        self.rec.on('GET', f'{base}/src/{SHA}/k8s/ingress.yaml',
                    Answer(200, fixture('ingress-multidoc.yaml').decode(), text))
        result = self.fetch(project=self.console)
        self.assertEqual((result.provider, result.repository, result.sha, len(result.stored), result.skipped),
                         ('bitbucket', 'shop/console', SHA, 2, []))
        self.assertEqual([c.path for c in self.rec.calls], [f'{base}/refs/branches/main', f'{base}/src/{SHA}/',
                                                            f'{base}/src/{SHA}/k8s/ingress.yaml',
                                                            f'{base}/src/{SHA}/openapi.yaml'])
        for call in self.rec.calls:
            self.assertEqual(call.host, 'api.bitbucket.org')
            self.assertTrue(call.credential_is('Authorization', f'Bearer {token}'))
            self.assertEqual(call.options.get('allow_redirects'), False)
        rows = self._sources()
        self.assertEqual({(r.origin, r.project_id) for r in rows}, {('bitbucket', self.console.id)})
        self.assertEqual(sorted(r.label for r in rows), ['shop/console:k8s/ingress.yaml@main',
                                                         'shop/console:openapi.yaml@main'])
        from services.dast_route_sources import list_sources
        self.assertEqual({s['origin_label'] for s in list_sources(self.db.session, self.shop.id)}, {'Bitbucket'})


class FetchRouteTest(RepositoryFetchSetup, unittest.TestCase):

    def _post(self, project=None, ref='main'):
        return self.client.post(f'{self._base()}/sources/fetch',
                                data={'project_id': (project or self.users_project).id, 'ref': ref})

    def _script_gitlab(self):
        self.rec.on('GET', f'{GITLAB_API}/repository/commits', Answer(200, [{'id': SHA}]))
        self.rec.on('GET', f'{GITLAB_API}/repository/tree', Answer(200, [
            {'type': 'blob', 'path': 'openapi.yaml'}, {'type': 'blob', 'path': 'k8s/ingress.yaml'}]))
        self.rec.on('GET', f'{GITLAB_API}/repository/files/openapi.yaml/raw',
                    Answer(200, fixture('openapi-3.0.yaml').decode()))
        self.rec.on('GET', f'{GITLAB_API}/repository/files/k8s%2Fingress.yaml/raw',
                    Answer(200, 'kind: Ingress\nmetadata:\n  name: {{ .Values.name }}\n'))

    def test_the_fetch_is_for_those_who_may_write_rules(self):
        for uid in ('pdev', 'projmaint', 'billdev', 'outsider'):
            self._login(uid)
            self.assertEqual(self._post().status_code, 403, uid)
        self.assertEqual(self._sources(), [])
        from flask import g
        self.client = self.app.test_client()
        self.assertIn(self._post().status_code, (302, 401))
        self.assertEqual(self._sources(), [])
        self.assertEqual(self.rec.calls, [])

    def test_the_fetch_is_csrf_protected(self):
        self.app.config['WTF_CSRF_ENABLED'] = True
        self.addCleanup(self.app.config.__setitem__, 'WTF_CSRF_ENABLED', False)
        self._login('pmaint')
        self.assertEqual(self._post().status_code, 400)
        self.assertEqual(self.rec.calls, [])

    def test_the_fetch_stores_the_rows_flashes_a_summary_and_writes_no_rule(self):
        self._script_gitlab()
        self._login('pmaint')
        before = self._rule_count()
        response = self._post()
        self.assertEqual(response.status_code, 302)
        self.assertIn('tab=suggestions', response.headers['Location'])
        rows = self._sources()
        self.assertEqual([(r.label, r.origin, r.project_id, r.created_by) for r in rows],
                         [('shop/users-service:openapi.yaml@main', 'gitlab', self.users_project.id, 'pmaint')])
        flash = self._flashes()[-1]
        self.assertIn('shop/users-service', flash)
        self.assertIn('1', flash)
        self.assertIn('k8s/ingress.yaml', flash)
        self.assertIn('template', flash)
        html = self.client.get(f'{self._base()}?tab=suggestions').get_data(as_text=True)
        self.assertIn('shop/users-service:openapi.yaml@main', html)
        self.assertIn('GitLab', html)
        self.assertEqual(self._rule_count(), before)
        self.assertEqual(self._audit('dast_route_save')[-1].detail.count('via suggestion'), 0)
        (audit,) = self._audit('dast_route_source_fetch')
        self.assertEqual(audit.user_email, 'pmaint@example.com')

    def test_the_sources_card_offers_the_projects_with_a_repository(self):
        self._login('admin')
        html = self.client.get(f'{self._base()}?tab=suggestions').get_data(as_text=True)
        self.assertIn(f'{self._base()}/sources/fetch', html)
        self.assertIn(f'value="{self.users_project.id}"', html)
        self.assertIn('shop-users', html)
        self.assertIn('name="ref"', html)
        self.assertNotIn(f'<option value="{self.console.id}"', html)

    def test_the_picker_is_the_scope_select_with_the_repository_and_a_disabled_option_with_its_reason(self):
        self.environment(self.console, 'https://nowhere.example.org/shop/console')
        self._login('admin')
        html = self.client.get(f'{self._base()}?tab=suggestions').get_data(as_text=True)
        self.assertIn('data-scope-select', html)
        self.assertIn('id="dast-source-project" name="project_id"', html)
        self.assertRegex(html, rf'<option value="{self.users_project.id}"[^>]*>shop-users · {GITLAB_HOST}/shop/users-service · GitLab</option>')
        match = re.search(rf'<option value="{self.console.id}"([^>]*)>([^<]*)</option>', html)
        self.assertIsNotNone(match)
        self.assertIn(' disabled', match.group(1))
        self.assertIn('nowhere.example.org', match.group(1))              # the reason, as the title
        self.assertIn('shop-console · nowhere.example.org/shop/console · cannot be read', match.group(2))

    def test_a_refusal_writes_nothing_and_says_why(self):
        self.environment(self.console, 'https://nowhere.example.org/shop/console')
        self._login('admin')
        self.assertEqual(self._post(project=self.console).status_code, 302)       # a disabled option: refused with its reason
        self.assertIn('nowhere.example.org', self._flashes()[-1])
        self.assertEqual(self._post(ref='').status_code, 302)
        self.assertIn('branch or tag', self._flashes()[-1])
        self.assertEqual(self._sources(), [])
        self.assertEqual(self.rec.calls, [])
        self.assertEqual(self.client.post(f'{self._base()}/sources/fetch', data={'ref': 'main'}).status_code, 302)

    def test_the_posted_project_is_asked_of_the_set_the_picker_drew_before_anything_is_read(self):
        from models.native import NativeProduct, NativeProject
        other = NativeProduct(name='other')
        self.db.session.add(other)
        self.db.session.flush()
        outside = NativeProject(name='other-api', prod_type_id=other.id)
        self.db.session.add(outside)
        self.db.session.commit()
        self._login('admin')
        self.assertEqual(self._post(project=outside).status_code, 403)             # exists, another Product's
        self.assertEqual(self._post(project=self.console).status_code, 403)        # this Product's, no repository address
        for posted in ('987654', 'abc', '12abc'):
            response = self.client.post(f'{self._base()}/sources/fetch', data={'project_id': posted, 'ref': 'main'})
            self.assertEqual(response.status_code, 404, posted)                    # unknown or malformed
        self.assertEqual(self._sources(), [])
        self.assertEqual(self.rec.calls, [])
        self.assertEqual(self._audit('dast_route_source_fetch'), [])

    def test_no_canary_reaches_the_row_the_audit_the_page_or_the_flash(self):
        self.rec.on('GET', f'{GITLAB_API}/repository/commits', Answer(200, [{'id': SHA}]))
        names = sorted(p.name for p in FIXTURES.iterdir())
        self.rec.on('GET', f'{GITLAB_API}/repository/tree',
                    Answer(200, [{'type': 'blob', 'path': f'k8s/{name}'} for name in names]))
        for name in names:
            self.rec.on('GET', f'{GITLAB_API}/repository/files/k8s%2F{name}/raw', Answer(200, fixture(name).decode()))
        self._login('admin')
        self.assertEqual(self._post().status_code, 302)
        html = self.client.get(f'{self._base()}?tab=suggestions').get_data(as_text=True)
        self.assertNotIn('CANARY', html)
        for row in self._sources():
            self.assertNotIn('CANARY', json.dumps({'label': row.label, 'entries': row.entries, 'warnings': row.warnings}))
        from models.dashboard import AuditLog
        for audit in self.db.session.query(AuditLog).all():
            self.assertNotIn('CANARY', f'{audit.action} {audit.target_id} {audit.detail}')
        self.assertNotIn('CANARY', ' '.join(str(m) for m in self._flashes()))


class OutboundRegistryTest(RepositoryFetchSetup, unittest.TestCase):

    def test_the_path_is_listed_on_demand_with_the_scm_connections_addresses(self):
        from services.outbound_registry import BY_KEY, evaluate
        path = BY_KEY['dast_route_sources']
        self.assertEqual(path.group, 'configured')
        (row,) = evaluate(keys=['dast_route_sources'])
        self.assertEqual(row['state'], 'on_demand')
        self.assertIn(f'https://{GITLAB_HOST}', row['destination'])
        self.gitlab.enabled = False
        self.db.session.commit()
        (row,) = evaluate(keys=['dast_route_sources'])
        self.assertEqual(row['state'], 'not_configured')
        self.assertEqual(self.rec.calls, [])


if __name__ == '__main__':
    unittest.main()
