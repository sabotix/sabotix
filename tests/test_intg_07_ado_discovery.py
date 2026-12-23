"""INTG-07 part B: repository discovery on Azure DevOps (plan §3.4, D16, D18).

- Listing: one organization-level request, `GET _apis/git/repositories?api-version=…` (no project, no paging), whatever
  the credential (a PAT's Basic, an Entra connection's bearer token). Project visibility comes from the answer;
  `isDisabled` repositories are skipped and counted, `isInMaintenance` ones are listed and counted; the list is cut at
  `DISCOVERY_MAX_REPOSITORIES` (5 000) and says so; the repository GUID is the id. An address is built from the
  connection and percent-encoded, never read from `webUrl` or `remoteUrl`.
- `get_repository` reads one repository by GUID (or by `project/_git/repo`); 404 and a disabled repository are None.
- Names (D16): product = `cigen_slug(project)`, project = `cigen_slug(project-repo)`, once when the repository is named
  like its project.
- The page: the Project column, the source band, the disabled-repository note, the "Private project" / "Public
  project" chips; the review and import steps read each repository again by GUID (no second list); a repository an
  environment carries by GUID is `imported` (same address) or `renamed` (another one), a path match works for the
  address shapes an environment may have (legacy `visualstudio.com`, percent-encoded names); one transaction and one
  `scm_discovery_import` audit row whose target id fits its column however many repositories are imported.
"""
import copy
import logging
import os
import socket
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support  # noqa: E402
from tests.integrations.fake_azure_devops import entra_certificate, fixture  # noqa: E402,F401
from tests.integrations.recorder import Answer, Recorder  # noqa: E402

TENANT_ID = '72f988bf-86f1-41af-91ab-2d7cd011db47'
CLIENT_ID = '6731de76-14a6-49ae-97bc-6eba6914391e'
CLIENT_SECRET = 'Qx08Q~INTG07BdiscoverySecret.abcdefghijklmnopqrstuv'
ACCESS_TOKEN = 'eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.' + 'B' * 1500 + '.INTG07Bsignature0000'
PAT = 'INTG07BdiscoveryPersonalAccessToken0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHI' + 'AZDO' + 'q7Zt'
PUBLIC_ADDRESS = '203.0.113.27'
LIST_PATH = '/fabrikam/_apis/git/repositories'
LEGACY_ENV = ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN',
              'AZURE_DEVOPS_TOKEN')
HOSTILE = 'https://evil.example/hostile/path/_git/never-used'


def guid(number):
    return f'00000000-0000-4000-8000-{number:012d}'


def ado_repo(rid, project, name, visibility='private', branch='main', disabled=False, maintenance=False):
    """An Azure DevOps repository object, from the documented shape (`repositories.json`); its `webUrl` and
    `remoteUrl` are hostile, to show they are never used."""
    body = copy.deepcopy(fixture('repositories')['value'][0])
    body.update(id=rid, name=name, isDisabled=disabled, isInMaintenance=maintenance, webUrl=HOSTILE,
                remoteUrl=HOSTILE)
    if branch:
        body['defaultBranch'] = f'refs/heads/{branch}'
    else:
        body.pop('defaultBranch', None)
    body['project'] = dict(body['project'], name=project)
    if visibility is None:
        body['project'].pop('visibility', None)
    else:
        body['project']['visibility'] = visibility
    return body


def listing(repos):
    return {'count': len(repos), 'value': repos}


def connection(*, auth_kind='basic_pat', edition='cloud', web_url='https://dev.azure.com/fabrikam', connection_id=701):
    return SimpleNamespace(
        provider='azure_devops', id=connection_id, key=str(connection_id), edition=edition, web_url=web_url,
        api_url=web_url, effective_api_url=web_url, auth_kind=auth_kind, tenant_id=TENANT_ID, app_id=CLIENT_ID,
        api_version=None, ca_bundle_pem=None, legacy=False, host='dev.azure.com',
        hosts=('dev.azure.com', 'fabrikam.visualstudio.com'))


def resolving_to(*addresses):
    def resolve(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (a, port or 443)) for a in addresses]
    return resolve


class _State(unittest.TestCase):
    """No cached token, cool-down or pacing pause before or after a test."""

    def setUp(self):
        from services.integrations import azure_devops_auth
        from services.integrations.scm import azure_devops
        azure_devops_auth.forget_tokens()
        azure_devops.reset_pacing()
        self.addCleanup(azure_devops_auth.forget_tokens)
        self.addCleanup(azure_devops.reset_pacing)
        pacing = patch('services.integrations.scm.azure_devops.MIN_INTERVAL_SECONDS', 0)
        pacing.start()
        self.addCleanup(pacing.stop)
        resolver = patch('services.integrations.netcheck.socket.getaddrinfo',
                         side_effect=resolving_to(PUBLIC_ADDRESS))
        resolver.start()
        self.addCleanup(resolver.stop)


class ProviderListingTest(_State):

    def provider(self, **kwargs):
        from services.integrations.scm.azure_devops import AzureDevOpsScmProvider
        entra = kwargs.get('auth_kind', 'basic_pat') != 'basic_pat'
        return AzureDevOpsScmProvider(connection(**kwargs), None, secret=CLIENT_SECRET if entra else PAT)

    def test_one_request_lists_every_project_with_the_connections_credential(self):
        recorder = Recorder().install(self)
        recorder.on('GET', LIST_PATH, Answer(200, listing([
            ado_repo(guid(1), 'Payments', 'payments-api'),
            ado_repo(guid(2), 'Web Portal', 'Web.Portal', branch='develop'),
            ado_repo(guid(3), 'Open Source', 'design-tokens', visibility='public')])))
        scm = self.provider()
        repos, truncated = scm.list_repositories()
        self.assertFalse(truncated)
        self.assertEqual(len(recorder.calls), 1, 'one request, whatever the number of projects')
        call = recorder.calls[0]
        self.assertEqual((call.method, call.host, call.path), ('GET', 'dev.azure.com', LIST_PATH))
        self.assertEqual(call.params, {'api-version': '7.1'}, 'no project, no $top, no continuation')
        self.assertTrue(call.credential_header() == 'authorization')
        self.assertEqual(call.headers.get('accept'), 'application/json')
        self.assertEqual(call.options.get('allow_redirects'), False)
        by_id = {r.id: r for r in repos}
        self.assertEqual(sorted(by_id), [guid(1), guid(2), guid(3)])
        self.assertEqual({r.provider for r in repos}, {'azure_devops'})
        web = by_id[guid(2)]
        self.assertEqual((web.full_path, web.namespace, web.name, web.default_branch),
                         ('Web Portal/_git/Web.Portal', 'Web Portal', 'Web.Portal', 'develop'))
        # The address is built from the connection and percent-encoded, never read from the answer.
        self.assertEqual(web.web_url, 'https://dev.azure.com/fabrikam/Web%20Portal/_git/Web.Portal')
        self.assertEqual(by_id[guid(1)].web_url, 'https://dev.azure.com/fabrikam/Payments/_git/payments-api')
        self.assertTrue(all('evil.example' not in (r.web_url or '') for r in repos))
        self.assertEqual(scm.last_listing['source'], '/_apis/git/repositories')

    def test_an_entra_connection_sends_its_bearer_token(self):
        recorder = Recorder().install(self)
        recorder.on('POST', f'/{TENANT_ID}/oauth2/v2.0/token', Answer(200, {
            'token_type': 'Bearer', 'expires_in': 3599, 'ext_expires_in': 3599, 'access_token': ACCESS_TOKEN}))
        recorder.on('GET', LIST_PATH, Answer(200, listing([ado_repo(guid(1), 'Payments', 'payments-api')])))
        repos, _ = self.provider(auth_kind='entra_secret').list_repositories()
        self.assertEqual(len(repos), 1)
        token_call, list_call = recorder.calls
        self.assertEqual(token_call.host, 'login.microsoftonline.com')
        self.assertTrue(list_call.credential_is('Authorization', f'Bearer {ACCESS_TOKEN}'))

    def test_a_disabled_repository_is_skipped_and_counted_and_one_in_maintenance_is_listed(self):
        recorder = Recorder().install(self)
        recorder.on('GET', LIST_PATH, Answer(200, listing([
            ado_repo(guid(1), 'Payments', 'payments-api'),
            ado_repo(guid(2), 'Payments', 'legacy-batch', disabled=True),
            ado_repo(guid(3), 'Payments', 'old-batch', disabled=True),
            ado_repo(guid(4), 'Payments', 'migrating', maintenance=True)])))
        scm = self.provider()
        repos, truncated = scm.list_repositories()
        self.assertFalse(truncated)
        self.assertEqual([r.name for r in repos], ['migrating', 'payments-api'])
        self.assertEqual((scm.last_listing['disabled'], scm.last_listing['maintenance'],
                          scm.last_listing['total'], scm.last_listing['listed']), (2, 1, 4, 2))

    def test_project_visibility_is_private_public_or_unknown(self):
        recorder = Recorder().install(self)
        recorder.on('GET', LIST_PATH, Answer(200, listing([
            ado_repo(guid(1), 'A', 'private-one', visibility='private'),
            ado_repo(guid(2), 'B', 'public-one', visibility='public'),
            ado_repo(guid(3), 'C', 'silent-one', visibility=None),
            ado_repo(guid(4), 'D', 'odd-one', visibility='collaboration')])))
        repos, _ = self.provider().list_repositories()
        seen = {r.name: (r.visibility, r.private) for r in repos}
        self.assertEqual(seen, {'private-one': ('private', True), 'public-one': ('public', False),
                                'silent-one': (None, None), 'odd-one': (None, None)})

    def test_the_list_is_cut_at_the_maximum_and_says_so(self):
        from services.integrations.scm.azure_devops import DISCOVERY_MAX_REPOSITORIES
        self.assertEqual(DISCOVERY_MAX_REPOSITORIES, 5000)
        recorder = Recorder().install(self)

        def many(count, disabled=0):
            items = [{'id': guid(n), 'name': f'r{n:05d}', 'project': {'name': 'P', 'visibility': 'private'},
                      'isDisabled': False} for n in range(1, count + 1)]
            items += [{'id': guid(count + n), 'name': f'd{n}', 'project': {'name': 'P'}, 'isDisabled': True}
                      for n in range(1, disabled + 1)]
            return Answer(200, listing(items))
        recorder.on('GET', LIST_PATH, many(5001), many(5000, disabled=3))
        scm = self.provider()
        repos, truncated = scm.list_repositories()
        self.assertTrue(truncated)
        self.assertEqual(len(repos), 5000)
        self.assertEqual(scm.last_listing['stopped'], 'repository_cap')
        self.assertEqual(repos[0].name, 'r00001', 'the cut keeps the first names of a stable order')
        self.assertEqual(repos[-1].name, 'r05000')
        repos, truncated = scm.list_repositories()
        self.assertEqual((len(repos), truncated, scm.last_listing['stopped'], scm.last_listing['disabled']),
                         (5000, False, None, 3), 'disabled repositories do not count against the maximum')

    def test_an_item_that_is_not_a_repository_is_skipped_and_counted(self):
        recorder = Recorder().install(self)
        recorder.on('GET', LIST_PATH, Answer(200, listing([
            ado_repo(guid(1), 'Payments', 'payments-api'),
            ado_repo('not-a-guid', 'Payments', 'bad-id'),
            ado_repo(guid(3), 'Payments', 'slash/name'),
            {'id': guid(4), 'name': 'no-project'}, 'text', None])))
        scm = self.provider()
        repos, _ = scm.list_repositories()
        self.assertEqual([r.name for r in repos], ['payments-api'])
        self.assertEqual(scm.last_listing['skipped'], 5)

    def test_a_refused_or_unreadable_answer_raises_with_a_reference(self):
        from services.integrations.scm.azure_devops import AzureDevOpsCallError
        recorder = Recorder().install(self)
        recorder.on('GET', LIST_PATH,
                    Answer(403, {'message': 'INTG07B-PROVIDER-TEXT'}),
                    Answer(302, '<html>Sign in</html>', {'Location': 'https://login.example/'}),
                    Answer(200, '<html>sign in</html>', {'Content-Type': 'text/html'}),
                    Answer(200, {'unexpected': True}),
                    Answer(401, {'message': 'TF400813'}),
                    Answer(500, {'message': 'INTG07B-PROVIDER-TEXT'}), Answer(500, {}), Answer(500, {}))
        for expected_class in ('forbidden', 'auth', 'auth', 'rejected', 'auth', 'transient'):
            with self.subTest(expected=expected_class):
                with self.assertRaises(AzureDevOpsCallError) as caught:
                    self.provider().list_repositories()
                if expected_class != 'rejected':       # 'not with its API' is a fixed sentence without one
                    self.assertIn('reference', str(caught.exception))
                self.assertNotIn('INTG07B-PROVIDER-TEXT', str(caught.exception))
                self.assertEqual(caught.exception.failure.error_class, expected_class)

    def test_the_answers_addresses_are_never_requested(self):
        recorder = Recorder().install(self)
        recorder.on('GET', LIST_PATH, Answer(200, listing([ado_repo(guid(1), 'Payments', 'payments-api')])))
        self.provider().list_repositories()
        self.assertEqual({c.host for c in recorder.calls}, {'dev.azure.com'})


class ProviderGetRepositoryTest(_State):

    def provider(self):
        from services.integrations.scm.azure_devops import AzureDevOpsScmProvider
        return AzureDevOpsScmProvider(connection(), None, secret=PAT)

    def test_a_guid_is_read_at_the_organization_level(self):
        recorder = Recorder().install(self)
        recorder.on('GET', f'{LIST_PATH}/{guid(7)}', Answer(200, ado_repo(guid(7), 'Web Portal', 'Web.Portal')))
        repo = self.provider().get_repository(guid(7).upper())
        self.assertEqual((repo.id, repo.full_path, repo.web_url),
                         (guid(7), 'Web Portal/_git/Web.Portal',
                          'https://dev.azure.com/fabrikam/Web%20Portal/_git/Web.Portal'))
        self.assertEqual(len(recorder.calls), 1)
        self.assertEqual(recorder.calls[0].params, {'api-version': '7.1'})

    def test_a_path_is_read_by_project_and_name_with_the_names_encoded(self):
        recorder = Recorder().install(self)
        recorder.on('GET', '/fabrikam/Web%20Portal/_apis/git/repositories/Web.Portal',
                    Answer(200, ado_repo(guid(7), 'Web Portal', 'Web.Portal')))
        repo = self.provider().get_repository('Web Portal/_git/Web.Portal')
        self.assertEqual(repo.id, guid(7))

    def test_not_found_and_a_disabled_repository_are_none(self):
        recorder = Recorder().install(self)
        recorder.on('GET', f'{LIST_PATH}/{guid(8)}', Answer(404, {'message': 'TF401019'}))
        recorder.on('GET', f'{LIST_PATH}/{guid(9)}', Answer(200, ado_repo(guid(9), 'P', 'r', disabled=True)))
        scm = self.provider()
        self.assertIsNone(scm.get_repository(guid(8)))
        self.assertIsNone(scm.get_repository(guid(9)))

    def test_a_value_that_is_neither_a_guid_nor_a_path_asks_nothing(self):
        recorder = Recorder().install(self)
        scm = self.provider()
        for value in ('nothing', '', None, 'a/b', '../x', 'Payments/_git/'):
            self.assertIsNone(scm.get_repository(value), value)
        self.assertEqual(recorder.calls, [])

    def test_another_refusal_raises(self):
        from services.integrations.scm.azure_devops import AzureDevOpsCallError
        recorder = Recorder().install(self)
        recorder.on('GET', f'{LIST_PATH}/{guid(8)}', Answer(403, {'message': 'denied'}))
        with self.assertRaises(AzureDevOpsCallError):
            self.provider().get_repository(guid(8))


class NamesTest(unittest.TestCase):

    def identity(self, project, name):
        from services.integrations.scm.base import RepositoryInfo
        from services.scm_discovery_service import ci_identity
        repo = RepositoryInfo(id=guid(1), full_path=f'{project}/_git/{name}', namespace=project, name=name,
                              provider='azure_devops')
        return ci_identity(repo)

    def test_the_suggestion_table(self):
        cases = [
            ('Payments', 'payments-api', 'payments', 'payments-payments-api'),
            ('Payments', 'Payments', 'payments', 'payments'),
            ('Web Portal', 'Web.Portal', 'web-portal', 'web-portal-web-portal'),
            ('Open Source', 'design_tokens', 'open-source', 'open-source-design-tokens'),
            ('Web Portal', 'web-portal', 'web-portal', 'web-portal-web-portal'),
            ('Payments', 'payments', 'payments', 'payments'),
        ]
        from services.ci_generator import _slug
        for project, name, portfolio, project_name in cases:
            with self.subTest(project=project, name=name):
                self.assertEqual(self.identity(project, name),
                                 {'portfolio': portfolio, 'project': project_name, 'environment': 'Development'})
                self.assertEqual(portfolio, _slug(project))

    def test_the_address_is_percent_encoded_from_the_connection(self):
        from services.integrations.scm.azure_devops import repository_info
        repo = repository_info(ado_repo(guid(1), 'Web Portal', 'Web.Portal'), connection())
        self.assertEqual(repo.web_url, 'https://dev.azure.com/fabrikam/Web%20Portal/_git/Web.Portal')
        server = connection(edition='self_hosted', web_url='https://tfs.corp.example/tfs/DefaultCollection')
        repo = repository_info(ado_repo(guid(1), 'Süper Proje', 'a b'), server)
        self.assertEqual(repo.web_url, 'https://tfs.corp.example/tfs/DefaultCollection/S%C3%BCper%20Proje/_git/a%20b')


class _PageCase(_State):
    """The discovery page with a saved Azure DevOps connection (a PAT one; the Entra variant is `ProviderListingTest`
    's)."""

    def setUp(self):
        super().setUp()
        env = patch.dict(os.environ, {})
        env.start()
        self.addCleanup(env.stop)
        for key in LEGACY_ENV:
            os.environ.pop(key, None)
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, CACHE=None)
        self.app.config.pop('GITLAB_SERVICE', None)
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import User, db
        self.db = db
        admin = User(id='disc-b7-admin', name='Disc B7 Admin', email='disc-b7-admin@test.example')
        admin.role, admin.locale = 'admin', 'en'
        db.session.add(admin)
        db.session.commit()
        self.admin = admin
        self.addCleanup(self._teardown)
        self.recorder = Recorder().install(self)
        self.repos = [
            ado_repo(guid(1), 'Payments', 'payments-api'),
            ado_repo(guid(2), 'Payments', 'Payments'),
            ado_repo(guid(3), 'Web Portal', 'Web.Portal', branch='develop'),
            ado_repo(guid(4), 'Open Source', 'design-tokens', visibility='public'),
            ado_repo(guid(5), 'Payments', 'legacy-billing', branch='master'),
            ado_repo(guid(6), 'Payments', 'payments-api-v1'),
            ado_repo(guid(9), 'Payments', 'zombie-repo', disabled=True),
        ]
        self.conn = self.ado_connection()

    def _teardown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def ado_connection(self, secret=PAT, **overrides):
        from services.integrations import connections
        from utils.audit import human_actor
        values = {'edition': 'cloud', 'name': 'Fabrikam', 'web_url': 'https://dev.azure.com/fabrikam',
                  'auth_kind': 'basic_pat', 'tenant_id': '', 'app_id': '', 'api_version': '', 'ca_bundle_pem': '',
                  'scm_enabled': True, 'issues_enabled': False, 'enabled': True}
        values.update(overrides)
        return connections.save_azure_devops(values, secret, actor=human_actor(self.admin)).connection

    def script(self, times=6):
        """The listing and every repository's own read, `times` over."""
        self.recorder.on('GET', LIST_PATH, *[Answer(200, listing(self.repos)) for _ in range(times)])
        for body in self.repos:
            self.recorder.on('GET', f"{LIST_PATH}/{body['id']}", *[Answer(200, body) for _ in range(times)])

    def client(self):
        from flask import g
        g.pop('_settings_request_memo', None)
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 'disc-b7-admin'
            sess['_fresh'] = True
        return client

    def environment(self, portfolio, project, name, uri, repository_id=None):
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        owner = self.db.session.query(NativeProduct).filter_by(name=portfolio).first()
        if owner is None:
            owner = NativeProduct(name=portfolio)
            self.db.session.add(owner)
            self.db.session.flush()
        target = NativeProject(name=project, prod_type_id=owner.id, dedup_enabled=True)
        self.db.session.add(target)
        self.db.session.flush()
        env = NativeEnvironment(product_id=target.id, name=name, source_code_management_uri=uri,
                                scm_repository_id=repository_id)
        self.db.session.add(env)
        self.db.session.commit()
        return env

    def counts(self):
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        self.db.session.expire_all()
        return tuple(self.db.session.query(m).count() for m in (NativeProduct, NativeProject, NativeEnvironment))

    def import_form(self, ids, **edits):
        """The review form as the screen posts it: the defaults of a fresh plan, then `edits`."""
        from services import scm_discovery_service as discovery
        from services.integrations.scm.azure_devops import repository_info
        by_id = {b['id']: b for b in self.repos}
        repos = [repository_info(by_id[i], self.conn) for i in ids if i in by_id]
        form = {'step': 'import', 'project_ids': list(ids)}
        for row in discovery.plan_rows(self.db.session, repos, hosts=self.conn.hosts):
            rid = row.repo_id
            form.update({f'portfolio_{rid}': row.portfolio_choice, f'portfolio_name_{rid}': row.portfolio_name,
                         f'project_{rid}': row.project_name, f'environment_{rid}': row.environment_name,
                         f'update_scm_{rid}': '1'})
        self.db.session.rollback()
        form.update(edits)
        return form

    def reads(self, rid):
        return len([c for c in self.recorder.calls if c.path == f'{LIST_PATH}/{rid}'])

    def lists(self):
        return len([c for c in self.recorder.calls if c.path == LIST_PATH])

    @staticmethod
    def row_html(html, rid):
        start = html.index(f'data-repository-id="{rid}"')
        return html[start:html.index('</tr>', start)]


class DiscoveryListTest(_PageCase):

    def test_the_list_has_a_project_column_visibility_and_the_disabled_note(self):
        self.script()
        resp = self.client().get('/config/discover-projects')
        html = resp.data.decode()
        self.assertEqual(resp.status_code, 200, html[:800])
        self.assertEqual(self.lists(), 1)
        self.assertEqual(len(self.recorder.calls), 1)
        self.assertNotIn('data-discovery-connection', html)       # one connection: no picker
        self.assertIn('data-discovery-list="azure_devops"', html)
        self.assertIn('<th scope="col">Project</th>', html)
        self.assertIn('<th scope="col">Visibility</th>', html)
        self.assertIn('data-status-band="discovery-source"', html)
        self.assertIn('personal access token', html)
        self.assertIn('data-discovery-disabled', html)
        self.assertIn('1 disabled repository is not listed', html)
        self.assertNotIn('zombie-repo', html)
        row = self.row_html(html, guid(3))
        self.assertIn('Web Portal/_git/Web.Portal', row)
        self.assertIn('>Web Portal</td>', row)
        self.assertIn('https://dev.azure.com/fabrikam/Web%20Portal/_git/Web.Portal', row)
        self.assertIn('Private project', row)
        self.assertIn('develop', row)
        public = self.row_html(html, guid(4))
        self.assertIn('data-visibility="public"', public)
        self.assertIn('Public project · issues are not opened here', public)
        self.assertNotIn('evil.example', html)

    def test_an_entra_connection_says_so_in_the_band(self):
        from models.native import NativeIntegrationConnection
        self.db.session.query(NativeIntegrationConnection).delete()
        self.db.session.commit()
        self.conn = self.ado_connection(secret=CLIENT_SECRET, auth_kind='entra_secret', tenant_id=TENANT_ID,
                                        app_id=CLIENT_ID)
        self.recorder.on('POST', f'/{TENANT_ID}/oauth2/v2.0/token', Answer(200, {
            'token_type': 'Bearer', 'expires_in': 3599, 'ext_expires_in': 3599, 'access_token': ACCESS_TOKEN}))
        self.script(times=1)
        html = self.client().get('/config/discover-projects').data.decode()
        self.assertIn('Microsoft Entra service principal', html)
        self.assertNotIn(ACCESS_TOKEN[40:120], html)
        self.assertTrue(self.recorder.calls[-1].credential_is('Authorization', f'Bearer {ACCESS_TOKEN}'))

    def test_matching_on_the_guid_and_on_the_address_shapes_an_environment_may_have(self):
        # 5: imported with its GUID; 6: imported under its old name (GUID, other address); 1: the same path on the
        # connection's host but another GUID is another repository (a renamed repository's old name reused);
        # 3: a percent-encoded address with no GUID; 2: the legacy visualstudio.com host, `DefaultCollection` and
        # all; 4's GUID on another host is not it.
        self.environment('payments', 'payments-legacy-billing', 'Development',
                         'https://dev.azure.com/fabrikam/Payments/_git/legacy-billing', guid(5))
        self.environment('payments', 'payments-old', 'Development',
                         'https://dev.azure.com/fabrikam/Payments/_git/payments-api', guid(6))
        self.environment('web-portal', 'web-portal-web-portal', 'Development',
                         'https://dev.azure.com/fabrikam/Web%20Portal/_git/Web.Portal')
        self.environment('payments', 'payments', 'Development',
                         'https://fabrikam.visualstudio.com/DefaultCollection/Payments/_git/Payments')
        self.environment('gl', 'gl-other', 'Development', 'https://gitlab.example/gl/other', guid(4))
        self.script()
        html = self.client().get('/config/discover-projects').data.decode()
        self.assertIn('data-status="imported"', self.row_html(html, guid(5)))
        self.assertRegex(self.row_html(html, guid(5)), r'value="' + guid(5) + r'"\s+aria-label="[^"]*"\s+disabled')
        renamed = self.row_html(html, guid(6))
        self.assertIn('data-status="renamed"', renamed)
        self.assertIn('renamed on Azure DevOps (matched by repository id)', renamed)
        self.assertNotRegex(renamed, r'aria-label="[^"]*"\s+disabled')
        self.assertIn('data-status="new"', self.row_html(html, guid(1)))
        self.assertIn('data-status="imported"', self.row_html(html, guid(3)))
        self.assertIn('data-status="imported"', self.row_html(html, guid(2)))
        self.assertIn('data-status="new"', self.row_html(html, guid(4)))

    def test_a_cut_list_names_the_limit(self):
        self.script(times=1)
        with patch('services.integrations.scm.azure_devops.DISCOVERY_MAX_REPOSITORIES', 3):
            html = self.client().get('/config/discover-projects').data.decode()
        self.assertIn('data-discovery-truncated', html)
        self.assertIn('cut at the first 3 repositories', html)
        self.assertNotIn('pages show', html)

    def test_two_connections_offer_a_picker_that_names_the_provider(self):
        os.environ['GITLAB_URL'] = 'https://gitlab.example.com'
        self.app.config['GITLAB_SERVICE'] = SimpleNamespace()
        self.script(times=1)
        client = self.client()
        with patch('utils.auth.get_gitlab_token', return_value='glpat-test'):
            html = client.get(f'/config/discover-projects?connection={self.conn.id}').data.decode()
        self.assertIn('data-discovery-connection', html)
        self.assertRegex(html, r'Azure DevOps · Fabrikam \(dev\.azure\.com\)')
        self.assertIn('Payments/_git/payments-api', html)

    def test_an_ado_connection_that_is_off_is_refused(self):
        self.conn.scm_enabled = False
        self.db.session.commit()
        resp = self.client().get(f'/config/discover-projects?connection={self.conn.id}')
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(self.recorder.calls, [])

    def test_a_failed_listing_shows_a_fixed_sentence(self):
        self.recorder.on('GET', LIST_PATH, Answer(500, {'message': 'INTG07B-PROVIDER-TEXT'}))
        with self.assertLogs('utils.errors', level=logging.WARNING):
            html = self.client().get('/config/discover-projects').data.decode()
        self.assertIn('Could not fetch the repositories from Azure DevOps.', html)
        self.assertNotIn('INTG07B-PROVIDER-TEXT', html)


class ReviewAndImportTest(_PageCase):

    def test_review_and_import_read_each_repository_by_guid_and_write_id_and_visibility(self):
        from models.dashboard import AuditLog
        from models.native import NativeEnvironment
        self.script()
        client = self.client()
        resp = client.post('/config/discover-projects',
                           data={'step': 'review', 'project_ids': [guid(3), guid(4), guid(2)]})
        html = resp.data.decode()
        self.assertEqual(resp.status_code, 200, html[:800])
        self.assertEqual((self.lists(), self.reads(guid(3)), self.reads(guid(4)), self.reads(guid(2))), (0, 1, 1, 1),
                         'the review step reads each chosen repository, and nothing else')
        self.assertIn('value="web-portal"', html)
        self.assertIn('value="web-portal-web-portal"', html)
        self.assertIn('value="open-source-design-tokens"', html)
        self.assertIn('value="payments"', html)        # Payments/_git/Payments: named once
        self.assertIn('data-cigen-note', html)
        self.assertNotIn('PRODUCT_NAME', html)
        self.assertIn('Public project · issues are not opened here', html)
        self.assertIn('https://dev.azure.com/fabrikam/Web%20Portal/_git/Web.Portal', html)

        resp = client.post('/config/discover-projects', data=self.import_form([guid(3), guid(4), guid(2)]))
        html = resp.data.decode()
        self.assertEqual(resp.status_code, 200, html[:800])
        self.assertIn('CI integration wizard', html)
        self.assertEqual((self.lists(), self.reads(guid(3))), (0, 2), 'review once, import once; no list')
        self.db.session.expire_all()
        envs = {e.scm_repository_id: e for e in self.db.session.query(NativeEnvironment)}
        self.assertEqual((envs[guid(3)].source_code_management_uri, envs[guid(3)].scm_repository_private,
                          envs[guid(3)].name),
                         ('https://dev.azure.com/fabrikam/Web%20Portal/_git/Web.Portal', True, 'Development'))
        self.assertEqual((envs[guid(4)].source_code_management_uri, envs[guid(4)].scm_repository_private),
                         ('https://dev.azure.com/fabrikam/Open%20Source/_git/design-tokens', False))
        self.assertEqual(self.counts(), (3, 3, 3))
        rows = self.db.session.query(AuditLog).filter_by(action='scm_discovery_import').all()
        self.assertEqual(len(rows), 1, 'one audit row for the whole import')
        row = rows[0]
        self.assertEqual((row.target_type, row.target_id), ('scm_discovery', ','.join(sorted(
            [guid(3), guid(4), guid(2)]))))
        self.assertIn('(Azure DevOps)', row.detail)
        self.assertIn('Web Portal/_git/Web.Portal -> web-portal / web-portal-web-portal / Development', row.detail)
        self.assertIn('Connection: Fabrikam (dev.azure.com).', row.detail)
        self.assertEqual(self.db.session.query(AuditLog).filter_by(action='gitlab_discovery_import').count(), 0)

    def test_eight_repositories_fit_the_audit_row(self):
        """A GUID is 36 characters: eight of them joined are longer than `audit_log.target_id` (255)."""
        from models.dashboard import AuditLog
        self.repos = [ado_repo(guid(n), 'Big', f'service-{n}') for n in range(1, 9)]
        self.script(times=2)
        ids = [guid(n) for n in range(1, 9)]
        resp = self.client().post('/config/discover-projects', data=self.import_form(ids))
        self.assertEqual(resp.status_code, 200, resp.data.decode()[:800])
        self.assertEqual(self.counts(), (1, 8, 8))
        self.db.session.expire_all()
        row = self.db.session.query(AuditLog).filter_by(action='scm_discovery_import').one()
        self.assertLessEqual(len(row.target_id), 255)
        self.assertTrue(row.target_id.startswith(guid(1)))
        for rid in ids:
            self.assertIn(rid, row.detail, 'every id is in the detail')

    def test_a_repository_gone_is_named_and_nothing_is_written(self):
        self.script(times=2)
        gone = guid(77)
        self.recorder.on('GET', f'{LIST_PATH}/{gone}', Answer(404, {'message': 'TF401019'}))
        form = self.import_form([guid(3)])
        form['project_ids'] = [guid(3), gone]
        resp = self.client().post('/config/discover-projects', data=form)
        self.assertEqual(resp.status_code, 400)
        self.assertIn(f'Azure DevOps no longer returns repository id(s) {gone}', resp.data.decode())
        self.assertEqual(self.counts(), (0, 0, 0))

    def test_a_disabled_repository_cannot_be_imported(self):
        self.script(times=2)
        form = self.import_form([guid(3)])
        form['project_ids'] = [guid(3), guid(9)]
        resp = self.client().post('/config/discover-projects', data=form)
        self.assertEqual(resp.status_code, 400)
        self.assertIn(guid(9), resp.data.decode())
        self.assertEqual(self.counts(), (0, 0, 0))

    def test_a_repository_that_answers_another_guid_is_missing(self):
        self.script(times=2)
        self.recorder._script[('GET', f'{LIST_PATH}/{guid(3)}')] = [
            Answer(200, ado_repo(guid(30), 'Web Portal', 'Web.Portal'))]
        resp = self.client().post('/config/discover-projects', data=self.import_form([guid(3)]))
        self.assertEqual(resp.status_code, 400)
        self.assertIn(f'repository id(s) {guid(3)}', resp.data.decode())
        self.assertEqual(self.counts(), (0, 0, 0))

    def test_a_failure_part_way_writes_nothing(self):
        from models.dashboard import AuditLog
        from services import scan_stream_service
        self.script(times=3)
        real = scan_stream_service.get_or_create_environment
        calls = {'n': 0}

        def second_fails(*args, **kwargs):
            calls['n'] += 1
            if calls['n'] == 2:
                raise RuntimeError('disk full')
            return real(*args, **kwargs)
        with patch.object(scan_stream_service, 'get_or_create_environment', side_effect=second_fails):
            resp = self.client().post('/config/discover-projects', data=self.import_form([guid(1), guid(3)]))
        html = resp.data.decode()
        self.assertEqual(resp.status_code, 500)
        self.assertIn('Web Portal/_git/Web.Portal', html)
        self.assertNotIn('disk full', html)
        self.assertEqual(self.counts(), (0, 0, 0))
        self.assertEqual(self.db.session.query(AuditLog).filter_by(action='scm_discovery_import').count(), 0)

    def test_a_renamed_repository_updates_its_environment_instead_of_adding_a_project(self):
        from models.native import NativeEnvironment, NativeProject
        env = self.environment('payments', 'payments-payments-api', 'Development',
                               'https://dev.azure.com/fabrikam/Payments/_git/payments-api', guid(6))
        self.script(times=3)
        resp = self.client().post('/config/discover-projects', data={'step': 'review', 'project_ids': [guid(6)]})
        html = resp.data.decode()
        self.assertIn('data-renamed-from', html)
        self.assertIn('value="payments-payments-api"', html)
        self.assertRegex(html, r'name="update_scm_' + guid(6) + r'" value="1" checked')
        resp = self.client().post('/config/discover-projects', data=self.import_form([guid(6)]))
        self.assertEqual(resp.status_code, 200, resp.data.decode()[:800])
        self.db.session.expire_all()
        self.assertEqual(self.db.session.query(NativeProject).count(), 1)
        env = self.db.session.get(NativeEnvironment, env.id)
        self.assertEqual((env.source_code_management_uri, env.scm_repository_id, env.scm_repository_private),
                         ('https://dev.azure.com/fabrikam/Payments/_git/payments-api-v1', guid(6), True))

    def test_posted_ids_must_be_guids(self):
        resp = self.client().post('/config/discover-projects', data={
            'step': 'review', 'project_ids': ['12', 'abc', guid(3)[:-1], "x'; DROP TABLE y;--"]})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self.recorder.calls, [], 'no id that is not a GUID reaches Azure DevOps')


class ModulesTest(unittest.TestCase):

    def test_the_provider_is_a_discovery_provider_and_gitlab_and_github_still_are(self):
        from services import scm_discovery_service as discovery
        self.assertEqual(discovery.DISCOVERY_PROVIDERS, ('gitlab', 'github', 'azure_devops', 'bitbucket'))   # INTG-08 B
        self.assertIn('AzureDevOpsSource', discovery.__all__)


if __name__ == '__main__':
    unittest.main()
