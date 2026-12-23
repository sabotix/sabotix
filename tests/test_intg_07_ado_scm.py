"""INTG-07 part C: refs, trees and files from Azure DevOps, and the paths that read them (plan §3.3, §3.5, D9-D11).

Recorded at `Session.send` (`tests/integrations/recorder.py`); nothing leaves the process. Every request names the
connection's `api-version` and goes to the connection's own address, never to one taken from an answer.

- `resolve_ref` (D9): a 40-hex SHA is asked at `commits/{sha}`; a name at `refs?filter=heads/<ref>&peelTags=true`
  with an exact name match (`filter` is "starts with": `main` also brings `main-2`), then `filter=tags/<ref>` (an
  annotated tag is peeled to its commit); `heads/x` and `tags/x` ask one of them only. At most two requests; a missing
  ref is None; a refusal is None with a log line under a reference.
- `list_tree` (D10): one `items?scopePath=/&recursionLevel=full` request at the commit; blobs only, without the leading
  `/`; cut at `TREE_MAX_ENTRIES` and says so; a body past `TREE_MAX_BYTES` is `([], True)`; a refusal is `([], True)`.
- `get_file` (D11): `items?path=…` with `Accept: application/octet-stream`; raw text (a JSON file too), cut at
  `FILE_READ_MAX_BYTES` (1 MiB); a folder's JSON description is None; a branch that answers 404 is tried once as a tag;
  404, 403 and 5xx are None; a path with a `..` segment is not asked.
- The path rule (§3.3): only the connection's own organization (or the legacy `{org}.visualstudio.com` host), and only
  `…/_git/<repository>`; anything else is not asked and a manual scan refuses it with a sentence.
- Both AI review paths (`_perform_review`, `_perform_batch_review`) read an Azure DevOps file through the Environment's
  address on an Azure DevOps connection: exactly one request each.
- A manual scan of an Azure DevOps repository resolves its ref and reads its tree there.
"""
import json
import logging
import os
import socket
import unittest
from datetime import date, datetime
from types import SimpleNamespace
from unittest.mock import patch

from tests import pg_support
from tests.integrations.recorder import Answer, Recorder
from tests.manual_scan_test_utils import ManualScanTestBase, db

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

TENANT_ID = '72f988bf-86f1-41af-91ab-2d7cd011db47'
CLIENT_ID = '6731de76-14a6-49ae-97bc-6eba6914391e'
CLIENT_SECRET = 'Qx08Q~INTG07CscmSecret.abcdefghijklmnopqrstuvwxyz0'
ACCESS_TOKEN = 'eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.' + 'C' * 1500 + '.INTG07Csignature0000'
PAT = 'INTG07CscmPersonalAccessToken0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN' + 'AZDO' + 'q7Zt'
PUBLIC_ADDRESS = '203.0.113.27'
REPO = 'fabrikam/Payments/_git/payments-api'
BASE = '/fabrikam/Payments/_apis/git/repositories/payments-api'
SHA = 'C0FFEE' + 'a' * 34
OTHER_SHA = 'b' * 40
FILE_BODY = "def handler(request):\n    return run(request.args['q'])  # INTG07C-FILE-BODY\n"
RAW = {'Content-Type': 'application/octet-stream'}
LEGACY_ENV = {name: '' for name in ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL',
                                    'JIRA_API_TOKEN', 'AZURE_DEVOPS_TOKEN')}


def connection(*, auth_kind='basic_pat', edition='cloud', web_url='https://dev.azure.com/fabrikam',
               host='dev.azure.com', connection_id=702):
    return SimpleNamespace(
        provider='azure_devops', id=connection_id, key=str(connection_id), edition=edition, web_url=web_url,
        api_url=web_url, effective_api_url=web_url, auth_kind=auth_kind, tenant_id=TENANT_ID, app_id=CLIENT_ID,
        api_version=None, ca_bundle_pem=None, legacy=False, host=host, updated_at=datetime(2026, 10, 4, 9, 0),
        hosts=(host, 'fabrikam.visualstudio.com') if edition == 'cloud' else (host,))


def refs(*pairs):
    """A `refs` answer: (name, objectId[, peeledObjectId]) per ref."""
    value = []
    for pair in pairs:
        entry = {'name': pair[0], 'objectId': pair[1], 'creator': {'displayName': 'x'}}
        if len(pair) > 2:
            entry['peeledObjectId'] = pair[2]
        value.append(entry)
    return {'count': len(value), 'value': value}


def items(*paths, folders=()):
    value = [{'objectId': 'f' * 40, 'gitObjectType': 'tree', 'path': '/', 'isFolder': True}]
    value += [{'objectId': 'e' * 40, 'gitObjectType': 'tree', 'path': f'/{p}', 'isFolder': True} for p in folders]
    value += [{'objectId': 'd' * 40, 'gitObjectType': 'blob', 'path': f'/{p}', 'commitId': SHA.lower()}
              for p in paths]
    return {'count': len(value), 'value': value}


def resolving_to(*addresses):
    def resolve(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (a, port or 443)) for a in addresses]
    return resolve


def _no_pacing_and_a_public_address(test_case):
    from services.integrations import azure_devops_auth
    from services.integrations.scm import azure_devops
    for reset in (azure_devops_auth.forget_tokens, azure_devops.reset_pacing):
        reset()
        test_case.addCleanup(reset)
    for patcher in (patch('services.integrations.scm.azure_devops.MIN_INTERVAL_SECONDS', 0),
                    patch('services.integrations.netcheck.socket.getaddrinfo',
                          side_effect=resolving_to(PUBLIC_ADDRESS))):
        patcher.start()
        test_case.addCleanup(patcher.stop)


class _ProviderCase(unittest.TestCase):

    def setUp(self):
        _no_pacing_and_a_public_address(self)
        self.recorder = Recorder().install(self)

    def provider(self, **kwargs):
        from services.integrations.scm.azure_devops import AzureDevOpsScmProvider
        entra = kwargs.get('auth_kind', 'basic_pat') != 'basic_pat'
        return AzureDevOpsScmProvider(connection(**kwargs), None, secret=CLIENT_SECRET if entra else PAT)

    def assert_api_version(self, version='7.1'):
        for call in self.recorder.calls:
            if call.host != 'login.microsoftonline.com':
                self.assertEqual(call.params.get('api-version'), version, call.path)


# -- refs -------------------------------------------------------------------------------------------------------------

class ResolveRefTest(_ProviderCase):

    def test_a_branch_is_the_exact_name_not_the_one_it_starts(self):
        self.recorder.on('GET', f'{BASE}/refs', Answer(200, refs(('refs/heads/main', SHA),
                                                                  ('refs/heads/main-2', OTHER_SHA))))
        self.assertEqual(self.provider().resolve_ref(REPO, 'main'), SHA.lower())
        (call,) = self.recorder.calls
        self.assertEqual((call.method, call.host, call.path), ('GET', 'dev.azure.com', f'{BASE}/refs'))
        self.assertEqual(call.params, {'filter': 'heads/main', 'peelTags': 'true', '$top': '1000',
                                       'api-version': '7.1'})
        self.assertTrue(call.credential_is('Authorization', 'Basic ' + __import__('base64').b64encode(
            f':{PAT}'.encode()).decode()))
        self.assertEqual(call.options.get('allow_redirects'), False)

    def test_a_branch_with_a_slash(self):
        self.recorder.on('GET', f'{BASE}/refs', Answer(200, refs(('refs/heads/feature/login', SHA))))
        self.assertEqual(self.provider().resolve_ref(REPO, 'feature/login'), SHA.lower())
        self.assertEqual(self.recorder.calls[0].params['filter'], 'heads/feature/login')

    def test_only_a_longer_branch_means_no_branch_then_the_tags_are_asked(self):
        self.recorder.on('GET', f'{BASE}/refs', Answer(200, refs(('refs/heads/main-2', OTHER_SHA))),
                         Answer(200, refs()))
        self.assertIsNone(self.provider().resolve_ref(REPO, 'main'))
        self.assertEqual([call.params['filter'] for call in self.recorder.calls], ['heads/main', 'tags/main'])

    def test_a_lightweight_and_an_annotated_tag(self):
        self.recorder.on('GET', f'{BASE}/refs',
                         Answer(200, refs()), Answer(200, refs(('refs/tags/v1.0', SHA))),
                         Answer(200, refs()), Answer(200, refs(('refs/tags/v2.0', 'c' * 40, OTHER_SHA))))
        scm = self.provider()
        self.assertEqual(scm.resolve_ref(REPO, 'v1.0'), SHA.lower())
        self.assertEqual(scm.resolve_ref(REPO, 'v2.0'), OTHER_SHA, 'an annotated tag is peeled to its commit')
        self.assertEqual([call.params['filter'] for call in self.recorder.calls],
                         ['heads/v1.0', 'tags/v1.0', 'heads/v2.0', 'tags/v2.0'])
        self.assertTrue(all(call.params['peelTags'] == 'true' for call in self.recorder.calls))

    def test_heads_and_tags_prefixes_ask_one_kind_only(self):
        self.recorder.on('GET', f'{BASE}/refs', Answer(200, refs(('refs/heads/main', SHA))),
                         Answer(200, refs(('refs/tags/v1.0', OTHER_SHA))), Answer(200, refs()))
        scm = self.provider()
        self.assertEqual(scm.resolve_ref(REPO, 'heads/main'), SHA.lower())
        self.assertEqual(scm.resolve_ref(REPO, 'tags/v1.0'), OTHER_SHA)
        self.assertIsNone(scm.resolve_ref(REPO, 'refs/heads/gone'))
        self.assertEqual([call.params['filter'] for call in self.recorder.calls],
                         ['heads/main', 'tags/v1.0', 'heads/gone'])

    def test_a_sha_is_asked_at_commits(self):
        self.recorder.on('GET', f'{BASE}/commits/{SHA.lower()}',
                         Answer(200, {'commitId': SHA.lower(), 'comment': 'x'}))
        self.recorder.on('GET', f'{BASE}/commits/{OTHER_SHA}',
                         Answer(404, {'message': 'TF401175: The version descriptor could not be resolved.'}))
        scm = self.provider()
        self.assertEqual(scm.resolve_ref(REPO, SHA), SHA.lower())
        self.assertIsNone(scm.resolve_ref(REPO, OTHER_SHA))
        self.assertEqual(len(self.recorder.calls), 2)
        self.assert_api_version()

    def test_a_missing_repository_or_a_refusal_is_none(self):
        self.recorder.on('GET', f'{BASE}/refs',
                         Answer(404, {'message': 'TF401019: The Git repository does not exist.'}),
                         Answer(401, {'message': 'TF400813: not authorized'}))
        scm = self.provider()
        self.assertIsNone(scm.resolve_ref(REPO, 'main'))
        with self.assertLogs('services.integrations.scm.azure_devops', level='WARNING') as logs:
            self.assertIsNone(scm.resolve_ref(REPO, 'main'))
        self.assertRegex('\n'.join(logs.output), r'correlation_id=[0-9a-f]{12}')
        self.assertNotIn(PAT, '\n'.join(logs.output))

    def test_a_sign_in_page_is_none(self):
        self.recorder.on('GET', f'{BASE}/refs', Answer(302, '<html>Sign in</html>', {
            'Content-Type': 'text/html', 'Location': 'https://spsprodweu5.vssps.visualstudio.com/_signin'}))
        with self.assertLogs('services.integrations.scm.azure_devops', level='WARNING'):
            self.assertIsNone(self.provider().resolve_ref(REPO, 'main'))
        self.assertEqual(len(self.recorder.calls), 1, 'the redirect is not followed')

    def test_an_entra_connection_sends_its_bearer_token(self):
        self.recorder.on('POST', f'/{TENANT_ID}/oauth2/v2.0/token', Answer(200, {
            'token_type': 'Bearer', 'expires_in': 3599, 'access_token': ACCESS_TOKEN}))
        self.recorder.on('GET', f'{BASE}/refs', Answer(200, refs(('refs/heads/main', SHA))))
        self.assertEqual(self.provider(auth_kind='entra_secret').resolve_ref(REPO, 'main'), SHA.lower())
        token_call, refs_call = self.recorder.calls
        self.assertEqual(token_call.host, 'login.microsoftonline.com')
        self.assertTrue(refs_call.credential_is('Authorization', f'Bearer {ACCESS_TOKEN}'))

    def test_a_server_connection_names_its_own_api_version(self):
        scm = self.provider(edition='self_hosted', web_url='https://ado.corp.example/tfs/DefaultCollection',
                            host='ado.corp.example')
        scm.connection.api_version = '7.0'
        path = '/tfs/DefaultCollection/Payments/_apis/git/repositories/payments-api/refs'
        self.recorder.on('GET', path, Answer(200, refs(('refs/heads/main', SHA))))
        self.assertEqual(scm.resolve_ref('tfs/DefaultCollection/Payments/_git/payments-api', 'main'), SHA.lower())
        self.assert_api_version('7.0')

    def test_nothing_is_asked_outside_the_path_rule_or_without_a_ref(self):
        scm = self.provider()
        for repo, ref in (('contoso/Payments/_git/payments-api', 'main'),     # another organization
                          ('fabrikam/Payments', 'main'),                       # no _git
                          ('fabrikam/Payments/_git/payments-api/pullrequests', 'main'),
                          (REPO, ''), (REPO, '../main'), (REPO, 'a//b')):
            with self.subTest(repo=repo, ref=ref):
                self.assertIsNone(scm.resolve_ref(repo, ref))
        self.assertEqual(self.recorder.calls, [])

    def test_names_with_spaces_are_encoded_in_the_path(self):
        path = '/fabrikam/Web%20Portal/_apis/git/repositories/Web.Portal/refs'
        self.recorder.on('GET', path, Answer(200, refs(('refs/heads/main', SHA))))
        self.assertEqual(self.provider().resolve_ref('fabrikam/Web%20Portal/_git/Web.Portal', 'main'), SHA.lower())


# -- the tree ---------------------------------------------------------------------------------------------------------

class ListTreeTest(_ProviderCase):

    def test_blobs_only_in_one_request_at_the_commit(self):
        self.recorder.on('GET', f'{BASE}/items', Answer(200, items(
            'package-lock.json', 'src/app.py', 'src/sub dir/requirements.txt', folders=('src', 'src/sub dir'))))
        paths, truncated = self.provider().list_tree(REPO, SHA.lower())
        self.assertEqual((paths, truncated),
                         (['package-lock.json', 'src/app.py', 'src/sub dir/requirements.txt'], False))
        (call,) = self.recorder.calls
        self.assertEqual(call.params, {'scopePath': '/', 'recursionLevel': 'full',
                                       'versionDescriptor.version': SHA.lower(),
                                       'versionDescriptor.versionType': 'commit', 'api-version': '7.1'})

    def test_past_the_entry_cap_the_list_is_cut_and_says_so(self):
        self.recorder.on('GET', f'{BASE}/items', Answer(200, items(*(f'f{i}.txt' for i in range(6)))))
        with patch('services.integrations.scm.azure_devops.TREE_MAX_ENTRIES', 4):
            paths, truncated = self.provider().list_tree(REPO, SHA.lower())
        self.assertEqual((len(paths), truncated), (4, True))

    def test_a_body_past_the_byte_cap_is_no_tree(self):
        from services.integrations.scm import azure_devops
        self.assertEqual((azure_devops.TREE_MAX_ENTRIES, azure_devops.TREE_MAX_BYTES), (50_000, 32 * 1024 * 1024))
        self.recorder.on('GET', f'{BASE}/items', Answer(200, items(*(f'f{i}.txt' for i in range(50)))))
        with patch('services.integrations.scm.azure_devops.TREE_MAX_BYTES', 512):
            self.assertEqual(self.provider().list_tree(REPO, SHA.lower()), ([], True))

    def test_a_refusal_or_a_wrong_answer_is_an_empty_cut_list(self):
        self.recorder.on('GET', f'{BASE}/items', Answer(404, {'message': 'TF401174: not found'}),
                         Answer(200, {'unexpected': True}), Answer(200, 'not json', {'Content-Type': 'text/plain'}))
        scm = self.provider()
        for _ in range(3):
            with self.assertLogs('services.integrations.scm.azure_devops', level='INFO'):
                self.assertEqual(scm.list_tree(REPO, SHA.lower()), ([], True))

    def test_nothing_is_asked_without_a_commit_or_outside_the_path_rule(self):
        scm = self.provider()
        for repo, sha in ((REPO, 'main'), (REPO, ''), ('contoso/Payments/_git/payments-api', SHA.lower())):
            with self.subTest(repo=repo, sha=sha):
                self.assertEqual(scm.list_tree(repo, sha), ([], True))
        self.assertEqual(self.recorder.calls, [])


# -- files ------------------------------------------------------------------------------------------------------------

class GetFileTest(_ProviderCase):

    def test_the_raw_text_at_a_commit(self):
        self.recorder.on('GET', f'{BASE}/items', Answer(200, FILE_BODY, RAW))
        self.assertEqual(self.provider().get_file(REPO, '/app/views.py', SHA), FILE_BODY)
        (call,) = self.recorder.calls
        self.assertEqual(call.params, {'path': '/app/views.py', 'includeContent': 'true',
                                       'versionDescriptor.version': SHA.lower(),
                                       'versionDescriptor.versionType': 'commit', 'api-version': '7.1'})
        self.assertEqual(call.headers['accept'], 'application/octet-stream')
        self.assertTrue(call.options.get('stream'))

    def test_a_json_file_sent_raw_is_its_text(self):
        body = json.dumps({'name': 'payments', 'dependencies': {'left-pad': '1.3.0'}})
        self.recorder.on('GET', f'{BASE}/items', Answer(200, body, RAW))
        self.assertEqual(self.provider().get_file(REPO, 'package.json', 'main'), body)
        self.assertEqual(self.recorder.calls[0].params['versionDescriptor.versionType'], 'branch')

    def test_the_text_is_cut_at_one_mebibyte(self):
        from services.integrations.scm import azure_devops
        self.assertEqual(azure_devops.FILE_READ_MAX_BYTES, 1024 * 1024)
        self.recorder.on('GET', f'{BASE}/items', Answer(200, 'x' * (1024 * 1024 + 4096), RAW))
        self.assertEqual(len(self.provider().get_file(REPO, 'big.txt', SHA)), 1024 * 1024)

    def test_a_folder_description_is_none(self):
        folder = {'objectId': 'e' * 40, 'gitObjectType': 'tree', 'path': '/app', 'isFolder': True,
                  'commitId': SHA.lower()}
        self.recorder.on('GET', f'{BASE}/items', Answer(200, folder),
                         Answer(200, {'count': 1, 'value': [folder]}))
        scm = self.provider()
        self.assertIsNone(scm.get_file(REPO, 'app', SHA))
        self.assertIsNone(scm.get_file(REPO, 'app', SHA))

    def test_a_branch_that_answers_404_is_tried_once_as_a_tag(self):
        self.recorder.on('GET', f'{BASE}/items', Answer(404, {'message': 'TF401175'}), Answer(200, FILE_BODY, RAW))
        self.assertEqual(self.provider().get_file(REPO, 'app/views.py', 'v1.0'), FILE_BODY)
        self.assertEqual([(c.params['versionDescriptor.version'], c.params['versionDescriptor.versionType'])
                          for c in self.recorder.calls], [('v1.0', 'branch'), ('v1.0', 'tag')])

    def test_a_missing_file_is_none(self):
        self.recorder.on('GET', f'{BASE}/items', Answer(404, {'message': 'TF401174'}),
                         Answer(404, {'message': 'TF401174'}), Answer(404, {'message': 'TF401174'}))
        scm = self.provider()
        self.assertIsNone(scm.get_file(REPO, 'gone.py', SHA))
        self.assertEqual(len(self.recorder.calls), 1, 'a commit is not tried as a tag')
        self.assertIsNone(scm.get_file(REPO, 'gone.py', 'main'))
        self.assertEqual(len(self.recorder.calls), 3, 'a branch is tried once as a tag')

    def test_403_and_5xx_are_none(self):
        self.recorder.on('GET', f'{BASE}/items', Answer(403, {'message': 'TF401027'}),
                         Answer(500, {'message': 'busy'}))
        scm = self.provider()
        with self.assertLogs('services.integrations.scm.azure_devops', level='WARNING'):
            self.assertIsNone(scm.get_file(REPO, 'a.py', SHA))
            self.assertIsNone(scm.get_file(REPO, 'a.py', SHA))

    def test_the_default_branch_when_no_ref_is_given(self):
        self.recorder.on('GET', f'{BASE}/items', Answer(200, FILE_BODY, RAW), Answer(200, FILE_BODY, RAW))
        scm = self.provider()
        self.assertEqual(scm.get_file(REPO, 'a.py', 'HEAD'), FILE_BODY)
        self.assertEqual(scm.get_file(REPO, 'a.py', None), FILE_BODY)
        for call in self.recorder.calls:
            self.assertNotIn('versionDescriptor.version', call.params)

    def test_a_path_that_cannot_be_pointed_at_is_not_asked(self):
        scm = self.provider()
        for path in ('', '../etc/passwd', 'a/../b', 'https://evil.example/x'):
            with self.subTest(path=path):
                self.assertIsNone(scm.get_file(REPO, path, SHA))
        self.assertIsNone(scm.get_file('contoso/Payments/_git/payments-api', 'a.py', SHA))
        self.assertEqual(self.recorder.calls, [])


# -- the path rule ----------------------------------------------------------------------------------------------------

class CanonicalPathTest(unittest.TestCase):
    """`azure_devops.canonical_path`: the one form a scan and AI review keep, whatever host the address was on."""

    def test_the_address_shapes(self):
        from services.integrations.scm.azure_devops import canonical_path
        cloud = connection()
        cases = [
            ('dev.azure.com', 'fabrikam/Payments/_git/payments-api', REPO),
            ('dev.azure.com', 'Fabrikam/Payments/_git/payments-api.git', REPO),
            ('dev.azure.com', 'fabrikam/_git/Payments', 'fabrikam/Payments/_git/Payments'),
            ('fabrikam.visualstudio.com', 'Payments/_git/payments-api', REPO),
            ('fabrikam.visualstudio.com', 'DefaultCollection/Payments/_git/payments-api', REPO),
            ('fabrikam.visualstudio.com', 'fabrikam/_git/payments-api', 'fabrikam/fabrikam/_git/payments-api'),
            ('dev.azure.com', 'fabrikam/Web%20Portal/_git/Web.Portal', 'fabrikam/Web%20Portal/_git/Web.Portal'),
            ('dev.azure.com', 'contoso/Payments/_git/payments-api', None),
            ('dev.azure.com', 'fabrikam/Payments', None),
            ('dev.azure.com', 'fabrikam/Payments/_git/payments-api/pullrequests', None),
            ('contoso.visualstudio.com', 'Payments/_git/payments-api', None),
        ]
        for host, path, expected in cases:
            with self.subTest(host=host, path=path):
                self.assertEqual(canonical_path(cloud, path, host), expected)
        server = connection(edition='self_hosted', web_url='https://ado.corp.example/tfs/DefaultCollection',
                            host='ado.corp.example')
        self.assertEqual(canonical_path(server, 'tfs/DefaultCollection/Payments/_git/payments-api',
                                        'ado.corp.example'),
                         'tfs/DefaultCollection/Payments/_git/payments-api')
        self.assertIsNone(canonical_path(server, 'tfs/OtherCollection/Payments/_git/payments-api',
                                         'ado.corp.example'))


# -- AI review: both paths read the file through the Azure DevOps connection --------------------------------------------

class AiReviewReadsFromAzureDevOpsTest(unittest.TestCase):
    """`_perform_review` and `_perform_batch_review` with a saved Azure DevOps connection (a PAT): the Environment's
    address is on dev.azure.com, the file is read at the scanned commit, in exactly one request."""

    PRODUCT = 'payments-payments-api'
    COMMIT = '0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c'

    def setUp(self):
        patcher = patch.dict(os.environ, LEGACY_ENV)
        patcher.start()
        self.addCleanup(patcher.stop)
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        from models import db as database
        self.db = database
        self.addCleanup(database.session.remove)
        from services.migration_service import run_migrations
        run_migrations(self.app)
        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('OPENAI_API_KEY', 'fake-key-for-test')
        settings.set('AI_REVIEW_ENABLED', '1')
        self.saved_azure_devops()
        import services.ai_review_service as ai_review
        ai_review._sweep_in_progress = False
        _no_pacing_and_a_public_address(self)
        self.rec = Recorder().install(self)

    def saved_azure_devops(self):
        from models import SystemSetting
        from models.native import NativeIntegrationConnection
        row = NativeIntegrationConnection(
            provider='azure_devops', edition='cloud', name='Azure DevOps (fabrikam)',
            web_url='https://dev.azure.com/fabrikam', host='dev.azure.com', auth_kind='basic_pat', enabled=True,
            scm_enabled=True, issues_enabled=False)
        self.db.session.add(row)
        self.db.session.flush()
        row.secret_setting_key = f'INTEGRATION_CONNECTION_{row.id}_SECRET'
        self.db.session.add(SystemSetting(key=row.secret_setting_key, value=PAT, is_secret=True))
        self.db.session.commit()

    def finding(self, uri='https://dev.azure.com/fabrikam/Payments/_git/payments-api', product=None):
        from models.native import (NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeScanTool,
                                   NativeTest)
        product = product or self.PRODUCT
        portfolio = NativeProduct(name=f'{product} portfolio')
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name=product, prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(name='main', product_id=project.id, source_code_management_uri=uri)
        tool = NativeScanTool(name=f'intg07c SARIF {product}')
        self.db.session.add_all([env, tool])
        self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today(),
                          commit_hash=self.COMMIT)
        self.db.session.add(test)
        self.db.session.flush()
        finding = NativeFinding(test_id=test.id, title='SQLi', severity='High', date=date.today(), active=True,
                                risk_level='medium', file_path='/workspace/src/app/views.py', line=2)
        self.db.session.add(finding)
        self.db.session.commit()
        return finding.id

    def review(self, finding_id, *, batch=False):
        from services import ai_review_service
        prompts = []

        def model(prompt, **kwargs):
            prompts.append(prompt)
            return ai_review_service.LLMReviewResult('confirmed', 'Looks real.', 'test-model')

        with patch.object(ai_review_service, '_call_llm', side_effect=model), \
                patch.object(ai_review_service, '_send_result_email', return_value=True):
            if batch:
                ai_review_service._perform_batch_review(self.app, [{'id': finding_id}], self.PRODUCT)
            else:
                ai_review_service._perform_review(self.app, finding_id, 'false_p', 'user@example.com', 'User',
                                                  'not reachable', False)
        return prompts

    def assert_one_read(self):
        import base64
        (call,) = self.rec.calls
        self.assertEqual((call.method, call.host, call.path), ('GET', 'dev.azure.com', f'{BASE}/items'))
        self.assertEqual(call.params, {'path': '/app/views.py', 'includeContent': 'true',
                                       'versionDescriptor.version': self.COMMIT,
                                       'versionDescriptor.versionType': 'commit', 'api-version': '7.1'})
        self.assertEqual(call.headers['accept'], 'application/octet-stream')
        self.assertTrue(call.credential_is('Authorization', 'Basic ' + base64.b64encode(f':{PAT}'.encode()).decode()))

    def test_the_resolved_repository_is_the_azure_devops_connection_and_its_path(self):
        self.finding()
        repository = self.app.config['FINDINGS_SERVICE'].resolve_repository(self.PRODUCT)
        self.assertEqual((repository.connection.provider, repository.path), ('azure_devops', REPO))
        self.assertEqual(self.rec.calls, [])

    def test_a_legacy_host_address_resolves_to_the_same_repository(self):
        self.finding('https://fabrikam.visualstudio.com/DefaultCollection/Payments/_git/payments-api')
        repository = self.app.config['FINDINGS_SERVICE'].resolve_repository(self.PRODUCT)
        self.assertEqual((repository.connection.provider, repository.path), ('azure_devops', REPO))

    def test_another_organizations_address_or_a_page_is_no_repository(self):
        for number, uri in enumerate(('https://dev.azure.com/contoso/Payments/_git/payments-api',
                                      'https://dev.azure.com/fabrikam/Payments/_git/payments-api/pullrequests',
                                      'https://dev.azure.com/fabrikam/Payments')):
            with self.subTest(uri=uri):
                product = f'elsewhere-{number}'
                self.finding(uri, product=product)
                self.assertIsNone(self.app.config['FINDINGS_SERVICE'].resolve_repository(product))
        self.assertEqual(self.rec.calls, [])

    def test_the_interactive_review_reads_the_file_in_one_request(self):
        fid = self.finding()
        self.rec.on('GET', f'{BASE}/items', Answer(200, FILE_BODY, RAW))
        prompts = self.review(fid)
        self.assert_one_read()
        (prompt,) = prompts
        self.assertIn('INTG07C-FILE-BODY', prompt)

    def test_the_batch_review_reads_the_file_in_one_request(self):
        fid = self.finding()
        self.rec.on('GET', f'{BASE}/items', Answer(200, FILE_BODY, RAW))
        prompts = self.review(fid, batch=True)
        self.assert_one_read()
        self.assertEqual(len(prompts), 1)
        self.assertIn('INTG07C-FILE-BODY', prompts[0])


# -- manual scans --------------------------------------------------------------------------------------------------

class ManualScanOnAzureDevOpsTest(ManualScanTestBase):

    def setUp(self):
        patcher = patch.dict(os.environ, LEGACY_ENV)
        patcher.start()
        self.addCleanup(patcher.stop)
        super().setUp()
        _no_pacing_and_a_public_address(self)
        self.enable_manual_scans(GITLAB_URL='', MANUAL_SCAN_CLONE_TOKEN='')
        self.row = self.saved_azure_devops()
        self.recorder = Recorder().install(self)

    def saved_azure_devops(self):
        from models import SystemSetting
        from models.native import NativeIntegrationConnection
        row = NativeIntegrationConnection(
            provider='azure_devops', edition='cloud', name='Azure DevOps (fabrikam)',
            web_url='https://dev.azure.com/fabrikam', host='dev.azure.com', auth_kind='basic_pat', enabled=True,
            scm_enabled=True, issues_enabled=False)
        db.session.add(row)
        db.session.flush()
        row.secret_setting_key = f'INTEGRATION_CONNECTION_{row.id}_SECRET'
        db.session.add(SystemSetting(key=row.secret_setting_key, value=PAT, is_secret=True))
        db.session.commit()
        return row

    def point_at(self, uri):
        self.environment.source_code_management_uri = uri
        db.session.commit()

    def test_addresses_outside_the_path_rule_are_refused_before_anything_is_sent(self):
        from services import manual_scan_service as ms
        for uri in ('https://dev.azure.com/fabrikam/Payments',
                    'https://dev.azure.com/contoso/Payments/_git/payments-api',
                    'https://dev.azure.com/fabrikam/Payments/_git/payments-api/pullrequests',
                    'https://contoso.visualstudio.com/Payments/_git/payments-api'):
            with self.subTest(uri=uri):
                self.point_at(uri)
                with self.assertRaises(ms.ScmTargetError) as caught:
                    ms.resolve_scm_target(self.environment, settings=ms.get_settings())
                if 'contoso.visualstudio.com' not in uri:
                    self.assertIn('_git', str(caught.exception))
        self.assertEqual(self.recorder.calls, [])

    def test_the_organizations_addresses_are_accepted_in_one_form(self):
        from services import manual_scan_service as ms
        for uri, host in (('https://dev.azure.com/fabrikam/Payments/_git/payments-api', 'dev.azure.com'),
                          ('https://dev.azure.com/fabrikam/Payments/_git/payments-api.git', 'dev.azure.com'),
                          ('https://fabrikam.visualstudio.com/Payments/_git/payments-api',
                           'fabrikam.visualstudio.com')):
            with self.subTest(uri=uri):
                self.point_at(uri)
                target = ms.resolve_scm_target(self.environment, settings=ms.get_settings())
                self.assertEqual((target['host'], target['project_path'], target['connection_id']),
                                 (host, REPO, self.row.id))

    def test_the_ref_is_resolved_and_the_tree_read_from_azure_devops(self):
        from models.manual_scan import ManualScanJob
        self.point_at('https://dev.azure.com/fabrikam/Payments/_git/payments-api')
        self.recorder.on('GET', f'{BASE}/refs', Answer(200, refs(('refs/heads/main', SHA))))
        self.recorder.on('GET', f'{BASE}/items', Answer(200, items('package-lock.json', folders=('src',))))
        job = self.enqueue(scanners=['Trivy'], gitlab_service=None)
        self.assertIsInstance(job, ManualScanJob)
        self.assertEqual((job.commit_sha, job.scm_host, job.scm_project_path), (SHA.lower(), 'dev.azure.com', REPO))
        self.assertEqual([call.path for call in self.recorder.calls], [f'{BASE}/refs', f'{BASE}/items'])

    def test_an_unknown_ref_is_refused_with_an_azure_devops_sentence(self):
        from services import manual_scan_scm_service as scm
        self.point_at('https://dev.azure.com/fabrikam/Payments/_git/payments-api')
        self.recorder.on('GET', f'{BASE}/refs', Answer(200, refs()), Answer(200, refs()))
        with self.assertRaises(scm.ScmLookupError) as caught:
            self.enqueue(scanners=['Trivy'], ref='nope', gitlab_service=None)
        self.assertIn('Azure DevOps connection', str(caught.exception))
        self.assertNotIn('GitLab', str(caught.exception))

    def test_a_disabled_connection_reads_nothing(self):
        from services import manual_scan_scm_service as scm
        self.point_at('https://dev.azure.com/fabrikam/Payments/_git/payments-api')
        self.row.scm_enabled = True
        db.session.commit()
        with patch('services.integrations.connections.usable', return_value=False):
            with self.assertRaises(scm.ScmLookupError):
                scm._gitlab_client(None, host='dev.azure.com')
        self.assertEqual(self.recorder.calls, [])


if __name__ == '__main__':
    logging.basicConfig()
    unittest.main()
