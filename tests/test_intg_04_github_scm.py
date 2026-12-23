"""INTG-04 part C: refs, trees and files from GitHub, and the paths that read them (plan §3.4, Parça C).

Against the GitHub-shaped server on 127.0.0.1 (`tests/integrations/fake_github.py`), with a fine-grained token:
- `resolve_ref`: `GET /repos/{owner}/{repo}/commits/{ref}` with `Accept: application/vnd.github.sha`; a branch (also
  one with a `/`), a tag, `heads/…`, and a 40-hex SHA (asked too: GitHub says whether it exists) give the lower-case
  SHA; 404 and 422 give None; any other refusal gives None and a log line under a reference; a body that is not a
  SHA gives None; a path that is not `owner/repo` is not asked.
- `list_tree`: `GET /repos/{owner}/{repo}/git/trees/{sha}?recursive=1`, one request; blob paths only; GitHub's
  `truncated` is passed on; past `TREE_MAX_ENTRIES` (50 000) the list is cut here and says so; a refusal is `([], True)`.
- `get_file`: `GET /repos/{owner}/{repo}/contents/{path}?ref=` with `Accept: application/vnd.github.raw+json`; the
  raw text (a JSON file's text too); cut at `FILE_READ_MAX_BYTES` (1 MiB); a directory listing or a symlink object
  (GitHub's JSON, not a file) is None; 404, 403 and 5xx are None; a path with a `..` segment is not asked.
- The two AI review paths (`_perform_review`, `_perform_batch_review`) read a GitHub repository's file through its
  connection: exactly one request each, the file in the prompt (requests recorded at `Session.send`).
- A manual scan of a GitHub repository resolves its ref and reads its tree from GitHub; `owner/repo/x` is refused
  before anything is sent.
"""
import json
import logging
import os
import unittest
from datetime import date, datetime
from types import SimpleNamespace
from unittest.mock import patch

from tests import pg_support
from tests.integrations.fake_github import FakeGitHubServer
from tests.integrations.recorder import Answer, Recorder
from tests.manual_scan_test_utils import ManualScanTestBase, db

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

PAT = 'github_pat_11INTG04SCM0000000000_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTU'
REPO = 'octo-corp/payments-api'
SHA = 'C0FFEE' + 'a' * 34
FILE_BODY = "def handler(request):\n    return run(request.args['q'])  # INTG04C-FILE-BODY\n"
RAW = {'Content-Type': 'application/vnd.github.raw+json; charset=utf-8'}
LEGACY_ENV = {name: '' for name in ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL',
                                    'JIRA_API_TOKEN', 'AZURE_DEVOPS_TOKEN')}


def _quiet_proxies(test_case):
    values = {name: '' for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy',
                                    'all_proxy', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE')}
    values.update(NO_PROXY='127.0.0.1,localhost', no_proxy='127.0.0.1,localhost')
    patcher = patch.dict(os.environ, values)
    patcher.start()
    test_case.addCleanup(patcher.stop)


def connection(api_url, *, connection_id=431, **extra):
    fields = dict(provider='github', id=connection_id, key=str(connection_id), name='GitHub (octo-corp)',
                  host='github.com', edition='cloud', web_url='https://github.com', api_url=api_url,
                  effective_api_url=api_url, auth_kind='pat', app_id=None, installation_id=None,
                  ca_bundle_pem=None, legacy=False, updated_at=datetime(2026, 10, 4, 9, 0))
    fields.update(extra)
    return SimpleNamespace(**fields)


class _State(unittest.TestCase):
    """No cached token or cool-down from another test, and no pacing wait."""

    def setUp(self):
        from services.integrations import github_app
        from services.integrations.scm import github
        for reset in (github_app.forget_tokens, github.reset_pacing):
            reset()
            self.addCleanup(reset)
        patcher = patch('services.integrations.scm.github.MIN_INTERVAL_SECONDS', 0)
        patcher.start()
        self.addCleanup(patcher.stop)


class _ServerCase(_State):

    def setUp(self):
        super().setUp()
        _quiet_proxies(self)
        self.server = FakeGitHubServer(pats=(PAT,))
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)

    def provider(self):
        from services.integrations.scm.github import GitHubScmProvider
        return GitHubScmProvider(connection(self.server.api_url), secret=PAT)


# -- refs -------------------------------------------------------------------------------------------------------------

class ResolveRefTest(_ServerCase):

    def commits(self, ref, repo=REPO):
        return f'/repos/{repo}/commits/{ref}'

    def answer(self, ref, sha=SHA, status=200):
        self.server.on('GET', self.commits(ref), status, sha if status == 200 else {'message': 'No commit found'},
                       headers={'Content-Type': 'application/vnd.github.sha; charset=utf-8'} if status == 200 else None)

    def test_a_branch_a_tag_and_a_sha_give_the_lower_case_sha(self):
        for ref in ('main', 'feature/intg04', 'v0.0.1', 'heads/main', 'tags/v0.0.1', SHA.lower()):
            with self.subTest(ref=ref):
                self.answer(ref)
                self.assertEqual(self.provider().resolve_ref(REPO, ref), SHA.lower())
                seen = self.server.requests_to(self.commits(ref))[-1]
                self.assertEqual(seen.headers['accept'], 'application/vnd.github.sha')
                self.assertEqual(seen.headers['authorization'], f'Bearer {PAT}')
                self.assertEqual(seen.headers['x-github-api-version'], '2022-11-28')
                self.assertEqual(seen.query, {})

    def test_a_body_with_a_trailing_newline_is_still_a_sha(self):
        self.answer('main', sha=SHA + '\n')
        self.assertEqual(self.provider().resolve_ref(REPO, 'main'), SHA.lower())

    def test_404_and_422_are_none(self):
        for status in (404, 422):
            with self.subTest(status=status):
                self.answer('nope', status=status)
                self.assertIsNone(self.provider().resolve_ref(REPO, 'nope'))

    def test_another_refusal_is_none_with_a_reference_in_the_log(self):
        for status in (401, 403, 500):
            with self.subTest(status=status):
                self.server.on('GET', self.commits('main'), status, {'message': f'INTG04C-PROVIDER-TEXT {PAT}'})
                with self.assertLogs('services.integrations.scm.github', level='WARNING') as logs:
                    self.assertIsNone(self.provider().resolve_ref(REPO, 'main'))
                text = '\n'.join(logs.output)
                self.assertRegex(text, r'correlation_id=[0-9a-f]{12}')
                self.assertNotIn(PAT, text)

    def test_what_is_not_a_sha_is_none(self):
        for body in ('not-a-sha', 'a' * 39, 'g' * 40, json.dumps({'sha': SHA})):
            with self.subTest(body=body):
                self.answer('main', sha=body)
                self.assertIsNone(self.provider().resolve_ref(REPO, 'main'))

    def test_nothing_is_asked_without_owner_repo_or_a_ref(self):
        provider = self.provider()
        for repo, ref in (('grp/sub/app', 'main'), ('app', 'main'), ('', 'main'), (REPO, ''), (REPO, None)):
            with self.subTest(repo=repo, ref=ref):
                self.assertIsNone(provider.resolve_ref(repo, ref))
        self.assertEqual(self.server.seen, [])


# -- the tree ---------------------------------------------------------------------------------------------------------

class ListTreeTest(_ServerCase):

    def trees(self, sha=SHA.lower()):
        return f'/repos/{REPO}/git/trees/{sha}'

    def test_blobs_only_in_one_request(self):
        self.server.on('GET', self.trees(), 200, {'sha': SHA.lower(), 'truncated': False, 'tree': [
            {'path': 'package.json', 'type': 'blob', 'mode': '100644'},
            {'path': 'services', 'type': 'tree', 'mode': '040000'},
            {'path': 'services/api/requirements.txt', 'type': 'blob', 'mode': '100644'},
            {'path': 'vendor/lib', 'type': 'commit', 'mode': '160000'},
            {'path': 'bin/tool', 'type': 'blob', 'mode': '120000'},
        ]})
        paths, truncated = self.provider().list_tree(REPO, SHA.lower())
        self.assertEqual((paths, truncated), (['package.json', 'services/api/requirements.txt', 'bin/tool'], False))
        (seen,) = self.server.requests_to(self.trees())
        self.assertEqual(seen.query, {'recursive': '1'})
        self.assertEqual(seen.headers['accept'], 'application/vnd.github+json')

    def test_githubs_truncated_is_passed_on(self):
        self.server.on('GET', self.trees(), 200, {'truncated': True, 'tree': [{'path': 'a.py', 'type': 'blob'}]})
        self.assertEqual(self.provider().list_tree(REPO, SHA.lower()), (['a.py'], True))

    def test_past_fifty_thousand_entries_the_list_is_cut_here(self):
        from services.integrations.scm import github
        self.assertEqual(github.TREE_MAX_ENTRIES, 50_000)
        tree = [{'path': f'src/{n}.py', 'type': 'blob'} for n in range(github.TREE_MAX_ENTRIES + 7)]
        self.server.on('GET', self.trees(), 200, {'truncated': False, 'tree': tree})
        paths, truncated = self.provider().list_tree(REPO, SHA.lower())
        self.assertTrue(truncated)
        self.assertEqual(len(paths), github.TREE_MAX_ENTRIES)
        self.assertEqual(paths[-1], f'src/{github.TREE_MAX_ENTRIES - 1}.py')

    def test_a_refusal_or_a_wrong_answer_is_an_empty_cut_list(self):
        for status, body in ((404, {'message': 'Not Found'}), (409, {'message': 'Git Repository is empty.'}),
                             (200, ['not', 'a', 'tree'])):
            with self.subTest(status=status):
                self.server.on('GET', self.trees(), status, body)
                with self.assertLogs('services.integrations.scm.github', level='INFO'):
                    self.assertEqual(self.provider().list_tree(REPO, SHA.lower()), ([], True))

    def test_nothing_is_asked_for_a_path_that_is_not_owner_repo(self):
        self.assertEqual(self.provider().list_tree('grp/sub/app', SHA.lower()), ([], True))
        self.assertEqual(self.server.seen, [])


# -- files ------------------------------------------------------------------------------------------------------------

class GetFileTest(_ServerCase):

    def contents(self, path):
        return f'/repos/{REPO}/contents/{path}'

    def test_the_raw_text_at_the_ref(self):
        self.server.on('GET', self.contents('app/views.py'), 200, FILE_BODY, headers=RAW)
        self.assertEqual(self.provider().get_file(REPO, '/app/views.py', SHA.lower()), FILE_BODY)
        (seen,) = self.server.requests_to(self.contents('app/views.py'))
        self.assertEqual(seen.query, {'ref': SHA.lower()})
        self.assertEqual(seen.headers['accept'], 'application/vnd.github.raw+json')
        self.assertEqual(seen.headers['authorization'], f'Bearer {PAT}')

    def test_a_json_file_is_its_text(self):
        text = json.dumps({'name': 'payments-api', 'type': 'module', 'path': 'x', 'sha': 'y'})
        self.server.on('GET', self.contents('package.json'), 200, text, headers=RAW)
        self.assertEqual(self.provider().get_file(REPO, 'package.json', 'main'), text)

    def test_the_text_is_cut_at_one_mebibyte(self):
        from services.integrations.scm import github
        self.assertEqual(github.FILE_READ_MAX_BYTES, 1024 * 1024)
        body = 'x' * (github.FILE_READ_MAX_BYTES + 4096)
        self.server.on('GET', self.contents('big.min.js'), 200, body, headers=RAW)
        text = self.provider().get_file(REPO, 'big.min.js', 'main')
        self.assertEqual(len(text), github.FILE_READ_MAX_BYTES)

    def test_a_directory_or_a_symlink_answer_is_none(self):
        listing = [{'type': 'file', 'name': 'a.py', 'path': 'app/a.py', 'sha': 'b' * 40, 'size': 3},
                   {'type': 'dir', 'name': 'sub', 'path': 'app/sub', 'sha': 'c' * 40, 'size': 0}]
        symlink = {'type': 'symlink', 'target': '../outside', 'name': 'link', 'path': 'app/link', 'sha': 'd' * 40,
                   'size': 10}
        for path, body in (('app', listing), ('app/link', symlink)):
            with self.subTest(path=path):
                self.server.on('GET', self.contents(path), 200, body)
                self.assertIsNone(self.provider().get_file(REPO, path, 'main'))

    def test_404_403_and_5xx_are_none(self):
        for status in (404, 403, 500):
            with self.subTest(status=status):
                self.server.on('GET', self.contents('app/gone.py'), status, {'message': 'Not Found'})
                with self.assertLogs('services.integrations.scm.github', level='INFO'):
                    self.assertIsNone(self.provider().get_file(REPO, 'app/gone.py', 'main'))

    def test_a_path_that_cannot_be_pointed_at_is_not_asked(self):
        provider = self.provider()
        for path in ('', '../etc/passwd', 'app/../../x', 'https://evil.example/x'):
            with self.subTest(path=path):
                self.assertIsNone(provider.get_file(REPO, path, 'main'))
        self.assertIsNone(provider.get_file('grp/sub/app', 'a.py', 'main'))
        self.assertEqual(self.server.seen, [])


# -- AI review: both paths read the file through the GitHub connection --------------------------------------------------

class AiReviewReadsFromGitHubTest(_State):
    """`_perform_review` and `_perform_batch_review` with a saved GitHub connection (a fine-grained token): the
    Project's address is on github.com, the file is read at the scanned commit, in exactly one request."""

    PRODUCT = 'octo-payments-api'
    COMMIT = '0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c'

    def setUp(self):
        super().setUp()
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
        self.saved_github()
        import services.ai_review_service as ai_review
        ai_review._sweep_in_progress = False
        self.rec = Recorder().install(self)

    def saved_github(self):
        from models import SystemSetting
        from models.native import NativeIntegrationConnection
        row = NativeIntegrationConnection(
            provider='github', edition='cloud', name='GitHub (octo-corp)', web_url='https://github.com',
            host='github.com', auth_kind='pat', enabled=True, scm_enabled=True, issues_enabled=False)
        self.db.session.add(row)
        self.db.session.flush()
        row.secret_setting_key = f'INTEGRATION_CONNECTION_{row.id}_SECRET'
        self.db.session.add(SystemSetting(key=row.secret_setting_key, value=PAT, is_secret=True))
        self.db.session.commit()

    def finding(self):
        from models.native import (NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeScanTool,
                                   NativeTest)
        portfolio = NativeProduct(name='octo portfolio')
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name=self.PRODUCT, prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(name='main', product_id=project.id,
                                source_code_management_uri=f'https://github.com/{REPO}')
        tool = NativeScanTool(name='intg04c SARIF')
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
        (call,) = self.rec.calls
        self.assertEqual((call.method, call.host, call.path, call.params),
                         ('GET', 'api.github.com', f'/repos/{REPO}/contents/app/views.py', {'ref': self.COMMIT}))
        self.assertEqual(call.headers['accept'], 'application/vnd.github.raw+json')
        self.assertTrue(call.credential_is('Authorization', f'Bearer {PAT}'))

    def test_the_resolved_repository_is_the_github_connection_and_owner_repo(self):
        self.finding()
        repository = self.app.config['FINDINGS_SERVICE'].resolve_repository(self.PRODUCT)
        self.assertEqual((repository.connection.provider, repository.path), ('github', REPO))
        self.assertEqual(self.rec.calls, [])

    def test_the_interactive_review_reads_the_file_in_one_request(self):
        fid = self.finding()
        self.rec.on('GET', f'/repos/{REPO}/contents/app/views.py', Answer(200, FILE_BODY))
        prompts = self.review(fid)
        self.assert_one_read()
        (prompt,) = prompts
        self.assertIn('INTG04C-FILE-BODY', prompt)

    def test_the_batch_review_reads_the_file_in_one_request(self):
        fid = self.finding()
        self.rec.on('GET', f'/repos/{REPO}/contents/app/views.py', Answer(200, FILE_BODY))
        prompts = self.review(fid, batch=True)
        self.assert_one_read()
        self.assertEqual(len(prompts), 1)
        self.assertIn('INTG04C-FILE-BODY', prompts[0])


# -- manual scans --------------------------------------------------------------------------------------------------

class ManualScanOnGitHubTest(ManualScanTestBase):

    def setUp(self):
        patcher = patch.dict(os.environ, LEGACY_ENV)
        patcher.start()
        self.addCleanup(patcher.stop)
        _quiet_proxies(self)
        super().setUp()
        from services.integrations.scm import github
        github.reset_pacing()
        self.addCleanup(github.reset_pacing)
        patcher = patch('services.integrations.scm.github.MIN_INTERVAL_SECONDS', 0)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.server = FakeGitHubServer(pats=(PAT,))
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.enable_manual_scans(GITLAB_URL='', MANUAL_SCAN_CLONE_TOKEN='')
        self.row = self.saved_github()

    def saved_github(self):
        from models import SystemSetting
        from models.native import NativeIntegrationConnection
        row = NativeIntegrationConnection(
            provider='github', edition='cloud', name='GitHub (octo-corp)', web_url='https://github.com',
            api_url=self.server.api_url, host='github.com', auth_kind='pat', enabled=True, scm_enabled=True,
            issues_enabled=False)
        db.session.add(row)
        db.session.flush()
        row.secret_setting_key = f'INTEGRATION_CONNECTION_{row.id}_SECRET'
        db.session.add(SystemSetting(key=row.secret_setting_key, value=PAT, is_secret=True))
        db.session.commit()
        return row

    def point_at(self, uri):
        self.environment.source_code_management_uri = uri
        db.session.commit()

    def test_owner_repo_x_is_refused_before_anything_is_sent(self):
        from services import manual_scan_service as ms
        for uri in (f'https://github.com/{REPO}/x', f'https://github.com/{REPO}/tree/main'):
            with self.subTest(uri=uri):
                self.point_at(uri)
                with self.assertRaises(ms.ScmTargetError) as caught:
                    ms.resolve_scm_target(self.environment, settings=ms.get_settings())
                self.assertIn('owner/repo', str(caught.exception))
        self.assertEqual(self.server.seen, [])

    def test_owner_repo_is_accepted(self):
        from services import manual_scan_service as ms
        self.point_at(f'https://github.com/{REPO}.git')
        target = ms.resolve_scm_target(self.environment, settings=ms.get_settings())
        self.assertEqual((target['host'], target['project_path'], target['connection_id']),
                         ('github.com', REPO, self.row.id))

    def test_the_ref_is_resolved_and_the_tree_read_from_github(self):
        from models.manual_scan import ManualScanJob
        self.point_at(f'https://github.com/{REPO}')
        self.server.on('GET', f'/repos/{REPO}/commits/main', 200, SHA,
                       headers={'Content-Type': 'application/vnd.github.sha'})
        self.server.on('GET', f'/repos/{REPO}/git/trees/{SHA.lower()}', 200, {'truncated': False, 'tree': [
            {'path': 'package-lock.json', 'type': 'blob'}, {'path': 'src', 'type': 'tree'}]})
        job = self.enqueue(scanners=['Trivy'], gitlab_service=None)
        self.assertIsInstance(job, ManualScanJob)
        self.assertEqual((job.commit_sha, job.scm_host, job.scm_project_path), (SHA.lower(), 'github.com', REPO))
        self.assertEqual([seen.path for seen in self.server.seen],
                         [f'/repos/{REPO}/commits/main', f'/repos/{REPO}/git/trees/{SHA.lower()}'])

    def test_an_unknown_ref_is_refused_with_a_github_sentence(self):
        from services import manual_scan_scm_service as scm
        self.point_at(f'https://github.com/{REPO}')
        self.server.on('GET', f'/repos/{REPO}/commits/nope', 422, {'message': 'No commit found for SHA: nope'})
        with self.assertRaises(scm.ScmLookupError) as caught:
            self.enqueue(scanners=['Trivy'], ref='nope', gitlab_service=None)
        self.assertIn('GitHub connection', str(caught.exception))
        self.assertNotIn('GitLab', str(caught.exception))


if __name__ == '__main__':
    logging.basicConfig()
    unittest.main()
