"""AI-NONREPO-01: a finding path that is no repository file is never asked of the source host.

Production, 2026-10-24: secrets found in a container image layer or a package cache
(`/root/.cache/uv/archive-v0/<hash>/litellm/proxy/.../live_sse_roster.py`, llmfort-backend) made GitLab answer 404 and
opened a `missing_source` review case per finding that a person cannot resolve.

Pinned here: the classifier table (`services.source_path_service`), AI Review's two source paths (no SCM call, no case,
the prompt says the file is not in the repository; a repository path is still fetched and its 404 still opens a
case), the reversal guard (the owner-run script that closes the cases already open is pinned in
its own test, which is private with the script). CI-CHECKOUT-01 adds the GitHub Actions, Azure Pipelines and Bitbucket Pipelines checkout prefixes to the
classifier table (with and without a known repository) and makes the finding page's code link use the same classifier.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from tests import pg_support  # noqa: E402
from tests import test_intg_04_blob_links as blob_links  # noqa: E402
from tests.test_ai_review_service import _make_finding, _make_hierarchy, _openrouter_response  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UV_CACHE = '/root/.cache/uv/archive-v0/KT0MpU9ZyOKdYIS0LjM2-/litellm/proxy/dlp_icap/runtime/live_sse_roster.py'
REPO = 'group/proj-a'


class SourcePathClassifierTestCase(unittest.TestCase):

    def _answer(self, path, repo=None):
        from services.source_path_service import repository_source_path
        return repository_source_path(path, repo)

    def test_the_path_inside_the_repository(self):
        table = [
            # (path, repository path, answer)
            ('app.py', None, 'app.py'),
            ('src/app.py', None, 'src/app.py'),
            ('./src/app.py', None, 'src/app.py'),
            ('/src/app.py', None, 'src/app.py'),
            ('/workspace/src/src/app.py', None, 'src/app.py'),
            ('workspace/src/src/app.py', None, 'src/app.py'),
            ('./workspace/src/src/app.py', None, 'src/app.py'),
            ('/workspace/src/requirements.txt:litellm/1.83.14', None, 'requirements.txt'),
            # GitLab CI checkout: needs the repository path.
            ('/builds/llmfort/backend/src/app.py', 'llmfort/backend', 'src/app.py'),
            ('/builds/LLMFort/Backend/src/app.py', 'llmfort/backend', 'src/app.py'),
            ('/builds/llmfort/backend/requirements.txt:litellm/1.83.14', 'llmfort/backend', 'requirements.txt'),
            ('/builds/llmfort/team/backend/pom.xml', 'llmfort/team/backend', 'pom.xml'),
            ('/builds/xYz123/0/llmfort/backend/src/app.py', 'llmfort/backend', 'src/app.py'),
            # Without the repository a /builds path cannot be read, so it is not called non-repository.
            ('/builds/llmfort/backend/src/app.py', None, 'builds/llmfort/backend/src/app.py'),
            # Ordinary repository directories that look like system ones stay repository paths.
            ('lib/util.rb', None, 'lib/util.rb'),
            ('etc/settings.yml', None, 'etc/settings.yml'),
            ('opt/tool/run.sh', None, 'opt/tool/run.sh'),
            ('home/index.html', None, 'home/index.html'),
            ('node_modules/left-pad/index.js', None, 'node_modules/left-pad/index.js'),
            ('/workspace/src/node_modules/left-pad/index.js', None, 'node_modules/left-pad/index.js'),
            ('/app/src/main.py', None, 'app/src/main.py'),
        ]
        for path, repo, answer in table:
            with self.subTest(path=path, repo=repo):
                self.assertEqual(self._answer(path, repo), answer)

    #: (path, answer with the repository `org/app`, answer without a repository)
    CHECKOUT_TABLE = [
        # GitHub Actions: hosted Linux, macOS, Windows, a container job, self-hosted runners.
        ('/home/runner/work/app/app/src/a.py', 'src/a.py', None),
        ('/Users/runner/work/app/app/src/a.py', 'src/a.py', 'Users/runner/work/app/app/src/a.py'),
        ('D:\\a\\app\\app\\src\\a.py', 'src/a.py', 'D:/a/app/app/src/a.py'),
        ('/__w/app/app/src/a.py', 'src/a.py', '__w/app/app/src/a.py'),
        ('/opt/actions-runner/_work/app/app/src/a.py', 'src/a.py', None),
        ('/home/ubuntu/actions-runner/_work/App/App/src/a.py', 'src/a.py', None),
        ('/runner/_work/app/app/pom.xml', 'pom.xml', 'runner/_work/app/app/pom.xml'),
        ('$GITHUB_WORKSPACE/src/a.py', 'src/a.py', '$GITHUB_WORKSPACE/src/a.py'),
        ('${{ github.workspace }}/src/a.py', 'src/a.py', '${{ github.workspace }}/src/a.py'),
        ('/home/runner/work/app/app/requirements.txt:litellm/1.83.14', 'requirements.txt', None),
        ('D:\\a\\app\\app\\requirements.txt:litellm/1.83.14', 'requirements.txt',
         'D:/a/app/app/requirements.txt'),
        # Azure Pipelines: hosted Linux, macOS, container job, Windows, self-hosted agent, unexpanded variables.
        ('/home/vsts/work/1/s/src/a.py', 'src/a.py', None),
        ('/Users/runner/work/1/s/src/a.py', 'src/a.py', 'Users/runner/work/1/s/src/a.py'),
        ('/__w/1/s/src/a.py', 'src/a.py', '__w/1/s/src/a.py'),
        ('D:\\a\\1\\s\\src\\a.py', 'src/a.py', 'D:/a/1/s/src/a.py'),
        ('/agent/_work/3/s/src/a.py', 'src/a.py', 'agent/_work/3/s/src/a.py'),
        ('/home/azagent/myagent/_work/1/s/src/a.py', 'src/a.py', None),
        ('$(Build.SourcesDirectory)/src/a.py', 'src/a.py', '$(Build.SourcesDirectory)/src/a.py'),
        ('$(System.DefaultWorkingDirectory)/src/a.py', 'src/a.py', '$(System.DefaultWorkingDirectory)/src/a.py'),
        ('$(Pipeline.Workspace)/s/src/a.py', 'src/a.py', '$(Pipeline.Workspace)/s/src/a.py'),
        ('$(Build.SourcesDirectory)\\src\\a.py', 'src/a.py', '$(Build.SourcesDirectory)/src/a.py'),
        ('$BUILD_SOURCESDIRECTORY/src/a.py', 'src/a.py', '$BUILD_SOURCESDIRECTORY/src/a.py'),
        ('/home/vsts/work/1/s/requirements.txt:litellm/1.83.14', 'requirements.txt', None),
        # Bitbucket Pipelines: the clone directory, a self-hosted runner's, the variable.
        ('/opt/atlassian/pipelines/agent/build/src/a.py', 'src/a.py', None),
        ('/tmp/123e4567-e89b-12d3-a456-426614174000/build/src/a.py', 'src/a.py', None),
        ('$BITBUCKET_CLONE_DIR/src/a.py', 'src/a.py', '$BITBUCKET_CLONE_DIR/src/a.py'),
    ]

    def test_ci_checkout_prefixes_come_off_when_the_repository_is_known(self):
        for path, with_repo, without_repo in self.CHECKOUT_TABLE:
            with self.subTest(path=path, repo='org/app'):
                self.assertEqual(self._answer(path, 'org/app'), with_repo)
            with self.subTest(path=path, repo=None):
                self.assertEqual(self._answer(path), without_repo)

    def test_a_checkout_path_that_is_not_this_repository_or_a_cache_stays_what_it_was(self):
        table = [
            # Another repository's checkout name is not stripped; `/home` makes it non-repository as before.
            ('/home/runner/work/other/other/src/a.py', 'org/app', None),
            ('/home/runner/work/app/other/src/a.py', 'org/app', None),
            # The name must be the whole segment, twice, under a work directory.
            ('/home/runner/work/app2/app2/src/a.py', 'org/app', None),
            ('/usr/lib/app/app/x.py', 'org/app', None),
            ('/usr/lib/python3/site-packages/app/app/x.py', 'org/app', None),
            # A package-manager marker after the prefix is still not repository source.
            ('/home/runner/work/app/app/.venv/lib/python3.12/site-packages/x.py', 'org/app', None),
            ('/home/vsts/work/1/s/.cache/pip/x.whl', 'org/app', None),
            # The prefix alone names no file.
            ('/home/runner/work/app/app/', 'org/app', None),
            ('/opt/atlassian/pipelines/agent/build/', 'org/app', None),
        ]
        for path, repo, answer in table:
            with self.subTest(path=path):
                self.assertEqual(self._answer(path, repo), answer)

    def test_the_repository_name_is_the_last_segment_without_dot_git(self):
        self.assertEqual(self._answer('/home/runner/work/app/app/x.py', 'org/team/app.git'), 'x.py')
        self.assertEqual(self._answer('/home/runner/work/App/App/x.py', 'org/app'), 'x.py')
        # Azure DevOps addresses end in `_git/<repo>`.
        self.assertEqual(self._answer('/home/runner/work/app/app/x.py', 'org/proj/_git/app'), 'x.py')
        # A repository name with a regex character is matched literally.
        self.assertEqual(self._answer('/home/runner/work/a.b/a.b/x.py', 'org/a.b'), 'x.py')
        self.assertIsNone(self._answer('/home/runner/work/axb/axb/x.py', 'org/a.b'))

    def test_a_path_that_is_no_repository_file(self):
        for path in [
            UV_CACHE,
            '/root/.cache/pip/wheels/ab/cd/x.py',
            '/home/runner/.m2/repository/org/x/x.jar',
            '/home/app/.gradle/caches/modules-2/x.jar',
            '/usr/lib/python3/dist-packages/x/y.py',
            '/usr/local/lib/python3.12/site-packages/litellm/x.py',
            '/opt/venv/lib/python3.12/site-packages/x.py',
            '/var/lib/dpkg/status',
            '/tmp/build/x.py',
            '/etc/ssl/private/key.pem',
            '/lib/x86_64-linux-gnu/libc.so.6',
            '/lib64/ld.so',
            '/usr/lib/node_modules/npm/index.js',
            '/root/go/pkg/mod/github.com/x/y@v1/z.go',
            # A layer path as Trivy prints it, without the leading slash.
            'usr/lib/python3/dist-packages/x.py',
            'usr/local/bin/tool',
            'var/lib/dpkg/status',
            'root/.cache/uv/archive-v0/abc/x.py',
            # A package-manager directory inside the checkout was never committed either.
            '/workspace/src/.venv/lib/python3.12/site-packages/x.py',
            'vendor/.cache/pip/x.whl',
            # A secret in a cached package, with a package suffix.
            '/root/.cache/uv/x/requirements.txt:litellm/1.83.14',
        ]:
            with self.subTest(path=path):
                self.assertIsNone(self._answer(path, REPO))

    def test_empty_and_address_paths_are_not_repository_files(self):
        for path in (None, '', '   ', '/', 'https://example.com/x.py'):
            with self.subTest(path=path):
                self.assertIsNone(self._answer(path))

    def test_the_bool_form_agrees(self):
        from services.source_path_service import is_repository_source
        self.assertFalse(is_repository_source(UV_CACHE))
        self.assertTrue(is_repository_source('/workspace/src/app.py'))


class CodeLinkClassifierTestCase(unittest.TestCase):
    """The pure part of the code link: the path it points at."""

    def test_the_link_path_is_the_classifiers(self):
        from services.code_link_service import _path_in_repository
        table = [
            ('src/a.py', None, 'src/a.py'),
            ('/workspace/src/src/a.py', None, 'src/a.py'),
            ('/builds/grp/app/src/a.py', 'grp/app', 'src/a.py'),
            ('/home/runner/work/app/app/src/a.py', 'o/app', 'src/a.py'),
            ('/home/vsts/work/1/s/src/a.py', 'o/app', 'src/a.py'),
            ('/opt/atlassian/pipelines/agent/build/src/a.py', 'o/app', 'src/a.py'),
            (UV_CACHE, 'o/app', None),
            ('/usr/lib/python3/dist-packages/x.py', 'o/app', None),
            ('/home/runner/work/app/app/src/../a.py', 'o/app', None),
            ('https://example.com/x.py', 'o/app', None),
            (None, 'o/app', None),
        ]
        for path, repo, answer in table:
            with self.subTest(path=path, repo=repo):
                self.assertEqual(_path_in_repository(path, repo), answer)


class CodeLinkNonRepositoryPathTestCase(blob_links._Db):
    """A non-repository path gets no "open in repository" link; a CI checkout path gets the stripped one."""

    def test_no_blob_link_for_a_path_outside_the_repository(self):
        self.github_connection()
        for index, path in enumerate([UV_CACHE, '/usr/local/lib/python3.12/site-packages/litellm/x.py',
                                      'var/lib/dpkg/status', '/etc/ssl/private/key.pem']):
            with self.subTest(path=path):
                finding = self.finding('https://github.com/octo-corp/payments-api', file_path=path,
                                       project_name=f'p{index}')
                self.assertIsNone(self.link(finding))
        self.assertEqual(self.rec.calls, [])

    def test_a_ci_checkout_path_links_to_the_file_inside_the_repository(self):
        self.github_connection()
        for index, path in enumerate([
            '/home/runner/work/payments-api/payments-api/src/db/q.py',
            '/__w/payments-api/payments-api/src/db/q.py',
            '/opt/actions-runner/_work/payments-api/payments-api/src/db/q.py',
            '/home/vsts/work/1/s/src/db/q.py',
            '/opt/atlassian/pipelines/agent/build/src/db/q.py',
            '/workspace/src/src/db/q.py',
        ]):
            with self.subTest(path=path):
                finding = self.finding('https://github.com/octo-corp/payments-api.git', file_path=path, line=7,
                                       project_name=f'q{index}')
                self.assertEqual(self.link(finding)['url'],
                                 f'https://github.com/octo-corp/payments-api/blob/{blob_links.SHA}/src/db/q.py#L7')

    def test_a_gitlab_ci_builds_path_links_with_the_repository_known(self):
        finding = self.finding(f'{blob_links.GITLAB_URL}/grp/sub/app', file_path='/builds/grp/sub/app/app/main.py',
                               line=9)
        self.assertEqual(self.link(finding)['url'],
                         f'{blob_links.GITLAB_URL}/grp/sub/app/-/blob/{blob_links.SHA}/app/main.py#L9')

    def test_a_checkout_of_another_repository_gets_no_link(self):
        self.github_connection()
        finding = self.finding('https://github.com/octo-corp/payments-api',
                               file_path='/home/runner/work/other/other/src/a.py')
        self.assertIsNone(self.link(finding))


class _AiReviewBase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db as _db
        self.db = _db
        settings = self.app.config.get('SETTINGS_SERVICE')
        settings.set('OPENAI_API_KEY', 'fake-key-for-test')
        settings.set('AI_REVIEW_ENABLED', '1')
        self.get_file = patch.object(self.app.config['GITLAB_SERVICE'], 'get_file_content',
                                     return_value=None).start()
        patch.object(self.app.config['DOJO_SERVICE'], 'resolve_gitlab_path', return_value=REPO).start()
        self.db.session.commit()
        import services.ai_review_service as module
        module._sweep_in_progress = False

    def tearDown(self):
        patch.stopall()
        self.db.session.remove()
        self.ctx.pop()

    def _cases(self, finding_id):
        from models.native import NativeReviewCase
        self.db.session.expire_all()
        return self.db.session.query(NativeReviewCase).filter_by(
            finding_id=finding_id, case_type='missing_source').all()


class AiReviewSourcePathTestCase(_AiReviewBase):

    def _batch(self, file_path, **kw):
        from services.ai_review_service import _review_one_batch_finding
        test = _make_hierarchy(self.db)
        finding = _make_finding(self.db, test.id, file_path=file_path, **kw)
        self.db.session.commit()
        with patch('services.ai_review_service.requests.post',
                   return_value=_openrouter_response('confirmed', 'Looks fine.')) as post:
            result = _review_one_batch_finding(self.app, finding.id, 'Prod A', 'fake-key', 'some-model')
        return finding, result, post

    def _interactive(self, file_path):
        from services.ai_review_service import _perform_review
        test = _make_hierarchy(self.db)
        finding = _make_finding(self.db, test.id, file_path=file_path)
        self.db.session.commit()
        with patch('services.ai_review_service.requests.post',
                   return_value=_openrouter_response('confirmed')) as post:
            _perform_review(self.app, finding.id, 'false_p', 'user@test.com', 'Test User', 'note', False)
        return finding, post

    def test_batch_a_non_repository_path_makes_no_scm_call_and_no_case(self):
        finding, result, post = self._batch(UV_CACHE)
        self.assertEqual(result, 'success')
        self.get_file.assert_not_called()
        self.assertEqual(self._cases(finding.id), [])
        self.assertIn('SOURCE NOT IN THE REPOSITORY', str(post.call_args))
        self.assertNotIn('SOURCE NOT AVAILABLE', str(post.call_args))

    def test_interactive_a_non_repository_path_makes_no_scm_call_and_no_case(self):
        finding, post = self._interactive('/usr/local/lib/python3.12/site-packages/litellm/x.py')
        self.get_file.assert_not_called()
        self.assertEqual(self._cases(finding.id), [])
        self.assertIn('SOURCE NOT IN THE REPOSITORY', str(post.call_args))

    def test_batch_a_repository_path_is_still_fetched_and_its_404_still_opens_a_case(self):
        finding, _result, post = self._batch('/workspace/src/src/app.py')
        self.get_file.assert_called_once()
        self.assertEqual(self.get_file.call_args.args[:2], (REPO, 'src/app.py'))
        cases = self._cases(finding.id)
        self.assertEqual(len(cases), 1)
        self.assertTrue(cases[0].source_ref.startswith('fetch:'))
        self.assertIn('SOURCE NOT AVAILABLE', str(post.call_args))

    def test_batch_a_builds_path_is_fetched_without_the_checkout(self):
        self.get_file.return_value = "print('hello')"
        finding, _result, _post = self._batch(f'/builds/{REPO}/src/app.py')
        self.assertEqual(self.get_file.call_args.args[:2], (REPO, 'src/app.py'))
        self.assertEqual(self._cases(finding.id), [])

    def test_a_package_suffix_is_not_part_of_the_fetched_path(self):
        from services.ai_review_service import _read_source_file
        from services.findings_service import ResolvedRepository
        _read_source_file(self.app.config['GITLAB_SERVICE'], ResolvedRepository(None, REPO),
                          f'/builds/{REPO}/requirements.txt:litellm/1.83.14', 'main')
        self.assertEqual(self.get_file.call_args.args[:2], (REPO, 'requirements.txt'))

    def test_a_non_repository_path_is_never_read(self):
        from services.ai_review_service import _read_source_file
        from services.findings_service import ResolvedRepository
        self.assertIsNone(_read_source_file(self.app.config['GITLAB_SERVICE'], ResolvedRepository(None, REPO),
                                            UV_CACHE, 'main'))
        self.get_file.assert_not_called()

    def test_the_reversal_guard_names_the_missing_repository_file(self):
        from services.ai_review_service import LLMReviewResult, _guard_interactive_reversal
        from services.source_provenance import EVIDENCE_NOT_IN_REPOSITORY
        metadata = {'parse_mode': 'strict_json', 'schema_valid': True, 'assessment': 'reject_false_positive',
                    'confidence': 0.99, 'evidence_quality': 'corroborated', 'reason_code': 'x',
                    'evidence': [{'claim': 'c', 'source': 's'}], 'missing_evidence': []}
        result = LLMReviewResult('flagged', 'It is fine.', None, metadata)
        guarded = _guard_interactive_reversal(
            result, 'false_p', source_state={'required': True, 'retrieved': False,
                                             'evidence': EVIDENCE_NOT_IN_REPOSITORY})
        self.assertEqual(guarded.verdict, 'needs_review')
        self.assertIn('not in the repository', guarded.reasoning)


if __name__ == '__main__':
    unittest.main()
