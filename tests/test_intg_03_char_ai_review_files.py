"""INTG-03 part C1-2, characterization: how AI review reads a file from GitLab today.

Pinned before part C2 moves the read behind `ScmProvider.get_file`; the same tests must pass unchanged after the
move. Requests are recorded at `requests.sessions.Session.send` (`tests/integrations/recorder.py`); the model call is
replaced (`_call_llm`), so the only outbound requests left are the GitLab reads under test, and a request nobody
scripted fails the test.

What is pinned:
- `get_file_content`: the runner's checkout prefixes (`/workspace/src/`, `workspace/src/`, `./workspace/src/`, one of
  them, once) and a leading `/` come off; the project and the file path are each one percent-encoded segment
  (`group%2Fsub%2Fproj`, `src%2Fa%2Fb.py`); the ref is the `ref` query parameter (`HEAD` when none is given); 200 is
  the body as text, 404, 500 and no answer are None; without a token nothing is sent.
- The interactive review (`_perform_review`) and the import batch (`_perform_batch_review`): the project path comes
  from the Environment's address, the ref is the scanned commit (`resolve_source_ref`), exactly one request, the file
  reaches the prompt; a file that cannot be read still gets a review, on the placeholder, after exactly one request;
  a project with no GitLab path fails with "Could not resolve a GitLab repository" and sends nothing; a dependency
  finding sends nothing to GitLab.
"""
import os
import sys
import unittest
from datetime import date
from unittest.mock import patch

import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support
from tests.integrations.recorder import Answer, Recorder

GITLAB_URL = 'https://gitlab.example.com'
HOST = 'gitlab.example.com'
TOKEN = 'glpat-ai-review-token'
COMMIT = '0f1e2d3c4b5a'
FILE_BODY = "def handler(request):\n    return run(request.args['q'])  # INTG03-FILE-BODY\n"
PLACEHOLDER = '(Source code could not be retrieved)'


def _raw(project_encoded, file_encoded):
    return f'/api/v4/projects/{project_encoded}/repository/files/{file_encoded}/raw'


class _Case(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db
        self.db = db
        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('GITLAB_URL', GITLAB_URL)
        settings.set('GITLAB_API_TOKEN', TOKEN)
        settings.set('OPENAI_API_KEY', 'fake-key-for-test')
        settings.set('AI_REVIEW_ENABLED', '1')
        self.db.session.commit()
        import services.ai_review_service as ai_review
        ai_review._sweep_in_progress = False
        self.rec = Recorder().install(self)

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    @property
    def gitlab(self):
        return self.app.config['GITLAB_SERVICE']

    def assert_read(self, call, path, ref):
        self.assertEqual((call.method, call.host, call.path, call.params, call.json),
                         ('GET', HOST, path, {'ref': ref}, None))
        self.assertTrue(call.credential_is('PRIVATE-TOKEN', TOKEN))


class GetFileContentTest(_Case):

    def test_the_checkout_prefixes_and_a_leading_slash_come_off(self):
        path = _raw('group%2Fsub%2Fproj', 'src%2Fa%2Fb.py')
        names = ['/workspace/src/src/a/b.py', 'workspace/src/src/a/b.py', './workspace/src/src/a/b.py',
                 '/src/a/b.py', 'src/a/b.py']
        self.rec.on('GET', path, *[Answer(200, FILE_BODY) for _ in names])
        for name in names:
            self.assertEqual(self.gitlab.get_file_content('group/sub/proj', name, ref='main'), FILE_BODY)
        self.assertEqual(len(self.rec.calls), len(names))
        for call in self.rec.calls:
            self.assert_read(call, path, 'main')

    def test_only_one_prefix_comes_off(self):
        self.rec.on('GET', _raw('g%2Fp', 'workspace%2Fsrc%2Fx.py'), Answer(200, 'x'))
        self.assertEqual(self.gitlab.get_file_content('g/p', '/workspace/src/workspace/src/x.py', ref='r'), 'x')

    def test_the_default_ref_is_head(self):
        self.rec.on('GET', _raw('g%2Fp', 'x.py'), Answer(200, 'x'))
        self.gitlab.get_file_content('g/p', 'x.py')
        self.assertEqual(self.rec.calls[0].params, {'ref': 'HEAD'})

    def test_anything_but_200_is_none(self):
        path = _raw('g%2Fp', 'x.py')
        self.rec.on('GET', path, Answer(404, {'message': '404 File Not Found'}), Answer(500, {'message': 'x'}),
                    requests.ConnectionError('refused'), requests.Timeout('slow'))
        with self.assertLogs(level='WARNING'):
            results = [self.gitlab.get_file_content('g/p', 'x.py', ref='r') for _ in range(4)]
        self.assertEqual(results, [None, None, None, None])
        self.assertEqual(len(self.rec.calls), 4)

    def test_without_a_token_nothing_is_sent(self):
        self.app.config['SETTINGS_SERVICE'].set('GITLAB_API_TOKEN', '')
        with self.assertLogs(level='WARNING'):
            self.assertIsNone(self.gitlab.get_file_content('g/p', 'x.py', ref='r'))
        self.assertEqual(self.rec.calls, [])


class ReviewReadsTheFileTest(_Case):
    """The two review paths end to end, with the model call replaced."""

    PRODUCT = 'contoso-engine'

    def hierarchy(self, scm_uri=f'{GITLAB_URL}/group/sub/proj'):
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool, NativeTest
        portfolio = NativeProduct(name='intg03 portfolio')
        self.db.session.add(portfolio)
        self.db.session.flush()
        project = NativeProject(name=self.PRODUCT, prod_type_id=portfolio.id)
        self.db.session.add(project)
        self.db.session.flush()
        env = NativeEnvironment(name='main', product_id=project.id, source_code_management_uri=scm_uri)
        self.db.session.add(env)
        self.db.session.flush()
        tool = NativeScanTool(name='intg03 SARIF')
        self.db.session.add(tool)
        self.db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today(), commit_hash=COMMIT)
        self.db.session.add(test)
        self.db.session.commit()
        return test

    def finding(self, test, **fields):
        from models.native import NativeFinding
        values = dict(title='SQLi', severity='High', date=date.today(), active=True, risk_level='medium',
                      file_path='/workspace/src/app/views.py', line=10)
        values.update(fields)
        finding = NativeFinding(test_id=test.id, **values)
        self.db.session.add(finding)
        self.db.session.commit()
        return finding.id

    def review(self, finding_id, *, batch=False):
        from services import ai_review_service
        prompts = []

        def model(prompt, **kwargs):
            prompts.append(prompt)
            return ai_review_service.LLMReviewResult('confirmed', 'Looks real.', 'test-model')

        # The model and the result mail are replaced: neither is a GitLab request.
        with patch.object(ai_review_service, '_call_llm', side_effect=model), \
                patch.object(ai_review_service, '_send_result_email', return_value=True):
            if batch:
                ai_review_service._perform_batch_review(self.app, [{'id': finding_id}], self.PRODUCT)
            else:
                ai_review_service._perform_review(self.app, finding_id, 'false_p', 'user@example.com', 'User',
                                                  'not reachable', False)
        return prompts

    def latest_review(self, finding_id):
        from models.dashboard import AIReview
        self.db.session.expire_all()
        return (self.db.session.query(AIReview).filter_by(finding_id=finding_id)
                .order_by(AIReview.id.desc()).first())

    def test_the_interactive_review_reads_the_file_at_the_scanned_commit(self):
        fid = self.finding(self.hierarchy())
        path = _raw('group%2Fsub%2Fproj', 'app%2Fviews.py')
        self.rec.on('GET', path, Answer(200, FILE_BODY))
        prompts = self.review(fid)
        (call,) = self.rec.calls
        self.assert_read(call, path, COMMIT)
        (prompt,) = prompts
        self.assertIn('INTG03-FILE-BODY', prompt)

    def test_the_batch_review_reads_the_file_the_same_way(self):
        fid = self.finding(self.hierarchy())
        path = _raw('group%2Fsub%2Fproj', 'app%2Fviews.py')
        self.rec.on('GET', path, Answer(200, FILE_BODY))
        prompts = self.review(fid, batch=True)
        (call,) = self.rec.calls
        self.assert_read(call, path, COMMIT)
        self.assertEqual(len(prompts), 1)
        self.assertIn('INTG03-FILE-BODY', prompts[0])

    def test_a_file_that_cannot_be_read_is_one_request_and_the_review_goes_on(self):
        fid = self.finding(self.hierarchy())
        self.rec.on('GET', _raw('group%2Fsub%2Fproj', 'app%2Fviews.py'), Answer(404, {'message': '404'}))
        with self.assertLogs(level='WARNING'):
            prompts = self.review(fid)
        self.assertEqual(len(self.rec.calls), 1)
        self.assertEqual(len(prompts), 1)
        self.assertIn(PLACEHOLDER, prompts[0])
        self.assertNotIn('INTG03-FILE-BODY', prompts[0])

    def test_a_project_with_no_gitlab_path_fails_and_sends_nothing(self):
        fid = self.finding(self.hierarchy(scm_uri='https://github.com/acme/proj'))
        with self.assertLogs(level='WARNING'):
            prompts = self.review(fid)
        self.assertEqual((self.rec.calls, prompts), ([], []))
        review = self.latest_review(fid)
        self.assertEqual(review.verdict, 'failed')
        self.assertEqual(review.reasoning, f"Could not resolve a GitLab repository for product '{self.PRODUCT}'")

    def test_a_dependency_finding_sends_nothing_to_gitlab(self):
        fid = self.finding(self.hierarchy(), file_path='requirements.txt', line=None, component_name='pyjwt',
                           component_version='2.9.0')
        prompts = self.review(fid)
        self.assertEqual(self.rec.calls, [])
        self.assertEqual(len(prompts), 1)


if __name__ == '__main__':
    unittest.main()
