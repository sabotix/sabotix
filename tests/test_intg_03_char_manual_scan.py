"""INTG-03 part C1-3, characterization: the manual scan's target, ref, tree and clone, as they are today.

Pinned before part C2 moves the ref and tree reads behind `ScmProvider` (the same tests must pass unchanged after
it) and part D takes the host check and the clone credential from the connections. Requests are recorded at
`requests.sessions.Session.send` (`tests/integrations/recorder.py`); the GitLab client is the one the application
builds, from `GITLAB_URL` and `GITLAB_API_TOKEN`.

One line here is expected to change, deliberately, in part D (plan, Parça D): with `GITLAB_URL` empty there is no
host check today; from D a host without a connection is refused. That test says so in its name.

What is pinned:
- `resolve_scm_target`: http(s) `namespace/project` addresses (`.git` and slashes off, port ignored) are accepted;
  ssh and scp forms, a query, a fragment, credentials, a single segment, `..`, a control character and another host
  are refused; the host is `gitlab_host`, else the `GITLAB_URL` setting.
- `resolve_ref`: `GET .../repository/commits` with `ref_name` and `per_page=1`; the SHA in lower case; an empty
  list, a 404 or no answer is None; no token or no ref sends nothing.
- `list_repository_tree`: `recursive=true`, `per_page=100`, a page counter; blobs only; a page of fewer than 100
  entries ends it; a full page at the cap (`TREE_MAX_PAGES`, 100 since MS-SCOPE-01) is `truncated`; a refused or failed page returns what was read, truncated.
- `_manifest_preview` and `prepare_and_enqueue`: the ref first, then the tree at the resolved SHA; an unresolved ref
  is `ScmLookupError` after one request.
- `clone_credential`: project override > portfolio override > the host's global token > `MANUAL_SCAN_CLONE_TOKEN` >
  anonymous (`''`) > None; the host's token is `GITLAB_API_TOKEN` for the `GITLAB_URL` host, `GITHUB_API_TOKEN` for
  (www.)github.com, `AZURE_DEVOPS_TOKEN` for dev.azure.com and *.visualstudio.com.
- `checkout_container`: its arguments, and `env` is `HOME` only; `admission_violations` refuses a Secret in `env`.
"""
import os
import sys
import unittest
from types import SimpleNamespace

import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support
from tests.integrations.recorder import Answer, Recorder

GITLAB_URL = 'https://gitlab.example.com'
HOST = 'gitlab.example.com'
TOKEN = 'glpat-manual-scan-token'
SHA = 'ABCDEF0123456789ABCDEF0123456789ABCDEF01'
COMMITS = '/api/v4/projects/secops%2Fdemo-service/repository/commits'
TREE = '/api/v4/projects/secops%2Fdemo-service/repository/tree'


def _blobs(names):
    return [{'type': 'blob', 'path': name} for name in names]


class TargetTableTest(unittest.TestCase):
    """No database: the address check alone, with the GitLab host given."""

    def resolve(self, uri, gitlab_host=GITLAB_URL):
        from services import manual_scan_service as ms
        return ms.resolve_scm_target(SimpleNamespace(source_code_management_uri=uri), gitlab_host=gitlab_host)

    def test_accepted_addresses(self):
        cases = {
            f'{GITLAB_URL}/ns/proj': 'ns/proj',
            f'{GITLAB_URL}/ns/sub/proj.git': 'ns/sub/proj',
            f'  {GITLAB_URL}/ns/proj/  ': 'ns/proj',
            'https://gitlab.example.com:443/ns/proj': 'ns/proj',
        }
        for uri, path in cases.items():
            with self.subTest(uri=uri):
                target = self.resolve(uri)
                self.assertEqual((target['host'], target['project_path'], target['uri']), (HOST, path, uri.strip()))

    def test_refused_addresses(self):
        from services.manual_scan_service import ScmTargetError
        for uri in ['', '   ', 'ssh://git@gitlab.example.com/ns/proj.git', 'git@gitlab.example.com:ns/proj.git',
                    f'{GITLAB_URL}/ns/proj?ref=main', f'{GITLAB_URL}/ns/proj#readme',
                    'https://user:secret@gitlab.example.com/ns/proj', 'https://oauth2@gitlab.example.com/ns/proj',
                    f'{GITLAB_URL}/proj', f'{GITLAB_URL}/', f'{GITLAB_URL}/ns/../proj', f'{GITLAB_URL}/ns/pr\x01oj',
                    'https://github.com/ns/proj', 'https://www.gitlab.example.com/ns/proj', 'https:///ns/proj',
                    # sec-082b L3 (the intended change): plain http and another port were accepted and cloned with
                    # the connection's token.
                    'http://gitlab.example.com/ns/proj', 'https://gitlab.example.com:8443/ns/proj']:
            with self.subTest(uri=uri):
                with self.assertRaises(ScmTargetError):
                    self.resolve(uri)

    def test_the_host_without_a_scheme_is_still_a_host(self):
        self.assertEqual(self.resolve(f'{GITLAB_URL}/ns/proj', gitlab_host='gitlab.example.com')['host'], HOST)

    def test_no_gitlab_host_means_no_connection_refused__part_d_changed_this(self):
        # INTG-03 part D (plan, Parça D): the one intended C1 change. Before D an empty GitLab host meant no host
        # check; from D a host without a connection is refused.
        from services.manual_scan_service import ScmTargetError
        with self.assertRaises(ScmTargetError):
            self.resolve('https://elsewhere.example.org/ns/proj', gitlab_host='')


class _Case(unittest.TestCase):
    """A per-test schema, manual scans switched on, GitLab configured, and the recorder in place."""

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, SESSION_PROTECTION=None)
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db
        from tests.manual_scan_test_utils import ENABLED_SETTINGS
        self.set(**dict(ENABLED_SETTINGS, MANUAL_SCAN_CLONE_TOKEN='', GITLAB_URL=GITLAB_URL, GITLAB_API_TOKEN=TOKEN))
        self.seed()
        self.rec = Recorder().install(self)

    def tearDown(self):
        self.db.session.remove()
        self.db.engine.dispose()
        self.ctx.pop()

    def set(self, **values):
        from models import SystemSetting
        for key, value in values.items():
            row = self.db.session.get(SystemSetting, key)
            if row is None:
                self.db.session.add(SystemSetting(key=key, value=value, is_secret=False))
            else:
                row.value = value
        self.db.session.commit()

    def seed(self):
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        self.portfolio = NativeProduct(name='DemoPortfolio')
        self.db.session.add(self.portfolio)
        self.db.session.flush()
        self.project = NativeProject(name='demo-service', prod_type_id=self.portfolio.id)
        self.db.session.add(self.project)
        self.db.session.flush()
        self.environment = NativeEnvironment(name='Tag Release', product_id=self.project.id,
                                             source_code_management_uri=f'{GITLAB_URL}/secops/demo-service')
        self.db.session.add(self.environment)
        self.db.session.commit()

    @property
    def gitlab(self):
        return self.app.config['GITLAB_SERVICE']

    def assert_gitlab_call(self, call, path, params):
        self.assertEqual((call.method, call.host, call.path, call.params, call.json),
                         ('GET', HOST, path, params, None))
        self.assertTrue(call.credential_is('PRIVATE-TOKEN', TOKEN))


class TargetFromTheSettingTest(_Case):

    def test_the_gitlab_host_is_the_setting(self):
        from services import manual_scan_service as ms
        target = ms.resolve_scm_target(self.environment, settings=ms.get_settings())
        self.assertEqual((target['host'], target['project_path']), (HOST, 'secops/demo-service'))
        self.environment.source_code_management_uri = 'https://scm.example.org/secops/demo-service'
        with self.assertRaises(ms.ScmTargetError):
            ms.resolve_scm_target(self.environment, settings=ms.get_settings())

    def test_an_empty_setting_means_no_connection_refused__part_d_changed_this(self):
        # INTG-03 part D (plan, Parça D): the one intended C1 change. Before D an empty GITLAB_URL meant no host
        # check; from D a host without a connection is refused.
        from services import manual_scan_service as ms
        self.set(GITLAB_URL='')
        self.environment.source_code_management_uri = 'https://scm.example.org/secops/demo-service'
        with self.assertRaises(ms.ScmTargetError):
            ms.resolve_scm_target(self.environment, settings=ms.get_settings())


class ResolveRefTest(_Case):

    def test_the_request_and_the_lower_case_sha(self):
        self.rec.on('GET', COMMITS, Answer(200, [{'id': SHA}, {'id': 'f' * 40}]))
        self.assertEqual(self.gitlab.resolve_ref('secops/demo-service', 'release/1.2'), SHA.lower())
        self.assert_gitlab_call(self.rec.calls[0], COMMITS, {'ref_name': 'release/1.2', 'per_page': '1'})

    def test_what_is_not_a_sha(self):
        self.rec.on('GET', COMMITS, Answer(200, []), Answer(404, {'message': '404 Project Not Found'}),
                    Answer(200, {'message': 'not a list'}), Answer(200, [{'title': 'no id'}]),
                    requests.ConnectionError('refused'))
        with self.assertLogs(level='WARNING'):
            results = [self.gitlab.resolve_ref('secops/demo-service', 'main') for _ in range(5)]
        self.assertEqual(results, [None] * 5)
        self.assertEqual(len(self.rec.calls), 5)

    def test_nothing_is_sent_without_a_token_a_path_or_a_ref(self):
        self.assertIsNone(self.gitlab.resolve_ref('secops/demo-service', ''))
        self.assertIsNone(self.gitlab.resolve_ref('', 'main'))
        self.set(GITLAB_API_TOKEN='')
        self.assertIsNone(self.gitlab.resolve_ref('secops/demo-service', 'main'))
        self.assertEqual(self.rec.calls, [])


class ListTreeTest(_Case):

    def params(self, page):
        return {'ref': SHA.lower(), 'recursive': 'true', 'per_page': '100', 'page': str(page)}

    def test_blobs_only_and_a_short_page_ends_the_listing(self):
        page1 = _blobs([f'src/f{n}.py' for n in range(99)]) + [{'type': 'tree', 'path': 'src'}]
        self.rec.on('GET', TREE, Answer(200, page1), Answer(200, _blobs(['package-lock.json'])))
        paths, truncated = self.gitlab.list_repository_tree('secops/demo-service', SHA.lower())
        self.assertFalse(truncated)
        self.assertEqual(len(paths), 100)
        self.assertNotIn('src', paths)
        self.assertEqual([call.params for call in self.rec.calls], [self.params(1), self.params(2)])
        self.assert_gitlab_call(self.rec.calls[0], TREE, self.params(1))

    def test_the_page_cap_is_the_providers_and_a_full_last_page_is_truncated(self):
        from services.integrations.scm import gitlab as gitlab_scm
        full = _blobs([f'f{n}' for n in range(100)])
        self.rec.on('GET', TREE, *[Answer(200, full) for _ in range(gitlab_scm.TREE_MAX_PAGES)])
        paths, truncated = self.gitlab.list_repository_tree('secops/demo-service', SHA.lower())
        # MS-SCOPE-01: the cap is 100 pages (it was 10); the same 100 names on each page are one path each.
        self.assertEqual((len(paths), truncated, len(self.rec.calls)), (100, True, gitlab_scm.TREE_MAX_PAGES))

    def test_a_refused_or_failed_page_returns_what_was_read_truncated(self):
        full = _blobs([f'f{n}' for n in range(100)])
        self.rec.on('GET', TREE, Answer(200, full), Answer(500, {'message': 'x'}), Answer(200, full),
                    requests.Timeout('slow'), Answer(200, {'message': 'not a list'}))
        with self.assertLogs(level='WARNING'):
            first = self.gitlab.list_repository_tree('secops/demo-service', SHA.lower())
            second = self.gitlab.list_repository_tree('secops/demo-service', SHA.lower())
            third = self.gitlab.list_repository_tree('secops/demo-service', SHA.lower())
        self.assertEqual([(len(p), t) for p, t in (first, second, third)], [(100, True), (100, True), (0, True)])

    def test_nothing_is_sent_without_a_token(self):
        self.set(GITLAB_API_TOKEN='')
        self.assertEqual(self.gitlab.list_repository_tree('secops/demo-service', 'x'), ([], True))
        self.assertEqual(self.rec.calls, [])


class PreviewAndEnqueueTest(_Case):

    def script_found(self):
        self.rec.on('GET', COMMITS, Answer(200, [{'id': SHA}]))
        self.rec.on('GET', TREE, Answer(200, _blobs(['package-lock.json', 'README.md'])))

    def test_the_preview_resolves_the_ref_then_reads_the_tree_at_the_sha(self):
        from routes.manual_scans import _manifest_preview
        from services import manual_scan_service as ms
        self.script_found()
        snapshot = _manifest_preview(self.environment, 'main', None, ms.get_settings())
        self.assertEqual((snapshot['commit_sha'], snapshot['ref']), (SHA.lower(), 'main'))
        self.assertEqual(self.rec.paths(), [('GET', COMMITS), ('GET', TREE)])
        self.assertEqual(self.rec.calls[0].params, {'ref_name': 'main', 'per_page': '1'})
        self.assertEqual(self.rec.calls[1].params['ref'], SHA.lower())

    def test_the_enqueue_does_the_same_and_pins_the_sha(self):
        from services import manual_scan_scm_service as scm
        self.script_found()
        job = scm.prepare_and_enqueue(self.db.session, self.environment, ref='main', scanners=['Trivy'])
        self.assertEqual((job.commit_sha, job.ref, job.scm_host, job.scm_project_path),
                         (SHA.lower(), 'main', HOST, 'secops/demo-service'))
        self.assertEqual(self.rec.paths(), [('GET', COMMITS), ('GET', TREE)])

    def test_an_unresolved_ref_is_a_lookup_error_after_one_request(self):
        from routes.manual_scans import _manifest_preview
        from services import manual_scan_scm_service as scm
        from services import manual_scan_service as ms
        self.rec.on('GET', COMMITS, Answer(200, []), Answer(200, []))
        with self.assertRaises(scm.ScmLookupError):
            _manifest_preview(self.environment, 'nope', None, ms.get_settings())
        with self.assertRaises(scm.ScmLookupError):
            scm.prepare_and_enqueue(self.db.session, self.environment, ref='nope', scanners=['Trivy'])
        self.assertEqual(self.rec.paths(), [('GET', COMMITS), ('GET', COMMITS)])


class CloneCredentialTest(_Case):

    def job(self, scm_host=HOST):
        from models.manual_scan import ManualScanJob
        job = ManualScanJob(environment_id=self.environment.id, project_id=self.project.id,
                            status=ManualScanJob.STATUS_QUEUED, ref='main', commit_sha=SHA.lower(),
                            scm_host=scm_host, scm_project_path='secops/demo-service')
        self.db.session.add(job)
        self.db.session.commit()
        return job

    def credential(self, job):
        from services import scan_runner_service as runner
        return runner.clone_credential(self.db.session, job)

    def test_the_order(self):
        job = self.job()
        self.set(**{f'CLONE_TOKEN_PROJECT_{self.project.id}': 'project-token',
                    f'CLONE_TOKEN_PRODUCT_{self.portfolio.id}': 'portfolio-token',
                    'MANUAL_SCAN_CLONE_TOKEN': 'legacy-token'})
        self.assertEqual(self.credential(job), 'project-token')
        self.set(**{f'CLONE_TOKEN_PROJECT_{self.project.id}': '  '})
        self.assertEqual(self.credential(job), 'portfolio-token')
        self.set(**{f'CLONE_TOKEN_PRODUCT_{self.portfolio.id}': ''})
        self.assertEqual(self.credential(job), TOKEN)
        self.set(GITLAB_API_TOKEN='')
        with self.assertLogs('services.scan_runner_service', level='WARNING'):
            self.assertEqual(self.credential(job), 'legacy-token')
        self.set(MANUAL_SCAN_CLONE_TOKEN='')
        self.assertIsNone(self.credential(job))
        self.assertEqual(self.rec.calls, [])

    def test_the_global_token_follows_the_host(self):
        self.set(GITHUB_API_TOKEN='github-token', AZURE_DEVOPS_TOKEN='azure-token')
        cases = {HOST: TOKEN, 'GitLab.Example.COM': TOKEN, 'github.com': 'github-token',
                 'www.github.com': 'github-token', 'dev.azure.com': 'azure-token',
                 'acme.visualstudio.com': 'azure-token', 'scm.example.org': None, 'gitlab.com': None}
        for host, expected in cases.items():
            with self.subTest(host=host):
                self.assertEqual(self.credential(self.job(host)), expected)

    def test_the_gitlab_url_without_a_scheme_still_names_the_host(self):
        self.set(GITLAB_URL='gitlab.example.com')
        self.assertEqual(self.credential(self.job()), TOKEN)

    def test_the_gitlab_host_without_a_gitlab_token_does_not_fall_through_to_another_provider(self):
        self.set(GITLAB_API_TOKEN='', GITHUB_API_TOKEN='github-token')
        self.assertIsNone(self.credential(self.job()))


class CheckoutContainerTest(unittest.TestCase):

    DIGEST_IMAGE = 'registry.example:5000/secops/scan-runner:1.0.0@sha256:' + 'a' * 64

    def container(self):
        from services import k8s_scan_job_service as k8s
        return k8s.checkout_container(SimpleNamespace(id=7, attempt=1), image=self.DIGEST_IMAGE,
                                      scm_uri=f'{GITLAB_URL}/secops/demo-service', ref='main',
                                      commit_sha=SHA.lower())

    def test_the_arguments_and_the_environment(self):
        from services import k8s_scan_job_service as k8s
        container = self.container()
        self.assertEqual(container['command'], [k8s.RUNNER_CHECKOUT_COMMAND])
        self.assertEqual(container['args'], [
            '--uri', f'{GITLAB_URL}/secops/demo-service', '--ref', 'main', '--commit', SHA.lower(),
            '--destination', k8s.SOURCE_PATH, '--credential-file', f'{k8s.CLONE_SECRET_MOUNT_PATH}/token',
            '--depth', '1'])
        self.assertNotIn('--username', container['args'])
        self.assertEqual(container['env'], [{'name': 'HOME', 'value': '/tmp'}])
        self.assertIn({'name': 'clone-credential', 'mountPath': k8s.CLONE_SECRET_MOUNT_PATH, 'readOnly': True},
                      container['volumeMounts'])

    def manifest(self, container):
        return {'spec': {'template': {'spec': {
            'automountServiceAccountToken': False,
            'securityContext': {'runAsNonRoot': True},
            'initContainers': [container],
            'containers': [],
            'volumes': [{'name': 'workspace', 'emptyDir': {}}, {'name': 'tmp', 'emptyDir': {}},
                        {'name': 'clone-credential', 'secret': {'secretName': 'x', 'defaultMode': 0o400}}],
        }}}}

    def test_admission_refuses_a_secret_in_the_environment(self):
        from services.k8s_scan_job_service import admission_violations
        container = self.container()
        self.assertEqual(admission_violations(self.manifest(container)), [])
        container['env'].append({'name': 'GIT_TOKEN', 'valueFrom': {'secretKeyRef': {'name': 'x', 'key': 'token'}}})
        self.assertEqual(admission_violations(self.manifest(container)),
                         ['checkout: secrets must be mounted as files, not env vars'])


if __name__ == '__main__':
    unittest.main()
