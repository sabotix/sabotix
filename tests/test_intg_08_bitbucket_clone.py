"""INTG-08 part C: a Bitbucket scan's clone address, user name and credential (plan §3.3, §3.5, D11, D12).

`scan_runner_service.clone_options` gives the checkout container the provider's clone address (`clone_uri`) for a
Bitbucket job: Bitbucket Data Center's web address (`.../projects/KEY/repos/slug`) is not a git endpoint, so the runner
clones `ScmProvider.clone_url()` (`<address>/scm/<key>/<slug>.git`; Cloud `https://bitbucket.org/<ws>/<repo>.git`)
instead of the Environment's address. The user name is `x-token-auth` and the clone Secret holds the connection's
token (Basic through git's askpass): the runner image is unchanged. Requests are recorded at `Session.send` and none
is expected; the Kubernetes API is the in-memory `FakeK8sTransport`.

- GitLab, GitHub and Azure DevOps Jobs are unchanged: they clone the Environment's address, byte for byte.
- `admission_violations` stays green; the token is in the Secret only.
"""
import os
import socket
from unittest.mock import patch

from tests.integrations.recorder import Recorder
from tests.manual_scan_test_utils import TRIVY_SHA, FakeK8sTransport, ManualScanTestBase, db

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

API_TOKEN = 'ATATT3xFfGF0INTG08CcloneApiToken0123456789abcdefghijklmnopqrstuvwxyz=A9B8C7D6'
DC_TOKEN = 'BBDC-INTG08CcloneHttpAccessToken0123456789abcdefghijklmnopqrstuvwxyzEF'
GITHUB_PAT = 'github_pat_11INTG08CCLONE00000000_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNO'
GITLAB_TOKEN = 'glpat-intg08c-token'
ADO_PAT = 'INTG08CclonePersonalAccessToken0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJK' + 'AZDO' + 'q7Zt'
GITLAB_HOST = 'gitlab.example.com'
DC_HOST = 'git.corp.example'
DC_WEB = f'https://{DC_HOST}/bitbucket'
CLOUD_URI = 'https://bitbucket.org/octo-corp/payments-api'
DC_URI = f'{DC_WEB}/projects/PAY/repos/payments-api'
DC_CLONE = f'{DC_WEB}/scm/pay/payments-api.git'
PUBLIC_ADDRESS = '203.0.113.29'
LEGACY_ENV = {name: '' for name in ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL',
                                    'JIRA_API_TOKEN', 'AZURE_DEVOPS_TOKEN')}
NO_PROXY_ENV = {name: '' for name in ('HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'NO_PROXY',
                                      'no_proxy')}


def checkout_args(uri, *extra):
    """The checkout container's arguments as every Job before INTG-08 part C had them."""
    return ['--uri', uri, '--ref', 'main', '--commit', TRIVY_SHA, '--destination', '/workspace/src',
            '--credential-file', '/var/run/secrets/secops-clone/token', '--depth', '1', *extra]


class _Case(ManualScanTestBase):

    def setUp(self):
        patcher = patch.dict(os.environ, dict(LEGACY_ENV, **NO_PROXY_ENV))
        patcher.start()
        self.addCleanup(patcher.stop)
        super().setUp()
        from services.integrations.scm import bitbucket

        def resolve(host, port, *args, **kwargs):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (PUBLIC_ADDRESS, port or 443))]
        bitbucket.reset_pacing()
        self.addCleanup(bitbucket.reset_pacing)
        for patcher in (patch('services.integrations.netcheck.socket.getaddrinfo', side_effect=resolve),):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.enable_manual_scans(MANUAL_SCAN_CLONE_TOKEN='',
                                 GITLAB_URL='')
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)
        self.recorder = Recorder().install(self)

    def set(self, **values):
        from models import SystemSetting
        for key, value in values.items():
            row = db.session.get(SystemSetting, key)
            if row is None:
                db.session.add(SystemSetting(key=key, value=value, is_secret=False))
            else:
                row.value = value
        db.session.commit()

    def saved(self, provider, host, secret, **extra):
        from models import SystemSetting
        from models.native import NativeIntegrationConnection
        defaults = {
            'bitbucket_cloud': dict(provider='bitbucket', edition='cloud', web_url='https://bitbucket.org/octo-corp',
                                    auth_kind='bitbucket_api_token', issues_enabled=False),
            'bitbucket_dc': dict(provider='bitbucket', edition='self_hosted', web_url=DC_WEB,
                                 auth_kind='bitbucket_http_token', issues_enabled=False),
            'azure_devops': dict(provider='azure_devops', edition='cloud', web_url='https://dev.azure.com/fabrikam',
                                 auth_kind='basic_pat', issues_enabled=False),
            'github': dict(provider='github', edition='cloud', web_url='https://github.com', auth_kind='pat',
                           issues_enabled=False),
            'gitlab': dict(provider='gitlab', edition='self_hosted', web_url=f'https://{host}',
                           auth_kind='private_token', issues_enabled=True),
        }[provider]
        fields = dict(name=f'{provider} {host}', host=host, enabled=True, scm_enabled=True, **defaults)
        fields.update(extra)
        row = NativeIntegrationConnection(**fields)
        db.session.add(row)
        db.session.flush()
        row.secret_setting_key = f'INTEGRATION_CONNECTION_{row.id}_SECRET'
        db.session.add(SystemSetting(key=row.secret_setting_key, value=secret, is_secret=True))
        db.session.commit()
        return row

    def cloud(self):
        return self.saved('bitbucket_cloud', 'bitbucket.org', API_TOKEN)

    def dc(self):
        return self.saved('bitbucket_dc', DC_HOST, DC_TOKEN)

    def enqueued(self, uri):
        """A job enqueued the way the page does it (host and path check included); refs come from the stand-in."""
        self.environment.source_code_management_uri = uri
        db.session.commit()
        return self.enqueue(scanners=['Trivy'])

    def dispatch(self, job):
        from services import scan_runner_service as runner
        return runner.dispatch_job(db.session, job, k8s_client=self.k8s)

    def manifest_and_checkout(self):
        (manifest,) = self.transport.jobs.values()
        checkout = manifest['spec']['template']['spec']['initContainers'][0]
        self.assertEqual(checkout['name'], 'checkout')
        return manifest, checkout

    def secret_of(self, job):
        from services.k8s_scan_job_service import clone_secret_name
        return self.transport.secret_data(clone_secret_name(job.id, job.attempt))


class CloudCloneTest(_Case):

    def test_the_token_the_user_name_and_the_clone_address(self):
        from services.k8s_scan_job_service import admission_violations
        self.cloud()
        job = self.enqueued(CLOUD_URI)
        result = self.dispatch(job)
        self.assertTrue(result['dispatched'], result)
        self.assertEqual(self.secret_of(job), {'token': API_TOKEN})
        manifest, checkout = self.manifest_and_checkout()
        self.assertEqual(checkout['args'], checkout_args(f'{CLOUD_URI}.git', '--username', 'x-token-auth'))
        self.assertNotIn('--auth-scheme', checkout['args'])
        self.assertEqual(checkout['env'], [{'name': 'HOME', 'value': '/tmp'}])
        self.assertNotIn(API_TOKEN, repr(manifest))
        self.assertEqual(admission_violations(manifest), [])
        self.assertEqual(job.scm_uri, CLOUD_URI, 'the job keeps the Environment address for its page')
        self.assertEqual(self.recorder.calls, [], 'the token is not minted and nothing is asked')

    def test_the_providers_answers(self):
        from services.integrations import connections
        provider = connections.scm_provider(self.cloud(), client=False)
        repo = 'octo-corp/payments-api'
        self.assertEqual((provider.clone_username(), provider.clone_auth_scheme()), ('x-token-auth', 'basic'))
        self.assertEqual(provider.clone_credential(repo), API_TOKEN)
        self.assertEqual(provider.clone_credential(repo, mint=False), API_TOKEN)
        self.assertIsNone(provider.last_clone_failure)
        self.assertEqual(provider.clone_url(repo), f'{CLOUD_URI}.git')
        self.assertEqual(self.recorder.calls, [])


class DataCenterCloneTest(_Case):

    def test_the_scm_address_is_cloned_not_the_browse_address(self):
        from services.k8s_scan_job_service import admission_violations
        self.dc()
        job = self.enqueued(DC_URI)
        result = self.dispatch(job)
        self.assertTrue(result['dispatched'], result)
        self.assertEqual(self.secret_of(job), {'token': DC_TOKEN})
        manifest, checkout = self.manifest_and_checkout()
        self.assertEqual(checkout['args'], checkout_args(DC_CLONE, '--username', 'x-token-auth'))
        self.assertNotIn('/projects/', ' '.join(checkout['args']))
        self.assertNotIn(DC_TOKEN, repr(manifest))
        self.assertEqual(admission_violations(manifest), [])
        self.assertEqual((job.scm_uri, job.scm_project_path), (DC_URI, 'PAY/payments-api'))
        self.assertEqual(self.recorder.calls, [])

    def test_every_address_shape_clones_the_same_endpoint(self):
        self.dc()
        for uri, expected in ((f'{DC_WEB}/scm/pay/payments-api.git', DC_CLONE),
                              (f'{DC_WEB}/projects/pay/repos/payments-api/browse', DC_CLONE),
                              (f'{DC_WEB}/users/john.smith/repos/sandbox', f'{DC_WEB}/scm/~john.smith/sandbox.git')):
            with self.subTest(uri=uri):
                self.transport.jobs.clear()
                self.transport.secrets.clear()
                job = self.enqueued(uri)
                self.assertTrue(self.dispatch(job)['dispatched'])
                _manifest, checkout = self.manifest_and_checkout()
                self.assertEqual(checkout['args'][:2], ['--uri', expected])
                self._finish(job)

    def _finish(self, job):
        """Free the Environment's one active slot so the next address can be enqueued."""
        from services import manual_scan_service as ms
        ms.release_active_slot(db.session, job.environment_id, job_id=job.id)
        job.status = ms.CANCELLED
        db.session.commit()

    def test_an_override_token_still_clones_the_scm_address(self):
        self.dc()
        job = self.enqueued(DC_URI)
        self.set(**{f'CLONE_TOKEN_PROJECT_{self.project.id}': 'project-override-token'})
        self.assertTrue(self.dispatch(job)['dispatched'])
        self.assertEqual(self.secret_of(job), {'token': 'project-override-token'})
        _manifest, checkout = self.manifest_and_checkout()
        self.assertEqual(checkout['args'], checkout_args(DC_CLONE, '--username', 'x-token-auth'))

    def test_a_moved_context_path_clones_the_connections_address(self):
        row = self.dc()
        job = self.enqueued(DC_URI)
        row.web_url = f'https://{DC_HOST}/scm-new'
        db.session.commit()
        self.assertTrue(self.dispatch(job)['dispatched'])
        _manifest, checkout = self.manifest_and_checkout()
        self.assertEqual(checkout['args'][:2], ['--uri', f'https://{DC_HOST}/scm-new/scm/pay/payments-api.git'])

    def test_no_clone_address_means_no_dispatch(self):
        from services import manual_scan_service as ms
        row = self.cloud()
        job = self.enqueued(CLOUD_URI)
        row.web_url = 'https://bitbucket.org/other-ws'
        db.session.commit()
        result = self.dispatch(job)
        self.assertFalse(result['dispatched'])
        self.assertEqual(job.status, ms.FAILED)
        self.assertIn('clone address', job.error)
        self.assertEqual((self.transport.jobs, self.transport.secrets), ({}, {}))

    def test_readiness_counts_the_token_without_a_request(self):
        from services import scan_runner_service as runner
        self.dc()
        self.assertTrue(runner.clone_credential_available(
            db.session, project_id=self.project.id, scm_host=DC_HOST, scm_project_path='PAY/payments-api'))
        self.assertEqual(self.recorder.calls, [])


class OtherProvidersUnchangedTest(_Case):
    """Characterization: what a GitLab, GitHub or Azure DevOps Job's checkout container was before part C, it still
    is: the Environment's address, byte for byte."""

    def test_gitlab(self):
        from services.k8s_scan_job_service import admission_violations
        self.saved('gitlab', GITLAB_HOST, GITLAB_TOKEN)
        uri = f'https://{GITLAB_HOST}/secops/demo-service'
        job = self.enqueued(uri)
        self.assertTrue(self.dispatch(job)['dispatched'])
        self.assertEqual(self.secret_of(job), {'token': GITLAB_TOKEN})
        manifest, checkout = self.manifest_and_checkout()
        self.assertEqual(checkout['args'], checkout_args(uri))
        self.assertEqual(admission_violations(manifest), [])

    def test_github(self):
        self.saved('github', 'github.com', GITHUB_PAT)
        uri = 'https://github.com/octo-corp/payments-api'
        job = self.enqueued(uri)
        self.assertTrue(self.dispatch(job)['dispatched'])
        _manifest, checkout = self.manifest_and_checkout()
        self.assertEqual(checkout['args'], checkout_args(uri, '--username', 'x-access-token'))

    def test_azure_devops(self):
        self.saved('azure_devops', 'dev.azure.com', ADO_PAT)
        uri = 'https://dev.azure.com/fabrikam/Payments/_git/payments-api'
        job = self.enqueued(uri)
        self.assertTrue(self.dispatch(job)['dispatched'])
        _manifest, checkout = self.manifest_and_checkout()
        self.assertEqual(checkout['args'], checkout_args(uri, '--username', 'pat'))

    def test_the_clone_options_name_no_address_for_them(self):
        from types import SimpleNamespace
        from services import scan_runner_service as runner
        self.saved('gitlab', GITLAB_HOST, GITLAB_TOKEN)
        self.saved('github', 'github.com', GITHUB_PAT)
        self.saved('azure_devops', 'dev.azure.com', ADO_PAT)
        for host, path in ((GITLAB_HOST, 'secops/demo-service'), ('github.com', 'octo-corp/payments-api'),
                           ('nowhere.example', 'a/b')):
            with self.subTest(host=host):
                options = runner.clone_options(SimpleNamespace(scm_host=host, scm_project_path=path))
                self.assertIsNone(options['uri'])
        # sec-082b L3/L8 (the intended change): Azure DevOps clones its connection's own address too, which for an
        # address already on dev.azure.com is the same address (the Job above is byte for byte the one it was).
        options = runner.clone_options(SimpleNamespace(scm_host='dev.azure.com',
                                                       scm_project_path='fabrikam/Payments/_git/payments-api'))
        self.assertEqual(options['uri'], 'https://dev.azure.com/fabrikam/Payments/_git/payments-api')

    def test_the_manifest_without_a_clone_address_is_the_one_it_was(self):
        from services import k8s_scan_job_service as k8s
        self.saved('gitlab', GITLAB_HOST, GITLAB_TOKEN)
        job = self.enqueued(f'https://{GITLAB_HOST}/secops/demo-service')
        job.attempt = 1
        db.session.commit()
        tasks = list(job.tasks)
        kwargs = dict(callback_base_url='https://secops.example', callback_secret='cb', clone_secret='cl',
                      service_account='runner')
        plain = k8s.build_job_manifest(job, tasks, **kwargs)
        self.assertEqual(k8s.build_job_manifest(job, tasks, clone_uri=None, **kwargs), plain)
        other = k8s.build_job_manifest(job, tasks, clone_uri=DC_CLONE, **kwargs)
        self.assertEqual(other['spec']['template']['spec']['initContainers'][0]['args'][:2], ['--uri', DC_CLONE])
        self.assertEqual(other['spec']['template']['metadata'], plain['spec']['template']['metadata'])
