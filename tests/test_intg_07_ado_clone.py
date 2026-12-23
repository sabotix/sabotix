"""INTG-07 part C: an Azure DevOps scan's clone credential and auth scheme (plan §3.5, D12).

`scan_runner_service.clone_credential` step 3 asks the connection's provider; the `CLONE_TOKEN_*` overrides still
come first. Requests are recorded at `Session.send` (Microsoft Entra's token endpoint included); nothing leaves the
process, and the Kubernetes API is the in-memory `FakeK8sTransport`.

- A PAT connection: the clone Secret holds the PAT, the checkout runs with `--username pat` and the Basic scheme: the
  arguments are the ones a token connection always had, byte for byte, and there is no `--auth-scheme`.
- An Entra connection (client secret or certificate): dispatch asks Entra for an access token; the Secret holds that
  token (nothing else), the checkout gets `--auth-scheme bearer` and no `--username`; the client secret, the
  certificate's key and the token appear nowhere in the Job; `admission_violations` stays green. No token means no
  dispatch, with a sentence, and no other credential is tried. An override token on that host is a PAT: Basic.
- GitLab and GitHub Jobs are unchanged (characterization of the checkout container).
"""
import base64
import os
import socket
from unittest.mock import patch

from tests.manual_scan_test_utils import TRIVY_SHA, FakeK8sTransport, ManualScanTestBase, db
from tests.integrations.recorder import Answer, Recorder

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

TENANT_ID = '72f988bf-86f1-41af-91ab-2d7cd011db47'
CLIENT_ID = '6731de76-14a6-49ae-97bc-6eba6914391e'
CLIENT_SECRET = 'Qx08Q~INTG07CcloneSecret.abcdefghijklmnopqrstuvwxyz0'
ACCESS_TOKEN = 'eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.' + 'D' * 1500 + '.INTG07Cclonesignature'
PAT = 'INTG07CclonePersonalAccessToken0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJK' + 'AZDO' + 'q7Zt'
GITHUB_PAT = 'github_pat_11INTG07CCLONE00000000_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNO'
GITLAB_TOKEN = 'glpat-intg07c-token'
GITLAB_HOST = 'gitlab.example.com'
PUBLIC_ADDRESS = '203.0.113.27'
ADO_URI = 'https://dev.azure.com/fabrikam/Payments/_git/payments-api'
TOKEN_PATH = f'/{TENANT_ID}/oauth2/v2.0/token'
LEGACY_ENV = {name: '' for name in ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL',
                                    'JIRA_API_TOKEN', 'AZURE_DEVOPS_TOKEN')}
NO_PROXY_ENV = {name: '' for name in ('HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'NO_PROXY',
                                      'no_proxy')}


def token_answer(token=ACCESS_TOKEN):
    return Answer(200, {'token_type': 'Bearer', 'expires_in': 3599, 'ext_expires_in': 3599, 'access_token': token})


def checkout_args(uri, *extra):
    """The checkout container's arguments as every Job before INTG-07 part C had them."""
    return ['--uri', uri, '--ref', 'main', '--commit', TRIVY_SHA, '--destination', '/workspace/src',
            '--credential-file', '/var/run/secrets/secops-clone/token', '--depth', '1', *extra]


def key_lines(pem):
    return [line for line in pem.splitlines() if line and not line.startswith('-----')]


class _Case(ManualScanTestBase):

    def setUp(self):
        patcher = patch.dict(os.environ, dict(LEGACY_ENV, **NO_PROXY_ENV))
        patcher.start()
        self.addCleanup(patcher.stop)
        super().setUp()
        from services.integrations import azure_devops_auth, github_app
        from services.integrations.scm import azure_devops
        for reset in (azure_devops_auth.forget_tokens, azure_devops.reset_pacing, github_app.forget_tokens):
            reset()
            self.addCleanup(reset)

        def resolve(host, port, *args, **kwargs):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (PUBLIC_ADDRESS, port or 443))]
        for patcher in (patch('services.integrations.scm.azure_devops.MIN_INTERVAL_SECONDS', 0),
                        patch('services.integrations.netcheck.socket.getaddrinfo', side_effect=resolve)):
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
            'azure_devops': dict(edition='cloud', web_url='https://dev.azure.com/fabrikam', auth_kind='basic_pat',
                                 issues_enabled=False),
            'github': dict(edition='cloud', web_url='https://github.com', auth_kind='pat', issues_enabled=False),
            'gitlab': dict(edition='self_hosted', web_url=f'https://{host}', auth_kind='private_token',
                           issues_enabled=True),
        }[provider]
        fields = dict(provider=provider, name=f'{provider} {host}', host=host, enabled=True, scm_enabled=True,
                      **defaults)
        fields.update(extra)
        row = NativeIntegrationConnection(**fields)
        db.session.add(row)
        db.session.flush()
        row.secret_setting_key = f'INTEGRATION_CONNECTION_{row.id}_SECRET'
        db.session.add(SystemSetting(key=row.secret_setting_key, value=secret, is_secret=True))
        db.session.commit()
        return row

    def entra(self, kind='entra_secret', secret=CLIENT_SECRET):
        return self.saved('azure_devops', 'dev.azure.com', secret, auth_kind=kind, tenant_id=TENANT_ID,
                          app_id=CLIENT_ID)

    def enqueued(self, uri=ADO_URI):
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

    def everything(self, job, manifest):
        return repr(manifest) + repr(self.transport.secrets) + str(job.error)


class PatCloneTest(_Case):

    def test_the_pat_is_the_secret_and_the_arguments_are_basics_byte_for_byte(self):
        from services.k8s_scan_job_service import admission_violations
        self.saved('azure_devops', 'dev.azure.com', PAT)
        job = self.enqueued()
        result = self.dispatch(job)
        self.assertTrue(result['dispatched'], result)
        self.assertEqual(self.secret_of(job), {'token': PAT})
        manifest, checkout = self.manifest_and_checkout()
        self.assertEqual(checkout['args'], checkout_args(ADO_URI, '--username', 'pat'))
        self.assertNotIn('--auth-scheme', checkout['args'])
        self.assertEqual(checkout['env'], [{'name': 'HOME', 'value': '/tmp'}])
        self.assertEqual(admission_violations(manifest), [])
        self.assertEqual(self.recorder.calls, [], 'a PAT is not minted')

    def test_the_providers_answers(self):
        from services.integrations import connections
        provider = connections.scm_provider(self.saved('azure_devops', 'dev.azure.com', PAT))
        self.assertEqual(provider.clone_auth_scheme(), 'basic')
        self.assertEqual(provider.clone_credential('fabrikam/Payments/_git/payments-api'), PAT)
        self.assertEqual(provider.clone_credential('fabrikam/Payments/_git/payments-api', mint=False), PAT)
        self.assertIsNone(provider.last_clone_failure)
        self.assertEqual(provider.clone_url('fabrikam/Payments/_git/payments-api'), ADO_URI)
        self.assertEqual(self.recorder.calls, [])


class EntraCloneTest(_Case):

    def test_a_client_secret_connection_clones_with_a_bearer_token(self):
        from services.k8s_scan_job_service import admission_violations
        self.entra()
        job = self.enqueued()
        self.recorder.on('POST', TOKEN_PATH, token_answer())
        result = self.dispatch(job)
        self.assertTrue(result['dispatched'], result)
        (call,) = self.recorder.calls
        self.assertEqual((call.method, call.host, call.path), ('POST', 'login.microsoftonline.com', TOKEN_PATH))
        self.assertEqual(dict(call.form)['scope'], '499b84ac-1321-427f-aa17-267ca6975798/.default')
        self.assertEqual(self.secret_of(job), {'token': ACCESS_TOKEN})
        manifest, checkout = self.manifest_and_checkout()
        self.assertEqual(checkout['args'], checkout_args(ADO_URI, '--auth-scheme', 'bearer'))
        self.assertNotIn('--username', checkout['args'])
        self.assertEqual(checkout['env'], [{'name': 'HOME', 'value': '/tmp'}])
        self.assertNotIn(ACCESS_TOKEN, repr(manifest), 'the token is in the Secret only')
        self.assertNotIn(CLIENT_SECRET, self.everything(job, manifest))
        self.assertEqual(admission_violations(manifest), [])

    def test_a_certificate_connection_never_hands_out_the_key(self):
        from tests.integrations.fake_azure_devops import entra_certificate
        pem, _certificate = entra_certificate('intg07c-clone')
        self.entra('entra_certificate', pem)
        job = self.enqueued()
        self.recorder.on('POST', TOKEN_PATH, token_answer())
        result = self.dispatch(job)
        self.assertTrue(result['dispatched'], result)
        form = dict(self.recorder.calls[0].form)
        self.assertNotIn('client_secret', form)
        self.assertEqual(form['client_assertion_type'], 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer')
        self.assertEqual(self.secret_of(job), {'token': ACCESS_TOKEN})
        manifest, checkout = self.manifest_and_checkout()
        self.assertEqual(checkout['args'][-2:], ['--auth-scheme', 'bearer'])
        everything = self.everything(job, manifest)
        self.assertNotIn('PRIVATE KEY', everything)
        self.assertNotIn('CERTIFICATE', everything)
        for line in key_lines(pem):
            self.assertNotIn(line, everything)

    def test_no_token_means_no_dispatch_and_no_other_credential(self):
        from services import manual_scan_service as ms
        self.entra()
        job = self.enqueued()
        self.set(MANUAL_SCAN_CLONE_TOKEN='a-token-that-must-not-go-to-azure-devops')
        self.recorder.on('POST', TOKEN_PATH, Answer(401, {
            'error': 'invalid_client', 'error_codes': [7000215], 'error_description': 'AADSTS7000215: Invalid client '
            'secret provided.', 'correlation_id': 'c0ffee00-0000-4000-8000-000000000001'}))
        with self.assertLogs('services.integrations', level='WARNING'):
            result = self.dispatch(job)
        self.assertFalse(result['dispatched'])
        self.assertEqual(job.status, ms.FAILED)
        self.assertIn('Azure DevOps did not give a clone token for dev.azure.com', job.error)
        self.assertRegex(job.error, r'reference [0-9a-f]{12}')
        self.assertNotIn(CLIENT_SECRET, job.error)
        self.assertEqual((self.transport.jobs, self.transport.secrets), ({}, {}))

    def test_an_override_on_an_entra_host_is_a_pat_and_clones_with_basic(self):
        self.entra()
        job = self.enqueued()
        self.set(**{f'CLONE_TOKEN_PROJECT_{self.project.id}': 'project-override-pat'})
        result = self.dispatch(job)
        self.assertTrue(result['dispatched'], result)
        self.assertEqual(self.secret_of(job), {'token': 'project-override-pat'})
        _manifest, checkout = self.manifest_and_checkout()
        self.assertEqual(checkout['args'], checkout_args(ADO_URI, '--username', 'pat'))
        self.assertEqual(self.recorder.calls, [], 'no Entra token for an override')

    def test_the_providers_clone_credential(self):
        from services.integrations import connections
        provider = connections.scm_provider(self.entra(), client=False)
        repo = 'fabrikam/Payments/_git/payments-api'
        self.assertEqual(provider.clone_auth_scheme(), 'bearer')
        self.assertIsNone(provider.clone_credential(repo, mint=False), 'the log viewer never mints')
        self.assertEqual(self.recorder.calls, [])
        self.recorder.on('POST', TOKEN_PATH, token_answer())
        self.assertEqual(provider.clone_credential(repo), ACCESS_TOKEN)
        self.assertIsNone(provider.last_clone_failure)
        self.assertEqual(provider.clone_credential(repo, mint=False), ACCESS_TOKEN)
        self.assertEqual(provider.clone_credential(repo), ACCESS_TOKEN, "this process's token while it lasts")
        self.assertEqual(len(self.recorder.calls), 1)
        self.assertNotIn(CLIENT_SECRET, repr(vars(provider)))

    def test_a_token_too_close_to_its_end_is_not_handed_to_a_runner(self):
        from services.integrations import azure_devops_auth, connections
        provider = connections.scm_provider(self.entra(), client=False)
        repo = 'fabrikam/Payments/_git/payments-api'
        self.recorder.on('POST', TOKEN_PATH, Answer(200, {'token_type': 'Bearer', 'expires_in': 1200,
                                                          'access_token': ACCESS_TOKEN}),
                         token_answer(ACCESS_TOKEN + 'X'))
        # An application call took a token with 20 minutes left; a runner wants one that outlives the clone.
        self.assertEqual(azure_devops_auth.access_token(provider.connection, CLIENT_SECRET).token, ACCESS_TOKEN)
        self.assertGreater(azure_devops_auth.RUNNER_TOKEN_MIN_LIFETIME_SECONDS, 1200)
        self.assertEqual(provider.clone_credential(repo), ACCESS_TOKEN + 'X')
        self.assertEqual(len(self.recorder.calls), 2)

    def test_readiness_counts_the_credential_without_a_request(self):
        from services import scan_runner_service as runner
        self.entra()
        self.assertTrue(runner.clone_credential_available(
            db.session, project_id=self.project.id, scm_host='dev.azure.com',
            scm_project_path='fabrikam/Payments/_git/payments-api'))
        self.assertEqual(self.recorder.calls, [])


class OtherProvidersUnchangedTest(_Case):
    """Characterization: what a GitLab or GitHub Job's checkout container was before part C, it still is."""

    def test_gitlab(self):
        from services.k8s_scan_job_service import admission_violations
        self.saved('gitlab', GITLAB_HOST, GITLAB_TOKEN)
        uri = f'https://{GITLAB_HOST}/secops/demo-service'
        job = self.enqueued(uri)
        self.assertTrue(self.dispatch(job)['dispatched'])
        self.assertEqual(self.secret_of(job), {'token': GITLAB_TOKEN})
        manifest, checkout = self.manifest_and_checkout()
        self.assertEqual(checkout['args'], checkout_args(uri))
        self.assertEqual(checkout['env'], [{'name': 'HOME', 'value': '/tmp'}])
        self.assertEqual(admission_violations(manifest), [])

    def test_github_token(self):
        self.saved('github', 'github.com', GITHUB_PAT)
        uri = 'https://github.com/octo-corp/payments-api'
        job = self.enqueued(uri)
        self.assertTrue(self.dispatch(job)['dispatched'])
        self.assertEqual(self.secret_of(job), {'token': GITHUB_PAT})
        _manifest, checkout = self.manifest_and_checkout()
        self.assertEqual(checkout['args'], checkout_args(uri, '--username', 'x-access-token'))

    def test_every_provider_but_entra_answers_basic(self):
        from services.integrations import connections
        for row in (self.saved('gitlab', GITLAB_HOST, GITLAB_TOKEN), self.saved('github', 'github.com', GITHUB_PAT)):
            with self.subTest(provider=row.provider):
                self.assertEqual(connections.scm_provider(row).clone_auth_scheme(), 'basic')


class CheckoutContainerTest(_Case):

    def job(self):
        from models.manual_scan import ManualScanJob
        return ManualScanJob(id=1, ref='main', commit_sha=TRIVY_SHA, scm_uri=ADO_URI)

    def test_basic_is_no_flag_and_an_unknown_scheme_is_refused(self):
        from services import manual_scan_service as ms
        from services.k8s_scan_job_service import checkout_container
        image = 'registry.example/secops/scan-runner@sha256:' + 'a' * 64
        plain = checkout_container(self.job(), image=image, scm_uri=ADO_URI, ref='main', commit_sha=TRIVY_SHA)
        basic = checkout_container(self.job(), image=image, scm_uri=ADO_URI, ref='main', commit_sha=TRIVY_SHA,
                                   clone_auth_scheme='basic')
        self.assertEqual(plain, basic)
        bearer = checkout_container(self.job(), image=image, scm_uri=ADO_URI, ref='main', commit_sha=TRIVY_SHA,
                                    clone_username='pat', clone_auth_scheme='bearer')
        self.assertEqual(bearer['args'], checkout_args(ADO_URI, '--auth-scheme', 'bearer'))
        with self.assertRaises(ms.ManualScanError):
            checkout_container(self.job(), image=image, scm_uri=ADO_URI, ref='main', commit_sha=TRIVY_SHA,
                               clone_auth_scheme='digest')

    def test_the_basic_header_shape_is_not_in_the_manifest(self):
        self.saved('azure_devops', 'dev.azure.com', PAT)
        job = self.enqueued()
        self.dispatch(job)
        manifest, _checkout = self.manifest_and_checkout()
        encoded = base64.b64encode(f':{PAT}'.encode()).decode()
        self.assertNotIn(PAT, repr(manifest))
        self.assertNotIn(encoded, repr(manifest))
