"""INTG-04 part C: the clone credential comes from the connection's provider (plan §3.4, D14, Parça C).

`scan_runner_service.clone_credential` step 3 is `scm_provider(connection).clone_credential(repo)`; the project and
portfolio `CLONE_TOKEN_*` overrides still come first. Against the GitHub-shaped server on 127.0.0.1, which really
checks the App's JWT and mints `ghs_` tokens (`tests/integrations/fake_github.py`):

- a GitHub App connection: dispatch asks for a token narrowed to the job's one repository, Contents read
  (`{"repositories": ["<repo>"], "permissions": {"contents": "read"}}`), one per job's repository; the clone Secret
  holds that `ghs_` token and nothing of the App's private key; the checkout runs with `--username x-access-token`;
  the manifest passes `admission_violations`;
- when GitHub gives no token, `clone_credential` on the provider is None with the reason kept, and dispatch is
  refused with a sentence; no Secret, no Job, and no other credential (`MANUAL_SCAN_CLONE_TOKEN`) goes to GitHub;
- a token connection gives its token; GitLab gives the connection's secret, as before (same Secret, same manifest);
- the provider's own `clone_credential`: App, token and GitLab, `mint=False` never sends a request.
"""
import os
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import patch

from tests.integrations.fake_github import FakeGitHubServer, app_key
from tests.manual_scan_test_utils import TRIVY_SHA, FakeK8sTransport, ManualScanTestBase, db

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

APP_ID = '1234567'
INSTALLATION_ID = 78412233
PAT = 'github_pat_11INTG04CLONE00000000_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRS'
GITLAB_HOST = 'gitlab.example.com'
GITLAB_TOKEN = 'glpat-intg04c-token'
LEGACY_ENV = {name: '' for name in ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL',
                                    'JIRA_API_TOKEN', 'AZURE_DEVOPS_TOKEN')}


def _quiet_proxies(test_case):
    values = {name: '' for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy',
                                    'all_proxy', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE', 'NO_PROXY', 'no_proxy')}
    values.update(NO_PROXY='127.0.0.1,localhost', no_proxy='127.0.0.1,localhost')
    patcher = patch.dict(os.environ, values)
    patcher.start()
    test_case.addCleanup(patcher.stop)


def key_lines(pem):
    return [line for line in pem.splitlines() if line and not line.startswith('-----')]


class _Case(ManualScanTestBase):

    def setUp(self):
        patcher = patch.dict(os.environ, LEGACY_ENV)
        patcher.start()
        self.addCleanup(patcher.stop)
        _quiet_proxies(self)
        super().setUp()
        from services.integrations import github_app
        from services.integrations.scm import github
        for reset in (github_app.forget_tokens, github.reset_pacing):
            reset()
            self.addCleanup(reset)
        patcher = patch('services.integrations.scm.github.MIN_INTERVAL_SECONDS', 0)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.pem, public = app_key(label='intg04c')
        self.server = FakeGitHubServer(public_key=public, issuer=int(APP_ID), installation_id=INSTALLATION_ID,
                                       pats=(PAT,))
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.enable_manual_scans(MANUAL_SCAN_CLONE_TOKEN='',
                                 GITLAB_URL='')
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)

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
        fields = dict(provider=provider, edition='cloud' if provider == 'github' else 'self_hosted',
                      name=f'{provider} {host}', web_url=f'https://{host}', host=host,
                      auth_kind='pat' if provider == 'github' else 'private_token', enabled=True, scm_enabled=True,
                      issues_enabled=provider == 'gitlab')
        if provider == 'github':
            fields['api_url'] = self.server.api_url
        fields.update(extra)
        row = NativeIntegrationConnection(**fields)
        db.session.add(row)
        db.session.flush()
        row.secret_setting_key = f'INTEGRATION_CONNECTION_{row.id}_SECRET'
        db.session.add(SystemSetting(key=row.secret_setting_key, value=secret, is_secret=True))
        db.session.commit()
        return row

    def app_connection(self):
        return self.saved('github', 'github.com', self.pem, auth_kind='github_app', app_id=APP_ID,
                          installation_id=INSTALLATION_ID)

    def enqueued(self, host, path):
        """A job enqueued the way the page does it (host check included); refs come from the stand-in client."""
        self.environment.source_code_management_uri = f'https://{host}/{path}'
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

    def token_calls(self):
        return self.server.requests_to(f'/app/installations/{INSTALLATION_ID}/access_tokens')


class GitHubAppCloneTest(_Case):

    def test_dispatch_mints_a_one_repository_read_only_token_and_the_secret_holds_it_not_the_key(self):
        from services.k8s_scan_job_service import admission_violations
        self.app_connection()
        job = self.enqueued('github.com', 'octo-corp/payments-api')
        result = self.dispatch(job)
        self.assertTrue(result['dispatched'], result)
        self.assertEqual(self.server.token_requests,
                         [{'repositories': ['payments-api'], 'permissions': {'contents': 'read'}}])
        (call,) = self.token_calls()
        self.assertTrue(call.headers['authorization'].startswith('Bearer eyJ'), 'the JWT, not the key')
        secret = self.secret_of(job)
        self.assertEqual(list(secret), ['token'])
        self.assertTrue(secret['token'].startswith('ghs_'))
        self.assertIn(secret['token'], self.server.tokens)
        manifest, checkout = self.manifest_and_checkout()
        self.assertEqual(checkout['args'][-2:], ['--username', 'x-access-token'])
        everything = repr(manifest) + repr(self.transport.secrets) + str(job.error)
        self.assertNotIn('PRIVATE KEY', everything)
        for line in key_lines(self.pem):
            self.assertNotIn(line, everything)
        self.assertEqual(admission_violations(manifest), [])

    def test_each_repository_gets_its_own_token(self):
        from services import scan_runner_service as runner
        self.app_connection()
        first = self.enqueued('github.com', 'octo-corp/payments-api')
        first_token = runner.clone_credential(db.session, first)
        from models.manual_scan import ManualScanJob
        other = ManualScanJob(environment_id=self.environment.id, project_id=self.project.id,
                              status=ManualScanJob.STATUS_QUEUED, ref='main', commit_sha=TRIVY_SHA,
                              scm_host='github.com', scm_project_path='octo-corp/ledger',
                              scm_uri='https://github.com/octo-corp/ledger')
        db.session.add(other)
        db.session.commit()
        second_token = runner.clone_credential(db.session, other)
        self.assertNotEqual(first_token, second_token)
        self.assertEqual([body['repositories'] for body in self.server.token_requests],
                         [['payments-api'], ['ledger']])

    def test_no_token_means_no_dispatch_and_no_other_credential(self):
        from services import manual_scan_service as ms
        self.app_connection()
        job = self.enqueued('github.com', 'octo-corp/payments-api')
        self.set(MANUAL_SCAN_CLONE_TOKEN='a-gitlab-token-that-must-not-go-to-github')
        self.server.on('POST', f'/app/installations/{INSTALLATION_ID}/access_tokens', 403,
                       {'message': 'This installation has been suspended'})
        with self.assertLogs('services.integrations.scm.github', level='WARNING'):
            result = self.dispatch(job)
        self.assertFalse(result['dispatched'])
        self.assertEqual(job.status, ms.FAILED)
        self.assertIn('GitHub did not give a clone token for github.com', job.error)
        self.assertRegex(job.error, r'reference [0-9a-f]{12}')
        self.assertEqual((self.transport.jobs, self.transport.secrets), ({}, {}))

    def test_the_providers_clone_credential(self):
        from services.integrations import connections, github_app
        row = self.app_connection()
        provider = connections.scm_provider(row)
        self.assertIsNone(provider.clone_credential('octo-corp/payments-api', mint=False))
        self.assertEqual(self.server.seen, [])
        token = provider.clone_credential('octo-corp/payments-api')
        self.assertTrue(token.startswith('ghs_'))
        self.assertIsNone(provider.last_clone_failure)
        # The log viewer's ask sends nothing and gets the token this process holds.
        seen = len(self.server.seen)
        self.assertEqual(provider.clone_credential('octo-corp/payments-api', mint=False), token)
        self.assertEqual(len(self.server.seen), seen)
        # A job naming no repository gets nothing, with the reason kept and no request.
        self.assertIsNone(provider.clone_credential(''))
        self.assertIsNotNone(provider.last_clone_failure)
        self.assertEqual(len(self.server.seen), seen)
        self.assertNotIn(self.pem, repr(vars(provider)))
        github_app.forget_tokens()


class TokenAndGitLabCloneTest(_Case):

    def test_a_token_connection_gives_its_token(self):
        self.saved('github', 'github.com', PAT)
        job = self.enqueued('github.com', 'octo-corp/payments-api')
        result = self.dispatch(job)
        self.assertTrue(result['dispatched'], result)
        self.assertEqual(self.secret_of(job), {'token': PAT})
        _manifest, checkout = self.manifest_and_checkout()
        self.assertEqual(checkout['args'][-2:], ['--username', 'x-access-token'])
        self.assertEqual(self.server.seen, [], 'a token connection mints nothing')

    def test_gitlab_gives_the_connections_secret_as_before(self):
        from services.k8s_scan_job_service import admission_violations
        self.saved('gitlab', GITLAB_HOST, GITLAB_TOKEN)
        job = self.enqueued(GITLAB_HOST, 'secops/demo-service')
        result = self.dispatch(job)
        self.assertTrue(result['dispatched'], result)
        self.assertEqual(self.secret_of(job), {'token': GITLAB_TOKEN})
        manifest, checkout = self.manifest_and_checkout()
        self.assertNotIn('--username', checkout['args'])
        self.assertEqual(admission_violations(manifest), [])

    def test_the_overrides_still_come_first(self):
        from services import scan_runner_service as runner
        self.app_connection()
        job = self.enqueued('github.com', 'octo-corp/payments-api')
        self.set(**{f'CLONE_TOKEN_PROJECT_{self.project.id}': 'project-override'})
        self.assertEqual(runner.clone_credential(db.session, job), 'project-override')
        self.assertEqual(self.server.seen, [])

    def test_the_providers_clone_credential_for_a_token_and_for_gitlab(self):
        from services.integrations import connections
        github_row = self.saved('github', 'github.com', PAT)
        gitlab_row = self.saved('gitlab', GITLAB_HOST, GITLAB_TOKEN)
        for row, expected in ((github_row, PAT), (gitlab_row, GITLAB_TOKEN)):
            with self.subTest(provider=row.provider):
                provider = connections.scm_provider(row)
                self.assertEqual(provider.clone_credential('octo-corp/payments-api'), expected)
                self.assertEqual(provider.clone_credential('octo-corp/payments-api', mint=False), expected)
                self.assertIsNone(provider.last_clone_failure)
        self.assertEqual(self.server.seen, [])


class ProviderWithoutDatabaseTest(_Case):
    """The provider's method on a connection that is not a saved row (the shape the other provider tests use)."""

    def test_an_app_token_for_one_repository(self):
        from services.integrations.scm.github import GitHubScmProvider
        conn = SimpleNamespace(provider='github', id=990, key='990', name='GitHub', host='github.com',
                               edition='cloud', web_url='https://github.com', api_url=self.server.api_url,
                               effective_api_url=self.server.api_url, auth_kind='github_app', app_id=APP_ID,
                               installation_id=INSTALLATION_ID, ca_bundle_pem=None, legacy=False,
                               updated_at=datetime(2026, 10, 4, 9, 0))
        token = GitHubScmProvider(conn, secret=self.pem).clone_credential('octo-corp/payments-api.git')
        self.assertTrue(token.startswith('ghs_'))
        self.assertEqual(self.server.token_requests,
                         [{'repositories': ['payments-api'], 'permissions': {'contents': 'read'}}])
