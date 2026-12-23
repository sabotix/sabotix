"""INTG-03 part D: the runner clones through the host's connection (plan §3.8, Parça D, D9).

- `clone_credential`: project override > portfolio override > the host's connection (`connections.secret_of`; a
  saved row replaces the legacy setting of its host) > `MANUAL_SCAN_CLONE_TOKEN` > anonymous > None. A saved
  connection that is disabled or does not read repositories stops dispatch with its own sentence, without trying
  another credential. A GitHub App connection gives a token minted at dispatch for the one repository
  (`runner_profile`), never the private key; the log viewer (`mint=False`) never mints.
- `checkout_container`: `--username` only when the clone user name is not `oauth2`, so a GitLab manifest is the one
  it was and an older runner image keeps working; the connection's CA bundle is the clone Secret's `ca.pem` and
  `GIT_SSL_CAINFO` points at it; the application pod's proxy variables are copied, except a proxy address with a
  login in it. `admission_violations` stays green with all of it.
- `scan-runner/runner.py checkout --username`: the name git is given, `oauth2` by default.
- `scan-runner/runner.py checkout --auth-scheme bearer` (INTG-07 part C): the token as an `Authorization: Bearer`
  header in git's `GIT_CONFIG_*` environment, scoped to the clone address's origin; `basic` (the default) is the
  askpass of before.
"""
import importlib.util
import logging
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests.integrations.fake_github import app_key
from tests.manual_scan_test_utils import TRIVY_SHA, FakeK8sTransport, ManualScanTestBase, db

ROOT = Path(__file__).resolve().parents[1]
LEGACY_HOST = 'gitlab.example.com'
OTHER_HOST = 'code.other.org'
SAVED_TOKEN = 'glpat-saved-conn'
CA_PEM = '-----BEGIN CERTIFICATE-----\nMIIBINTG03DTESTCA\n-----END CERTIFICATE-----'
DIGEST_IMAGE = 'registry.example:5000/secops/scan-runner:1.0.0@sha256:' + 'a' * 64

_NO_LEGACY_ENV = {'GITLAB_URL': '', 'GITLAB_API_TOKEN': '', 'GITHUB_API_TOKEN': '', 'JIRA_URL': '',
                  'JIRA_API_TOKEN': '', 'AZURE_DEVOPS_TOKEN': ''}
_NO_PROXY_ENV = {name: '' for name in ('HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'NO_PROXY',
                                       'no_proxy')}


class _Case(ManualScanTestBase):

    def setUp(self):
        patcher = patch.dict(os.environ, dict(_NO_LEGACY_ENV, **_NO_PROXY_ENV))
        patcher.start()
        self.addCleanup(patcher.stop)
        super().setUp()
        from services.integrations import github_app
        github_app.forget_tokens()
        self.addCleanup(github_app.forget_tokens)
        self.enable_manual_scans(MANUAL_SCAN_CLONE_TOKEN='',
                                 GITLAB_URL=f'https://{LEGACY_HOST}', GITLAB_API_TOKEN='glpat-legacy-token')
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

    def saved(self, host, *, provider='gitlab', token=SAVED_TOKEN, enabled=True, scm=True, auth_kind=None,
              ca_bundle_pem=None, **extra):
        from models import SystemSetting
        from models.native import NativeIntegrationConnection
        row = NativeIntegrationConnection(
            provider=provider, edition='self_hosted', name=f'{provider} {host}', web_url=f'https://{host}', host=host,
            auth_kind=auth_kind or ('private_token' if provider == 'gitlab' else 'pat'), enabled=enabled,
            scm_enabled=scm, issues_enabled=provider == 'gitlab', ca_bundle_pem=ca_bundle_pem, **extra)
        db.session.add(row)
        db.session.flush()
        row.secret_setting_key = f'INTEGRATION_CONNECTION_{row.id}_SECRET'
        db.session.add(SystemSetting(key=row.secret_setting_key, value=token, is_secret=True))
        db.session.commit()
        return row

    def job(self, host, path='team/app'):
        """A queued job on `host`, written directly (the credential alone; enqueue would check the host)."""
        from models.manual_scan import ManualScanJob
        job = ManualScanJob(environment_id=self.environment.id, project_id=self.project.id,
                            status=ManualScanJob.STATUS_QUEUED, ref='main', commit_sha=TRIVY_SHA,
                            scm_host=host, scm_project_path=path, scm_uri=f'https://{host}/{path}')
        db.session.add(job)
        db.session.commit()
        return job

    def enqueued(self, host, path='team/app'):
        """A job enqueued the way the page does it (host check included), refs read from the fake GitLab."""
        self.environment.source_code_management_uri = f'https://{host}/{path}'
        db.session.commit()
        return self.enqueue(scanners=['Trivy'])

    def credential(self, job, **kwargs):
        from services import scan_runner_service as runner
        return runner.clone_credential(db.session, job, **kwargs)

    def dispatch(self, job):
        from services import scan_runner_service as runner
        return runner.dispatch_job(db.session, job, k8s_client=self.k8s)

    def checkout_of(self):
        (manifest,) = self.transport.jobs.values()
        checkout = manifest['spec']['template']['spec']['initContainers'][0]
        self.assertEqual(checkout['name'], 'checkout')
        return manifest, checkout


class CloneCredentialOrderTest(_Case):

    def test_the_order_with_a_saved_connection(self):
        row = self.saved(OTHER_HOST)
        job = self.job(OTHER_HOST)
        self.set(**{f'CLONE_TOKEN_PROJECT_{self.project.id}': 'project-token',
                    f'CLONE_TOKEN_PRODUCT_{self.portfolio.id}': 'portfolio-token',
                    'MANUAL_SCAN_CLONE_TOKEN': 'legacy-token'})
        self.assertEqual(self.credential(job), 'project-token')
        self.set(**{f'CLONE_TOKEN_PROJECT_{self.project.id}': ''})
        self.assertEqual(self.credential(job), 'portfolio-token')
        self.set(**{f'CLONE_TOKEN_PRODUCT_{self.portfolio.id}': ''})
        self.assertEqual(self.credential(job), SAVED_TOKEN)
        self.set(**{row.secret_setting_key: ''})
        with self.assertLogs('services.scan_runner_service', level='WARNING'):
            self.assertEqual(self.credential(job), 'legacy-token')
        self.set(MANUAL_SCAN_CLONE_TOKEN='')
        self.assertIsNone(self.credential(job))

    def test_a_saved_row_replaces_the_legacy_token_of_its_host(self):
        self.saved(LEGACY_HOST)
        self.assertEqual(self.credential(self.job(LEGACY_HOST)), SAVED_TOKEN)

    def test_the_legacy_connection_gives_the_legacy_token(self):
        self.assertEqual(self.credential(self.job(LEGACY_HOST)), 'glpat-legacy-token')

    def test_a_disabled_or_scm_less_connection_stops_dispatch_with_its_reason(self):
        from services import manual_scan_service as ms
        from services import scan_runner_service as runner
        row = self.saved(OTHER_HOST)
        job = self.enqueued(OTHER_HOST)
        row.enabled = False
        db.session.commit()
        self.set(MANUAL_SCAN_CLONE_TOKEN='legacy-token')
        with self.assertRaises(runner.CloneCredentialError):
            self.credential(job)
        # The log viewer only masks: nothing raised, and no other credential is handed out for that host either.
        self.assertIn(self.credential(job, mint=False), (None, 'legacy-token'))
        result = self.dispatch(job)
        self.assertFalse(result['dispatched'])
        self.assertEqual(job.status, ms.FAILED)
        self.assertIn(f'The connection for {OTHER_HOST} is disabled or does not read repositories', job.error)
        self.assertEqual((self.transport.jobs, self.transport.secrets), ({}, {}))
        row.enabled, row.scm_enabled = True, False
        db.session.commit()
        with self.assertRaises(runner.CloneCredentialError):
            self.credential(self.job(OTHER_HOST))

    def test_a_github_token_connection_gives_its_token(self):
        self.saved('github.com', provider='github', token='github_pat_' + 'p' * 40)
        self.assertEqual(self.credential(self.job('www.github.com', 'acme/app')), 'github_pat_' + 'p' * 40)

    def test_readiness_counts_what_dispatch_would_find(self):
        from services import scan_runner_service as runner
        self.saved(OTHER_HOST)

        def available(host):
            return runner.clone_credential_available(db.session, project_id=self.project.id, scm_host=host,
                                                     scm_project_path='team/app')
        self.assertEqual((available(OTHER_HOST), available(LEGACY_HOST), available('scm.example.org')),
                         (True, True, False))


class GitHubAppRunnerTokenTest(_Case):

    def setUp(self):
        super().setUp()
        self.pem = app_key(label='intg03d')[0]
        self.row = self.saved('github.com', provider='github', auth_kind='github_app', token=self.pem,
                              app_id='1234567', installation_id=78412233)
        self.job_row = self.enqueued('github.com', 'acme/app')

    def stored_pem(self):
        """The key as the connection gives it (`secret_of`): what every cache key is made from."""
        from services.integrations import connections
        return connections.secret_of(self.row)

    def minted(self, token='ghs_INTG03DRUNNERTOKEN0000000000000000', minutes=60):
        from services.integrations.github_app import InstallationToken
        return InstallationToken(token=token, expires_at=datetime.now(timezone.utc) + timedelta(minutes=minutes),
                                 permissions={'contents': 'read'}, repository_selection='selected')

    def test_dispatch_mints_a_token_for_the_one_repository_and_never_hands_out_the_key(self):
        from services import scan_runner_service as runner
        calls = []

        def installation_token(provider, profile, *, margin):
            calls.append((profile, margin))
            return self.minted()
        with patch('services.integrations.scm.github.GitHubScmProvider.installation_token', installation_token):
            token = self.credential(self.job_row)
            result = self.dispatch(self.job_row)
        self.assertEqual(token, 'ghs_INTG03DRUNNERTOKEN0000000000000000')
        (profile, margin), _ = calls
        self.assertEqual((profile.name, profile.permissions, profile.repositories, margin),
                         ('runner', (('contents', 'read'),), ('app',), runner.RUNNER_TOKEN_MIN_LIFETIME_SECONDS))
        self.assertTrue(result['dispatched'], result)
        from services.k8s_scan_job_service import clone_secret_name
        secret = self.transport.secret_data(clone_secret_name(self.job_row.id, self.job_row.attempt))
        self.assertEqual(secret, {'token': 'ghs_INTG03DRUNNERTOKEN0000000000000000'})
        manifest, checkout = self.checkout_of()
        self.assertEqual(checkout['args'][-2:], ['--username', 'x-access-token'])
        key_line = [line for line in self.pem.splitlines() if not line.startswith('-----')][1]
        self.assertNotIn(key_line, repr(manifest) + repr(self.transport.secrets) + str(self.job_row.error))

    def test_a_refused_token_fails_the_attempt_with_a_sentence(self):
        from services import manual_scan_service as ms
        from services.integrations.errors import IntegrationFailure
        from services.integrations.scm.github import GitHubCallError

        def refused(provider, profile, *, margin):
            raise GitHubCallError(IntegrationFailure('The Installation ID does not belong to this App (reference '
                                                     'abc123def456).', error_class='target_missing'))
        self.set(MANUAL_SCAN_CLONE_TOKEN='a-gitlab-token-that-must-not-go-to-github')
        with patch('services.integrations.scm.github.GitHubScmProvider.installation_token', refused):
            result = self.dispatch(self.job_row)
        self.assertFalse(result['dispatched'])
        self.assertEqual(self.job_row.status, ms.FAILED)
        self.assertIn('GitHub did not give a clone token for github.com', self.job_row.error)
        self.assertIn('reference abc123def456', self.job_row.error)
        self.assertEqual(self.transport.secrets, {})

    def test_the_log_viewer_never_mints(self):
        from services.integrations import github_app

        def never(*args, **kwargs):
            raise AssertionError('the log viewer minted a token')
        with patch('services.integrations.scm.github.GitHubScmProvider.installation_token', never):
            self.assertIsNone(self.credential(self.job_row, mint=False))
            key = github_app.cache_key(self.row, self.stored_pem(), github_app.runner_profile('acme/app'))
            github_app.keep_token(key, self.minted(minutes=3))
            self.assertEqual(self.credential(self.job_row, mint=False), 'ghs_INTG03DRUNNERTOKEN0000000000000000')

    def test_a_cached_token_is_reused_only_with_enough_life_left(self):
        from services.integrations import github_app
        key = github_app.cache_key(self.row, self.stored_pem(), github_app.runner_profile('acme/app'))
        github_app.keep_token(key, self.minted('ghs_OLDTOKEN000000000000000000000', minutes=20))
        mints = []

        def mint(provider, http, app, profile, steps=None):
            mints.append(profile.repositories)
            return self.minted(), None
        with patch('services.integrations.scm.github.GitHubScmProvider._mint', mint):
            # 20 minutes left is too little for a clone: a new token.
            self.assertEqual(self.credential(self.job_row), 'ghs_INTG03DRUNNERTOKEN0000000000000000')
            github_app.keep_token(key, self.minted('ghs_FRESHENOUGH0000000000000000000', minutes=55))
            # 55 minutes left: this process's token is reused, nothing is minted.
            self.assertEqual(self.credential(self.job_row), 'ghs_FRESHENOUGH0000000000000000000')
        self.assertEqual(mints, [('app',)])

    def test_readiness_counts_the_key_without_a_request(self):
        from services import scan_runner_service as runner

        def never(*args, **kwargs):
            raise AssertionError('readiness minted a token')
        with patch('services.integrations.scm.github.GitHubScmProvider.installation_token', never):
            self.assertTrue(runner.clone_credential_available(
                db.session, project_id=self.project.id, scm_host='github.com', scm_project_path='acme/app'))


class ManifestTest(_Case):

    def test_a_gitlab_job_has_the_manifest_it_had(self):
        result = self.dispatch(self.enqueued(LEGACY_HOST, 'secops/demo-service'))
        self.assertTrue(result['dispatched'], result)
        manifest, checkout = self.checkout_of()
        self.assertNotIn('--username', checkout['args'])
        self.assertEqual(checkout['env'], [{'name': 'HOME', 'value': '/tmp'}])
        from services.k8s_scan_job_service import admission_violations
        self.assertEqual(admission_violations(manifest), [])

    def test_username_only_outside_oauth2(self):
        from services import k8s_scan_job_service as k8s
        for username, flag in ((None, None), ('oauth2', None), ('x-access-token', 'x-access-token')):
            with self.subTest(username=username):
                args = k8s.checkout_container(SimpleNamespace(id=7, attempt=1), image=DIGEST_IMAGE,
                                              scm_uri='https://github.com/acme/app', ref='main',
                                              commit_sha=TRIVY_SHA, clone_username=username)['args']
                self.assertEqual(args[args.index('--username') + 1] if '--username' in args else None, flag)

    def test_the_connections_ca_is_the_secrets_ca_pem_and_git_reads_it(self):
        from services import k8s_scan_job_service as k8s
        self.saved(OTHER_HOST, ca_bundle_pem=CA_PEM)
        job = self.enqueued(OTHER_HOST)
        result = self.dispatch(job)
        self.assertTrue(result['dispatched'], result)
        secret = self.transport.secret_data(k8s.clone_secret_name(job.id, job.attempt))
        self.assertEqual(secret, {'token': SAVED_TOKEN, 'ca.pem': CA_PEM + '\n'})
        manifest, checkout = self.checkout_of()
        self.assertIn({'name': 'GIT_SSL_CAINFO', 'value': f'{k8s.CLONE_SECRET_MOUNT_PATH}/ca.pem'}, checkout['env'])
        self.assertNotIn('--username', checkout['args'])
        self.assertEqual(k8s.admission_violations(manifest), [])
        # Anonymous clone of a CA'd host: the CA without a token.
        self.assertEqual(k8s.clone_secret_data('', ca_pem=CA_PEM), {'ca.pem': CA_PEM + '\n'})

    def test_the_proxy_is_copied_but_never_with_a_login(self):
        from services import k8s_scan_job_service as k8s
        environ = {'HTTPS_PROXY': 'http://proxy.corp.example:3128', 'NO_PROXY': '.svc,.cluster.local,10.0.0.0/8',
                   'http_proxy': 'http://proxy.corp.example:3128', 'HTTP_PROXY': 'http://user:Pr0xyS3cret@proxy:3128',
                   'https_proxy': 'squid:Pr0xyS3cret@proxy:3128', 'no_proxy': ''}
        with self.assertLogs('services.k8s_scan_job_service', level='WARNING') as logs:
            entries = k8s.proxy_environment(environ)
        self.assertEqual(entries, [{'name': 'HTTPS_PROXY', 'value': 'http://proxy.corp.example:3128'},
                                   {'name': 'http_proxy', 'value': 'http://proxy.corp.example:3128'},
                                   {'name': 'NO_PROXY', 'value': '.svc,.cluster.local,10.0.0.0/8'}])
        self.assertEqual(len(logs.output), 2)
        self.assertNotIn('Pr0xyS3cret', '\n'.join(logs.output))
        self.assertIn('https_proxy', '\n'.join(logs.output))

        job = self.enqueued(LEGACY_HOST)
        with patch.dict(os.environ, environ):
            with self.assertLogs('services.k8s_scan_job_service', level='WARNING'):
                result = self.dispatch(job)
        self.assertTrue(result['dispatched'], result)
        manifest, checkout = self.checkout_of()
        self.assertEqual(checkout['env'][1:], entries)
        self.assertNotIn('Pr0xyS3cret', repr(manifest))
        self.assertEqual(k8s.admission_violations(manifest), [])
        # Only the checkout container clones: the scanners and the uploader get no proxy.
        pod = manifest['spec']['template']['spec']
        for container in pod['initContainers'][1:] + pod['containers']:
            self.assertFalse({entry['name'] for entry in container.get('env') or []} & set(k8s.PROXY_VARIABLES))


class RunnerUsernameTest(unittest.TestCase):

    def runner(self):
        spec = importlib.util.spec_from_file_location('scan_runner_intg03d', ROOT / 'scan-runner' / 'runner.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def checkout(self, *extra):
        module = self.runner()
        answers = []
        real_run = subprocess.run       # `module.subprocess` is this same module: patched below

        def fake_run(argv, env=None, **kwargs):
            if argv[:2] == ['git', 'clone']:
                for prompt in ("Username for 'https://github.com': ", "Password for 'https://x@github.com': "):
                    answers.append(real_run(['sh', env['GIT_ASKPASS'], prompt], env=env, capture_output=True,
                                            text=True, check=True).stdout.strip())
            return SimpleNamespace(returncode=0)
        with tempfile.TemporaryDirectory() as workdir:
            token_file = Path(workdir) / 'token'
            token_file.write_text('ghs_RUNNERTOKEN\n', encoding='utf-8')
            with patch.object(module.subprocess, 'run', fake_run):
                rc = module.checkout(['--uri', 'https://github.com/acme/app', '--ref', 'main', '--commit',
                                      TRIVY_SHA, '--destination', str(Path(workdir) / 'src'), '--credential-file',
                                      str(token_file), *extra])
        self.assertEqual(rc, 0)
        return answers

    def test_oauth2_by_default(self):
        self.assertEqual(self.checkout(), ['oauth2', 'ghs_RUNNERTOKEN'])

    def test_the_given_name(self):
        self.assertEqual(self.checkout('--username', 'x-access-token'), ['x-access-token', 'ghs_RUNNERTOKEN'])

    def test_a_name_with_a_space_is_refused(self):
        with self.assertRaises(SystemExit):
            self.checkout('--username', 'x access')


class RunnerAnonymousCloneTest(unittest.TestCase):
    """INTG-03-F2: an anonymous clone has no token. `clone_secret_data` leaves the `token` key out, so the file the
    Job's `--credential-file` names is not in the mounted Secret. A missing file is an empty token, and an empty
    token means no askpass at all (git asks nothing of a public repository).

    MS-PUBLIC-01 review (finding 2): only when the Job also says `--anonymous`. Without the flag a missing or empty
    token is a broken credential mount and nothing is cloned."""

    def runner(self):
        spec = importlib.util.spec_from_file_location('scan_runner_intg03f2', ROOT / 'scan-runner' / 'runner.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def checkout(self, *extra, token_text=None):
        """Runs `checkout` with fake git. `token_text=None`: the credential file does not exist."""
        module = self.runner()
        runs = []

        def fake_run(argv, env=None, **kwargs):
            runs.append((list(argv), dict(env or {})))
            return SimpleNamespace(returncode=0)
        with tempfile.TemporaryDirectory() as workdir:
            token_file = Path(workdir) / 'token'
            if token_text is not None:
                token_file.write_text(token_text, encoding='utf-8')
            with patch.object(module.subprocess, 'run', fake_run):
                rc = module.checkout(['--uri', 'https://github.com/octocat/Hello-World', '--ref', 'master',
                                      '--commit', TRIVY_SHA, '--destination', str(Path(workdir) / 'src'),
                                      '--credential-file', str(token_file), *extra])
        return rc, runs

    def test_a_missing_credential_file_is_an_anonymous_clone(self):
        rc, runs = self.checkout('--anonymous')
        self.assertEqual(rc, 0)
        self.assertEqual([argv[:2] for argv, _env in runs], [['git', 'clone'], ['git', '-C']])
        for _argv, env in runs:
            self.assertNotIn('GIT_ASKPASS', env)
            self.assertNotIn('SCAN_RUNNER_TOKEN', env)
            self.assertEqual(env['GIT_TERMINAL_PROMPT'], '0')

    def test_an_empty_credential_file_is_the_same(self):
        rc, runs = self.checkout('--anonymous', token_text='\n')
        self.assertEqual(rc, 0)
        self.assertNotIn('GIT_ASKPASS', runs[0][1])

    def test_without_the_flag_a_missing_or_empty_token_clones_nothing(self):
        for token_text in (None, '\n'):
            with self.subTest(token_text=token_text):
                rc, runs = self.checkout('--username', 'x-access-token', token_text=token_text)
                self.assertEqual(rc, 2)
                self.assertEqual(runs, [])

    def test_a_token_still_goes_through_the_askpass(self):
        _rc, runs = self.checkout(token_text='ghs_RUNNERTOKEN\n')
        self.assertTrue(runs[0][1]['GIT_ASKPASS'])
        self.assertEqual(runs[0][1]['SCAN_RUNNER_TOKEN'], 'ghs_RUNNERTOKEN')

    def test_a_directory_in_place_of_the_file_is_still_an_error(self):
        """Only a missing file is anonymous: an unreadable one is a broken Secret mount, not a public repository."""
        module = self.runner()
        with tempfile.TemporaryDirectory() as workdir:
            with self.assertRaises(OSError):
                module.checkout(['--uri', 'https://github.com/octocat/Hello-World', '--ref', 'master', '--commit',
                                 TRIVY_SHA, '--destination', str(Path(workdir) / 'src'), '--credential-file',
                                 workdir])

    def test_bearer_without_a_token_file_is_refused(self):
        with self.assertRaises(SystemExit):
            self.checkout('--auth-scheme', 'bearer')


ADO_CLONE_URI = 'https://dev.azure.com/fabrikam/Payments/_git/payments-api'
BEARER_TOKEN = 'eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.' + 'R' * 1200 + '.INTG07Crunner'


class RunnerAuthSchemeTest(unittest.TestCase):
    """INTG-07 part C (D12): `checkout --auth-scheme bearer` sends the token as an `Authorization: Bearer` header
    through git's `GIT_CONFIG_*` environment (git >= 2.31), scoped to the clone address's origin: no askpass, nothing
    on a command line or in `.git/config`. `basic`, the default, is the askpass of before."""

    def runner(self):
        spec = importlib.util.spec_from_file_location('scan_runner_intg07c', ROOT / 'scan-runner' / 'runner.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def checkout(self, *extra, token=BEARER_TOKEN, uri=ADO_CLONE_URI):
        module = self.runner()
        runs = []

        def fake_run(argv, env=None, **kwargs):
            runs.append((list(argv), dict(env or {})))
            return SimpleNamespace(returncode=0)
        with tempfile.TemporaryDirectory() as workdir:
            token_file = Path(workdir) / 'token'
            token_file.write_text(token + '\n', encoding='utf-8')
            with patch.object(module.subprocess, 'run', fake_run):
                rc = module.checkout(['--uri', uri, '--ref', 'main', '--commit', TRIVY_SHA, '--destination',
                                      str(Path(workdir) / 'src'), '--credential-file', str(token_file), *extra])
        self.assertEqual(rc, 0)
        return runs

    def test_bearer_is_a_header_in_gits_environment(self):
        runs = self.checkout('--auth-scheme', 'bearer')
        self.assertEqual([argv[:2] for argv, _env in runs], [['git', 'clone'], ['git', '-C']])
        for argv, env in runs:
            self.assertNotIn(BEARER_TOKEN, ' '.join(argv))
            self.assertNotIn('GIT_ASKPASS', env)
            self.assertNotIn('SCAN_RUNNER_TOKEN', env)
            self.assertEqual(env['GIT_TERMINAL_PROMPT'], '0')
            self.assertEqual(env['GIT_CONFIG_COUNT'], '1')
            self.assertEqual(env['GIT_CONFIG_KEY_0'], 'http.https://dev.azure.com/.extraheader')
            self.assertEqual(env['GIT_CONFIG_VALUE_0'], f'Authorization: Bearer {BEARER_TOKEN}')

    def test_the_header_is_scoped_to_the_address_port_included(self):
        runs = self.checkout('--auth-scheme', 'bearer', uri='https://ado.corp.example:8443/tfs/Default/P/_git/r')
        self.assertEqual(runs[0][1]['GIT_CONFIG_KEY_0'], 'http.https://ado.corp.example:8443/.extraheader')

    def test_basic_is_the_default_and_the_askpass_of_before(self):
        for extra in ((), ('--auth-scheme', 'basic')):
            with self.subTest(extra=extra):
                runs = self.checkout(*extra, '--username', 'pat', token='pat-token-value')
                env = runs[0][1]
                self.assertTrue(env['GIT_ASKPASS'])
                self.assertEqual((env['SCAN_RUNNER_TOKEN'], env['SCAN_RUNNER_USERNAME']), ('pat-token-value', 'pat'))
                self.assertNotIn('GIT_CONFIG_KEY_0', env)

    def test_an_unknown_scheme_an_empty_token_or_a_token_with_a_line_break_is_refused(self):
        with self.assertRaises(SystemExit):
            self.checkout('--auth-scheme', 'digest')
        with self.assertRaises(SystemExit):
            self.checkout('--auth-scheme', 'bearer', token='')
        with self.assertRaises(SystemExit):
            self.checkout('--auth-scheme', 'bearer', token='abc\r\nX-Injected: 1')
        with self.assertRaises(SystemExit):
            self.checkout('--auth-scheme', 'bearer', uri='ssh://git@dev.azure.com/v3/fabrikam/Payments/payments-api')

    def test_git_reads_the_header_from_its_environment(self):
        """The real git on this machine (>= 2.31) reads `GIT_CONFIG_*` and matches the header to the clone address
        and to nothing else."""
        import shutil
        if shutil.which('git') is None:
            self.skipTest('no git')
        runs = self.checkout('--auth-scheme', 'bearer')
        env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
        env.update({k: v for k, v in runs[0][1].items() if k.startswith('GIT_CONFIG')})
        env.update(GIT_CONFIG_NOSYSTEM='1', HOME=tempfile.gettempdir())

        def header_for(url):
            return subprocess.run(['git', 'config', '--get-urlmatch', 'http.extraheader', url], env=env,
                                  capture_output=True, text=True).stdout.strip()
        self.assertEqual(header_for(ADO_CLONE_URI), f'Authorization: Bearer {BEARER_TOKEN}')
        self.assertEqual(header_for('https://evil.example/fabrikam/_git/x'), '')


if __name__ == '__main__':
    logging.basicConfig()
    unittest.main()
