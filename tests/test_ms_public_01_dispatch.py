"""MS-PUBLIC-01 part A: the dispatch gate of a job that froze a tokenless clone (`clone_anonymous`).

What this file pins (plan 3.2 "Token sızıntısı kapısı", 3.3, part A acceptance):

* a tokenless job never receives any token, on the direct Kubernetes path (the clone Secret and every Secret of the
  attempt) and in the pull runner's job answer, although `CLONE_TOKEN_PROJECT_*`, `CLONE_TOKEN_PRODUCT_*` and
  `MANUAL_SCAN_CLONE_TOKEN` are all set, and even when a caller hands `dispatch_job` a token; a job with a connection
  on the same installation still gets its token (the fixture's tokens are live);
* the checkout uses no user name and no CA, and clones the host's own constant address;
* the switch turned off, or the host no longer listed, between the queue and the dispatch: the job ends (dead letter,
  slot freed) with the fixed sentence on both paths;
* a failed tokenless checkout is dead-lettered without its retry (S7); any other failure keeps it;
* the review of 2026-12-22: the checkout of a tokenless job, and of no other, carries `--anonymous` (finding 2); its
  Trivy step gets an empty `--config` and its Grype and Syft steps run from the workspace root, while every other job's
  steps are what they were (finding 3); a connection saved for the host after the queue ends the job at the dispatch
  gate, the issues-only legacy GitHub token does not (finding 5); the log of a tokenless job is masked without reading
  the clone credential order (finding 9).

Nothing is asked of github.com: the anonymous client's two reads are replaced at enqueue.
"""
import json
import os
import sys
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import SystemSetting, db
from models.manual_scan import ManualScanActiveSlot, ManualScanJob, ManualScanTask
from models.native import NativeEnvironment
from services import k8s_scan_job_service as k8s
from services import manual_scan_scm_service as scm
from services import manual_scan_service as ms
from services import runner_protocol as protocol
from services import scan_diagnostics_service as diagnostics
from services import scan_runner_registry as registry
from services import scan_runner_service as runner
from services.integrations import connections
from tests.manual_scan_test_utils import ENABLED_SETTINGS, FakeK8sTransport, ManualScanTestBase
from utils.audit import system_actor
from utils.errors import LocalizedError

SHA = 'c' * 40
GITHUB_URI = 'https://github.com/OWASP/NodeGoat'
PUBLIC_ON = {'MANUAL_SCAN_PUBLIC_CLONE_ENABLED': 'true'}
GLOBAL_TOKEN = ENABLED_SETTINGS['MANUAL_SCAN_CLONE_TOKEN']
PROJECT_TOKEN = 'project-override-token-0123456789'
PRODUCT_TOKEN = 'product-override-token-0123456789'
CALLER_TOKEN = 'caller-given-token-0123456789'
TOKENS = (GLOBAL_TOKEN, PROJECT_TOKEN, PRODUCT_TOKEN, CALLER_TOKEN)
RUNNER_MODE = {'MANUAL_SCAN_DISPATCH_MODE': 'runner', 'MANUAL_SCAN_NAMESPACE': '',
               'MANUAL_SCAN_CALLBACK_BASE_URL': ''}


class _Base(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(**PUBLIC_ON)
        self.put(f'CLONE_TOKEN_PROJECT_{self.project.id}', PROJECT_TOKEN)
        self.put(f'CLONE_TOKEN_PRODUCT_{self.portfolio.id}', PRODUCT_TOKEN)
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)
        self._environments = 0

    def put(self, key, value):
        row = db.session.get(SystemSetting, key)
        if row is None:
            db.session.add(SystemSetting(key=key, value=value, is_secret=True))
        else:
            row.value = value
        db.session.commit()

    def new_environment(self, uri=GITHUB_URI):
        self._environments += 1
        environment = NativeEnvironment(name=f'Public {self._environments}', product_id=self.project.id,
                                        source_code_management_uri=uri)
        db.session.add(environment)
        db.session.commit()
        return environment

    def anonymous_job(self, uri=GITHUB_URI, **kwargs):
        with patch.object(scm.PublicScmClient, 'resolve_ref', return_value=SHA), \
                patch.object(scm.PublicScmClient, 'list_repository_tree', return_value=(['package-lock.json'], False)):
            job = self.enqueue(environment=self.new_environment(uri), **kwargs)
        self.assertTrue(ms.clone_is_anonymous(job))
        return job

    def fresh(self, job_id):
        db.session.expire_all()
        return db.session.get(ManualScanJob, job_id)

    def save_github_connection(self, *, enabled=True):
        from models.native import NativeIntegrationConnection
        row = NativeIntegrationConnection(provider='github', edition='cloud', name='GitHub', web_url='https://github.com',
                                          api_url='https://api.github.com', host='github.com', auth_kind='pat',
                                          enabled=enabled, scm_enabled=True, issues_enabled=False,
                                          ca_bundle_pem='-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----')
        db.session.add(row)
        db.session.flush()
        row.secret_setting_key = f'INTEGRATION_CONNECTION_{row.id}_SECRET'
        db.session.add(SystemSetting(key=row.secret_setting_key, value='ghp_' + 'e' * 36, is_secret=True))
        db.session.commit()
        return row

    def decoded_secrets(self):
        return {name: self.transport.secret_data(name) for name in self.transport.secrets}

    def checkout_args(self, job):
        body = self.transport.jobs[k8s.job_name(job.id, job.attempt)]
        containers = body['spec']['template']['spec'].get('initContainers') or []
        return next(container['args'] for container in containers if container['name'] == 'checkout')


class DirectPathTestCase(_Base):

    def test_a_tokenless_job_gets_no_token_of_any_kind(self):
        job = self.anonymous_job()
        result = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        self.assertTrue(result['dispatched'], result)
        job = self.fresh(job.id)
        clone = self.transport.secret_data(k8s.clone_secret_name(job.id, job.attempt))
        self.assertNotIn(k8s.CLONE_TOKEN_KEY, clone)
        self.assertEqual(clone, {})                          # no token and no CA either
        everything = json.dumps(self.decoded_secrets()) + json.dumps(self.transport.jobs)
        for token in TOKENS:
            self.assertNotIn(token, everything)
        args = self.checkout_args(job)
        self.assertEqual(args[args.index('--uri') + 1], 'https://github.com/OWASP/NodeGoat.git')
        self.assertNotIn('--username', args)
        self.assertNotIn('--auth-scheme', args)
        # Review finding 2: the runner is told by name, last; an image that does not know the flag refuses the step.
        self.assertEqual(args[-3:], ['--depth', '1', k8s.CLONE_ANONYMOUS_FLAG])
        self.assertEqual(k8s.CLONE_ANONYMOUS_FLAG, '--anonymous')

    def test_a_token_the_caller_hands_over_is_dropped(self):
        job = self.anonymous_job()
        result = runner.dispatch_job(db.session, job, k8s_client=self.k8s, clone_token=CALLER_TOKEN,
                                     clone_auth_scheme='bearer')
        self.assertTrue(result['dispatched'], result)
        self.assertNotIn(CALLER_TOKEN, json.dumps(self.decoded_secrets()))
        self.assertNotIn('--auth-scheme', self.checkout_args(self.fresh(job.id)))

    def test_the_credential_order_is_not_read(self):
        job = self.anonymous_job()
        with patch.object(runner, 'clone_credential_and_scheme', side_effect=AssertionError('read')), \
                patch.object(runner, '_resolve_clone_credential', side_effect=AssertionError('read')):
            prepared = runner.prepare_dispatch(db.session, job, k8s_client=self.k8s)
        self.assertIsInstance(prepared, runner.PreparedDispatch)
        self.assertIsNone(prepared.clone_token)
        self.assertIsNone(prepared.clone_auth_scheme)
        db.session.rollback()

    def test_a_job_with_a_connection_still_gets_its_token(self):
        job = self.enqueue(environment=self.new_environment('https://gitlab.example.com/secops/other'))
        self.assertFalse(ms.clone_is_anonymous(job))
        self.assertTrue(runner.dispatch_job(db.session, job, k8s_client=self.k8s)['dispatched'])
        clone = self.transport.secret_data(k8s.clone_secret_name(job.id, 1))
        self.assertEqual(clone[k8s.CLONE_TOKEN_KEY], PROJECT_TOKEN)
        # Its arguments are the ones they were: nothing of the tokenless path (the flag is a tokenless job's alone).
        args = self.checkout_args(self.fresh(job.id))
        self.assertNotIn(k8s.CLONE_ANONYMOUS_FLAG, args)
        self.assertEqual(args[-2:], ['--depth', '1'])

    def test_an_alias_host_clones_the_main_hosts_address(self):
        job = self.anonymous_job('https://www.github.com/OWASP/NodeGoat')
        self.assertEqual(job.scm_host, 'www.github.com')
        self.assertEqual(runner.clone_options(job),
                         {'username': None, 'ca_pem': None, 'uri': 'https://github.com/OWASP/NodeGoat.git'})

    def test_a_connection_saved_after_the_queue_lends_nothing_and_ends_the_job(self):
        """Review finding 5: the three conditions of the queue are asked again at the dispatch. The job gets nothing of
        the connection (no CA, no token) and is not cloned without a token either: it ends."""
        job = self.anonymous_job()
        self.save_github_connection()
        self.assertEqual(runner.clone_options(job)['ca_pem'], None)
        result = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        self.assertFalse(result['dispatched'])
        self.assertEqual(result['reason'], 'github.com has a connection now, so this scan was not cloned without a '
                                           'token: run the scan again.')
        job = self.fresh(job.id)
        self.assertEqual(job.status, ms.DEAD_LETTER)
        self.assertEqual(job.error_i18n['msgid'], ms.PUBLIC_CLONE_HOST_HAS_CONNECTION)
        self.assertEqual((self.transport.jobs, self.transport.secrets), ({}, {}))
        self.assertNotIn('ghp_' + 'e' * 36, json.dumps(self.decoded_secrets()))

    def test_a_disabled_connection_saved_after_the_queue_ends_the_job_too(self):
        job = self.anonymous_job()
        self.save_github_connection(enabled=False)
        self.assertFalse(runner.dispatch_job(db.session, job, k8s_client=self.k8s)['dispatched'])
        self.assertEqual(self.fresh(job.id).error_i18n['msgid'], ms.PUBLIC_CLONE_HOST_HAS_CONNECTION)

    def test_an_alias_host_is_ended_by_the_main_hosts_connection(self):
        job = self.anonymous_job('https://www.github.com/OWASP/NodeGoat')
        self.save_github_connection()
        self.assertEqual(ms.anonymous_clone_refusal(job, ms.get_settings()).msgid,
                         ms.PUBLIC_CLONE_HOST_HAS_CONNECTION)

    def test_the_issues_only_legacy_github_token_still_does_not_stand_in_the_way(self):
        job = self.anonymous_job()
        self.enable_manual_scans(GITHUB_API_TOKEN='ghp_' + 'f' * 36, **PUBLIC_ON)
        self.assertIsNone(ms.anonymous_clone_refusal(job, ms.get_settings()))
        self.assertTrue(runner.dispatch_job(db.session, job, k8s_client=self.k8s)['dispatched'])
        self.assertNotIn('ghp_' + 'f' * 36, json.dumps(self.decoded_secrets()) + json.dumps(self.transport.jobs))

    def test_a_retry_after_a_connection_was_saved_is_refused_again(self):
        """A person's Retry of an ended tokenless job comes back to the same gate."""
        job = self.anonymous_job()
        self.save_github_connection()
        runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        job = self.fresh(job.id)
        self.assertEqual(job.status, ms.DEAD_LETTER)
        self.assertEqual(ms.anonymous_clone_refusal(job, ms.get_settings()).msgid,
                         ms.PUBLIC_CLONE_HOST_HAS_CONNECTION)

    # -- review finding 3: a repository cloned without a token gives no scanner its configuration ------------------

    def scanner_containers(self, job):
        body = self.transport.jobs[k8s.job_name(job.id, job.attempt)]
        containers = body['spec']['template']['spec'].get('initContainers') or []
        return [container for container in containers if container['name'].startswith('scanner-')]

    def test_trivy_gets_an_empty_config_on_a_tokenless_job_only(self):
        job = self.anonymous_job()
        settings = ms.get_settings()
        report = '/workspace/.reports/trivy.json'
        tokenless = k8s._trivy_argv(report, [], settings, job)
        named = SimpleNamespace(id=job.id, kind=job.kind, attempt=job.attempt, tasks=list(job.tasks),
                                scope_snapshot=job.scope_snapshot,
                                config_snapshot={key: value for key, value in job.config_snapshot.items()
                                                 if key != ms.CLONE_ANONYMOUS_KEY})
        with_connection = k8s._trivy_argv(report, [], settings, named)
        self.assertNotIn('--config', with_connection)       # the feed is off: a job with a connection is unchanged
        at = tokenless.index('--config')
        self.assertEqual(tokenless[at:at + 2], ['--config', '/dev/null'])
        self.assertEqual(tokenless[:at] + tokenless[at + 2:], with_connection)

    def test_the_dispatched_trivy_step_carries_it(self):
        job = self.anonymous_job()
        self.assertTrue(runner.dispatch_job(db.session, job, k8s_client=self.k8s)['dispatched'])
        trivy = [c for c in self.scanner_containers(self.fresh(job.id)) if c['name'] == 'scanner-trivy']
        self.assertEqual(len(trivy), 1)
        args = trivy[0]['args']
        self.assertEqual(args[args.index('--config') + 1], k8s.TRIVY_EMPTY_CONFIG)
        self.assertEqual(trivy[0]['workingDir'], k8s.SOURCE_PATH)       # `.trivyignore` is still read from there

    def test_grype_and_syft_run_outside_the_repository_on_a_tokenless_job_only(self):
        tokenless = SimpleNamespace(kind=ms.JOB_KIND_REPOSITORY, config_snapshot={ms.CLONE_ANONYMOUS_KEY: True})
        with_connection = SimpleNamespace(kind=ms.JOB_KIND_REPOSITORY, config_snapshot={})
        self.assertEqual(k8s.CWD_CONFIG_SCANNERS, {'Grype', 'Syft'})
        for scanner in sorted(k8s.CWD_CONFIG_SCANNERS):
            self.assertEqual(k8s.scanner_working_dir(scanner, tokenless), '/workspace', scanner)
            self.assertEqual(k8s.scanner_working_dir(scanner, with_connection), '/workspace/src', scanner)
        for scanner in ('Trivy', 'Trivy Image', 'Semgrep', 'Gitleaks', 'OSV-Scanner', 'Dependency-Check'):
            self.assertEqual(k8s.scanner_working_dir(scanner, tokenless), '/workspace/src', scanner)
            self.assertEqual(k8s.scanner_working_dir(scanner, with_connection), '/workspace/src', scanner)
        # Neither scanner is given a path relative to its working directory.
        for argv in (k8s._grype_argv('/workspace/.reports/grype.json', [], None, tokenless),
                     k8s._syft_argv('/workspace/.reports/syft.json', ['app'], None, tokenless)):
            self.assertTrue(argv[0].startswith('dir:/workspace/src'), argv)
            self.assertTrue(all('/workspace/.reports/' in arg for arg in argv if arg.endswith('.json')), argv)

    # -- review finding 9: the log of a tokenless job is masked without the clone credential order --------------------

    def test_log_masking_reads_no_clone_credential_for_a_tokenless_job(self):
        from services import scan_log_service
        job = self.anonymous_job()
        with patch.object(scan_log_service, 'clone_credential', side_effect=AssertionError('read')):
            secrets = scan_log_service._masking_secrets(db.session, job, ms.get_settings())
        for token in TOKENS:
            self.assertNotIn(token, secrets)

    def test_log_masking_still_reads_it_for_a_job_with_a_connection(self):
        from services import scan_log_service
        job = self.enqueue(environment=self.new_environment('https://gitlab.example.com/secops/masked'))
        self.assertIn(PROJECT_TOKEN, scan_log_service._masking_secrets(db.session, job, ms.get_settings()))


class RunnerPathTestCase(_Base):

    def info(self):
        return {'name': 'test-runner', 'version': '0.1.0', 'executor': 'in-process', 'contract': 2,
                'features': {'scanners': {'Trivy': '1.0'}, 'scanner_data': 'none'}}

    def ask(self):
        _, raw = registry.create_runner(name='runner-public', actor=system_actor('test'))
        return self.client.post(f'{protocol.API_PREFIX}{protocol.PATH_REQUEST_JOB}',
                                json={'token': raw, 'system_id': 'host-1', 'info': self.info()})

    def test_the_job_answer_carries_no_token(self):
        self.enable_manual_scans(**dict(RUNNER_MODE, **PUBLIC_ON))
        job = self.anonymous_job()
        response = self.ask()
        self.assertEqual(response.status_code, 201)
        body = response.get_json()
        self.assertEqual(body['id'], job.id)
        credentials = {c[protocol.CREDENTIAL_NAME]: c for c in body['credentials']}
        self.assertNotIn(k8s.CLONE_TOKEN_KEY, credentials['clone'][protocol.CREDENTIAL_FILES])
        # Review findings 1 and 2: the answer still names the `clone` credential for the checkout (with no token), which
        # is why the runner's address guard asks for the token and not for the name; and the step says `--anonymous`.
        checkout = next(step for step in body['steps'] if step[protocol.STEP_COMMAND] == protocol.COMMAND_CHECKOUT)
        self.assertEqual(checkout[protocol.STEP_CREDENTIALS], [protocol.CREDENTIAL_CLONE])
        self.assertEqual(checkout[protocol.STEP_ARGS][-1], k8s.CLONE_ANONYMOUS_FLAG)
        text = json.dumps(body)
        for token in TOKENS:
            self.assertNotIn(token, text)
        self.assertIn('https://github.com/OWASP/NodeGoat.git', text)

    def test_the_switch_turned_off_ends_the_job_and_hands_out_nothing(self):
        self.enable_manual_scans(**dict(RUNNER_MODE, **PUBLIC_ON))
        job = self.anonymous_job()
        self.enable_manual_scans(**dict(RUNNER_MODE, MANUAL_SCAN_PUBLIC_CLONE_ENABLED='false'))
        response = self.ask()
        self.assertEqual(response.status_code, 204)
        job = self.fresh(job.id)
        self.assertEqual(job.status, ms.DEAD_LETTER)
        self.assertEqual(job.error_i18n['msgid'], ms.PUBLIC_CLONE_TURNED_OFF)
        self.assertIsNone(db.session.get(ManualScanActiveSlot, job.environment_id))


class DispatchRefusalTestCase(_Base):

    def ended(self, job, result):
        job = self.fresh(job.id)
        self.assertFalse(result['dispatched'])
        self.assertEqual(job.status, ms.DEAD_LETTER)
        self.assertIsNone(db.session.get(ManualScanActiveSlot, job.environment_id))
        self.assertEqual(self.transport.jobs, {})
        self.assertEqual(self.transport.secrets, {})
        self.assertTrue(all(task.status == ManualScanTask.STATUS_FAILED for task in job.tasks))
        return job

    def test_the_switch_turned_off_before_the_dispatch(self):
        job = self.anonymous_job()
        self.enable_manual_scans(MANUAL_SCAN_PUBLIC_CLONE_ENABLED='false')
        result = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        job = self.ended(job, result)
        self.assertEqual(result['reason'], 'Scanning public repositories without a token was turned off before this '
                                           'scan started.')
        self.assertEqual(job.error_i18n['msgid'], ms.PUBLIC_CLONE_TURNED_OFF)

    def test_a_host_no_longer_listed(self):
        job = self.anonymous_job()
        hosts = {'gitlab.com': connections.PUBLIC_SCAN_HOSTS['gitlab.com']}
        with patch.dict(connections.PUBLIC_SCAN_HOSTS, hosts, clear=True):
            result = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        job = self.ended(job, result)
        self.assertEqual(job.error_i18n['msgid'], ms.PUBLIC_CLONE_HOST_NOT_LISTED)

    def test_a_frozen_build_sandbox_is_refused(self):
        job = self.anonymous_job()
        job.config_snapshot = dict(job.config_snapshot, scanners=['Dependency-Check'])
        db.session.commit()
        self.assertEqual(ms.anonymous_clone_refusal(job, ms.get_settings()).msgid, ms.PUBLIC_CLONE_NO_BUILD)


class CloneFailureTestCase(_Base):
    """S7: a tokenless clone that failed is not retried."""

    def failed(self, job, container='checkout'):
        job.status = ms.FAILED
        for task in job.tasks:
            task.status = ManualScanTask.STATUS_FAILED
            ms.set_error(task, [LocalizedError(diagnostics.SCAN_ENDED_BEFORE_SCANNER, scanner=task.scanner,
                                               container=container)])
        db.session.commit()
        return job

    def test_a_failed_checkout_goes_to_dead_letter_at_once(self):
        job = self.failed(self.anonymous_job())
        self.assertLess(job.attempt, job.max_attempts)
        self.assertTrue(ms.dead_letter_refused_login(db.session, job, now=ms._now()))
        db.session.commit()
        job = self.fresh(job.id)
        self.assertEqual(job.status, ms.DEAD_LETTER)
        self.assertEqual(job.error, 'The repository could not be cloned without a token: it is private, was removed '
                                    'or renamed, or the host did not answer. The scan was not retried.')

    def test_the_dispatch_sweep_names_it(self):
        job = self.failed(self.anonymous_job())
        result = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        self.assertEqual(result['reason'], 'the repository could not be cloned without a token; not retried')
        self.assertEqual(self.fresh(job.id).status, ms.DEAD_LETTER)

    def test_a_job_with_a_connection_keeps_its_retry(self):
        job = self.failed(self.enqueue(environment=self.new_environment('https://gitlab.example.com/secops/x')))
        self.assertFalse(ms.dead_letter_refused_login(db.session, job, now=ms._now()))
        self.assertIsNone(diagnostics.anonymous_clone_no_retry_errors(job))

    def test_another_failed_container_keeps_its_retry(self):
        job = self.failed(self.anonymous_job(), container='scanner-trivy')
        self.assertFalse(ms.dead_letter_refused_login(db.session, job, now=ms._now()))
        self.assertEqual(self.fresh(job.id).status, ms.FAILED)
