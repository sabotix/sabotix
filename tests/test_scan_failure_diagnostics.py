"""A failed scan Job explains itself: which container, which exit code, and what it means.

Production job 15 (2026-09-30): Semgrep on contoso/recorder with only the bundled open rules selected exited 7 (its
rules could not be loaded: the runner image, built before 0.8.0, has no /opt/scan-runner/rules/bundled), and the
scan page said "Job has reached the specified backoff limit". Checked here:

- the exit-code tables: Semgrep 2/3/4/5/8/13/14, Trivy 1, OSV-Scanner 78/127/128/129/130, a killed or stopped scanner;
- Semgrep's 7 read with the rule sources: the bundled rules name the image and the fix, a volume names the mount;
- a failed Job reconciled with the pod's container statuses: the task's exit code and error and the job's error, as
  {msgid, params} the page translates; the checkout failing, a later scanner failing, a container that never
  started, a Job stopped at its deadline;
- a forbidden pod read keeps the Job condition and is logged once per process; no pod keeps it too;
- the snapshot's `images` names the runner image the attempt dispatched, and an older snapshot still dispatches.
"""
import os
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db
from models.manual_scan import ManualScanJob, ManualScanTask
from services import manual_scan_service as ms
from services import scan_diagnostics_service as diagnostics
from services import scan_runner_service as runner
from tests.leak_helpers import captured_logs
from tests.manual_scan_test_utils import FakeK8sTransport, ManualScanTestBase

BUNDLED = ms.SEMGREP_BUNDLED_RULES_PATH
LOCAL = ms.SEMGREP_LOCAL_RULES_PATH
IMAGE = 'registry.example:5000/secops/scan-runner'          # ENABLED_SETTINGS' runner image, without its tag
DIGEST = 'sha256:' + 'a' * 64
BACKOFF = 'Job has reached the specified backoff limit'


# -- the tables ------------------------------------------------------------------------------------------------------

class ExitCodeTableTest(unittest.TestCase):

    def test_every_documented_semgrep_code_has_a_sentence_naming_it(self):
        for code in (2, 3, 4, 5, 8, 13, 14):
            error = diagnostics.explain_exit_code('Semgrep', code)
            self.assertIsNotNone(error, code)
            self.assertIn(f'exit code {code}', str(error))
            self.assertEqual(error.i18n, {'msgid': diagnostics.SEMGREP_EXIT_CODES[code], 'params': {}})

    def test_trivy_and_osv_scanner_codes(self):
        self.assertIn('Trivy failed (exit code 1)', str(diagnostics.explain_exit_code('Trivy', 1)))
        self.assertIn('database', str(diagnostics.explain_exit_code('Trivy Image', 1)))
        for code, word in ((78, 'not started'), (127, 'general error'), (128, 'no packages'), (129, 'osv.dev'), (130, 'osv-scanner.toml')):
            self.assertIn(word, str(diagnostics.explain_exit_code('OSV-Scanner', code)), code)

    def test_a_killed_or_stopped_scanner_reads_the_same_for_every_scanner(self):
        for code in (137, -9):
            text = str(diagnostics.explain_exit_code('Trivy', code))
            self.assertIn('SIGKILL', text)
            self.assertIn('OOMKilled', text)
            self.assertTrue(text.startswith('Trivy '), text)
        for code in (143, -15):
            self.assertIn('SIGTERM', str(diagnostics.explain_exit_code('OSV-Scanner', code)))
        # The runner's own containers are named by the container, not a scanner.
        self.assertTrue(str(diagnostics.explain_exit_code(None, 137, container='checkout')).startswith('checkout '))

    def test_an_unknown_code_or_no_code_has_no_sentence(self):
        self.assertIsNone(diagnostics.explain_exit_code('Trivy', 42))
        self.assertIsNone(diagnostics.explain_exit_code('Trivy', 0))
        self.assertIsNone(diagnostics.explain_exit_code('Trivy', None))
        self.assertIsNone(diagnostics.explain_exit_code('Trivy', 'seven'))
        self.assertIsNone(diagnostics.explain_exit_code('Syft', 1))

    def test_the_runner_containers_own_codes(self):
        self.assertIn('git could not clone', str(diagnostics.explain_exit_code(None, 128, container='checkout')))
        self.assertIn('MANUAL_SCAN_CALLBACK_BASE_URL',
                      str(diagnostics.explain_exit_code(None, 1, container='uploader')))

    # -- Semgrep 7, by the rule source ---------------------------------------------------------------------------
    def test_semgrep_7_with_the_bundled_rules_names_the_path_the_image_and_the_fix(self):
        error = diagnostics.explain_exit_code('Semgrep', 7, configs=['p/default', BUNDLED],
                                              image='registry.example.com/demo/scan-runner@sha256:989971d1abcd')
        text = str(error)
        for expected in (BUNDLED, 'registry.example.com/demo/scan-runner@sha256:989971d1abcd', 'release 0.8.0 or later',
                         'rules/bundled/', 'Semgrep Registry', 'mounted rules volume', 'exit code 7'):
            self.assertIn(expected, text)
        self.assertEqual(error.i18n['params'], {'path': BUNDLED, 'image': 'registry.example.com/demo/scan-runner@sha256:989971d1abcd',
                                                'release': '0.8.0'})

    def test_semgrep_7_with_a_volume_names_the_mount(self):
        text = str(diagnostics.explain_exit_code('Semgrep', 7, configs=[LOCAL], volume='configmap/semgrep-rules'))
        self.assertIn(LOCAL, text)
        self.assertIn('configmap/semgrep-rules', text)
        self.assertNotIn('0.8.0', text)

    def test_semgrep_7_with_registry_packs_lists_the_sources(self):
        text = str(diagnostics.explain_exit_code('Semgrep', 7, configs=['p/default', 'p/secrets']))
        self.assertIn('Rule sources: p/default, p/secrets', text)

    # -- helpers -------------------------------------------------------------------------------------------------
    def test_short_image(self):
        self.assertEqual(diagnostics.short_image('a/b', 'sha256:' + 'f' * 64), 'a/b@sha256:ffffffffffff')
        self.assertEqual(diagnostics.short_image('a/b@sha256:' + 'e' * 64), 'a/b@sha256:eeeeeeeeeeee')
        self.assertEqual(diagnostics.short_image('a/b:tag', ''), 'a/b:tag')
        self.assertEqual(diagnostics.short_image(None, None), '')

    def test_the_rule_sources_are_read_as_the_manifest_builder_reads_them(self):
        job = SimpleNamespace(config_snapshot={'semgrep_ruleset': f'p/default,{BUNDLED}'})
        self.assertEqual(diagnostics.semgrep_configs_of(job), ['p/default', BUNDLED])
        job = SimpleNamespace(config_snapshot={'semgrep_rules_volume': 'configmap/x', 'semgrep_ruleset': ''})
        self.assertEqual(diagnostics.semgrep_configs_of(job), [LOCAL])
        # PROD-02-F2-4: a job that froze no rule set ran on the bundled rules, the default of every installation
        self.assertEqual(diagnostics.semgrep_configs_of(SimpleNamespace(config_snapshot={})), [BUNDLED])
        self.assertEqual(diagnostics.semgrep_configs_of(SimpleNamespace(config_snapshot=None)), [BUNDLED])


def _pod(init_states, uploader_state=None, owner='job-uid', name='mscan-pod'):
    """A runner pod as the API describes it: init containers in order, the uploader last."""
    return {
        'metadata': {'name': name, 'uid': 'pod-uid', 'creationTimestamp': '2026-09-30T20:52:00Z',
                     'ownerReferences': [{'uid': owner, 'kind': 'Job', 'controller': True}]},
        'spec': {'initContainers': [{'name': name} for name in init_states],
                 'containers': [{'name': 'uploader'}]},
        'status': {
            'initContainerStatuses': [{'name': name, 'state': state} for name, state in init_states.items()],
            'containerStatuses': [{'name': 'uploader',
                                   'state': uploader_state or {'waiting': {'reason': 'PodInitializing'}}}],
        },
    }


def _exit(code, reason='Error'):
    return {'terminated': {'exitCode': code, 'reason': reason}}


class PodFailureReadingTest(unittest.TestCase):

    def test_only_the_failed_container_is_read_not_the_ones_behind_it(self):
        pod = _pod({'checkout': _exit(0, 'Completed'), 'scanner-semgrep': _exit(7)})
        failures = diagnostics.pod_container_failures(pod)
        self.assertEqual([(f.container, f.scanner, f.exit_code, f.reason) for f in failures],
                         [('scanner-semgrep', 'Semgrep', 7, 'Error')])

    def test_oom_killed_and_a_last_state_are_read(self):
        pod = _pod({'checkout': _exit(0, 'Completed'), 'scanner-trivy': _exit(137, 'OOMKilled')})
        self.assertEqual([(f.exit_code, f.reason) for f in diagnostics.pod_container_failures(pod)],
                         [(137, 'OOMKilled')])
        pod = _pod({'checkout': {'waiting': {'reason': 'CrashLoopBackOff'}}})
        pod['status']['initContainerStatuses'][0]['lastState'] = _exit(128)
        self.assertEqual([(f.container, f.exit_code) for f in diagnostics.pod_container_failures(pod)],
                         [('checkout', 128)])

    def test_a_container_that_never_started_is_a_failure_with_its_reason(self):
        pod = _pod({'checkout': {'waiting': {'reason': 'ErrImagePull', 'message': 'manifest unknown'}}})
        failure = diagnostics.pod_container_failures(pod)[0]
        self.assertTrue(failure.waiting)
        self.assertEqual(failure.reason, 'ErrImagePull')
        self.assertIsNone(failure.exit_code)

    def test_a_healthy_pod_has_no_failure(self):
        pod = _pod({'checkout': _exit(0, 'Completed'), 'scanner-trivy': _exit(0, 'Completed')},
                   uploader_state={'running': {}})
        self.assertEqual(diagnostics.pod_container_failures(pod), [])


# -- reconcile with the pod's statuses ------------------------------------------------------------------------------

class FailedJobDiagnosisTest(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,Semgrep')
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)
        diagnostics._pod_read_denied_logged = False

    def tearDown(self):
        diagnostics._pod_read_denied_logged = False
        super().tearDown()

    def _dispatched(self, scanners=('Semgrep',), rulesets=(BUNDLED,)):
        job = self.enqueue(scanners=list(scanners),
                           semgrep_rulesets=list(rulesets) if 'Semgrep' in scanners else None)
        result = runner.dispatch_job(db.session, job, k8s_client=self.k8s)
        self.assertTrue(result['dispatched'], result)
        self.transport.jobs[job.k8s_job_name]['metadata']['uid'] = 'job-uid'
        return job

    def _failed(self, job, pod=None, message=BACKOFF):
        self.transport.fail(job.k8s_job_name, message)
        self.transport.pods = [pod] if pod else []
        self.assertEqual(runner.reconcile_job(db.session, job, client=self.k8s), 'failed')
        db.session.expire_all()
        job = db.session.get(ManualScanJob, job.id)
        return job, {task.scanner: task for task in job.tasks}

    def test_semgrep_exit_7_on_the_bundled_rules_names_the_image_and_the_fix(self):
        """Production job 15, read with the pod's status instead of the Job condition."""
        job = self._dispatched()
        job, tasks = self._failed(job, _pod({'checkout': _exit(0, 'Completed'), 'scanner-semgrep': _exit(7)}))
        task = tasks['Semgrep']
        self.assertEqual(task.status, ManualScanTask.STATUS_FAILED)
        self.assertEqual(task.exit_code, 7)
        for expected in (BUNDLED, f'{IMAGE}@sha256:aaaaaaaaaaaa', 'release 0.8.0 or later', 'exit code 7'):
            self.assertIn(expected, task.error)
        self.assertNotIn('backoff', task.error)
        self.assertEqual(job.status, ms.FAILED)
        self.assertEqual(job.error, task.error)
        # I18N-09: the page translates each sentence from its msgid; the English stays for the API and the log.
        self.assertIsInstance(task.error_i18n, list)
        self.assertEqual(task.error_i18n, job.error_i18n)
        self.assertEqual(task.error_i18n[0]['params']['path'], BUNDLED)
        from utils.stored_text import i18n_text
        with self.app.test_request_context('/'):
            self.assertEqual(i18n_text(task.error, task.error_i18n), task.error)

    def test_an_oom_killed_scanner_says_so(self):
        job = self._dispatched(scanners=('Trivy',), rulesets=())
        job, tasks = self._failed(job, _pod({'checkout': _exit(0, 'Completed'),
                                             'scanner-trivy': _exit(137, 'OOMKilled')}))
        self.assertEqual(tasks['Trivy'].exit_code, 137)
        self.assertIn('OOMKilled', tasks['Trivy'].error)
        self.assertIn('memory limit for Trivy', tasks['Trivy'].error)
        self.assertEqual(job.error, tasks['Trivy'].error)

    def test_a_failed_checkout_explains_every_scanner_that_never_ran(self):
        job = self._dispatched(scanners=('Trivy', 'Semgrep'))
        job, tasks = self._failed(job, _pod({'checkout': _exit(128),
                                             'scanner-semgrep': {'waiting': {'reason': 'PodInitializing'}},
                                             'scanner-trivy': {'waiting': {'reason': 'PodInitializing'}}}))
        for scanner, task in tasks.items():
            self.assertEqual(task.status, ManualScanTask.STATUS_FAILED)
            self.assertIsNone(task.exit_code)
            self.assertIn(f'The scan ended before {scanner} could run: container checkout failed', task.error)
            self.assertIn('git could not clone', task.error)
        self.assertIn('git could not clone', job.error)
        self.assertNotIn('ended before', job.error)

    def test_a_later_scanner_failing_says_the_earlier_report_was_never_uploaded(self):
        """Init containers run in scanner order (Semgrep before Trivy); the uploader runs after all of them."""
        job = self._dispatched(scanners=('Trivy', 'Semgrep'))
        job, tasks = self._failed(job, _pod({'checkout': _exit(0, 'Completed'), 'scanner-semgrep': _exit(0, 'Completed'),
                                             'scanner-trivy': _exit(1)}))
        self.assertIn('Trivy failed (exit code 1)', tasks['Trivy'].error)
        self.assertEqual(tasks['Trivy'].exit_code, 1)
        self.assertIn('Semgrep finished, but its report was never uploaded', tasks['Semgrep'].error)
        self.assertIn('container scanner-trivy failed', tasks['Semgrep'].error)
        self.assertIsNone(tasks['Semgrep'].exit_code)

    def test_an_image_that_cannot_be_pulled_names_the_setting(self):
        job = self._dispatched(scanners=('Trivy',), rulesets=())
        job, tasks = self._failed(job, _pod({'checkout': {'waiting': {'reason': 'ImagePullBackOff'}},
                                             'scanner-trivy': {'waiting': {'reason': 'PodInitializing'}}}))
        self.assertIn('could not be pulled (ImagePullBackOff)', tasks['Trivy'].error)
        self.assertIn('MANUAL_SCAN_AGENT_IMAGE', job.error)

    def test_a_job_stopped_at_its_deadline_says_so_without_a_pod(self):
        job = self._dispatched(scanners=('Trivy',), rulesets=())
        self.transport.jobs[job.k8s_job_name]['status'] = {'conditions': [
            {'type': 'Failed', 'status': 'True', 'reason': 'DeadlineExceeded',
             'message': 'Job was active longer than specified deadline'}]}
        self.transport.pods = []
        runner.reconcile_job(db.session, job, client=self.k8s)
        db.session.expire_all()
        job = db.session.get(ManualScanJob, job.id)
        self.assertIn('ran past its active deadline', job.error)
        self.assertIn('ran past its active deadline', job.tasks[0].error)
        self.assertEqual(job.error_i18n, [{'msgid': 'The Kubernetes Job ran past its active deadline and was stopped.',
                                           'params': {}}])

    def test_a_pod_of_another_job_is_never_read(self):
        job = self._dispatched()
        job, tasks = self._failed(job, _pod({'checkout': _exit(0, 'Completed'), 'scanner-semgrep': _exit(7)},
                                            owner='some-other-job'))
        self.assertEqual(tasks['Semgrep'].error, BACKOFF)
        self.assertIsNone(tasks['Semgrep'].exit_code)

    def test_without_a_pod_the_condition_is_kept(self):
        job = self._dispatched()
        job, tasks = self._failed(job, None, message='OOMKilled')
        self.assertEqual(tasks['Semgrep'].error, 'OOMKilled')
        self.assertIsNone(tasks['Semgrep'].error_i18n)
        self.assertEqual(job.error, 'OOMKilled')

    def test_a_forbidden_pod_read_keeps_the_condition_and_is_logged_once(self):
        self.transport.pods_status = 403
        first = self._dispatched()
        with captured_logs() as logs:
            first, first_tasks = self._failed(first)
            # The same refusal on the next failed scan (the slot is free again: `failed` releases it).
            second = self._dispatched(scanners=('Trivy',), rulesets=())
            second, second_tasks = self._failed(second)
        self.assertEqual(first_tasks['Semgrep'].error, BACKOFF)
        self.assertIsNone(first_tasks['Semgrep'].error_i18n)
        self.assertIsNone(first_tasks['Semgrep'].exit_code)
        self.assertEqual(second_tasks['Trivy'].error, BACKOFF)
        denied = [line for line in logs if 'may not read pods' in line]
        self.assertEqual(len(denied), 1, logs)
        self.assertIn('scan-runner', denied[0])
        # The API's own text names the service account; it stays out of the log line (SEC-10).
        self.assertFalse(any('cannot list resource' in line for line in logs), logs)


# -- the snapshot names what was dispatched -------------------------------------------------------------------------

class DispatchSnapshotTest(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)

    def test_images_name_the_runner_image_of_the_attempt_and_keep_the_catalog_value(self):
        # A per-scanner catalog image only exists when an operator set one (there is no built-in default any more).
        self.enable_manual_scans(MANUAL_SCAN_IMAGE__TRIVY='registry.example/catalog/trivy:9.9.9')
        job = self.enqueue()
        before = dict(job.config_snapshot['images']['Trivy'])
        self.assertEqual(before['image'], 'registry.example/catalog/trivy:9.9.9')   # the catalog's image, not what runs
        self.assertTrue(runner.dispatch_job(db.session, job, k8s_client=self.k8s)['dispatched'])
        db.session.expire_all()
        entry = db.session.get(ManualScanJob, job.id).config_snapshot['images']['Trivy']
        self.assertEqual((entry['image'], entry['digest']), (IMAGE, DIGEST))
        self.assertEqual((entry['catalog_image'], entry['catalog_digest']), (before['image'], before['digest']))
        self.assertEqual(entry['report_kinds'], before['report_kinds'])
        self.assertEqual((entry['container'], entry['attempt']), ('scanner-trivy', 1))
        task = db.session.get(ManualScanJob, job.id).tasks[0]
        self.assertEqual((task.image, task.image_digest), (IMAGE, DIGEST))

    def test_a_snapshot_from_before_the_images_key_still_dispatches(self):
        job = self.enqueue()
        snapshot = dict(job.config_snapshot)
        snapshot.pop('images')
        job.config_snapshot = snapshot
        db.session.commit()
        self.assertTrue(runner.dispatch_job(db.session, job, k8s_client=self.k8s)['dispatched'])
        db.session.expire_all()
        entry = db.session.get(ManualScanJob, job.id).config_snapshot['images']['Trivy']
        self.assertEqual((entry['image'], entry['digest']), (IMAGE, DIGEST))
        self.assertNotIn('catalog_image', entry)
