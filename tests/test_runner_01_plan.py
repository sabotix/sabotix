"""RUNNER-01 part 1.3: the job answer's steps carry today's arguments, byte for byte (plan 4.3, 6.4, 7.4 rule 1).

`scan_job_plan` reads the steps off the manifest the direct path builds, rendered with a placeholder runner image and
callback address. What this file pins, without a database:

* every golden case (`tests/fixtures/manual_scan_07_golden_manifests.json`: each scanner set, feed off, feed off with
  the scanner database volume, feed on with the volume, feed on with the mirror and its login) gives steps whose names
  and arguments are the golden containers' and arguments; the uploader's differ only by the leading
  `--callback-base <address>`, which the runner writes from its own configuration (plan 9.6);
* the scanners outside that fixture (Gitleaks, Grype, Dependency-Check with its build sandbox, ZAP's golden DAST Job)
  likewise against today's builder or golden;
* the feed registry login is a `provided` volume, never a credential; no secret value reaches an argument or a
  variable; a step's command is a word of the closed vocabulary; unknown parts fail closed.
"""
import json
import os
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import services.k8s_scan_job_service as k8s
import services.manual_scan_service as ms
from services import scan_job_plan as plan
from tests import manual_scan_golden_manifests as golden

PROXY = [{'name': 'HTTPS_PROXY', 'value': 'http://proxy.example:3128'}]
CLONE_SECRET_VALUE = 'clone-secret-value-for-the-plan-test'
CALLBACK_SECRET_VALUE = 'mscan_41_callback-secret-value-for-the-plan-test'


def _secret_data(manifest):
    """Data for every Secret volume a credential is read from (the feed login is never one)."""
    data = {}
    for volume in manifest['spec']['template']['spec']['volumes']:
        secret = volume.get('secret')
        if secret is None or volume['name'] in plan.PROVIDED_SECRET_VOLUMES:
            continue
        if volume['name'] == 'clone-credential':
            data[secret['secretName']] = {'token': CLONE_SECRET_VALUE, 'ca.pem': 'PEM'}
        elif volume['name'] == 'callback-credential':
            data[secret['secretName']] = {'token': CALLBACK_SECRET_VALUE}
        else:
            data[secret['secretName']] = {item['key']: f'value-of-{item["key"]}'
                                          for item in secret.get('items') or [{'key': 'secret'}]}
    return data


def _containers(manifest):
    pod = manifest['spec']['template']['spec']
    return list(pod.get('initContainers') or []) + list(pod.get('containers') or [])


class _Compare(unittest.TestCase):

    def assert_same_arguments(self, golden_manifest, parts, callback_base):
        containers = _containers(golden_manifest)
        self.assertEqual([step['name'] for step in parts['steps']], [c['name'] for c in containers])
        for step, container in zip(parts['steps'], containers):
            with self.subTest(step=step['name']):
                self.assertIn(step['command'], plan.STEP_COMMANDS)
                self.assertIn(step['image'], plan.STEP_IMAGES)
                expected = list(container.get('args') or [])
                if step['command'] == 'upload-report':
                    self.assertEqual(expected[0], plan.CALLBACK_BASE_FLAG)
                    self.assertTrue(expected[1].startswith(callback_base.rstrip('/')), expected[1])
                    expected = expected[2:]
                    self.assertNotIn(plan.CALLBACK_BASE_FLAG, step['args'])
                    self.assertNotIn(plan.PLACEHOLDER_CALLBACK_BASE, step['args'])
                self.assertEqual(step['args'], expected)       # byte for byte, order included
                self.assertEqual(step.get('working_dir'), container.get('workingDir'))


class GoldenCasesTestCase(_Compare):

    def test_every_golden_case_gives_the_golden_arguments(self):
        expected = json.loads(golden.GOLDEN_PATH.read_text(encoding='utf-8'))
        cases = golden.cases()
        self.assertEqual(set(cases), set(expected))
        for name, (job, tasks, values) in cases.items():
            with self.subTest(case=name):
                settings = ms.ManualScanSettings(service=golden._Service(values))
                manifest = plan.render_manifest(job, tasks, settings=settings, clone_username='x-access-token',
                                                clone_ca=True, proxy_env=PROXY)
                parts = plan.plan_from_manifest(manifest, secret_data=_secret_data(manifest))
                self.assert_same_arguments(expected[name], parts, 'https://secops.example')
                # The variables too (the proxy is passed as the golden render passed it).
                for step, container in zip(parts['steps'], _containers(expected[name])):
                    self.assertEqual(step['env'], {e['name']: e['value'] for e in container.get('env') or []})
                text = json.dumps(parts['steps'])
                self.assertNotIn(CLONE_SECRET_VALUE, text)
                self.assertNotIn(CALLBACK_SECRET_VALUE, text)
                self.assertNotIn(plan.PLACEHOLDER_RUNNER_IMAGE, text)

    def test_the_feed_login_is_a_provided_volume_never_a_credential(self):
        job, tasks, values = golden.cases()['trivy/feed-on-mirror-login']
        settings = ms.ManualScanSettings(service=golden._Service(values))
        manifest = plan.render_manifest(job, tasks, settings=settings)
        parts = plan.plan_from_manifest(manifest, secret_data=_secret_data(manifest))
        provided = [v for v in parts['volumes'] if v['name'] == k8s.FEED_REGISTRY_VOLUME_NAME]
        self.assertEqual(len(provided), 1)
        self.assertEqual((provided[0]['type'], provided[0]['source']['kind']), ('provided', 'secret'))
        self.assertNotIn(k8s.FEED_REGISTRY_VOLUME_NAME, [c['name'] for c in parts['credentials']])
        mounted = [mount for step in parts['steps'] for mount in step['mounts']
                   if isinstance(mount, dict) and mount['volume'] == k8s.FEED_REGISTRY_VOLUME_NAME]
        self.assertTrue(mounted)
        self.assertTrue(all(mount['read_only'] for mount in mounted))
        # The intel feed's licence key reaches no part of the answer.
        self.assertNotIn(golden.FEED_ON['INTEL_FEED_LICENCE_KEY'], json.dumps(parts))

    def test_a_feed_mode_job_with_the_volume_mounts_the_five_read_only_sub_paths_only(self):
        job, tasks, values = golden.cases()['mixed/feed-on-volume']
        manifest = plan.render_manifest(job, tasks, settings=ms.ManualScanSettings(service=golden._Service(values)))
        parts = plan.plan_from_manifest(manifest, secret_data=_secret_data(manifest))
        db_mounts = [mount for step in parts['steps'] for mount in step['mounts']
                     if isinstance(mount, dict) and mount['volume'] == k8s.SCANNER_DB_VOLUME_NAME]
        self.assertTrue(db_mounts)
        for mount in db_mounts:
            self.assertTrue(mount['read_only'])
            self.assertIn(mount['sub_path'], k8s.SCANNER_DB_SUBPATHS)
        volume = next(v for v in parts['volumes'] if v['name'] == k8s.SCANNER_DB_VOLUME_NAME)
        self.assertEqual((volume['type'], volume['source']), ('provided', {'kind': 'pvc', 'name': 'scanner-db'}))

    def test_credentials_are_named_and_seen_only_by_their_steps(self):
        job, tasks, values = golden.cases()['mixed/feed-off']
        manifest = plan.render_manifest(job, tasks, settings=ms.ManualScanSettings(service=golden._Service(values)),
                                        clone_ca=True)
        parts = plan.plan_from_manifest(manifest, secret_data=_secret_data(manifest))
        by_name = {c['name']: c for c in parts['credentials']}
        self.assertEqual(set(by_name), {'clone', 'callback'})
        self.assertIn(CLONE_SECRET_VALUE, by_name['clone']['files'].values())
        self.assertEqual(by_name['clone']['path'], k8s.CLONE_SECRET_MOUNT_PATH)
        self.assertRegex(by_name['clone']['mode'], r'^0[0-7]{3}$')
        self.assertEqual(by_name['callback']['path'], k8s.CALLBACK_SECRET_MOUNT_PATH)
        seen = {step['name']: step['credentials'] for step in parts['steps']}
        self.assertEqual(seen['checkout'], ['clone'])
        self.assertEqual(seen['uploader'], ['callback'])
        for name, credentials in seen.items():
            if name not in ('checkout', 'uploader'):
                self.assertEqual(credentials, [], name)


class OtherScannersTestCase(_Compare):
    """The scanners outside the golden fixture, against today's builder (or the DAST golden Job)."""

    def _today_and_plan(self, job, tasks, settings):
        today = k8s.build_job_manifest(job, tasks, callback_base_url='https://dash.example/', callback_secret='cb',
                                       clone_secret='clone', settings=settings)
        manifest = plan.render_manifest(job, tasks, settings=settings)
        return today, plan.plan_from_manifest(manifest, secret_data=_secret_data(manifest),
                                              zap_image=None, build_image=job.config_snapshot.get('build_image'))

    def test_gitleaks_and_grype(self):
        for scanner in ('Gitleaks', 'Grype'):
            with self.subTest(scanner=scanner):
                values = dict(golden.RUNNER_SETTINGS, MANUAL_SCAN_SCANNERS=scanner)
                job = golden._job({'feed_mode': False, 'scanner_db_volume': '', 'trivy_db_repository': ''})
                task = SimpleNamespace(id=1, scanner=scanner, scope_paths=[],
                                       expected_report_kinds=list(ms.REPORT_KINDS_BY_SCANNER[scanner]))
                today, parts = self._today_and_plan(job, [task], ms.ManualScanSettings(service=golden._Service(values)))
                self.assert_same_arguments(today, parts, 'https://dash.example')

    def test_dependency_check_with_its_build_sandbox(self):
        from tests import test_manual_scan_07_build_sandbox_manifest as sandbox
        job = golden._job(sandbox._snapshot())
        tasks = [sandbox._task(1, 'Dependency-Check')]
        today, parts = self._today_and_plan(job, tasks, sandbox._settings())
        self.assert_same_arguments(today, parts, 'https://dash.example')
        steps = {step['name']: step for step in parts['steps']}
        self.assertEqual(steps[k8s.BUILD_SANDBOX_CONTAINER]['image'], 'build')
        self.assertEqual(steps[k8s.BUILD_SANDBOX_CONTAINER]['command'], 'build-sandbox')
        self.assertEqual(plan.job_tags(job, tasks), {plan.TAG_BUILD_SANDBOX})

    def test_zap_against_the_dast_golden_job(self):
        from tests import test_dast_20b_job_manifest as dast
        job, task, settings = dast._job(), dast._task(), dast._settings()
        manifest = plan.render_manifest(job, [task], settings=settings)
        parts = plan.plan_from_manifest(manifest, secret_data=_secret_data(manifest), zap_image=dast.ZAP_IMAGE)
        self.assert_same_arguments(dast.GOLDEN, parts, 'https://dash.example')
        steps = {step['name']: step for step in parts['steps']}
        self.assertEqual(steps['runner-tools']['command'], 'runner-tools')
        self.assertEqual(steps['scanner-zap']['image'], 'zap')
        self.assertEqual(steps['scanner-zap']['user'], k8s.ZAP_USER)
        self.assertEqual([c['name'] for c in parts['credentials']], ['callback'])     # a DAST job clones nothing
        self.assertEqual(plan.job_tags(job, [task]), {plan.TAG_DAST})


class FailClosedTestCase(unittest.TestCase):

    def _manifest(self):
        job, tasks, values = golden.cases()['trivy/feed-off']
        return plan.render_manifest(job, tasks, settings=ms.ManualScanSettings(service=golden._Service(values)))

    def test_a_secret_volume_without_its_data_is_refused(self):
        with self.assertRaises(plan.PlanError):
            plan.plan_from_manifest(self._manifest(), secret_data={})

    def test_an_unknown_container_or_variable_is_refused(self):
        manifest = self._manifest()
        manifest['spec']['template']['spec']['initContainers'].append({'name': 'sidecar', 'image': 'x'})
        with self.assertRaises(plan.PlanError):
            plan.plan_from_manifest(manifest, secret_data=_secret_data(manifest))
        manifest = self._manifest()
        manifest['spec']['template']['spec']['initContainers'][0].setdefault('env', []).append(
            {'name': 'X', 'valueFrom': {'secretKeyRef': {'name': 's', 'key': 'k'}}})
        with self.assertRaises(plan.PlanError):
            plan.plan_from_manifest(manifest, secret_data=_secret_data(manifest))

    def test_the_runner_image_setting_is_not_needed(self):
        job, tasks, values = golden.cases()['trivy/feed-off']
        values = {k: v for k, v in values.items() if not k.startswith('MANUAL_SCAN_AGENT_IMAGE')}
        manifest = plan.render_manifest(job, tasks, settings=ms.ManualScanSettings(service=golden._Service(values)))
        self.assertTrue(plan.plan_from_manifest(manifest, secret_data=_secret_data(manifest))['steps'])


if __name__ == '__main__':
    unittest.main()
