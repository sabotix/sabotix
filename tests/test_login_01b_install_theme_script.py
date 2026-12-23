"""LOGIN-01b: scripts/install_keycloak_theme.sh, against a fake kubectl (no cluster).

- Without --apply nothing is written: the two writes go to the API server as --dry-run=server only.
- With --apply the ConfigMap carries the JAR the build makes (server-side apply, never a client-side one, whose
  last-applied annotation could not hold the JAR), the Deployment gets the volume, the read-only subPath mount and the
  JAR's SHA-256 stamp, and the rollout is awaited.
- A second run with the same JAR writes nothing and restarts nothing.
- It refuses an --optimized server, a missing container, and a mount path taken by another volume.
"""
import base64
import hashlib
import json
import os
import stat
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts' / 'install_keycloak_theme.sh'
JAR_NAME = 'secops-keycloak-theme.jar'
MOUNT_PATH = f'/opt/keycloak/providers/{JAR_NAME}'
STAMP = 'secops-dashboard/keycloak-theme-sha256'

FAKE_KUBECTL = textwrap.dedent('''\
    #!/usr/bin/env python3
    import json, os, sys
    state = os.environ['FAKE_STATE']
    argv = sys.argv[1:]
    words = [a for a in argv if not a.startswith('-')]
    entry = {'argv': argv}
    if 'apply' in argv:
        path = argv[argv.index('-f') + 1]
        entry['manifest'] = json.load(open(path))
    with open(os.path.join(state, 'log.jsonl'), 'a') as log:
        log.write(json.dumps(entry) + '\\n')
    if 'get' in words and 'deployment' in words:
        sys.stdout.write(open(os.path.join(state, 'deployment.json')).read())
    elif 'get' in words and 'configmap' in words:
        path = os.path.join(state, 'configmap.json')
        if not os.path.exists(path):
            sys.stderr.write('Error from server (NotFound): configmaps "secops-keycloak-theme" not found\\n')
            sys.exit(1)
        sys.stdout.write(open(path).read())
    elif 'apply' in argv:
        print('configmap/secops-keycloak-theme serverside-applied')
    elif 'patch' in argv:
        print('deployment.apps/keycloak patched')
    elif 'rollout' in argv:
        print('deployment "keycloak" successfully rolled out')
''')


def deployment(args=('start',), volumes=None, mounts=None, stamp=None, container='keycloak'):
    template = {'spec': {'containers': [{'name': container, 'image': 'quay.io/keycloak/keycloak:26.5.3',
                                         'args': list(args)}]}}
    if volumes is not None:
        template['spec']['volumes'] = volumes
    if mounts is not None:
        template['spec']['containers'][0]['volumeMounts'] = mounts
    if stamp:
        template['metadata'] = {'annotations': {STAMP: stamp}}
    return {'kind': 'Deployment', 'metadata': {'name': 'keycloak'}, 'spec': {'replicas': 1, 'template': template}}


class InstallThemeScriptTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        out = Path(tempfile.mkdtemp())
        subprocess.run(['bash', str(ROOT / 'scripts' / 'build_keycloak_theme.sh'), str(out)], check=True,
                       capture_output=True)
        cls.jar = (out / JAR_NAME).read_bytes()
        cls.sha = hashlib.sha256(cls.jar).hexdigest()

    def setUp(self):
        self.state = Path(tempfile.mkdtemp())
        fake = self.state / 'kubectl'
        fake.write_text(FAKE_KUBECTL)
        fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
        self.env = dict(os.environ, KUBECTL=str(fake), FAKE_STATE=str(self.state))

    def given(self, deploy, configmap_jar=None):
        (self.state / 'deployment.json').write_text(json.dumps(deploy))
        if configmap_jar is not None:
            (self.state / 'configmap.json').write_text(json.dumps(
                {'kind': 'ConfigMap', 'binaryData': {JAR_NAME: base64.b64encode(configmap_jar).decode()}}))

    def run_script(self, *args):
        return subprocess.run(['bash', str(SCRIPT), *args], capture_output=True, text=True, env=self.env)

    def calls(self):
        path = self.state / 'log.jsonl'
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def writes(self):
        return [c for c in self.calls() if {'apply', 'patch', 'rollout'} & set(c['argv'])]

    def test_usage(self):
        self.assertEqual(self.run_script().returncode, 2)
        self.assertEqual(self.run_script('--context').returncode, 2)
        self.assertEqual(self.run_script('--context', 'x', '--bogus').returncode, 2)
        self.assertEqual(self.calls(), [])

    def test_a_dry_run_only_asks_the_server_to_validate(self):
        self.given(deployment())
        result = self.run_script('--context', 'gitlab')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('ConfigMap secops-keycloak-theme: absent -> create', result.stdout)
        self.assertIn('absent -> add', result.stdout)
        self.assertIn('=> Keycloak restarts', result.stdout)
        self.assertIn('Dry run: valid, nothing changed', result.stdout)
        writes = self.writes()
        self.assertEqual(len(writes), 2)
        for call in writes:
            self.assertIn('--dry-run=server', call['argv'])
            self.assertNotIn('rollout', call['argv'])
        for call in self.calls():
            self.assertEqual(call['argv'][:4], ['--context', 'gitlab', '-n', 'keycloak'])

    def test_apply_installs_the_built_jar_mounts_it_and_stamps_the_template(self):
        self.given(deployment())
        result = self.run_script('--context', 'gitlab', '--apply')
        self.assertEqual(result.returncode, 0, result.stderr)
        writes = self.writes()
        self.assertEqual([next(w for w in ('apply', 'patch', 'rollout') if w in c['argv']) for c in writes],
                         ['apply', 'patch', 'rollout'])
        apply_call, patch_call, rollout_call = writes
        self.assertNotIn('--dry-run=server', apply_call['argv'] + patch_call['argv'])
        self.assertIn('--server-side', apply_call['argv'])
        manifest = apply_call['manifest']
        self.assertEqual(manifest['metadata']['name'], 'secops-keycloak-theme')
        self.assertEqual(base64.b64decode(manifest['binaryData'][JAR_NAME]), self.jar)
        patch = json.loads(patch_call['argv'][patch_call['argv'].index('-p') + 1])
        template = patch['spec']['template']
        self.assertEqual(template['metadata']['annotations'][STAMP], self.sha)
        self.assertEqual(template['spec']['volumes'],
                         [{'name': 'secops-keycloak-theme', 'configMap': {'name': 'secops-keycloak-theme'}}])
        self.assertEqual(template['spec']['containers'],
                         [{'name': 'keycloak', 'volumeMounts': [{'name': 'secops-keycloak-theme',
                                                                 'mountPath': MOUNT_PATH, 'subPath': JAR_NAME,
                                                                 'readOnly': True}]}])
        self.assertIn('--type=strategic', patch_call['argv'])
        self.assertIn('deployment/keycloak', rollout_call['argv'])

    def test_a_second_run_with_the_same_jar_writes_nothing(self):
        mounted = deployment(volumes=[{'name': 'secops-keycloak-theme', 'configMap': {'name': 'secops-keycloak-theme'}}],
                             mounts=[{'name': 'secops-keycloak-theme', 'mountPath': MOUNT_PATH, 'subPath': JAR_NAME,
                                      'readOnly': True}],
                             stamp=self.sha)
        self.given(mounted, configmap_jar=self.jar)
        result = self.run_script('--context', 'gitlab', '--apply')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('holds this JAR -> unchanged', result.stdout)
        self.assertIn('no restart', result.stdout)
        self.assertEqual(self.writes(), [])

    def test_a_new_jar_updates_the_configmap_and_restarts(self):
        mounted = deployment(volumes=[{'name': 'secops-keycloak-theme', 'configMap': {'name': 'secops-keycloak-theme'}}],
                             mounts=[{'name': 'secops-keycloak-theme', 'mountPath': MOUNT_PATH, 'subPath': JAR_NAME,
                                      'readOnly': True}],
                             stamp='0' * 64)
        self.given(mounted, configmap_jar=b'an older jar')
        result = self.run_script('--context', 'gitlab', '--apply')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('-> update', result.stdout)
        self.assertEqual(len(self.writes()), 3)

    def test_refusals_write_nothing(self):
        cases = {
            'optimized': deployment(args=('start', '--optimized')),
            'container': deployment(container='sidecar'),
            'mount taken': deployment(volumes=[{'name': 'other', 'emptyDir': {}}],
                                      mounts=[{'name': 'other', 'mountPath': MOUNT_PATH}]),
            'volume name taken': deployment(volumes=[{'name': 'secops-keycloak-theme', 'emptyDir': {}}]),
        }
        for name, deploy in cases.items():
            with self.subTest(name):
                self.given(deploy)
                (self.state / 'log.jsonl').unlink(missing_ok=True)
                result = self.run_script('--context', 'gitlab', '--apply')
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn('Refused', result.stderr)
                self.assertEqual(self.writes(), [])


if __name__ == '__main__':
    unittest.main()
