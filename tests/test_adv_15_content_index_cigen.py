"""ADV-15 step (d), the CI recipes' side: the optional `content-index` step and the `content_index` upload field.

Plan: internal plan ADV-15 ("CIGEN tarifleri"). Checked here:
- the step exists only when the generator is given the scan-runner image (`runner_image`), and only for the
  software-composition recipes; every other recipe and option combination is byte for byte what it was (the goldens);
- an upload from a build job (mode `upload`) runs `content-index` where the cache is and sends `-F content_index=@...`
  only when the file exists, the `visited_urls` pattern; a failing or empty step never stops the upload;
- a scan job without a build (mode `full`) says there is no index without a cache, and has no step;
- one generated script, run for real through a fake `docker` that hands over to the real `scan-runner/runner.py`,
  uploads the index the runner wrote.
"""
import json
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import ci_content_index
from services import ci_generator as gen
from services import ci_recipes
from services.ci_generator import GeneratorError, generate
from tests import test_cigen_01_generator as cigen01
from tests.cigen_support import DASH, Sandbox

ROOT = Path(__file__).resolve().parent.parent
GOLDEN_DIR = cigen01.GOLDEN_DIR
RUNNER_IMAGE = 'registry.example.com/secops/scan-runner:2026.10.04@sha256:' + 'a' * 64
SCA = ('Trivy Scan', 'Dependency Check Scan', 'CycloneDX SBOM', 'OSV Scan', 'Anchore Grype', 'NPM Audit v7+ Scan',
       'pip-audit Scan', 'GitLab Dependency Scanning Report')
CI_TARGETS = (gen.GITLAB, gen.GITHUB, gen.AZURE, gen.JENKINS)


def render(recipe, target, mode, **kw):
    kw.setdefault('identity', cigen01.identity_for(recipe.scanner))
    kw.setdefault('params', cigen01.PARAMS)
    return generate(recipe, target=target, mode=mode, dashboard_url=cigen01.BASE_URL, site_name=cigen01.SITE,
                    overrides={}, **kw)


def all_cases():
    for recipe in list(ci_recipes.RECIPES.values()) + [ci_recipes.SARIF_RECIPE, ci_recipes.custom_recipe('Acme')]:
        for target in gen.TARGETS:
            for mode in recipe.modes:
                if target == gen.CURL and mode != ci_recipes.UPLOAD:
                    continue
                yield recipe, target, mode


def code_lines(text):
    return [line for line in text.splitlines() if not line.lstrip().startswith(('#', '//'))]


class ByteIdenticalTest(unittest.TestCase):
    """The step is opt-in: without a runner image, and for a recipe that has none, nothing about the output moves."""

    def test_without_a_runner_image_the_goldens_still_match(self):
        seen = 0
        for recipe, target, mode, name in cigen01.golden_cases():
            with self.subTest(name):
                self.assertEqual(render(recipe, target, mode).text, (GOLDEN_DIR / name).read_text())
                seen += 1
        for scanner in cigen01.PRIORITY:                    # the CI targets' goldens: the four production scanners
            recipe = ci_recipes.RECIPES[scanner]
            for target in CI_TARGETS:
                for mode in recipe.modes:
                    name = f'{gen._slug(scanner)}.{target}.{mode}.txt'
                    with self.subTest(name):
                        self.assertEqual(render(recipe, target, mode).text, (GOLDEN_DIR / name).read_text())
                        seen += 1
        self.assertGreater(seen, 100)

    def test_a_recipe_without_the_step_ignores_the_runner_image(self):
        for recipe, target, mode in all_cases():
            if recipe.content_index:
                continue
            with self.subTest(recipe=recipe.scanner, target=target, mode=mode):
                self.assertEqual(render(recipe, target, mode, runner_image=RUNNER_IMAGE).text,
                                 render(recipe, target, mode).text)

    def test_exactly_the_composition_scanners_have_the_step(self):
        self.assertEqual({name for name, recipe in ci_recipes.RECIPES.items() if recipe.content_index}, set(SCA))
        self.assertFalse(ci_recipes.SARIF_RECIPE.content_index)
        self.assertFalse(ci_recipes.custom_recipe('Acme').content_index)


class UploadModeTest(unittest.TestCase):
    """A report from a build job: the step runs where the cache is, the upload adds the field only when the file is there."""

    def test_every_target_runs_the_runner_image_and_guards_the_field(self):
        for name in SCA:
            recipe = ci_recipes.RECIPES[name]
            for target in (gen.SHELL,) + CI_TARGETS:
                with self.subTest(recipe=name, target=target):
                    text = render(recipe, target, 'upload', runner_image=RUNNER_IMAGE).text
                    self.assertIn(RUNNER_IMAGE, text)
                    self.assertIn('content-index --report', text)
                    self.assertIn(f"CONTENT_INDEX='{ci_content_index.FILE}'", text)
                    # The visited_urls pattern: the field is added only when the file exists.
                    self.assertIn('if [ -f "$CONTENT_INDEX" ]; then set -- "$@" -F "content_index=@${CONTENT_INDEX}"; fi',
                                  text)
                    self.assertEqual(sum('-F "content_index=@' in line for line in code_lines(text)), 1,
                                     'one upload line carries the field')

    def test_the_curl_target_says_when_to_add_the_field_and_never_sends_it_unconditionally(self):
        for name in SCA:
            with self.subTest(recipe=name):
                text = render(ci_recipes.RECIPES[name], gen.CURL, 'upload', runner_image=RUNNER_IMAGE).text
                self.assertIn("-F 'content_index=@content-index.jsonl.gz'", text)
                self.assertIn(RUNNER_IMAGE, text)
                self.assertEqual([line for line in code_lines(text) if 'content_index' in line], [],
                                 'one command cannot send a file only when it exists: it is a comment')

    def test_the_header_says_what_the_step_needs(self):
        text = render(ci_recipes.RECIPES['Trivy Scan'], gen.SHELL, 'upload', runner_image=RUNNER_IMAGE).text
        self.assertIn('Content index', text)
        self.assertIn('no index without a build cache', text)
        self.assertIn('undecided', text)

    def test_gitlab_has_its_own_job_that_the_upload_waits_for_without_requiring_it(self):
        recipe = ci_recipes.RECIPES['Trivy Scan']
        text = render(recipe, gen.GITLAB, 'upload', runner_image=RUNNER_IMAGE).text
        doc = yaml.safe_load(text)
        slug = gen._slug(recipe.scanner)
        self.assertEqual(list(doc), [f'secops-{slug}-content-index', f'secops-{slug}-upload'])
        index, upload = doc[f'secops-{slug}-content-index'], doc[f'secops-{slug}-upload']
        self.assertEqual(index['image'], {'name': RUNNER_IMAGE, 'entrypoint': ['']})
        self.assertEqual(index['rules'], upload['rules'], 'default branch only, like every job')
        self.assertTrue(index['allow_failure'])
        self.assertEqual(index['artifacts']['paths'], [ci_content_index.FILE])
        self.assertEqual(upload['needs'], [{'job': f'secops-{slug}-content-index', 'artifacts': True, 'optional': True}])
        self.assertNotIn('SECOPS_API_TOKEN', '\n'.join(index['script']), 'the runner image never sees the token')
        self.assertIn('/opt/scan-runner/runner.py content-index', '\n'.join(index['script']))
        self.assertIn('needs', text.split(f'secops-{slug}-content-index:')[1].split('script:')[0],
                      'the comment tells the reader to wire the job that wrote the report')

    def test_gitlab_output_is_valid_ci(self):
        import jsonschema
        validator = jsonschema.Draft7Validator(json.loads((GOLDEN_DIR / 'schemas' / 'gitlab-ci.json').read_text()))
        for name in SCA:
            for mode in ci_recipes.RECIPES[name].modes:
                with self.subTest(recipe=name, mode=mode):
                    doc = yaml.safe_load(render(ci_recipes.RECIPES[name], gen.GITLAB, mode, runner_image=RUNNER_IMAGE).text)
                    self.assertEqual([e.message for e in validator.iter_errors(doc)], [])

    def test_github_azure_and_jenkins_have_a_step_of_their_own_before_the_upload(self):
        recipe = ci_recipes.RECIPES['Trivy Scan']
        github = yaml.safe_load(render(recipe, gen.GITHUB, 'upload', runner_image=RUNNER_IMAGE).text)
        steps = github['jobs'][f'secops-{gen._slug(recipe.scanner)}']['steps']
        self.assertEqual([s.get('name') for s in steps], [None, 'Content index', 'Upload'])
        self.assertNotIn('SECOPS_API_TOKEN', json.dumps(steps[1]), 'the token reaches the upload step only')
        azure = yaml.safe_load(render(recipe, gen.AZURE, 'upload', runner_image=RUNNER_IMAGE).text)
        self.assertEqual([s.get('displayName') for s in azure['steps'][1:]], ['Content index', 'Upload'])
        self.assertNotIn('SECOPS_API_TOKEN', json.dumps(azure['steps'][1]))
        jenkins = render(recipe, gen.JENKINS, 'upload', runner_image=RUNNER_IMAGE).text
        stages = re.findall(r'stage\((.*?)\) \{', jenkins)
        self.assertEqual(stages, ["'SecOps Trivy Scan: content index'", "'SecOps Trivy Scan: upload'"])
        self.assertLess(jenkins.index('content index'), jenkins.index('withCredentials'))

    @unittest.skipUnless(DASH, 'dash is not installed')
    def test_every_script_is_posix_sh(self):
        for name in SCA:
            recipe = ci_recipes.RECIPES[name]
            for target in (gen.SHELL, gen.GITHUB, gen.AZURE, gen.GITLAB):
                text = render(recipe, target, 'upload', runner_image=RUNNER_IMAGE).text
                for script in _scripts(target, text):
                    with self.subTest(recipe=name, target=target):
                        result = subprocess.run([DASH, '-n'], input=script, capture_output=True, text=True)
                        self.assertEqual(result.returncode, 0, result.stderr)

    def test_the_image_reference_is_checked_before_it_is_written_into_a_script(self):
        recipe = ci_recipes.RECIPES['Trivy Scan']
        for bad in ('', ' ', 'img name', "img'x", 'img;touch x', 'img$(id)', '-v/x:/y', 'img\nx', 'img`x`', 'img"x"'):
            with self.subTest(bad=bad):
                if bad.strip():
                    with self.assertRaises(GeneratorError):
                        render(recipe, gen.SHELL, 'upload', runner_image=bad)
                else:
                    self.assertEqual(render(recipe, gen.SHELL, 'upload', runner_image=bad).text,
                                     render(recipe, gen.SHELL, 'upload').text, 'blank means no step')
        for good in ('scan-runner', 'registry.example.com/demo/scan-runner:2026.09.22', 'localhost:5000/a/b:1@sha256:' + 'b' * 64):
            self.assertIn(good, render(recipe, gen.SHELL, 'upload', runner_image=good).text)


class FullModeTest(unittest.TestCase):
    """A scan job that checks out and scans, without a build, has no cache to index: it says so and has no step."""

    def test_the_recipe_says_there_is_no_index_without_a_cache(self):
        for name in SCA:
            recipe = ci_recipes.RECIPES[name]
            if 'full' not in recipe.modes:
                continue
            for target in (gen.SHELL,) + CI_TARGETS:
                with self.subTest(recipe=name, target=target):
                    text = render(recipe, target, 'full', runner_image=RUNNER_IMAGE).text
                    self.assertIn('no build cache to index', text)
                    self.assertIn('undecided', text)
                    self.assertNotIn('content-index --report', text)
                    self.assertNotIn(RUNNER_IMAGE, text)
                    self.assertEqual([line for line in code_lines(text) if 'content_index' in line.lower()], [])

    def test_an_upload_only_recipe_that_cannot_run_has_the_step_note_only_in_upload_mode(self):
        for name in ('CycloneDX SBOM', 'GitLab Dependency Scanning Report'):
            recipe = ci_recipes.RECIPES[name]
            self.assertEqual(recipe.modes, (ci_recipes.UPLOAD,))
            text = render(recipe, gen.SHELL, 'upload', runner_image=RUNNER_IMAGE).text
            self.assertIn('content-index --report', text)


# -- running the generated script ------------------------------------------------------------------------------------

_FAKE_DOCKER = r'''#!{python}
import json, os, subprocess, sys, tempfile
args = sys.argv[1:]
with open(os.environ['FAKE_DOCKER_LOG'], 'a') as f:
    f.write(json.dumps(args) + '\n')
mode = os.environ.get('FAKE_INDEX', '')
if mode == 'fail':
    sys.exit(1)
i, mounts, env = 1, [], dict(os.environ)
while args[i].startswith('-'):
    if args[i] == '--rm':
        i += 1
        continue
    flag, value = args[i], args[i + 1]
    i += 2
    if flag == '-v':
        mounts.append(value.split(':')[:2])
    elif flag == '-e':
        key, _, val = value.partition('=')
        env[key] = val
image, rest = args[i], args[i + 1:]
home = tempfile.mkdtemp()
for host, container in mounts:
    if container.startswith('/secops-home/'):
        target = os.path.join(home, container[len('/secops-home/'):])
        os.makedirs(os.path.dirname(target), exist_ok=True)
        os.symlink(host, target)
env['HOME'] = home
sys.exit(subprocess.call([sys.executable, os.environ['REAL_RUNNER']] + rest, env=env))
'''

TRIVY_REPORT = {'SchemaVersion': 2, 'ArtifactName': '.', 'Results': [{
    'Class': 'lang-pkgs', 'Type': 'jar', 'Target': 'Java', 'Vulnerabilities': [{
        'VulnerabilityID': 'CVE-2025-0001', 'PkgName': 'io.netty:netty-codec-http', 'InstalledVersion': '4.1.132.Final',
        'Severity': 'HIGH'}]}]}


def _scripts(target, text):
    if target == gen.SHELL:
        return [text]
    if target == gen.GITLAB:
        return ['\n'.join(job['script']) + '\n' for job in yaml.safe_load(text).values()]
    doc = yaml.safe_load(text)
    if target == gen.GITHUB:
        return [step['run'] for job in doc['jobs'].values() for step in job['steps'] if 'run' in step]
    return [step['script'] for step in doc['steps'] if 'script' in step]


class RunTest(unittest.TestCase):

    def setUp(self):
        self.box = Sandbox()
        self.addCleanup(self.box.cleanup)
        docker = os.path.join(self.box.bin, 'docker')
        self.box._write(docker, _FAKE_DOCKER.format(python=sys.executable))
        self.docker_log = os.path.join(self.box.root, 'docker.jsonl')
        with open(os.path.join(self.box.work, 'trivy.json'), 'w') as handle:
            json.dump(TRIVY_REPORT, handle)
        jar = os.path.join(self.box.root, '.m2', 'repository', 'io', 'netty', 'netty-codec-http', '4.1.132.Final')
        os.makedirs(jar)
        import zipfile
        with zipfile.ZipFile(os.path.join(jar, 'netty-codec-http-4.1.132.Final.jar'), 'w') as archive:
            archive.writestr('io/netty/handler/codec/http/HttpObjectDecoder.class', b'x')
            archive.writestr('META-INF/MANIFEST.MF', b'm')
        self.script = render(ci_recipes.RECIPES['Trivy Scan'], gen.SHELL, 'upload', runner_image=RUNNER_IMAGE).text

    def _run(self, **env):
        env = {'SECOPS_API_TOKEN': 'tok', 'SECOPS_NEW_STREAM': 'true', 'FAKE_DOCKER_LOG': self.docker_log,
               'REAL_RUNNER': str(ROOT / 'scan-runner' / 'runner.py'), **env}
        return self.box.run(self.script, env)

    def _docker_calls(self):
        if not os.path.exists(self.docker_log):
            return []
        with open(self.docker_log) as handle:
            return [json.loads(line) for line in handle if line.strip()]

    def test_the_index_the_runner_wrote_is_uploaded_with_the_report(self):
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stderr)
        (call,) = self.box.curl_calls()
        argv = call['argv']
        self.assertIn('content_index=@content-index.jsonl.gz', argv)
        self.assertEqual(argv.count('-F'), 2, 'the report and the index')
        (docker,) = self._docker_calls()
        self.assertEqual(docker[0], 'run')
        self.assertIn(RUNNER_IMAGE, docker)
        self.assertEqual(docker[docker.index(RUNNER_IMAGE) + 1:],
                         ['content-index', '--report', 'trivy.json', '--output', 'content-index.jsonl.gz'])
        self.assertIn('--user', docker)
        mounts = [docker[i + 1] for i, arg in enumerate(docker) if arg == '-v']
        self.assertTrue(any(m.endswith('/.m2:/secops-home/.m2:ro') for m in mounts), mounts)
        self.assertFalse(any('.gradle' in m for m in mounts), 'a cache the machine does not have is not mounted')
        self.assertTrue(os.path.isfile(os.path.join(self.box.work, 'content-index.jsonl.gz')))

    def test_nothing_found_means_no_file_and_an_upload_without_the_field(self):
        with open(os.path.join(self.box.work, 'trivy.json'), 'w') as handle:
            json.dump({'SchemaVersion': 2, 'Results': []}, handle)
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stderr)
        (call,) = self.box.curl_calls()
        self.assertFalse(any('content_index' in arg for arg in call['argv']))
        self.assertFalse(os.path.exists(os.path.join(self.box.work, 'content-index.jsonl.gz')))

    def test_a_failing_step_never_stops_the_upload(self):
        result = self._run(FAKE_INDEX='fail')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('without an index', result.stderr)
        (call,) = self.box.curl_calls()
        self.assertFalse(any('content_index' in arg for arg in call['argv']))

    def test_a_stale_index_from_an_earlier_run_is_not_sent_when_this_run_wrote_none(self):
        stale = os.path.join(self.box.work, 'content-index.jsonl.gz')
        with open(stale, 'w') as handle:
            handle.write('old')
        result = self._run(FAKE_INDEX='fail')
        self.assertEqual(result.returncode, 0, result.stderr)
        (call,) = self.box.curl_calls()
        self.assertFalse(any('content_index' in arg for arg in call['argv']))
        self.assertFalse(os.path.exists(stale))


if __name__ == '__main__':
    unittest.main()
