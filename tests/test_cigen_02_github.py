"""CIGEN-02: the GitHub Actions target.

Every recipe and mode gives a workflow valid against SchemaStore's GitHub workflow schema (a copy, no network), with
the planned shape: default-branch pushes and manual runs only, read-only permissions, checkout pinned by commit, the
token in the upload step only. The steps' scripts are cut out and run under dash, the scanner through a fake `docker`
that plays `docker run` (mounts, workdir, entrypoint) and hands over to the fake scanner, the upload through the fake
curl. Values holding `${{ … }}` reach the API unchanged and never form an expression in the file.
"""
import json
import os
import re
import stat
import subprocess
import sys
import unittest
from pathlib import Path

import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import ci_docker
from services import ci_generator as gen
from services import ci_github
from services import ci_recipes
from services.ci_generator import Identity, generate
from tests import test_cigen_01_generator as cigen01
from tests.cigen_support import DASH, Sandbox, form_strings

GOLDEN_DIR = Path(__file__).resolve().parent / 'fixtures' / 'cigen'
SCHEMA = GOLDEN_DIR / 'schemas' / 'github-workflow.json'
UPDATE = os.environ.get('CIGEN_UPDATE_GOLDEN') == '1'
GITHUB_ENV = {'GITHUB_RUN_ID': '9876543210', 'GITHUB_SHA': 'feedface1234567', 'GITHUB_REF_NAME': 'main'}


class _Yaml12Loader(yaml.SafeLoader):
    """YAML 1.2 booleans only: GitHub reads `on:` as the key "on", PyYAML's YAML 1.1 as True."""


_Yaml12Loader.yaml_implicit_resolvers = {
    key: [(tag, rx) for tag, rx in resolvers if tag != 'tag:yaml.org,2002:bool']
    for key, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()}
_Yaml12Loader.add_implicit_resolver('tag:yaml.org,2002:bool', re.compile(r'^(?:true|false)$'), list('tf'))


def workflow(text):
    return yaml.load(text, Loader=_Yaml12Loader)


def render(recipe, mode, **kw):
    kw.setdefault('identity', cigen01.identity_for(recipe.scanner))
    kw.setdefault('params', cigen01.PARAMS)
    return generate(recipe, target=gen.GITHUB, mode=mode, dashboard_url=cigen01.BASE_URL, site_name=cigen01.SITE,
                    overrides=kw.pop('overrides', {}), **kw)


def all_cases():
    for recipe in list(ci_recipes.RECIPES.values()) + [ci_recipes.SARIF_RECIPE, ci_recipes.custom_recipe('Acme')]:
        for mode in recipe.modes:
            yield recipe, mode


def steps(text):
    doc = workflow(text)
    (job,) = doc['jobs'].values()
    return {step.get('name', 'checkout'): step for step in job['steps']}


_FAKE_DOCKER = r'''#!{python}
import json, os, subprocess, sys
args = sys.argv[1:]
with open(os.environ['FAKE_DOCKER_LOG'], 'a') as f:
    f.write(json.dumps(args) + '\n')
assert args[0] == 'run', args
options, env, mounts, i = {{}}, {{}}, [], 1
while i < len(args) and args[i].startswith('-'):
    flag = args[i]
    if flag == '--rm':
        i += 1
        continue
    value = args[i + 1]
    if flag == '-e':
        key, _, val = value.partition('=')
        env[key] = val
    elif flag == '-v':
        host, _, container = value.rpartition(':')
        mounts.append((host, container))
    else:
        options[flag] = value
    i += 2
image, rest = args[i], args[i + 1:]
workdir = options.get('-w')
cwd = next(host for host, container in mounts if container == workdir)
entry = options['--entrypoint']
call = ['sh'] + rest if entry == 'sh' else [os.path.basename(entry)] + rest
sys.exit(subprocess.call(call, cwd=cwd, env={{**os.environ, 'FAKE_IMAGE': image}}))
'''


def _add_fake_docker(box):
    path = os.path.join(box.bin, 'docker')
    with open(path, 'w') as f:
        f.write(_FAKE_DOCKER.format(python=sys.executable))
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    box.docker_log = os.path.join(box.root, 'docker.jsonl')


def _docker_calls(box):
    if not os.path.exists(box.docker_log):
        return []
    with open(box.docker_log) as f:
        return [json.loads(line) for line in f if line.strip()]


def _step_env(step, token='tok'):
    """The step's `env:` as Actions would pass it: the secret set, the repository variables unset (empty)."""
    out = {}
    for name, value in (step.get('env') or {}).items():
        if 'secrets.SECOPS_API_TOKEN' in value:
            out[name] = token
        elif value.startswith('${{ vars.'):
            out[name] = ''
        else:
            out[name] = value
    return out


class GitHubGoldenTest(unittest.TestCase):

    def test_the_four_production_scanners_match_their_goldens(self):
        seen = set()
        for name in cigen01.PRIORITY:
            recipe = ci_recipes.RECIPES[name]
            for mode in recipe.modes:
                golden = f'{gen._slug(name)}.github.{mode}.txt'
                seen.add(golden)
                with self.subTest(golden):
                    text = render(recipe, mode).text
                    path = GOLDEN_DIR / golden
                    if UPDATE:
                        path.write_text(text)
                    self.assertTrue(path.exists(), f'{golden} is missing; run with CIGEN_UPDATE_GOLDEN=1 and review it')
                    self.assertEqual(text, path.read_text())
        self.assertEqual({p.name for p in GOLDEN_DIR.glob('*.github.*.txt')}, seen, 'D7: goldens for four scanners')


class GitHubStructureTest(unittest.TestCase):

    def test_every_output_is_a_valid_workflow(self):
        import jsonschema
        validator = jsonschema.Draft7Validator(json.loads(SCHEMA.read_text()))
        for recipe, mode in all_cases():
            with self.subTest(recipe=recipe.scanner, mode=mode):
                errors = [e.message for e in validator.iter_errors(workflow(render(recipe, mode).text))]
                self.assertEqual(errors, [])
        self.assertTrue(list(validator.iter_errors({'on': 'push', 'jobs': {'x': {'steps': [{'run': 5}]}}})))

    def test_the_workflow_has_the_planned_shape(self):
        for recipe, mode in all_cases():
            with self.subTest(recipe=recipe.scanner, mode=mode):
                text = render(recipe, mode).text
                doc = workflow(text)
                self.assertEqual(doc['on'], {'push': {'branches': ['main']}, 'workflow_dispatch': {}},
                                 'no pull_request, no other branch: branches do not separate streams')
                self.assertEqual(doc['permissions'], {'contents': 'read'})
                by_name = steps(text)
                self.assertEqual(by_name['checkout']['uses'], ci_github.CHECKOUT)
                self.assertRegex(ci_github.CHECKOUT, r'@[0-9a-f]{40}$')
                upload = by_name['Upload']
                self.assertEqual(upload['shell'], 'sh')
                self.assertEqual(upload['env']['SECOPS_API_TOKEN'], '${{ secrets.SECOPS_API_TOKEN }}')
                expressions = re.findall(r'\$\{\{.*?\}\}', text)
                self.assertLessEqual(set(expressions), {'${{ secrets.SECOPS_API_TOKEN }}', '${{ vars.SECOPS_URL }}',
                                                        '${{ vars.SECOPS_NEW_STREAM }}'})
                if mode == ci_recipes.FULL:
                    scan = by_name['Scan']
                    self.assertNotIn('SECOPS_API_TOKEN', scan['run'], 'the scan step never sees the token')
                    self.assertNotIn('env', scan)
                else:
                    self.assertNotIn('Scan', by_name)

    def test_docker_runs_as_the_runner_with_a_cache_outside_the_checkout(self):
        for name, recipe in ci_recipes.RECIPES.items():
            if ci_recipes.FULL not in recipe.modes:
                continue
            with self.subTest(name):
                run = steps(render(recipe, 'full').text)['Scan']['run']
                (line,) = [ln for ln in run.splitlines() if ln.startswith('docker run ')]
                self.assertEqual('--user "$(id -u):$(id -g)"' in line, not recipe.docker_root)
                self.assertIn('-e HOME=/secops-cache -e TMPDIR=/secops-cache/tmp', line)
                self.assertIn('-v "${SECOPS_CACHE}:/secops-cache"', line)
                self.assertIn(f'-v "$PWD:{ci_docker.workdir(recipe)}" -w {ci_docker.workdir(recipe)}', line)
                self.assertIn(gen.sq(recipe.image), line, 'docker run uses the recipe image, not the CI shell image')
                if not recipe.install:
                    self.assertIn(f'--entrypoint {recipe.binary or recipe.command.split()[0]} ', line)
                self.assertIn('SECOPS_CACHE="${SECOPS_CACHE:-$RUNNER_TEMP/secops-cache}"', run)

    def test_the_non_root_images_run_as_the_runner_user(self):
        # D3: the images the probe found not running as root (tests/test_cigen_02_images.py NON_ROOT) must not
        # be left to their own user, which cannot write the runner's checkout.
        from tests.test_cigen_02_images import NON_ROOT
        for name in NON_ROOT:
            with self.subTest(name):
                self.assertFalse(ci_recipes.RECIPES[name].docker_root)
                run = steps(render(ci_recipes.RECIPES[name], 'full').text)['Scan']['run']
                self.assertIn('--user "$(id -u):$(id -g)"', run)
        self.assertIn('--data /secops-cache/dependency-check',
                      steps(render(ci_recipes.RECIPES['Dependency Check Scan'], 'full').text)['Scan']['run'])

    @unittest.skipUnless(DASH, 'dash is not installed')
    def test_every_script_is_posix_sh(self):
        for recipe, mode in all_cases():
            for name, step in steps(render(recipe, mode).text).items():
                if 'run' not in step:
                    continue
                with self.subTest(recipe=recipe.scanner, mode=mode, step=name):
                    result = subprocess.run([DASH, '-n'], input=step['run'], capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stderr)


@unittest.skipUnless(DASH, 'dash is not installed')
class GitHubRunTest(unittest.TestCase):

    def _box(self, recipe):
        tool = recipe.command.split()[0]
        box = Sandbox(scanners=(os.path.basename(recipe.binary or tool),), noops=('pip',))
        _add_fake_docker(box)
        self.addCleanup(box.cleanup)
        return box

    def _env(self, box, **extra):
        return {**GITHUB_ENV, 'RUNNER_TEMP': os.path.join(box.root, 'runner-temp'),
                'GITHUB_WORKSPACE': box.work, 'FAKE_DOCKER_LOG': box.docker_log, **extra}

    def _run_full(self, recipe, report_body='{"k": 1}\n', rc=0):
        box = self._box(recipe)
        by_name = steps(render(recipe, 'full').text)
        fixture = os.path.join(box.root, 'fixture')
        with open(fixture, 'w') as f:
            f.write(report_body)
        env = self._env(box, FAKE_REPORT=fixture, FAKE_RC=str(rc))
        if '> {report}' in recipe.command:
            env['FAKE_STDOUT'] = '1'
        else:
            # The container's workdir is the checkout: the report lands there, under its host name.
            env['FAKE_OUT'] = os.path.join(box.work, recipe.report_file if recipe.report_path else recipe.report)
        scanned = box.run(by_name['Scan']['run'], env)
        uploaded = None
        if scanned.returncode == 0:
            uploaded = box.run(by_name['Upload']['run'], {**self._env(box), **_step_env(by_name['Upload'])})
        return box, scanned, uploaded

    def test_every_full_recipe_scans_then_uploads(self):
        for recipe in ci_recipes.RECIPES.values():
            if ci_recipes.FULL not in recipe.modes:
                continue
            with self.subTest(recipe.scanner):
                box, scanned, uploaded = self._run_full(recipe)
                self.assertEqual(scanned.returncode, 0, scanned.stderr)
                self.assertEqual(uploaded.returncode, 0, uploaded.stderr)
                (docker,) = _docker_calls(box)
                self.assertIn(recipe.image, docker)
                self.assertTrue(os.path.isdir(os.path.join(box.root, 'runner-temp', 'secops-cache', 'tmp')))
                call = box.curl_calls()[-1]
                self.assertEqual(call['file'], '{"k": 1}\n')
                sent = form_strings(call['argv'])
                self.assertIn(f'scan_type={recipe.scanner}', sent)
                self.assertIn('build_id=9876543210', sent)
                self.assertIn('commit_hash=feedface1234567', sent)
                self.assertIn('branch_tag=main', sent)
                self.assertEqual(call['argv'][-1], f'{cigen01.BASE_URL}/api/v3/import-scan/',
                                 'an unset repository variable SECOPS_URL falls back to the default')

    def test_a_failed_scan_uploads_nothing(self):
        box, scanned, uploaded = self._run_full(ci_recipes.RECIPES['Trivy Scan'], rc=3)
        self.assertEqual(scanned.returncode, 3)
        self.assertIsNone(uploaded)
        self.assertEqual(box.curl_calls(), [])

    def test_gosec_report_from_the_container_goes_up_as_written_with_its_workdir_as_source_root(self):
        """IAV-11b: the paths gosec wrote in the container start at the container's workdir, which is the root sent."""
        recipe = ci_recipes.RECIPES['Gosec Scanner']
        report = json.dumps({'Issues': [{'file': '/src/cmd/main.go'}]})
        box, scanned, uploaded = self._run_full(recipe, report_body=report)
        self.assertEqual(uploaded.returncode, 0, uploaded.stderr)
        call = box.curl_calls()[-1]
        self.assertEqual(call['file'], report)
        self.assertIn(f'source_root={ci_docker.workdir(recipe)}', form_strings(call['argv']))

    def test_expressions_in_values_never_reach_actions(self):
        nasty = {**cigen01.NASTY, 'service': "svc ${{ secrets.SECOPS_API_TOKEN }} ${{github.token}} $''{{ x }}",
                 'test_title': 'a${{ b'}
        text = render(ci_recipes.RECIPES['Trivy Scan'], 'upload', identity=Identity(**nasty)).text
        self.assertLessEqual(set(re.findall(r'\$\{\{.*?\}\}', text)),
                             {'${{ secrets.SECOPS_API_TOKEN }}', '${{ vars.SECOPS_URL }}',
                              '${{ vars.SECOPS_NEW_STREAM }}'})
        self.assertEqual(text.count('${{'), 3, 'only the generator\'s own expressions')
        box = self._box(ci_recipes.RECIPES['Trivy Scan'])
        with open(os.path.join(box.work, 'trivy.json'), 'w') as f:
            f.write('{}')
        upload = steps(text)['Upload']
        result = box.run(upload['run'], {**self._env(box), **_step_env(upload), 'SECOPS_NEW_STREAM': 'true'})
        self.assertEqual(result.returncode, 0, result.stderr)
        sent = form_strings(box.curl_calls()[-1]['argv'])
        for name, value in nasty.items():
            self.assertIn(f'{name}={value}', sent)
        self.assertEqual(os.listdir(box.work), ['trivy.json'], 'a field value ran as a command')


if __name__ == '__main__':
    unittest.main()
