"""CIGEN-02: the Azure DevOps and Jenkins targets.

Both run the scanner with `docker run` on the agent (services/ci_docker.py) and upload from the agent's shell, like
GitHub. Checked here: goldens for the four production scanners, structure (default branch only, the token in the
upload step or stage only), each target's own expansion syntax kept out of user values (Azure `$(…)`, `${{ … }}`,
`$[ … ]`; Groovy `\\` and `'''`), and the scripts run under dash with a fake `docker` and a fake curl.

Jenkins has no schema. `JenkinsGroovyTest` parses every Jenkinsfile with real Groovy (Docker image `groovy`), stubs
for the pipeline DSL, and checks that each `sh` body Groovy reads is byte for byte the script the generator wrote; it
runs only with CIGEN_DOCKER=1 on a machine with Docker.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import ci_docker
from services import ci_generator as gen
from services import ci_jenkins
from services import ci_recipes
from services.ci_generator import Identity, generate
from tests import test_cigen_01_generator as cigen01
from tests import test_cigen_02_github as github_tests
from tests.cigen_support import BASH, DASH, Sandbox, form_strings

GOLDEN_DIR = Path(__file__).resolve().parent / 'fixtures' / 'cigen'
UPDATE = os.environ.get('CIGEN_UPDATE_GOLDEN') == '1'
AZURE_ENV = {'BUILD_BUILDID': '321', 'BUILD_SOURCEVERSION': 'cafe1234beef5678', 'BUILD_SOURCEBRANCH': 'refs/heads/main'}
JENKINS_ENV = {'BUILD_NUMBER': '57', 'GIT_COMMIT': 'deadbeef00112233', 'GIT_BRANCH': 'origin/main'}
AZURE_MACRO = re.compile(r'\$\([A-Za-z0-9._-]+\)|\$\{\{|\$\[')


def render(target, recipe, mode, **kw):
    kw.setdefault('identity', cigen01.identity_for(recipe.scanner))
    kw.setdefault('params', cigen01.PARAMS)
    return generate(recipe, target=target, mode=mode, dashboard_url=cigen01.BASE_URL, site_name=cigen01.SITE,
                    overrides=kw.pop('overrides', {}), **kw)


def all_cases():
    for recipe in list(ci_recipes.RECIPES.values()) + [ci_recipes.SARIF_RECIPE, ci_recipes.custom_recipe('Acme')]:
        for mode in recipe.modes:
            yield recipe, mode


def azure_steps(text):
    doc = yaml.safe_load(text)
    return doc, {step.get('displayName', 'checkout'): step for step in doc['steps']}


def groovy_unescape(body):
    """What Groovy reads from a '''…''' string: `\\x` escapes (the generator writes only `\\\\` and `\\'`)."""
    out, i = [], 0
    while i < len(body):
        if body[i] == '\\' and i + 1 < len(body):
            out.append({'n': '\n', 't': '\t'}.get(body[i + 1], body[i + 1]))
            i += 2
        else:
            out.append(body[i])
            i += 1
    return ''.join(out)


def jenkins_bodies(text):
    """[(stage name, shell script)] of every `sh '''…'''` in a Jenkinsfile, as Groovy reads them."""
    result = []
    for stage in re.finditer(r"stage\('((?:\\.|[^'\\])*)'\) \{(.*?)\n    \}", text, re.S):
        for body in re.finditer(r"sh '''(.*?)(?<!\\)'''", stage.group(2), re.S):
            result.append((groovy_unescape(stage.group(1)), groovy_unescape(body.group(1))))
    return result


class _Goldens:
    target = None

    def test_the_four_production_scanners_match_their_goldens(self):
        seen = set()
        for name in cigen01.PRIORITY:
            recipe = ci_recipes.RECIPES[name]
            for mode in recipe.modes:
                golden = f'{gen._slug(name)}.{self.target}.{mode}.txt'
                seen.add(golden)
                with self.subTest(golden):
                    text = render(self.target, recipe, mode).text
                    path = GOLDEN_DIR / golden
                    if UPDATE:
                        path.write_text(text)
                    self.assertTrue(path.exists(), f'{golden} is missing; run with CIGEN_UPDATE_GOLDEN=1 and review it')
                    self.assertEqual(text, path.read_text())
        self.assertEqual({p.name for p in GOLDEN_DIR.glob(f'*.{self.target}.*.txt')}, seen)


class AzureGoldenTest(_Goldens, unittest.TestCase):
    target = gen.AZURE


class JenkinsGoldenTest(_Goldens, unittest.TestCase):
    target = gen.JENKINS


class AzureStructureTest(unittest.TestCase):

    def test_the_pipeline_has_the_planned_shape(self):
        for recipe, mode in all_cases():
            with self.subTest(recipe=recipe.scanner, mode=mode):
                doc, steps = azure_steps(render(gen.AZURE, recipe, mode).text)
                self.assertEqual(doc['trigger'], {'branches': {'include': ['main']}})
                self.assertEqual(doc['pr'], 'none', 'no pull request builds: branches do not separate streams')
                self.assertEqual(doc['pool'], {'vmImage': 'ubuntu-latest'})
                expected = {'checkout': 'self', 'persistCredentials': False}
                if recipe.full_history:     # ONB-01 part 4: a history scanner gets a full clone
                    expected['fetchDepth'] = 0
                self.assertEqual(steps['checkout'], expected)
                upload = steps['Upload']
                self.assertEqual(upload['env'], {'SECOPS_API_TOKEN': '$(SECOPS_API_TOKEN)'})
                if mode == ci_recipes.FULL:
                    self.assertNotIn('SECOPS_API_TOKEN', steps['Scan']['script'])
                    self.assertNotIn('env', steps['Scan'])
                else:
                    self.assertNotIn('Scan', steps)
                for step in steps.values():
                    if 'script' in step:
                        self.assertEqual(AZURE_MACRO.findall(step['script']), [],
                                         'no Azure macro or expression in a script: only in the env mapping')

    @unittest.skipUnless(DASH, 'dash is not installed')
    def test_every_script_is_posix_sh_and_bash_reads_it_too(self):
        for recipe, mode in all_cases():
            for name, step in azure_steps(render(gen.AZURE, recipe, mode).text)[1].items():
                if 'script' not in step:
                    continue
                for shell in (DASH, BASH):
                    with self.subTest(recipe=recipe.scanner, mode=mode, step=name, shell=shell):
                        result = subprocess.run([shell, '-n'], input=step['script'], capture_output=True, text=True)
                        self.assertEqual(result.returncode, 0, result.stderr)


class JenkinsStructureTest(unittest.TestCase):

    def test_the_pipeline_has_the_planned_shape(self):
        for recipe, mode in all_cases():
            with self.subTest(recipe=recipe.scanner, mode=mode):
                text = render(gen.JENKINS, recipe, mode).text
                bodies = jenkins_bodies(text)
                names = [name for name, _body in bodies]
                expected = ([f'SecOps {recipe.scanner}: scan'] if mode == ci_recipes.FULL else []) + \
                    [f'SecOps {recipe.scanner}: upload']
                self.assertEqual(names, expected)
                self.assertEqual(text.count("when { branch 'main' }"), len(expected))
                self.assertEqual(text.count('withCredentials('), 1)
                upload_stage = text.split(f": upload') {{", 1)[1]
                self.assertIn("withCredentials([string(credentialsId: 'secops-api-token', "
                              "variable: 'SECOPS_API_TOKEN')])", upload_stage, 'the token only in the upload stage')
                for name, body in bodies:
                    self.assertTrue(body.startswith('#!/bin/sh\n'), f'{name}: Jenkins would run it with sh -xe')
                    self.assertNotRegex(body, r'set\s+-[a-z]*x|set\s+-o\s+xtrace')
                    for line in body.splitlines():
                        if re.search(r'\becho\b', line):
                            self.assertNotRegex(line, r'\$\{?SECOPS_API_TOKEN\b', 'the token is never echoed')
                    if name.endswith(': scan'):
                        self.assertNotIn('SECOPS_API_TOKEN', body)
                groovy = re.sub(r"sh '''.*?(?<!\\)'''", "sh ''", text, flags=re.S)   # the scripts are strings
                groovy = re.sub(r'//[^\n]*', '', groovy)
                self.assertEqual(groovy.count('{'), groovy.count('}'), 'braces balance')

    @unittest.skipUnless(DASH, 'dash is not installed')
    def test_every_body_is_posix_sh(self):
        for recipe, mode in all_cases():
            for name, body in jenkins_bodies(render(gen.JENKINS, recipe, mode).text):
                with self.subTest(recipe=recipe.scanner, mode=mode, stage=name):
                    result = subprocess.run([DASH, '-n'], input=body, capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_groovy_strings_read_back_exactly(self):
        for text in ("a\\b", "x'''y", "''''", "\\'''", "tab\\t end\\", "$x ${y} \\${z}"):
            with self.subTest(text):
                quoted = ci_jenkins.groovy_string(text)
                self.assertTrue(quoted.startswith("'''") and quoted.endswith("'''"))
                inner = quoted[3:-3]
                self.assertNotRegex(inner, r"(?<!\\)'''")
                self.assertEqual(groovy_unescape(inner), text)


@unittest.skipUnless(DASH, 'dash is not installed')
class AzureRunTest(unittest.TestCase):

    def _box(self, recipe):
        tool = recipe.command.split()[0]
        box = Sandbox(scanners=(os.path.basename(recipe.binary or tool),), noops=('pip',))
        github_tests._add_fake_docker(box)
        self.addCleanup(box.cleanup)
        return box

    def _env(self, box, **extra):
        return {**AZURE_ENV, 'AGENT_TEMPDIRECTORY': os.path.join(box.root, 'agent-temp'),
                'BUILD_SOURCESDIRECTORY': box.work, 'FAKE_DOCKER_LOG': box.docker_log, **extra}

    def test_every_full_recipe_scans_then_uploads(self):
        for recipe in ci_recipes.RECIPES.values():
            if ci_recipes.FULL not in recipe.modes:
                continue
            with self.subTest(recipe.scanner):
                box = self._box(recipe)
                _doc, steps = azure_steps(render(gen.AZURE, recipe, 'full').text)
                fixture = os.path.join(box.root, 'fixture')
                with open(fixture, 'w') as f:
                    f.write('{"k": 1}\n')
                env = self._env(box, FAKE_REPORT=fixture)
                if '> {report}' in recipe.command:
                    env['FAKE_STDOUT'] = '1'
                else:
                    env['FAKE_OUT'] = os.path.join(box.work, recipe.report_file if recipe.report_path else recipe.report)
                scanned = box.run(steps['Scan']['script'], env)
                self.assertEqual(scanned.returncode, 0, scanned.stderr)
                self.assertTrue(os.path.isdir(os.path.join(box.root, 'agent-temp', 'secops-cache', 'tmp')))
                uploaded = box.run(steps['Upload']['script'], self._env(box, SECOPS_API_TOKEN='tok'))
                self.assertEqual(uploaded.returncode, 0, uploaded.stderr)
                call = box.curl_calls()[-1]
                self.assertEqual(call['file'], '{"k": 1}\n')
                sent = form_strings(call['argv'])
                for expected in (f'scan_type={recipe.scanner}', 'build_id=321', 'commit_hash=cafe1234beef5678',
                                 'branch_tag=main'):
                    self.assertIn(expected, sent)

    def test_an_undefined_secret_is_not_sent(self):
        box = self._box(ci_recipes.RECIPES['Trivy Scan'])
        with open(os.path.join(box.work, 'trivy.json'), 'w') as f:
            f.write('{}')
        _doc, steps = azure_steps(render(gen.AZURE, ci_recipes.RECIPES['Trivy Scan'], 'upload').text)
        result = box.run(steps['Upload']['script'], self._env(box, SECOPS_API_TOKEN='$(SECOPS_API_TOKEN)'))
        self.assertEqual(result.returncode, 1)
        self.assertIn('Define the secret variable SECOPS_API_TOKEN', result.stderr)
        self.assertEqual(box.curl_calls(), [])

    def test_values_with_azure_syntax_arrive_byte_for_byte(self):
        nasty = {**cigen01.NASTY, 'service': 'svc $(System.AccessToken) $(SECOPS_API_TOKEN)',
                 'test_title': '${{ variables.x }} $[variables.y] $$(x)'}
        text = render(gen.AZURE, ci_recipes.RECIPES['Trivy Scan'], 'upload', identity=Identity(**nasty)).text
        _doc, steps = azure_steps(text)
        self.assertEqual(AZURE_MACRO.findall(steps['Upload']['script']), [])
        box = self._box(ci_recipes.RECIPES['Trivy Scan'])
        with open(os.path.join(box.work, 'trivy.json'), 'w') as f:
            f.write('{}')
        result = box.run(steps['Upload']['script'], self._env(box, SECOPS_API_TOKEN='tok', SECOPS_NEW_STREAM='true'))
        self.assertEqual(result.returncode, 0, result.stderr)
        sent = form_strings(box.curl_calls()[-1]['argv'])
        for name, value in nasty.items():
            self.assertIn(f'{name}={value}', sent)
        self.assertEqual(os.listdir(box.work), ['trivy.json'])


@unittest.skipUnless(DASH, 'dash is not installed')
class JenkinsRunTest(unittest.TestCase):

    def _box(self, recipe):
        tool = recipe.command.split()[0]
        box = Sandbox(scanners=(os.path.basename(recipe.binary or tool),), noops=('pip',))
        github_tests._add_fake_docker(box)
        self.addCleanup(box.cleanup)
        return box

    def _env(self, box, **extra):
        return {**JENKINS_ENV, 'WORKSPACE': box.work, 'FAKE_DOCKER_LOG': box.docker_log, **extra}

    def test_every_full_recipe_scans_then_uploads(self):
        for recipe in ci_recipes.RECIPES.values():
            if ci_recipes.FULL not in recipe.modes:
                continue
            with self.subTest(recipe.scanner):
                box = self._box(recipe)
                (_scan_name, scan), (_upload_name, upload) = jenkins_bodies(render(gen.JENKINS, recipe, 'full').text)
                fixture = os.path.join(box.root, 'fixture')
                with open(fixture, 'w') as f:
                    f.write('{"k": 1}\n')
                env = self._env(box, FAKE_REPORT=fixture)
                if '> {report}' in recipe.command:
                    env['FAKE_STDOUT'] = '1'
                else:
                    env['FAKE_OUT'] = os.path.join(box.work, recipe.report_file if recipe.report_path else recipe.report)
                scanned = box.run(scan, env)
                self.assertEqual(scanned.returncode, 0, scanned.stderr)
                self.assertTrue(os.path.isdir(box.work + '@tmp/secops-cache/tmp'))
                uploaded = box.run(upload, self._env(box, SECOPS_API_TOKEN='tok'))
                self.assertEqual(uploaded.returncode, 0, uploaded.stderr)
                call = box.curl_calls()[-1]
                self.assertEqual(call['file'], '{"k": 1}\n')
                sent = form_strings(call['argv'])
                for expected in (f'scan_type={recipe.scanner}', 'build_id=57', 'commit_hash=deadbeef00112233',
                                 'branch_tag=main'):
                    self.assertIn(expected, sent)
                shutil.rmtree(box.work + '@tmp', ignore_errors=True)

    def test_values_with_groovy_and_shell_syntax_arrive_byte_for_byte(self):
        nasty = {**cigen01.NASTY, 'service': "svc ''' \\ \\\\ \\n ${env.X} $X \\${y}",
                 'test_title': "end\\"}
        text = render(gen.JENKINS, ci_recipes.RECIPES['Trivy Scan'], 'upload', identity=Identity(**nasty)).text
        ((_name, upload),) = jenkins_bodies(text)
        box = self._box(ci_recipes.RECIPES['Trivy Scan'])
        with open(os.path.join(box.work, 'trivy.json'), 'w') as f:
            f.write('{}')
        result = box.run(upload, self._env(box, SECOPS_API_TOKEN='tok', SECOPS_NEW_STREAM='true', X='must-not-appear'))
        self.assertEqual(result.returncode, 0, result.stderr)
        sent = form_strings(box.curl_calls()[-1]['argv'])
        for name, value in nasty.items():
            self.assertIn(f'{name}={value}', sent)
        self.assertEqual(os.listdir(box.work), ['trivy.json'])

    def test_a_branch_from_a_non_multibranch_job_loses_its_remote_prefix(self):
        box = self._box(ci_recipes.RECIPES['Trivy Scan'])
        with open(os.path.join(box.work, 'trivy.json'), 'w') as f:
            f.write('{}')
        ((_name, upload),) = jenkins_bodies(render(gen.JENKINS, ci_recipes.RECIPES['Trivy Scan'], 'upload').text)
        result = box.run(upload, self._env(box, SECOPS_API_TOKEN='tok', SECOPS_NEW_STREAM='true',
                                           GIT_BRANCH='origin/release/1.2', GIT_COMMIT=''))
        self.assertEqual(result.returncode, 0, result.stderr)
        sent = form_strings(box.curl_calls()[-1]['argv'])
        self.assertIn('branch_tag=release/1.2', sent)
        self.assertFalse(any(s.startswith('commit_hash=') for s in sent), 'no commit without the git plugin')


_GROOVY_STUBS = r'''
def captured = []
def b = new Binding()
b.setVariable('any', 'any')
b.setVariable('pipeline', { Closure c -> c() })
b.setVariable('agent', { x -> })
b.setVariable('stages', { Closure c -> c() })
b.setVariable('stage', { String name, Closure c -> captured << ['STAGE', name]; c() })
b.setVariable('when', { Closure c -> })
b.setVariable('branch', { String x -> })
b.setVariable('steps', { Closure c -> c() })
b.setVariable('string', { Map m -> m })
b.setVariable('withCredentials', { List l, Closure c ->
    captured << ['CREDENTIALS', l[0].credentialsId + '/' + l[0].variable]; c() })
b.setVariable('sh', { String x -> captured << ['SH', x] })
new GroovyShell(b).evaluate(new File(args[0]).text)
captured.each { kind, value -> print(kind + '\u0000' + value.bytes.encodeBase64() + '\n') }
'''


@unittest.skipUnless(os.environ.get('CIGEN_DOCKER') == '1' and shutil.which('docker'),
                     'needs Docker and CIGEN_DOCKER=1')
class JenkinsGroovyTest(unittest.TestCase):
    """Real Groovy reads each generated Jenkinsfile; its `sh` strings must be the generator's scripts exactly."""

    def test_groovy_reads_every_script_exactly(self):
        import base64
        cases = [(recipe, mode, {}) for recipe, mode in all_cases()]
        cases.append((ci_recipes.RECIPES['Trivy Scan'], 'upload',
                      {'identity': Identity(**{**cigen01.NASTY, 'service': "svc ''' \\ \\\\ \\n ${env.X} $X",
                                              'test_title': "end\\"})}))
        with tempfile.TemporaryDirectory(dir=os.path.expanduser('~')) as tmp:
            Path(tmp, 'stubs.groovy').write_text(_GROOVY_STUBS)
            expected = {}
            for i, (recipe, mode, kw) in enumerate(cases):
                text = render(gen.JENKINS, recipe, mode, **kw).text
                Path(tmp, f'{i}.jenkinsfile').write_text(text)
                expected[i] = jenkins_bodies(text)
            files = ' '.join(f'/w/{i}.jenkinsfile' for i in expected)
            result = subprocess.run(
                ['docker', 'run', '--rm', '-v', f'{tmp}:/w', 'groovy:4.0-jdk17', 'sh', '-c',
                 f'for f in {files}; do echo "== $f"; groovy /w/stubs.groovy "$f" || exit 1; done'],
                capture_output=True, text=True, timeout=1800)
            self.assertEqual(result.returncode, 0, result.stderr[-2000:])
            chunks = result.stdout.split('== /w/')[1:]
            self.assertEqual(len(chunks), len(expected))
            for chunk in chunks:
                header, _, rest = chunk.partition('\n')
                i = int(header.split('.')[0])
                read = []
                for line in rest.splitlines():
                    kind, value = line.split('\x00')
                    read.append((kind, base64.b64decode(value).decode()))
                with self.subTest(case=i):
                    stages = [v for k, v in read if k == 'STAGE']
                    scripts = [v for k, v in read if k == 'SH']
                    self.assertEqual(list(zip(stages, scripts)), expected[i])
                    self.assertEqual([v for k, v in read if k == 'CREDENTIALS'], ['secops-api-token/SECOPS_API_TOKEN'])


if __name__ == '__main__':
    unittest.main()
