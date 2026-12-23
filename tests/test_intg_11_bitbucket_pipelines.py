"""INTG-11: the Bitbucket Pipelines target.

Shaped like GitLab's (the scanner runs in its own pinned image, the upload in the curl image, the report travels as a
step artifact), because Bitbucket Cloud allows `docker run -v` only for paths under the clone directory
(support.atlassian.com, "Run Docker commands in Bitbucket Pipelines"), which leaves the CIGEN-02 docker-run runner no
place for its cache outside the checkout. Plan: internal plan INTG-11.

Checked here: the file's shape (the default branch only, no pull-request pipeline, the token in the upload step only),
every recipe and mode parses and is POSIX sh, goldens for the four production scanners, and the scripts run under dash
with Bitbucket's own variables: `BITBUCKET_BUILD_NUMBER`, `BITBUCKET_COMMIT`, `BITBUCKET_BRANCH` or `BITBUCKET_TAG`,
`BITBUCKET_CLONE_DIR` (Gosec's `source_root`) and `BITBUCKET_GIT_HTTP_ORIGIN` (`repository_url`).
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

from services import ci_generator as gen
from services import ci_recipes
from services.ci_generator import GeneratorError, Identity, generate
from tests import test_cigen_01_generator as cigen01
from tests.cigen_support import DASH, Sandbox, form_strings

GOLDEN_DIR = Path(__file__).resolve().parent / 'fixtures' / 'cigen'
UPDATE = os.environ.get('CIGEN_UPDATE_GOLDEN') == '1'
RUNNER_IMAGE = 'registry.example.com/secops/scan-runner:2026.10.04@sha256:' + 'a' * 64
BITBUCKET_ENV = {'BITBUCKET_BUILD_NUMBER': '88', 'BITBUCKET_COMMIT': '0123456789abcdef0123456789abcdef01234567',
                 'BITBUCKET_BRANCH': 'main', 'BITBUCKET_GIT_HTTP_ORIGIN': 'http://bitbucket.org/acme/engine'}


def render(recipe, mode, **kw):
    kw.setdefault('identity', cigen01.identity_for(recipe.scanner))
    kw.setdefault('params', cigen01.PARAMS)
    return generate(recipe, target=gen.BITBUCKET, mode=mode, dashboard_url=cigen01.BASE_URL, site_name=cigen01.SITE,
                    overrides=kw.pop('overrides', {}), **kw)


def all_cases():
    for recipe in list(ci_recipes.RECIPES.values()) + [ci_recipes.SARIF_RECIPE, ci_recipes.custom_recipe('Acme')]:
        for mode in recipe.modes:
            yield recipe, mode


def pipeline(text):
    return yaml.safe_load(text)


def steps(text):
    """The steps of the `main` branch pipeline, by the part of their name after the colon."""
    doc = pipeline(text)
    return {entry['step']['name'].rsplit(': ', 1)[1]: entry['step'] for entry in doc['pipelines']['branches']['main']}


def script(step):
    return '\n'.join(step['script']) + '\n'


class TargetRegistrationTest(unittest.TestCase):

    def test_bitbucket_is_a_ci_target_next_to_the_others(self):
        self.assertEqual(gen.BITBUCKET, 'bitbucket')
        self.assertEqual(gen.CI_TARGETS, (gen.GITLAB, gen.GITHUB, gen.AZURE, gen.JENKINS, gen.BITBUCKET))
        self.assertIn(gen.BITBUCKET, gen.TARGETS)

    def test_both_modes_and_the_file_name(self):
        trivy = ci_recipes.RECIPES['Trivy Scan']
        for mode in ('upload', 'full'):
            out = render(trivy, mode)
            self.assertEqual(out.filename, 'bitbucket-pipelines-secops-trivy-scan.yml')

    def test_a_routing_recipe_is_not_written_for_it(self):
        with self.assertRaises(GeneratorError):
            gen.generate_routing(product_name='contoso', target=gen.BITBUCKET)


class GoldenTest(unittest.TestCase):

    def test_the_four_production_scanners_match_their_goldens(self):
        seen = set()
        for name in cigen01.PRIORITY:
            recipe = ci_recipes.RECIPES[name]
            for mode in recipe.modes:
                golden = f'{gen._slug(name)}.bitbucket.{mode}.txt'
                seen.add(golden)
                with self.subTest(golden):
                    text = render(recipe, mode).text
                    path = GOLDEN_DIR / golden
                    if UPDATE:
                        path.write_text(text)
                    self.assertTrue(path.exists(), f'{golden} is missing; run with CIGEN_UPDATE_GOLDEN=1 and review it')
                    self.assertEqual(text, path.read_text())
        self.assertEqual({p.name for p in GOLDEN_DIR.glob('*.bitbucket.*.txt')}, seen)


class StructureTest(unittest.TestCase):

    def test_the_file_has_the_planned_shape(self):
        for recipe, mode in all_cases():
            with self.subTest(recipe=recipe.scanner, mode=mode):
                doc = pipeline(render(recipe, mode).text)
                self.assertEqual(list(doc), ['pipelines'], 'no global image, definitions or options of ours')
                self.assertEqual(list(doc['pipelines']), ['branches'],
                                 'a branch pipeline only: never pull requests, tags or other triggers')
                self.assertEqual(list(doc['pipelines']['branches']), ['main'])
                for entry in doc['pipelines']['branches']['main']:
                    (key,) = entry
                    self.assertEqual(key, 'step')

    def test_full_mode_is_a_scan_step_then_an_upload_step(self):
        for recipe in ci_recipes.RECIPES.values():
            if ci_recipes.FULL not in recipe.modes:
                continue
            with self.subTest(recipe.scanner):
                s = steps(render(recipe, 'full').text)
                self.assertEqual(list(s), ['scan', 'upload'])
                self.assertEqual(s['scan']['image'], ci_recipes.ci_image_for(recipe, {}))
                self.assertEqual(s['upload']['image'], ci_recipes.upload_image({}))
                self.assertIn('artifacts', s['scan'])
                self.assertNotIn('artifacts', s['upload'])
                self.assertNotIn('services', s['scan'], 'no docker run: the scanner runs in its own image')
                self.assertNotIn('services', s['upload'])

    def test_upload_mode_is_the_upload_step_alone(self):
        for recipe in ci_recipes.RECIPES.values():
            with self.subTest(recipe.scanner):
                s = steps(render(recipe, 'upload').text)
                self.assertEqual(list(s), ['upload'])

    def test_the_artifact_is_the_report_inside_the_checkout(self):
        for recipe in ci_recipes.RECIPES.values():
            if ci_recipes.FULL not in recipe.modes:
                continue
            with self.subTest(recipe.scanner):
                s = steps(render(recipe, 'full').text)
                artifact = s['scan']['artifacts']
                expected = recipe.report_file if recipe.report_path else recipe.report
                self.assertEqual(artifact[0], expected)
                self.assertEqual(len(artifact), 2 if recipe.visits_file else 1)
                self.assertFalse(artifact[0].startswith(('/', './', '../')),
                                 'Bitbucket reads artifacts relative to the clone directory, without . or ..')
                self.assertIn(f"REPORT={gen.sq(artifact[0])}\n", script(s['upload']))

    def test_the_token_is_in_the_upload_step_only_and_never_written(self):
        for recipe, mode in all_cases():
            with self.subTest(recipe=recipe.scanner, mode=mode):
                text = render(recipe, mode).text
                s = steps(text)
                self.assertIn('SECOPS_API_TOKEN', script(s['upload']))
                for name, step in s.items():
                    if name != 'upload':
                        self.assertNotIn('SECOPS_API_TOKEN', json.dumps(step))
                self.assertEqual(re.findall(r'Token (?!%s)\S+', text), [])
                self.assertNotRegex(text, r'Bearer\s+\S')

    def test_the_ci_variables_are_read_in_the_upload_step(self):
        text = script(steps(render(ci_recipes.RECIPES['Trivy Scan'], 'upload').text)['upload'])
        self.assertIn(': "${SECOPS_BUILD_ID:=${BITBUCKET_BUILD_NUMBER:-}}"', text)
        self.assertIn(': "${SECOPS_COMMIT:=${BITBUCKET_COMMIT:-}}"', text)
        self.assertIn(': "${SECOPS_BRANCH:=${BITBUCKET_BRANCH:-${BITBUCKET_TAG:-}}}"', text)
        self.assertIn('${BITBUCKET_GIT_HTTP_ORIGIN:-}', text)

    def test_the_header_names_the_secured_variable_and_where_it_is_set(self):
        text = render(ci_recipes.RECIPES['Trivy Scan'], 'upload').text
        self.assertRegex(text, r'#   SECOPS_API_TOKEN +secured:')
        self.assertIn('Repository settings > Pipelines > Repository variables', text)
        self.assertIn('BITBUCKET_GIT_HTTP_ORIGIN', text)
        self.assertNotIn('CI_REPOSITORY_URL', text)

    @unittest.skipUnless(DASH, 'dash is not installed')
    def test_every_script_is_posix_sh(self):
        for recipe, mode in all_cases():
            for name, step in steps(render(recipe, mode).text).items():
                with self.subTest(recipe=recipe.scanner, mode=mode, step=name):
                    result = subprocess.run([DASH, '-n'], input=script(step), capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_overrides_reach_both_images(self):
        trivy = ci_recipes.RECIPES['Trivy Scan']
        s = steps(render(trivy, 'full', overrides={'Trivy Scan': 'mirror.example/trivy:0.74.0',
                                                    ci_recipes.UPLOAD_IMAGE_KEY: 'mirror.example/curl:8.22.0'}).text)
        self.assertEqual(s['scan']['image'], 'mirror.example/trivy:0.74.0')
        self.assertEqual(s['upload']['image'], 'mirror.example/curl:8.22.0')

    def test_a_scanner_name_with_yaml_syntax_stays_one_string(self):
        recipe = ci_recipes.custom_recipe("it's: a #scan {x}")
        doc = pipeline(render(recipe, 'upload').text)
        (entry,) = doc['pipelines']['branches']['main']
        self.assertEqual(entry['step']['name'], "SecOps it's: a #scan {x}: upload")

    def test_the_content_index_step_is_opt_in_and_has_no_token(self):
        recipe = ci_recipes.RECIPES['Trivy Scan']
        self.assertEqual(list(steps(render(recipe, 'upload').text)), ['upload'])
        s = steps(render(recipe, 'upload', runner_image=RUNNER_IMAGE).text)
        self.assertEqual(list(s), ['content index', 'upload'])
        self.assertEqual(s['content index']['image'], RUNNER_IMAGE)
        self.assertEqual(s['content index']['artifacts'], ['content-index.jsonl.gz'])
        self.assertNotIn('SECOPS_API_TOKEN', json.dumps(s['content index']))
        self.assertIn('/opt/scan-runner/runner.py content-index', script(s['content index']))
        self.assertIn('if [ -f "$CONTENT_INDEX" ]; then set -- "$@" -F "content_index=@${CONTENT_INDEX}"; fi',
                      script(s['upload']))
        full = steps(render(recipe, 'full', runner_image=RUNNER_IMAGE).text)
        self.assertEqual(list(full), ['scan', 'upload'], 'a scan of a checkout has no build cache to index')


@unittest.skipUnless(DASH, 'dash is not installed')
class RunTest(unittest.TestCase):
    """The steps' scripts, run under dash as Bitbucket would: scan step, then the upload with its artifact."""

    def _run_full(self, recipe, report_body='{"k": 1}\n', rc=0):
        tool = recipe.command.split()[0]
        box = Sandbox(scanners=(os.path.basename(recipe.binary or tool),), noops=('pip',))
        self.addCleanup(box.cleanup)
        s = steps(render(recipe, 'full').text)
        scan = script(s['scan'])
        if recipe.binary:
            scan = scan.replace(recipe.binary, os.path.join(box.bin, os.path.basename(recipe.binary)))
        report = recipe.report
        if report.startswith('/zap/wrk/'):
            scan = scan.replace('/zap/wrk/', os.path.join(box.root, 'zapwrk') + '/')
            report = os.path.join(box.root, 'zapwrk', os.path.basename(report))
        fixture = os.path.join(box.root, 'fixture')
        with open(fixture, 'w') as f:
            f.write(report_body)
        env = {'FAKE_REPORT': fixture, 'FAKE_RC': str(rc)}
        if '> {report}' in recipe.command:
            env['FAKE_STDOUT'] = '1'
        else:
            env['FAKE_OUT'] = report if os.path.isabs(report) else os.path.join(box.work, report)
        scanned = box.run(scan, env)
        uploaded = None
        if scanned.returncode == 0:
            uploaded = box.run(script(s['upload']), {**BITBUCKET_ENV, 'BITBUCKET_CLONE_DIR': box.work,
                                                     'SECOPS_API_TOKEN': 'tok'})
        return box, scanned, uploaded

    def test_every_full_recipe_scans_then_uploads_with_bitbuckets_variables(self):
        for recipe in ci_recipes.RECIPES.values():
            if ci_recipes.FULL not in recipe.modes:
                continue
            with self.subTest(recipe.scanner):
                box, scanned, uploaded = self._run_full(recipe)
                self.assertEqual(scanned.returncode, 0, scanned.stderr)
                self.assertEqual(uploaded.returncode, 0, uploaded.stderr)
                call = box.curl_calls()[-1]
                self.assertEqual(call['argv'][-1], f'{cigen01.BASE_URL}/api/v3/import-scan/')
                self.assertEqual(call['file'], '{"k": 1}\n')
                sent = form_strings(call['argv'])
                self.assertIn(f'scan_type={recipe.scanner}', sent)
                self.assertIn('build_id=88', sent)
                self.assertIn(f'commit_hash={BITBUCKET_ENV["BITBUCKET_COMMIT"]}', sent)
                self.assertIn('branch_tag=main', sent)
                self.assertEqual(call['stdin'], 'Authorization: Token tok\n')

    def test_a_failed_scan_stops_before_the_upload(self):
        box, scanned, uploaded = self._run_full(ci_recipes.RECIPES['Trivy Scan'], rc=2)
        self.assertEqual(scanned.returncode, 2)
        self.assertIsNone(uploaded)
        self.assertEqual(box.curl_calls(), [])

    def _upload(self, recipe=None, env=None, identity=None, runner_image=None):
        recipe = recipe or ci_recipes.RECIPES['Trivy Scan']
        box = Sandbox()
        self.addCleanup(box.cleanup)
        with open(os.path.join(box.work, recipe.report), 'w') as f:
            f.write('{}')
        s = steps(render(recipe, 'upload', **({'identity': identity} if identity else {})).text)
        base = {**BITBUCKET_ENV, 'BITBUCKET_CLONE_DIR': box.work, 'SECOPS_API_TOKEN': 'tok',
                'SECOPS_NEW_STREAM': 'true', **(env or {})}
        for key in [k for k, v in base.items() if v is None]:
            del base[key]
        result = box.run(script(s['upload']), base)
        return box, result

    def test_a_tag_build_sends_the_tag_as_the_branch_field(self):
        env = {'BITBUCKET_BRANCH': None, 'BITBUCKET_TAG': 'v1.2.3'}
        box, result = self._upload(env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('branch_tag=v1.2.3', form_strings(box.curl_calls()[-1]['argv']))

    def test_the_repository_url_is_the_http_origin_upgraded_to_https(self):
        box, result = self._upload()
        self.assertEqual(result.returncode, 0, result.stderr)
        sent = form_strings(box.curl_calls()[-1]['argv'])
        self.assertIn('repository_url=https://bitbucket.org/acme/engine', sent)

    def test_credentials_in_the_origin_are_removed(self):
        env = {'BITBUCKET_GIT_HTTP_ORIGIN': 'https://x-token-auth:secret-job-token-91f3@bitbucket.org/acme/engine'}
        box, result = self._upload(env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        call = box.curl_calls()[-1]
        self.assertIn('repository_url=https://bitbucket.org/acme/engine', form_strings(call['argv']))
        self.assertNotIn('secret-job-token-91f3', json.dumps(call))

    def test_no_origin_means_no_field(self):
        box, result = self._upload(env={'BITBUCKET_GIT_HTTP_ORIGIN': None})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse([s for s in form_strings(box.curl_calls()[-1]['argv']) if s.startswith('repository_url')])

    def test_gosec_sends_the_clone_directory_as_source_root(self):
        recipe = ci_recipes.RECIPES['Gosec Scanner']
        box = Sandbox()
        self.addCleanup(box.cleanup)
        work = os.path.realpath(box.work)
        box.work = work
        body = json.dumps({'Issues': [{'file': f'{work}/cmd/main.go'}]})
        with open(os.path.join(work, 'gosec.json'), 'w') as f:
            f.write(body)
        text = render(recipe, 'upload').text
        self.assertIn(': "${SECOPS_SOURCE_ROOT:=$BITBUCKET_CLONE_DIR}"', text)
        result = box.run(script(steps(text)['upload']), {**BITBUCKET_ENV, 'BITBUCKET_CLONE_DIR': work,
                                                         'SECOPS_API_TOKEN': 'tok', 'SECOPS_NEW_STREAM': 'true'})
        self.assertEqual(result.returncode, 0, result.stderr)
        call = box.curl_calls()[-1]
        self.assertEqual(call['file'], body)
        self.assertIn(f'source_root={work}', form_strings(call['argv']))

    def test_gosec_full_mode_scans_in_the_checkout_and_roots_at_the_clone_directory(self):
        recipe = ci_recipes.RECIPES['Gosec Scanner']
        s = steps(render(recipe, 'full').text)
        self.assertIn(': "${SECOPS_SOURCE_ROOT:=$BITBUCKET_CLONE_DIR}"', script(s['upload']))

    def test_values_arrive_byte_for_byte(self):
        nasty = {**cigen01.NASTY, 'service': 'svc $BITBUCKET_REPO_FULL_NAME ${SECOPS_API_TOKEN} $$ `id` \\ \\\\ %s'}
        box, result = self._upload(identity=Identity(**nasty), env={'BITBUCKET_REPO_FULL_NAME': 'must-not-appear'})
        self.assertEqual(result.returncode, 0, result.stderr)
        sent = form_strings(box.curl_calls()[-1]['argv'])
        for name, value in nasty.items():
            self.assertIn(f'{name}={value}', sent)
        self.assertEqual(os.listdir(box.work), ['trivy.json'], 'a field value ran as a command')

    def test_a_missing_token_stops_the_upload(self):
        box = Sandbox()
        self.addCleanup(box.cleanup)
        with open(os.path.join(box.work, 'trivy.json'), 'w') as f:
            f.write('{}')
        s = steps(render(ci_recipes.RECIPES['Trivy Scan'], 'upload').text)
        result = box.run(script(s['upload']), {**BITBUCKET_ENV, 'BITBUCKET_CLONE_DIR': box.work})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('SECOPS_API_TOKEN', result.stderr)
        self.assertEqual(box.curl_calls(), [])


if __name__ == '__main__':
    unittest.main()
