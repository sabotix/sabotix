"""CIGEN-02: the GitLab CI target.

For every recipe and mode the generated jobs are valid against GitLab's own CI schema (a copy in
tests/fixtures/cigen/schemas, no network), have the planned shape (scan job in the recipe's CI image, upload job in the
curl image, the token only there), and actually work: the scripts are cut out of the YAML and run under dash with a
fake scanner and a fake curl, GitLab's predefined variables set as a runner would. Golden files pin the four scanners
production uses (D7).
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
from services.ci_generator import Identity, generate
from tests import test_cigen_01_generator as cigen01
from tests.cigen_support import DASH, Sandbox, form_strings

FIXTURES = Path(__file__).resolve().parent / 'fixtures'
GOLDEN_DIR = FIXTURES / 'cigen'
SCHEMA = GOLDEN_DIR / 'schemas' / 'gitlab-ci.json'
UPDATE = os.environ.get('CIGEN_UPDATE_GOLDEN') == '1'
GOLDEN_SCANNERS = cigen01.PRIORITY
CI_ENV = {'CI_PIPELINE_ID': '4711', 'CI_COMMIT_SHA': 'abc1234def5678', 'CI_COMMIT_REF_NAME': 'main'}


def render(recipe, mode, **kw):
    kw.setdefault('identity', cigen01.identity_for(recipe.scanner))
    kw.setdefault('params', cigen01.PARAMS)
    return generate(recipe, target=gen.GITLAB, mode=mode, dashboard_url=cigen01.BASE_URL, site_name=cigen01.SITE,
                    overrides=kw.pop('overrides', {}), **kw)


def all_cases():
    for recipe in list(ci_recipes.RECIPES.values()) + [ci_recipes.SARIF_RECIPE, ci_recipes.custom_recipe('Acme')]:
        for mode in recipe.modes:
            yield recipe, mode


def jobs(text):
    return yaml.safe_load(text)


def script(job):
    return '\n'.join(job['script']) + '\n'


class GitLabGoldenTest(unittest.TestCase):

    def test_the_four_production_scanners_match_their_goldens(self):
        seen = set()
        for name in GOLDEN_SCANNERS:
            recipe = ci_recipes.RECIPES[name]
            for mode in recipe.modes:
                golden = f'{gen._slug(name)}.gitlab.{mode}.txt'
                seen.add(golden)
                with self.subTest(golden):
                    text = render(recipe, mode).text
                    path = GOLDEN_DIR / golden
                    if UPDATE:
                        path.write_text(text)
                    self.assertTrue(path.exists(), f'{golden} is missing; run with CIGEN_UPDATE_GOLDEN=1 and review it')
                    self.assertEqual(text, path.read_text())
        self.assertEqual({p.name for p in GOLDEN_DIR.glob('*.gitlab.*.txt')}, seen, 'D7: goldens for four scanners')

    def test_no_output_carries_a_token(self):
        for recipe, mode in all_cases():
            text = render(recipe, mode).text
            with self.subTest(recipe=recipe.scanner, mode=mode):
                self.assertEqual(re.findall(r'Token (?!%s)\S+', text), [])
                self.assertNotRegex(text, r'sec_live_[0-9a-f]')


class GitLabStructureTest(unittest.TestCase):

    def test_every_output_is_valid_gitlab_ci(self):
        import jsonschema
        validator = jsonschema.Draft7Validator(json.loads(SCHEMA.read_text()))
        for recipe, mode in all_cases():
            with self.subTest(recipe=recipe.scanner, mode=mode):
                errors = [e.message for e in validator.iter_errors(jobs(render(recipe, mode).text))]
                self.assertEqual(errors, [])
        # The schema does refuse a broken job: the check is not vacuous.
        self.assertTrue(list(validator.iter_errors({'job': {'script': 5}})))

    def test_the_jobs_have_the_planned_shape(self):
        for recipe, mode in all_cases():
            slug = gen._slug(recipe.scanner)
            with self.subTest(recipe=recipe.scanner, mode=mode):
                doc = jobs(render(recipe, mode).text)
                upload = doc[f'secops-{slug}-upload']
                self.assertEqual(upload['image'], {'name': ci_recipes.UPLOAD_IMAGE, 'entrypoint': ['']})
                self.assertEqual({k: upload['variables'][k] for k in ('SECOPS_BUILD_ID', 'SECOPS_COMMIT', 'SECOPS_BRANCH')},
                                 {'SECOPS_BUILD_ID': '$CI_PIPELINE_ID', 'SECOPS_COMMIT': '$CI_COMMIT_SHA',
                                  'SECOPS_BRANCH': '$CI_COMMIT_REF_NAME'})
                self.assertEqual(upload['variables'].get('SECOPS_SOURCE_ROOT'),
                                 '$CI_PROJECT_DIR' if recipe.writes_absolute_paths else None)
                self.assertIn('SECOPS_API_TOKEN', script(upload))
                self.assertNotIn('stages', doc, 'the user\'s stages are left alone')
                for name, job in doc.items():
                    self.assertEqual(job['rules'], [{'if': '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'}],
                                     f'{name}: default branch only, branches do not separate streams')
                if mode == ci_recipes.UPLOAD:
                    self.assertEqual(list(doc), [f'secops-{slug}-upload'])
                    continue
                scan = doc[f'secops-{slug}-scan']
                self.assertEqual(scan['image'], {'name': ci_recipes.ci_image_for(recipe, {}), 'entrypoint': ['']})
                self.assertEqual(upload['needs'], [{'job': f'secops-{slug}-scan', 'artifacts': True}])
                self.assertNotIn('SECOPS_API_TOKEN', script(scan), 'the scan job never sees the token')
                artifact = scan['artifacts']['paths']
                self.assertEqual(len(artifact), 2 if recipe.visits_file else 1)
                self.assertIn(f"REPORT={gen.sq(artifact[0])}\n", script(upload))
                if recipe.visits_file:      # DAST-03: the visited-URL list travels beside the report
                    self.assertIn(f"VISITS={gen.sq(artifact[1])}\n", script(upload))
                self.assertFalse(artifact[0].startswith('/'), 'an artifact lives in the checkout')
                if recipe.binary:
                    self.assertRegex(script(scan), rf'\n{re.escape(recipe.binary)} ')

    @unittest.skipUnless(DASH, 'dash is not installed')
    def test_every_script_is_posix_sh(self):
        for recipe, mode in all_cases():
            for name, job in jobs(render(recipe, mode).text).items():
                with self.subTest(recipe=recipe.scanner, mode=mode, job=name):
                    result = subprocess.run([DASH, '-n'], input=script(job), capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_overrides_reach_both_images(self):
        trivy = ci_recipes.RECIPES['Trivy Scan']
        doc = jobs(render(trivy, 'full', overrides={'Trivy Scan': 'mirror.example/trivy:0.74.0',
                                                     ci_recipes.UPLOAD_IMAGE_KEY: 'mirror.example/curl:8.22.0'}).text)
        self.assertEqual(doc['secops-trivy-scan-scan']['image']['name'], 'mirror.example/trivy:0.74.0')
        self.assertEqual(doc['secops-trivy-scan-upload']['image']['name'], 'mirror.example/curl:8.22.0')


@unittest.skipUnless(DASH, 'dash is not installed')
class GitLabRunTest(unittest.TestCase):
    """The jobs' scripts, run under dash as a GitLab runner would: scan job, then upload job with its artifact."""

    def _upload_env(self, box, job):
        env = {**CI_ENV, 'CI_PROJECT_DIR': box.work, 'SECOPS_API_TOKEN': 'tok'}
        for name, value in (job.get('variables') or {}).items():
            env[name] = re.sub(r'\$(\w+)', lambda m: env.get(m.group(1), ''), str(value))
        return env

    def _run_full(self, recipe, report_body='{"k": 1}\n', rc=0):
        slug = gen._slug(recipe.scanner)
        tool = recipe.command.split()[0]
        box = Sandbox(scanners=(os.path.basename(recipe.binary or tool),), noops=('pip',))
        self.addCleanup(box.cleanup)
        doc = jobs(render(recipe, 'full').text)
        scan = script(doc[f'secops-{slug}-scan'])
        if recipe.binary:   # the image's absolute path, played by the fake on PATH
            scan = scan.replace(recipe.binary, os.path.join(box.bin, os.path.basename(recipe.binary)))
        report = recipe.report
        if report.startswith('/zap/wrk/'):
            # Not created here: the ZAP image has no /zap/wrk either, and the job must make it.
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
        upload_job = doc[f'secops-{slug}-upload']
        uploaded = box.run(script(upload_job), self._upload_env(box, upload_job)) if scanned.returncode == 0 else None
        return box, scanned, uploaded

    def test_every_full_recipe_scans_then_uploads(self):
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
                self.assertIn('build_id=4711', sent)
                self.assertIn('commit_hash=abc1234def5678', sent)
                self.assertIn('branch_tag=main', sent)
                # ONB-01 part 5: the version the pinned image's tag names, and nothing where it names none.
                version = recipe.version_from_image(ci_recipes.image_for(recipe, {}))
                self.assertEqual([x for x in sent if x.startswith('scanner_version=')],
                                 [f'scanner_version={version}'] if version else [])

    def test_a_failed_scan_stops_the_pipeline_before_the_upload(self):
        box, scanned, uploaded = self._run_full(ci_recipes.RECIPES['Trivy Scan'], rc=2)
        self.assertEqual(scanned.returncode, 2)
        self.assertIsNone(uploaded)
        self.assertEqual(box.curl_calls(), [])

    def test_gosec_report_is_uploaded_as_written_with_the_checkout_as_source_root(self):
        """IAV-11b: the job sends $CI_PROJECT_DIR as source_root instead of rewriting the report with `sed`."""
        recipe = ci_recipes.RECIPES['Gosec Scanner']
        box = Sandbox(scanners=('gosec',))
        self.addCleanup(box.cleanup)
        work = os.path.realpath(box.work)
        box.work = work
        report = json.dumps({'Issues': [{'file': f'{work}/cmd/main.go'}]})
        with open(os.path.join(work, 'gosec.json'), 'w') as f:
            f.write(report)
        job = jobs(render(recipe, 'upload').text)['secops-gosec-scanner-upload']
        env = {**self._upload_env(box, job), 'SECOPS_NEW_STREAM': 'true'}
        self.assertEqual(job['variables']['SECOPS_SOURCE_ROOT'], '$CI_PROJECT_DIR')
        self.assertEqual(env['SECOPS_SOURCE_ROOT'], work, 'GitLab expands $CI_PROJECT_DIR to the checkout')
        result = box.run(script(job), env)
        self.assertEqual(result.returncode, 0, result.stderr)
        call = box.curl_calls()[-1]
        self.assertEqual(call['file'], report)
        self.assertIn(f'source_root={work}', form_strings(call['argv']))

    def test_values_arrive_byte_for_byte(self):
        box = Sandbox()
        self.addCleanup(box.cleanup)
        with open(os.path.join(box.work, 'trivy.json'), 'w') as f:
            f.write('{}')
        nasty = {**cigen01.NASTY, 'service': 'svc $CI_JOB_TOKEN ${CI_JOB_TOKEN} $$ `id` \\ \\\\ %s'}
        job = jobs(render(ci_recipes.RECIPES['Trivy Scan'], 'upload', identity=Identity(**nasty)).text)
        job = job['secops-trivy-scan-upload']
        result = box.run(script(job), {**self._upload_env(box, job), 'SECOPS_NEW_STREAM': 'true',
                                       'CI_JOB_TOKEN': 'must-not-appear'})
        self.assertEqual(result.returncode, 0, result.stderr)
        sent = form_strings(box.curl_calls()[-1]['argv'])
        for name, value in nasty.items():
            self.assertIn(f'{name}={value}', sent)
        self.assertEqual(os.listdir(box.work), ['trivy.json'], 'a field value ran as a command')



class NeverBlockAndHistoryTest(unittest.TestCase):
    """ONB-01 part 4: K7 (never block the pipeline) and the full clone of a history scanner, GitLab shape."""

    def test_allow_failure_is_on_the_scan_and_upload_jobs_only_when_asked(self):
        import jsonschema
        validator = jsonschema.Draft7Validator(json.loads(SCHEMA.read_text()))
        for recipe, mode in all_cases():
            with self.subTest(recipe=recipe.scanner, mode=mode):
                off = jobs(render(recipe, mode).text)
                on = jobs(render(recipe, mode, allow_failure=True).text)
                self.assertEqual(list(off), list(on))
                self.assertEqual([e.message for e in validator.iter_errors(on)], [])
                for name, job in on.items():
                    self.assertIs(job.get('allow_failure'), True, name)
                for name, job in off.items():
                    if not name.endswith('-content-index'):     # that job never fails the pipeline, asked or not
                        self.assertNotIn('allow_failure', job, name)

    def test_a_history_scanner_clones_everything_and_the_others_set_no_variables(self):
        for recipe in ci_recipes.RECIPES.values():
            if ci_recipes.FULL not in recipe.modes:
                continue
            with self.subTest(recipe.scanner):
                scan = jobs(render(recipe, 'full').text)[f'secops-{gen._slug(recipe.scanner)}-scan']
                if recipe.full_history:
                    self.assertEqual(scan['variables'], {'GIT_DEPTH': '0'})
                else:
                    self.assertNotIn('variables', scan)

    def _other(self, target, mode='full', **kw):
        return generate(ci_recipes.RECIPES['Gitleaks Scan'], target=target, mode=mode,
                        identity=cigen01.identity_for('Gitleaks Scan'), params=cigen01.PARAMS,
                        dashboard_url=cigen01.BASE_URL, site_name=cigen01.SITE, overrides={}, **kw).text

    def test_every_ci_target_redacts_secrets_clones_everything_and_never_blocks_by_its_own_switch(self):
        steps = lambda doc: doc['jobs']['secops-gitleaks-scan']['steps']       # noqa: E731
        for target in gen.CI_TARGETS:
            with self.subTest(target):
                on, off = self._other(target, allow_failure=True), self._other(target)
                self.assertIn('--redact', on)
                self.assertIn('--redact', off)
                if target == gen.GITHUB:
                    doc = yaml.safe_load(on)
                    self.assertEqual(steps(doc)[0]['with']['fetch-depth'], 0)
                    self.assertEqual([s.get('continue-on-error') for s in steps(doc)[1:]], [True, True])
                    self.assertNotIn('continue-on-error', off)
                elif target == gen.AZURE:
                    doc = yaml.safe_load(on)
                    self.assertEqual(doc['steps'][0]['fetchDepth'], 0)
                    self.assertEqual([s.get('continueOnError') for s in doc['steps'][1:]], [True, True])
                    self.assertNotIn('continueOnError', off)
                elif target == gen.JENKINS:
                    self.assertEqual(on.count("catchError(buildResult: 'SUCCESS', stageResult: 'FAILURE')"), 2)
                    self.assertNotIn('catchError', off)
                    self.assertIn('Shallow clone', on)
                elif target == gen.BITBUCKET:
                    doc = yaml.safe_load(on)
                    scan, upload = [s['step'] for s in doc['pipelines']['branches']['main']]
                    self.assertEqual(scan['clone'], {'depth': 'full'})
                    self.assertNotIn('clone', upload)
                    self.assertTrue(all('trap ' in s['script'][0] for s in (scan, upload)))
                    self.assertNotIn('trap ', off)
                else:
                    self.assertIn('GIT_DEPTH: "0"', on)
                    self.assertEqual(on.count('allow_failure: true'), 2)

    def test_a_scanner_without_history_gets_no_clone_setting(self):
        trivy = ci_recipes.RECIPES['Trivy Scan']
        for target, needle in ((gen.GITHUB, 'fetch-depth'), (gen.AZURE, 'fetchDepth'), (gen.BITBUCKET, 'depth: full'),
                               (gen.GITLAB, 'GIT_DEPTH')):
            with self.subTest(target):
                text = generate(trivy, target=target, mode='full', identity=cigen01.identity_for('Trivy Scan'),
                                params=cigen01.PARAMS, dashboard_url=cigen01.BASE_URL, site_name=cigen01.SITE,
                                overrides={}).text
                self.assertNotIn(needle, text)

    def test_upload_mode_of_a_history_scanner_says_what_the_report_job_needs(self):
        text = render(ci_recipes.RECIPES['Gitleaks Scan'], 'upload').text
        self.assertIn('GIT_DEPTH: "0"', text)
        self.assertEqual(list(jobs(text)), ['secops-gitleaks-scan-upload'])


@unittest.skipUnless(DASH, 'dash is not installed')
class RunnerTagsVersionAndHeaderTest(unittest.TestCase):
    """ONB-01 part 5: runner tags on every GitLab job, `scanner_version` from the pinned image's tag, and the header
    comments about the `stages:` list and a second scanner in the same file."""

    def test_runner_tags_are_written_into_every_job_and_the_output_stays_valid(self):
        import jsonschema
        validator = jsonschema.Draft7Validator(json.loads(SCHEMA.read_text()))
        trivy = ci_recipes.RECIPES['Trivy Scan']
        for mode in trivy.modes:
            with self.subTest(mode=mode):
                text = render(trivy, mode, runner_tags=' docker, linux ,docker, gpu/arm64:v2 ').text
                doc = jobs(text)
                self.assertEqual([e.message for e in validator.iter_errors(doc)], [])
                self.assertEqual(len(doc), 1 if mode == ci_recipes.UPLOAD else 2)
                for name, job in doc.items():
                    self.assertEqual(job['tags'], ['docker', 'linux', 'gpu/arm64:v2'], name)
                self.assertNotIn('tags:', render(trivy, mode).text)
                self.assertNotIn('tags:', render(trivy, mode, runner_tags='  ').text)

    def test_the_content_index_job_carries_the_tags_too(self):
        trivy = ci_recipes.RECIPES['Trivy Scan']
        doc = jobs(render(trivy, 'upload', runner_tags='docker', runner_image='registry.example/scan-runner:1.0').text)
        self.assertEqual(sorted(doc), ['secops-trivy-scan-content-index', 'secops-trivy-scan-upload'])
        for name, job in doc.items():
            self.assertEqual(job['tags'], ['docker'], name)

    def test_a_tag_the_generator_will_not_write_is_refused_for_every_target(self):
        trivy = ci_recipes.RECIPES['Trivy Scan']
        for target in gen.TARGETS:
            for bad in ('a b', 'a;b', '$VAR', '-x', 'a\nb', 'x' * 64, ','.join(f't{i}' for i in range(11)), 'a:b"c'):
                with self.subTest(target=target, value=bad):
                    with self.assertRaises(gen.GeneratorError):
                        generate(trivy, identity=cigen01.identity_for('Trivy Scan'), target=target, mode='upload',
                                 dashboard_url=cigen01.BASE_URL, overrides={}, runner_tags=bad)
        # A CI that has no such thing writes the same code with or without the tags.
        for target in (gen.GITHUB, gen.AZURE, gen.JENKINS, gen.BITBUCKET, gen.SHELL, gen.CURL):
            with self.subTest(target=target):
                kw = dict(identity=cigen01.identity_for('Trivy Scan'), target=target, mode='upload',
                          dashboard_url=cigen01.BASE_URL, site_name=cigen01.SITE, overrides={})
                self.assertEqual(generate(trivy, runner_tags='docker', **kw).text, generate(trivy, **kw).text)

    def test_the_scanner_version_is_the_image_tags_where_the_pipeline_runs_that_image(self):
        for recipe in ci_recipes.RECIPES.values():
            if ci_recipes.FULL not in recipe.modes:
                continue
            version = recipe.version_from_image(ci_recipes.image_for(recipe, {}))
            field = f"'scanner_version={version}'"
            for target in (gen.GITLAB, gen.GITHUB, gen.AZURE, gen.JENKINS, gen.BITBUCKET):
                with self.subTest(recipe=recipe.scanner, target=target):
                    full = generate(recipe, identity=cigen01.identity_for(recipe.scanner), target=target, mode='full',
                                    params=cigen01.PARAMS, dashboard_url=cigen01.BASE_URL, overrides={}).text
                    self.assertEqual(f'--form-string {field}' in full, bool(version))
                    self.assertEqual(full.count('scanner_version'), 1 if version else 0)
            with self.subTest(recipe=recipe.scanner, target='shell'):
                # The shell target runs whatever is on PATH: the image's tag says nothing about it.
                shell = generate(recipe, identity=cigen01.identity_for(recipe.scanner), target=gen.SHELL, mode='full',
                                 params=cigen01.PARAMS, dashboard_url=cigen01.BASE_URL, overrides={}).text
                self.assertNotIn('scanner_version', shell)
            with self.subTest(recipe=recipe.scanner, target='upload'):
                upload = render(recipe, 'upload').text
                self.assertNotIn('scanner_version', upload)

    def test_the_versions_the_images_name(self):
        expected = {'Trivy Scan': '0.74.0', 'Dependency Check Scan': '12.2.2', 'Semgrep': '1.178.0',
                    'OSV Scan': '2.6.0', 'Gitleaks Scan': '8.30.1', 'Trufflehog Scan': '3.97.9',
                    'Gosec Scanner': '2.24.6', 'Anchore Grype': '0.119.0', 'Checkov Scan': '3.3.20',
                    'KICS Scan': '2.1.20', 'Nuclei Scan': '3.11.1', 'ZAP Scan': '2.16.1',
                    # a tag that names the base image, an installed tool, or no release
                    'Snyk Scan': None, 'Snyk Code Scan': None, 'Bandit Scan': None, 'pip-audit Scan': None,
                    'NPM Audit v7+ Scan': None, 'Fortify Scan': None}
        for name, version in expected.items():
            with self.subTest(name):
                self.assertEqual(ci_recipes.RECIPES[name].version_from_image(), version)
        trivy = ci_recipes.RECIPES['Trivy Scan']
        for image, version in (('registry.example/trivy:0.75.1', '0.75.1'), ('registry.example/trivy:v0.75', '0.75'),
                               ('registry.example/trivy:latest', None), ('registry.example/trivy', None),
                               ('registry:5000/trivy', None), ('registry.example/trivy:2024-10-mirror', None),
                               ('registry.example/trivy@sha256:' + '0' * 64, None), ('', trivy.version_from_image())):
            with self.subTest(image):
                self.assertEqual(trivy.version_from_image(image), version)

    def test_the_header_says_which_stage_the_jobs_use_and_how_a_second_scanner_is_added(self):
        text = render(ci_recipes.RECIPES['Trivy Scan'], 'full').text
        self.assertIn('# The jobs use the `test` stage.', text)
        self.assertIn('`stages:`', text)
        self.assertIn('# A second scanner in the same file: add only its jobs.', text)
        self.assertNotIn('stages', jobs(text), 'the user\'s stages are left alone')
        header, _body = text.split('\n\n', 1)
        self.assertTrue(all(line.startswith('#') for line in header.splitlines()))


class NeverBlockRunTest(unittest.TestCase):
    """The failure paths, run under dash: never block ends a step with 0 (trap) or leaves the CI to allow the failure
    (GitLab), and in both a failed scan leaves no report behind for the next step to upload."""

    def _fake_scan(self, box, rc):
        fixture = os.path.join(box.root, 'fixture')
        with open(fixture, 'w') as f:
            f.write('{"partial": 1}\n')
        return {'FAKE_REPORT': fixture, 'FAKE_RC': str(rc), 'FAKE_OUT': os.path.join(box.work, 'gitleaks.json')}

    def test_gitlab_scan_job_removes_the_report_of_a_failed_scan(self):
        recipe = ci_recipes.RECIPES['Gitleaks Scan']
        for allow, kept in ((False, True), (True, False)):
            with self.subTest(allow_failure=allow):
                box = Sandbox(scanners=('gitleaks',))
                self.addCleanup(box.cleanup)
                doc = jobs(render(recipe, 'full', allow_failure=allow).text)
                scanned = box.run(script(doc['secops-gitleaks-scan-scan']), self._fake_scan(box, 2))
                self.assertEqual(scanned.returncode, 2, 'the job fails: GitLab shows it, allow_failure keeps it from '
                                                        'turning the pipeline red')
                self.assertEqual(os.path.exists(os.path.join(box.work, 'gitleaks.json')), kept)

    def _shell(self, allow):
        return generate(ci_recipes.RECIPES['Gitleaks Scan'], target=gen.SHELL, mode='full', allow_failure=allow,
                        identity=cigen01.identity_for('Gitleaks Scan'), params=cigen01.PARAMS,
                        dashboard_url=cigen01.BASE_URL, site_name=cigen01.SITE, overrides={}).text

    def test_the_shell_target_ends_with_zero_when_never_block_is_on(self):
        for allow, expected in ((False, 2), (True, 0)):
            with self.subTest(allow_failure=allow):
                box = Sandbox(scanners=('gitleaks',))
                self.addCleanup(box.cleanup)
                env = {**self._fake_scan(box, 2), 'SECOPS_API_TOKEN': 'tok'}
                done = box.run(self._shell(allow), env)
                self.assertEqual(done.returncode, expected, done.stderr)
                self.assertEqual(box.curl_calls(), [], 'a failed scan is never uploaded')
                self.assertFalse(os.path.exists(os.path.join(box.work, 'gitleaks.json')) and allow)
                self.assertEqual('not blocked' in done.stderr, allow)

    def test_a_missing_token_is_said_and_does_not_block_when_never_block_is_on(self):
        box = Sandbox(scanners=('gitleaks',))
        self.addCleanup(box.cleanup)
        done = box.run(self._shell(True), self._fake_scan(box, 0))
        self.assertEqual(done.returncode, 0)
        self.assertIn('SECOPS_API_TOKEN', done.stderr)
        self.assertEqual(box.curl_calls(), [])

    def test_a_clean_run_still_uploads_with_never_block_on(self):
        box = Sandbox(scanners=('gitleaks',))
        self.addCleanup(box.cleanup)
        done = box.run(self._shell(True), {**self._fake_scan(box, 0), 'SECOPS_API_TOKEN': 'tok'})
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(box.curl_calls()[-1]['argv'][-1], f'{cigen01.BASE_URL}/api/v3/import-scan/')


class DocumentExampleTest(unittest.TestCase):

    def test_the_api_documents_ci_examples_are_the_generators_output(self):
        doc = (Path(__file__).resolve().parent.parent / 'docs' / 'import-api-v3.md').read_text()
        identity = Identity('northwind', 'northwind-billing-api', 'Tag Release', 'Trivy Container Scan',
                            'billing-api')
        for heading, target in (('## GitLab CI example', gen.GITLAB), ('## GitHub Actions example', gen.GITHUB)):
            with self.subTest(target):
                section = doc.split(heading, 1)[1]
                example = re.search(r'```yaml\n(.*?)```', section, re.S).group(1)
                text = generate(ci_recipes.RECIPES['Trivy Scan'], identity=identity, target=target, mode='full',
                                dashboard_url='https://secops.example.com', site_name='x', overrides={}).text
                # The generator's first line names the instance; the document leaves it out.
                self.assertEqual(example, '\n'.join(text.split('\n')[1:]))


if __name__ == '__main__':
    unittest.main()
