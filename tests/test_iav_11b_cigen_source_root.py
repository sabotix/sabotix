"""IAV-11b: a `writes_absolute_paths` recipe (gosec) sends `source_root` instead of rewriting the report with `sed`.

Every CI target (shell, GitLab, GitHub, Azure DevOps, Jenkins, Bitbucket) and the curl command: the report goes up byte for byte,
the checkout directory travels as the v3 `source_root` form field (preflight and upload alike), and the server strips
it (IAV-11). The last test runs a generated script against the real v3 endpoint and compares it with the old
`sed`-rewritten path: same findings, same `hash_code`. Plan: internal plan IAV-11B.
"""
import io
import json
import os
import re
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from services import ci_docker
from services import ci_generator as gen
from services import ci_recipes
from services.ci_generator import generate
from tests import pg_support
from tests import test_cigen_01_generator as cigen01
from tests.cigen_support import DASH, Sandbox, form_strings
from tests.test_iav_11_source_root import gosec_report

GOSEC = ci_recipes.RECIPES['Gosec Scanner']
TOKEN = 'iav11b-test-token'
FIELD = '--form-string "source_root=${SECOPS_SOURCE_ROOT}"'


def render(recipe, target, mode):
    return generate(recipe, target=target, mode=mode, dashboard_url=cigen01.BASE_URL, site_name=cigen01.SITE,
                    overrides={}, identity=cigen01.identity_for(recipe.scanner), params=cigen01.PARAMS).text


def code_of(text):
    return '\n'.join(line for line in text.splitlines() if not line.lstrip().startswith('#'))


def all_gosec_texts():
    for target in gen.TARGETS:
        for mode in GOSEC.modes:
            if target == gen.CURL and mode != ci_recipes.UPLOAD:
                continue
            yield target, mode, render(GOSEC, target, mode)


class GeneratedTextTest(unittest.TestCase):

    def test_no_target_rewrites_the_report_any_more(self):
        seen = 0
        for target, mode, text in all_gosec_texts():
            seen += 1
            with self.subTest(target=target, mode=mode):
                code = code_of(text)
                self.assertNotIn('.relative', code)
                self.assertNotIn('secops_root', code)
                self.assertNotIn('sed "s/', code)
                self.assertNotRegex(code, r'mv "\$REPORT')
        self.assertEqual(seen, 13, 'shell x2, curl, GitLab x2, GitHub x2, Azure x2, Jenkins x2, Bitbucket x2')

    def test_every_script_target_sends_the_field_with_the_fields_of_both_calls(self):
        for target, mode, text in all_gosec_texts():
            if target == gen.CURL:
                continue
            with self.subTest(target=target, mode=mode):
                self.assertEqual(text.count(FIELD), 1)
                code = code_of(text)
                # It joins the positional parameters before the preflight, so the preflight validates the same value.
                self.assertLess(code.index(FIELD), code.index('/api/v3/import-scan/preflight/'))
                self.assertLess(code.index(FIELD), code.index('"file=@${REPORT}"'))
                self.assertIn('SECOPS_SOURCE_ROOT="${SECOPS_SOURCE_ROOT:-$PWD}"', code)

    def test_the_curl_command_sends_it_in_the_same_call_as_the_report(self):
        text = render(GOSEC, gen.CURL, 'upload')
        self.assertEqual(text.count('--form-string "source_root=${SECOPS_SOURCE_ROOT:-$PWD}" \\\n'), 1)
        self.assertLess(text.index('source_root='), text.index("-F 'file=@gosec.json'"))

    def test_each_target_binds_its_own_checkout_directory(self):
        expected = {
            (gen.GITLAB, 'upload'): '    SECOPS_SOURCE_ROOT: $CI_PROJECT_DIR',
            (gen.GITLAB, 'full'): '    SECOPS_SOURCE_ROOT: $CI_PROJECT_DIR',
            (gen.GITHUB, 'upload'): ': "${SECOPS_SOURCE_ROOT:=$GITHUB_WORKSPACE}"',
            (gen.AZURE, 'upload'): ': "${SECOPS_SOURCE_ROOT:=$BUILD_SOURCESDIRECTORY}"',
            (gen.JENKINS, 'upload'): ': "${SECOPS_SOURCE_ROOT:=$WORKSPACE}"',
            # INTG-11: Bitbucket's scanner runs in its own image in the clone directory, like GitLab's.
            (gen.BITBUCKET, 'upload'): ': "${SECOPS_SOURCE_ROOT:=$BITBUCKET_CLONE_DIR}"',
            (gen.BITBUCKET, 'full'): ': "${SECOPS_SOURCE_ROOT:=$BITBUCKET_CLONE_DIR}"',
        }
        workdir = ci_docker.workdir(GOSEC)
        for target in (gen.GITHUB, gen.AZURE, gen.JENKINS):
            # The scanner ran in the container: the report's paths start at the container's workdir.
            expected[(target, 'full')] = f': "${{SECOPS_SOURCE_ROOT:={workdir}}}"'
        for (target, mode), line in expected.items():
            with self.subTest(target=target, mode=mode):
                self.assertIn(line, render(GOSEC, target, mode))

    def test_the_other_recipes_are_untouched(self):
        for recipe in ci_recipes.RECIPES.values():
            if recipe.writes_absolute_paths:
                continue
            for target in gen.TARGETS:
                for mode in recipe.modes:
                    if target == gen.CURL and mode != ci_recipes.UPLOAD:
                        continue
                    try:
                        text = render(recipe, target, mode)
                    except gen.GeneratorError:
                        continue    # a recipe a target is not written for
                    with self.subTest(recipe=recipe.scanner, target=target, mode=mode):
                        self.assertNotIn('source_root', text)
                        self.assertNotIn('SECOPS_SOURCE_ROOT', text)

    def test_the_note_and_the_environment_doc_describe_the_field(self):
        text = render(GOSEC, gen.SHELL, 'upload')
        self.assertIn('the upload sends source_root', text)
        self.assertNotIn('the script strips', text)
        self.assertIn('#   SECOPS_SOURCE_ROOT  the checkout directory, sent as source_root; default: the working '
                      'directory', text)


@unittest.skipUnless(DASH, 'dash is not installed')
class ScriptBehaviourTest(unittest.TestCase):

    def setUp(self):
        self.box = Sandbox()
        self.addCleanup(self.box.cleanup)

    def run_script(self, report, work=None, target=gen.SHELL, **env):
        work = work or self.box.work
        os.makedirs(work, exist_ok=True)
        self.box.work = work
        with open(os.path.join(work, 'gosec.json'), 'w') as f:
            f.write(report)
        env.setdefault('SECOPS_NEW_STREAM', 'true')
        return self.box.run(render(GOSEC, target, ci_recipes.UPLOAD), {'SECOPS_API_TOKEN': 'tok', **env})

    def test_the_report_goes_up_unchanged_with_the_working_directory_as_root(self):
        work = os.path.realpath(self.box.work)
        report = json.dumps({'Issues': [{'file': f'{work}/cmd/main.go'}], f'{work}/k': 1})
        result = self.run_script(report, work=work)
        self.assertEqual(result.returncode, 0, result.stderr)
        (call,) = self.box.curl_calls()
        self.assertEqual(call['file'], report, 'the report is no longer rewritten')
        self.assertEqual(os.listdir(work), ['gosec.json'], 'no .relative temp file')
        self.assertEqual(open(os.path.join(work, 'gosec.json')).read(), report)
        self.assertIn(f'source_root={work}', form_strings(call['argv']))

    def test_the_environment_variable_overrides_the_root(self):
        result = self.run_script('{}', SECOPS_SOURCE_ROOT='/builds/grp/app/')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('source_root=/builds/grp/app/', form_strings(self.box.curl_calls()[0]['argv']))

    def test_a_root_with_spaces_and_shell_characters_stays_one_value(self):
        root = "/builds/my app/it's $HOME `id` *"
        result = self.run_script('{}', SECOPS_SOURCE_ROOT=root)
        self.assertEqual(result.returncode, 0, result.stderr)
        sent = form_strings(self.box.curl_calls()[0]['argv'])
        self.assertIn(f'source_root={root}', sent)
        self.assertEqual(os.listdir(self.box.work), ['gosec.json'], 'the value ran as a command')

    def test_a_checkout_path_with_a_space_is_the_default_root(self):
        work = os.path.join(os.path.realpath(self.box.root), 'my work dir')
        result = self.run_script('{}', work=work)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f'source_root={work}', form_strings(self.box.curl_calls()[0]['argv']))

    def test_the_preflight_and_the_upload_carry_the_same_root(self):
        result = self.run_script('{}', SECOPS_SOURCE_ROOT='/builds/app', SECOPS_NEW_STREAM='')
        self.assertEqual(result.returncode, 0, result.stderr)
        preflight, upload = self.box.curl_calls()
        self.assertTrue(preflight['argv'][-1].endswith('/preflight/'))
        for call in (preflight, upload):
            self.assertIn('source_root=/builds/app', form_strings(call['argv']))

    def test_the_curl_command_sends_the_root(self):
        text = render(GOSEC, gen.CURL, ci_recipes.UPLOAD)
        with open(os.path.join(self.box.work, 'gosec.json'), 'w') as f:
            f.write('{}')
        work = os.path.realpath(self.box.work)
        result = self.box.run(text, {'SECOPS_API_TOKEN': 'tok'})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f'source_root={work}', form_strings(self.box.curl_calls()[0]['argv']))
        result = self.box.run(text, {'SECOPS_API_TOKEN': 'tok', 'SECOPS_SOURCE_ROOT': '/other/dir'})
        self.assertIn('source_root=/other/dir', form_strings(self.box.curl_calls()[1]['argv']))

    def test_another_recipe_sends_no_root(self):
        with open(os.path.join(self.box.work, 'trivy.json'), 'w') as f:
            f.write('{}')
        text = render(ci_recipes.RECIPES['Trivy Scan'], gen.SHELL, ci_recipes.UPLOAD)
        result = self.box.run(text, {'SECOPS_API_TOKEN': 'tok', 'SECOPS_NEW_STREAM': 'true',
                                     'SECOPS_SOURCE_ROOT': '/x'})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse([w for w in form_strings(self.box.curl_calls()[0]['argv']) if w.startswith('source_root=')])


OLD_SED = r'''
SECOPS_SOURCE_ROOT="${SECOPS_SOURCE_ROOT:-$PWD}"
secops_root=$(printf '%s/' "${SECOPS_SOURCE_ROOT%/}" | sed 's/[][\\/.*^$&]/\\&/g')
sed "s/\"$secops_root/\"/g" "$REPORT" > "$REPORT.relative"
mv "$REPORT.relative" "$REPORT"
'''


@unittest.skipUnless(DASH, 'dash is not installed')
class RegeneratedJobImportsTheSameFindingsTest(unittest.TestCase):
    """The old job (sed, no field) and the regenerated job (field, no sed) end at the same findings."""

    def setUp(self):
        pg_support.reset_schema()
        os.environ['API_KEY'] = TOKEN
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        from models.native import NativeProduct
        self.db = db
        db.session.add(NativeProduct(name='contoso'))
        db.session.commit()
        self.box = Sandbox()
        self.addCleanup(self.box.cleanup)
        self.work = os.path.realpath(self.box.work)
        self.box.work = self.work

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()
        os.environ.pop('API_KEY', None)

    def post(self, call, report_bytes):
        data = dict(pair.split('=', 1) for pair in form_strings(call['argv']))
        data['file'] = (io.BytesIO(report_bytes), 'gosec.json')
        resp = self.client.post('/api/v3/import-scan/', data=data, content_type='multipart/form-data',
                                headers={'Authorization': f'Token {TOKEN}'})
        self.assertEqual(resp.status_code, 201, resp.get_json())
        return resp.get_json()

    def run_generated(self, absolute, old_sed=False, build=1):
        with open(os.path.join(self.work, 'gosec.json'), 'wb') as f:
            f.write(absolute)
        script = render(GOSEC, gen.SHELL, ci_recipes.UPLOAD)
        if old_sed:
            # The pre-IAV-11b job: the same script with its `sed` step in place of the field.
            new = 'SECOPS_SOURCE_ROOT="${SECOPS_SOURCE_ROOT:-$PWD}"\nset -- "$@" ' + FIELD
            self.assertIn(new + '\n', script)
            script = script.replace(new + '\n', OLD_SED.lstrip('\n'), 1)
        result = self.box.run(script, {'SECOPS_API_TOKEN': 'tok', 'SECOPS_NEW_STREAM': 'true',
                                       'SECOPS_BUILD_ID': str(build), 'SECOPS_COMMIT': f'a1b2c3d{build}'})
        self.assertEqual(result.returncode, 0, result.stderr)
        return self.box.curl_calls()[-1]

    def findings(self):
        from models.native import NativeFinding
        self.db.session.expire_all()
        return {f.file_path: (f.id, f.hash_code, f.unique_id_from_tool) for f in NativeFinding.query.all()}

    def test_same_findings_and_hash_code_as_the_sed_path(self):
        absolute = gosec_report(f'{self.work}/internal/db/q.go', f'{self.work}/cmd/main.go')

        old_call = self.run_generated(absolute, old_sed=True, build=1)
        self.assertFalse([w for w in form_strings(old_call['argv']) if w.startswith('source_root=')])
        self.assertNotIn(self.work.encode(), old_call['file'].encode(), 'the old job uploaded relative paths')
        first = self.post(old_call, old_call['file'].encode())
        self.assertEqual(first['statistics']['new'], 2)
        before = self.findings()
        self.assertEqual(sorted(before), ['cmd/main.go', 'internal/db/q.go'])

        new_call = self.run_generated(absolute, build=2)
        self.assertEqual(new_call['file'].encode(), absolute, 'the regenerated job uploads the report as it is')
        self.assertIn(f'source_root={self.work}', form_strings(new_call['argv']))
        second = self.post(new_call, new_call['file'].encode())
        self.assertFalse(second['idempotent_replay'])
        self.assertEqual((second['statistics']['new'], second['close']['closed']), (0, 0))
        self.assertIsNone(second['diagnostics'])
        self.assertEqual(self.findings(), before, 'same findings, ids and hash_code')

    def test_the_first_regenerated_upload_of_the_same_run_is_a_new_run_not_a_replay(self):
        absolute = gosec_report(f'{self.work}/cmd/main.go')
        old_call = self.run_generated(absolute, old_sed=True, build=5)
        self.post(old_call, old_call['file'].encode())
        new_call = self.run_generated(absolute, build=5)      # the same build_id and commit_hash
        again = self.post(new_call, new_call['file'].encode())
        self.assertFalse(again['idempotent_replay'])
        self.assertEqual(again['statistics']['new'], 0)
        replay = self.post(new_call, new_call['file'].encode())
        self.assertTrue(replay['idempotent_replay'], 'a retry of the regenerated upload is a replay')


if __name__ == '__main__':
    unittest.main()
