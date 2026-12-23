"""ONB-01 part 2: the GitLab CI snippet that starts a Project's scan definitions (services/ci_scan_trigger.py).

Run with `vm_pytest.sh --guard-lite <wt> onb01-p2 tests/test_onb_01_wizard.py tests/test_onb_01_snippet.py
tests/test_onb_01_budget.py -q -n 2 -s`.

The text is checked three ways, like the CIGEN-02 generator: its shape (valid YAML, the curl image the upload job uses,
the upload job's default-branch rule, `allow_failure: exit_codes: [75]`, the Environment id and one call per
definition); its script, cut out of the YAML and run under dash with a fake curl (201 queues, anything else prints the
response's `detail`, is counted, and ends the job with 75 after every definition was tried; a missing token variable is
not 75); and its safety (no token value anywhere, the token on curl's stdin and never its argument list, every value
refused when it could break out of the script).
"""
import inspect
import json
import os
import sys
import unittest

import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import ci_generator as gen
from services import ci_pipelines, ci_recipes, name_safety
from services import ci_scan_trigger as trigger
from tests.cigen_support import Sandbox

URL = 'https://secops.example.com'
NAMES = ['gitleaks-default', 'trivy-default', 'semgrep-default']
TOKEN = 'sec_live_canary0123456789abcdef0123456789abcdef01'
FAKE_CURL = r'''#!{python}
import json, os, sys
argv = sys.argv[1:]
stdin = sys.stdin.read()
with open(os.environ['FAKE_CURL_LOG'], 'a') as f:
    f.write(json.dumps({{'argv': argv, 'stdin': stdin}}) + '\n')
counter = os.environ['FAKE_COUNTER']
n = int(open(counter).read()) if os.path.exists(counter) else 0
open(counter, 'w').write(str(n + 1))
status, _, body = os.environ['FAKE_ANSWERS'].split('|')[n].partition(':')
if '-o' in argv:
    path = argv[argv.index('-o') + 1]
    if body != '-':
        open(path, 'w').write(body)
sys.stdout.write(status)
sys.exit(int(os.environ.get('FAKE_CURL_RC', '0')))
'''


def snippet(environment_id=42, names=NAMES, url=URL):
    return trigger.gitlab_ci_snippet(url, environment_id, names, overrides={})


def job_of(text):
    return yaml.safe_load(text)[trigger.JOB_NAME]


class ShapeTestCase(unittest.TestCase):

    def test_the_job_has_the_planned_shape(self):
        text = snippet()
        job = job_of(text)
        self.assertEqual(job['image']['name'], ci_recipes.upload_image({}))
        self.assertEqual(job['image']['entrypoint'], [''])
        self.assertEqual(job['allow_failure'], {'exit_codes': [75]})
        self.assertEqual(job['variables'], {'SECOPS_ENVIRONMENT_ID': '42'})
        self.assertEqual(job['rules'], [{'if': '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'}])
        for line in ci_pipelines._RULES:
            self.assertIn(line, text.split('\n'))
        self.assertEqual(len(job['script']), 1)

    def test_one_call_per_definition_in_the_order_given(self):
        script = job_of(snippet())['script'][0]
        calls = [line for line in script.split('\n') if line.startswith('start_scan ')]
        self.assertEqual(calls, [f"start_scan '{name}'" for name in NAMES])

    def test_the_request_names_the_environment_the_ref_and_the_definition(self):
        script = job_of(snippet())['script'][0]
        self.assertIn('/api/v3/scans/', script)
        self.assertIn('${SECOPS_ENVIRONMENT_ID}', script)
        self.assertIn('${REF}', script)
        self.assertIn('$CI_COMMIT_REF_NAME', script)
        self.assertIn('\\"definition\\": \\"$1\\"', script)
        # The definition is the one source of scanner, scope and rulesets: the request sends none of them.
        body_line = next(line for line in script.split('\n') if '--data' in line)
        for forbidden in ('scanner', 'scope', 'semgrep_rulesets'):
            self.assertNotIn(forbidden, body_line)

    def test_the_dashboard_address_is_the_default_and_can_be_overridden(self):
        script = job_of(snippet(url='https://secops.example.com/'))['script'][0]
        self.assertIn('SECOPS_URL="${SECOPS_URL:-https://secops.example.com}"', script)

    def test_duplicates_collapse_and_the_job_name_and_file_are_stable(self):
        names = job_of(snippet(names=['a-1', 'A-1', 'b-2']))['script'][0].count('start_scan \'')
        self.assertEqual(names, 2)
        self.assertEqual(trigger.JOB_NAME, 'secops-platform-scan')
        self.assertTrue(trigger.FILENAME.endswith('.gitlab-ci.yml'))

    def test_the_reused_pieces_are_the_upload_jobs(self):
        # A change to the pinned image or the rule in ci_pipelines / ci_recipes reaches this job.
        self.assertIn(ci_recipes.UPLOAD_IMAGE, snippet())
        self.assertTrue(set(ci_pipelines._RULES) <= set(snippet().split('\n')))


class SafetyTestCase(unittest.TestCase):

    def test_no_token_value_is_in_the_text_and_the_variable_is_named(self):
        text = snippet()
        self.assertNotIn('sec_live_', text)
        self.assertIn(trigger.TOKEN_VARIABLE, text)
        self.assertFalse(name_safety.looks_like_secret(text.replace('\n', ' ')))
        self.assertNotIn('token', [p.lower() for p in inspect.signature(trigger.gitlab_ci_snippet).parameters])

    def test_the_token_goes_to_curl_on_stdin_not_on_the_command_line(self):
        script = job_of(snippet())['script'][0]
        self.assertIn("printf 'Authorization: Token %s\\n' \"$SECOPS_SCAN_TOKEN\" | curl", script)
        self.assertIn('-H @-', script)
        self.assertNotIn('-H "Authorization', script)

    def test_a_definition_name_that_could_break_out_is_refused(self):
        for bad in ("a'; rm -rf /; echo '", 'a b', 'a"b', 'a\nb', '-x', '', ' ', 'a$(id)', 'a`id`', 'a;b', 'é', 'a' * 81,
                    'a​b', 'a b'):
            with self.subTest(bad):
                with self.assertRaises(gen.GeneratorError):
                    snippet(names=[bad])

    def test_no_definition_and_too_many_are_refused(self):
        with self.assertRaises(gen.GeneratorError):
            snippet(names=[])
        with self.assertRaises(gen.GeneratorError):
            snippet(names=[f'd-{n}' for n in range(trigger.MAX_DEFINITIONS + 1)])

    def test_the_environment_id_must_be_a_positive_integer(self):
        for bad in (0, -1, '42', '4 2', None, True, 4.2, "1'; id; '"):
            with self.subTest(bad):
                with self.assertRaises(gen.GeneratorError):
                    snippet(environment_id=bad)

    def test_the_dashboard_address_must_be_a_plain_http_address(self):
        for bad in ('', 'ftp://x', "https://x'; id; '", 'https://user:pw@host', 'https://h\nost', 'javascript:alert(1)'):
            with self.subTest(bad):
                with self.assertRaises(gen.GeneratorError):
                    snippet(url=bad)


class RunTestCase(unittest.TestCase):
    """The job's script, run for real with a fake curl in front of PATH."""

    def run_script(self, answers, names=NAMES, env=None, curl_rc=0):
        box = Sandbox()
        self.addCleanup(box.cleanup)
        box._write(os.path.join(box.bin, 'curl'), FAKE_CURL.format(python=sys.executable))
        script = job_of(snippet(names=names))['script'][0]
        full_env = {'SECOPS_ENVIRONMENT_ID': '42', 'SECOPS_SCAN_TOKEN': TOKEN, 'CI_COMMIT_REF_NAME': 'main',
                    'FAKE_ANSWERS': answers, 'FAKE_COUNTER': os.path.join(box.root, 'n'),
                    'FAKE_CURL_RC': str(curl_rc), 'TMPDIR': box.root}
        full_env.update(env or {})
        return box, box.run(script, full_env)

    def test_every_definition_is_started_and_201_ends_the_job_with_0(self):
        box, done = self.run_script('201:{"id": 1}|201:{"id": 2}|201:{"id": 3}')
        self.assertEqual(done.returncode, 0, done.stderr)
        calls = box.curl_calls()
        self.assertEqual(len(calls), 3)
        for call, name in zip(calls, NAMES):
            body = json.loads(call['argv'][call['argv'].index('--data') + 1])
            self.assertEqual(body, {'environment_id': 42, 'ref': 'main', 'definition': name})
            self.assertEqual(call['argv'][-1], f'{URL}/api/v3/scans/')
            self.assertEqual(call['stdin'], f'Authorization: Token {TOKEN}\n')
            self.assertNotIn(TOKEN, ' '.join(call['argv']))
        self.assertIn('Queued the scan definition gitleaks-default.', done.stdout)

    def test_a_refusal_prints_the_detail_tries_the_rest_and_exits_75(self):
        answers = '201:{"id": 1}|422:{"detail": "Scan definition trivy-default is turned off."}|404:{"detail": "Not found."}'
        box, done = self.run_script(answers)
        self.assertEqual(done.returncode, 75, done.stderr)
        self.assertEqual(len(box.curl_calls()), 3)
        self.assertIn('trivy-default (HTTP 422): Scan definition trivy-default is turned off.', done.stderr)
        self.assertIn('semgrep-default (HTTP 404): Not found.', done.stderr)
        self.assertNotIn(TOKEN, done.stdout + done.stderr)

    def test_an_answer_without_a_detail_still_says_what_happened(self):
        box, done = self.run_script('502:<html>bad gateway</html>|201:{}|201:{}')
        self.assertEqual(done.returncode, 75)
        self.assertIn('gitleaks-default (HTTP 502): no detail in the answer', done.stderr)

    def test_a_dead_connection_is_a_refusal_not_a_silent_pass(self):
        box, done = self.run_script('000:-|000:-|000:-', curl_rc=7)
        self.assertEqual(done.returncode, 75)
        self.assertEqual(done.stderr.count('did not queue'), 3)

    def test_a_stale_detail_from_an_earlier_call_is_not_reused(self):
        answers = '422:{"detail": "First reason."}|000:-|201:{}'
        box, done = self.run_script(answers)
        self.assertEqual(done.returncode, 75)
        self.assertIn('trivy-default (HTTP 000): no detail in the answer', done.stderr)

    def test_a_missing_token_variable_fails_the_job_for_real_not_with_75(self):
        box = Sandbox()
        self.addCleanup(box.cleanup)
        box._write(os.path.join(box.bin, 'curl'), FAKE_CURL.format(python=sys.executable))
        done = box.run(job_of(snippet())['script'][0], {'SECOPS_ENVIRONMENT_ID': '42', 'CI_COMMIT_REF_NAME': 'main'})
        self.assertNotIn(done.returncode, (0, 75))
        self.assertIn('SECOPS_SCAN_TOKEN', done.stderr)
        self.assertEqual(box.curl_calls(), [])

    def test_a_branch_name_with_a_quote_and_a_backslash_stays_valid_json(self):
        ref = 'feat/"quoted"\\slash'
        box, done = self.run_script('201:{}|201:{}|201:{}', env={'CI_COMMIT_REF_NAME': ref})
        self.assertEqual(done.returncode, 0, done.stderr)
        body = json.loads(box.curl_calls()[0]['argv'][box.curl_calls()[0]['argv'].index('--data') + 1])
        self.assertEqual(body['ref'], ref)


if __name__ == '__main__':
    unittest.main()
