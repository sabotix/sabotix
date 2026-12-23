"""INTG-11: the CI generator's jobs send `repository_url`, without credentials.

Plan: internal plan INTG-11. What this checks:

- every script target carries the optional field `SECOPS_REPOSITORY_URL` -> `repository_url` (the shell core is shared,
  so the shell, GitLab, GitHub, Azure DevOps and Jenkins texts get it once; the curl command has its own line);
- each CI binds it to its own repository address: GitLab `$CI_PROJECT_URL` (never `$CI_REPOSITORY_URL`, which carries
  the job token), GitHub `$GITHUB_SERVER_URL/$GITHUB_REPOSITORY`, Azure `$BUILD_REPOSITORY_URI`, Jenkins `$GIT_URL`;
- the script removes anything but the address before it sends it (`user:secret@`, a query, a fragment) and sends
  nothing for what the server would refuse anyway (SSH forms, a residual `@`): run under dash with a fake curl;
- the real v3 endpoint on PostgreSQL, with the real curl: an empty address is filled, the same repository changes
  nothing, another one becomes SEC-14's proposal, and no credential reaches the database.
"""
import json
import os
import re
import sys
import threading
import unittest
from unittest.mock import patch

import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from services import ci_generator as gen
from services import ci_recipes
from services.ci_generator import generate
from tests import pg_support
from tests import test_cigen_01_generator as cigen01
from tests import test_cigen_02_azure_jenkins as azure_jenkins
from tests import test_cigen_02_github as github_tests
from tests.cigen_support import DASH, HAS_CURL, Sandbox, form_strings

TRIVY = ci_recipes.RECIPES['Trivy Scan']
SECRET = 'secret-job-token-91f3'

#: (what the CI's variable holds, what must be sent; None = no non-empty repository_url at all)
CASES = (
    ('https://gitlab.example.com/grp/proj', 'https://gitlab.example.com/grp/proj'),
    ('https://user:secret-job-token-91f3@host.example/x.git', 'https://host.example/x.git'),
    ('https://gitlab-ci-token:secret-job-token-91f3@gitlab.example.com/grp/proj.git',
     'https://gitlab.example.com/grp/proj.git'),
    ('https://myorg@dev.azure.com/myorg/proj/_git/repo', 'https://dev.azure.com/myorg/proj/_git/repo'),
    ('https://user:p@ss-secret-job-token-91f3@host.example/x', 'https://host.example/x'),       # an unencoded @
    ('http://bitbucket.org/ws/repo', 'http://bitbucket.org/ws/repo'),
    ('https://host.example:8443/grp/proj', 'https://host.example:8443/grp/proj'),
    ('https://host.example/x?token=secret-job-token-91f3#frag', 'https://host.example/x'),
    ('git@host.example:group/repo.git', None),                     # the server refuses a non-http(s) address
    ('ssh://git@host.example/group/repo.git', None),
    ('https://secret-job-token-91f3?/@host.example', None),        # a residual @: not an address worth guessing at
    ('https://user:pa/ss-secret-job-token-91f3@host.example/x', None),
    ('file:///etc/passwd', None),
    ('javascript:alert(1)', None),
    ('https://', None),
    ('', None),
)


def render(target, mode='upload', recipe=TRIVY, **kw):
    kw.setdefault('identity', cigen01.identity_for(recipe.scanner))
    kw.setdefault('params', cigen01.PARAMS)
    return generate(recipe, target=target, mode=mode, dashboard_url=cigen01.BASE_URL, site_name=cigen01.SITE,
                    overrides={}, **kw).text


def code_of(text):
    return '\n'.join(line for line in text.splitlines() if not line.lstrip().startswith(('#', '//')))


def sent_repository(call):
    values = [s.split('=', 1)[1] for s in form_strings(call['argv']) if s.startswith('repository_url=')]
    return values


class GeneratedTextTest(unittest.TestCase):

    def test_every_script_target_has_the_field_once_in_the_shared_core(self):
        for target in (gen.SHELL,) + gen.CI_TARGETS:
            for mode in TRIVY.modes:
                with self.subTest(target=target, mode=mode):
                    code = code_of(render(target, mode))
                    self.assertEqual(code.count('repository_url='), 1)
                    self.assertIn('"repository_url=${secops_repository}"', code)

    def test_the_field_joins_the_parameters_before_the_preflight_so_both_calls_carry_it(self):
        code = code_of(render(gen.SHELL))
        self.assertLess(code.index('repository_url='), code.index('/api/v3/import-scan/preflight/'))
        self.assertLess(code.index('repository_url='), code.index('"file=@${REPORT}"'))

    def test_the_curl_command_has_its_own_guarded_line(self):
        code = code_of(render(gen.CURL))
        self.assertEqual(code.count('repository_url='), 1)
        self.assertIn('${SECOPS_REPOSITORY_URL:+--form-string "repository_url=$(', code)

    def test_no_output_ever_names_the_variable_that_carries_the_gitlab_job_token(self):
        for recipe in list(ci_recipes.RECIPES.values()) + [ci_recipes.SARIF_RECIPE]:
            for target in gen.TARGETS:
                for mode in recipe.modes:
                    if target == gen.CURL and mode != ci_recipes.UPLOAD:
                        continue
                    with self.subTest(recipe=recipe.scanner, target=target, mode=mode):
                        text = render(target, mode, recipe=recipe)
                        self.assertNotIn('CI_REPOSITORY_URL', text)
                        self.assertNotIn('CI_JOB_TOKEN', text)

    def test_each_ci_binds_its_own_repository_address(self):
        self.assertIn('    SECOPS_REPOSITORY_URL: $CI_PROJECT_URL\n', render(gen.GITLAB))
        self.assertIn('if [ -n "${GITHUB_SERVER_URL:-}" ] && [ -n "${GITHUB_REPOSITORY:-}" ]; then '
                      ': "${SECOPS_REPOSITORY_URL:=${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY}}"; fi', render(gen.GITHUB))
        self.assertIn(': "${SECOPS_REPOSITORY_URL:=${BUILD_REPOSITORY_URI:-}}"', render(gen.AZURE))
        self.assertIn(': "${SECOPS_REPOSITORY_URL:=${GIT_URL:-}}"', render(gen.JENKINS))

    def test_the_variable_is_set_by_the_ci_only_in_the_job_that_uploads(self):
        job = yaml.safe_load(render(gen.GITLAB, 'full'))
        self.assertEqual(job['secops-trivy-scan-upload']['variables']['SECOPS_REPOSITORY_URL'], '$CI_PROJECT_URL')
        self.assertNotIn('variables', job['secops-trivy-scan-scan'])

    def test_the_shell_header_documents_the_variable(self):
        text = render(gen.SHELL)
        self.assertRegex(text, r'#   SECOPS_REPOSITORY_URL +the repository')
        self.assertIn('credentials', text.split('SECOPS_REPOSITORY_URL', 1)[1].split('\n', 1)[0])


@unittest.skipUnless(DASH, 'dash is not installed')
class ScriptBehaviourTest(unittest.TestCase):
    """The generated upload code, run under dash with a fake curl on PATH."""

    def setUp(self):
        self.box = Sandbox()
        self.addCleanup(self.box.cleanup)
        with open(os.path.join(self.box.work, 'trivy.json'), 'w') as f:
            f.write('{"SchemaVersion": 2, "Results": []}')

    def run_shell(self, target=gen.SHELL, **env):
        env.setdefault('SECOPS_NEW_STREAM', 'true')
        result = self.box.run(render(target), {'SECOPS_API_TOKEN': 'tok', **env})
        return result

    def test_the_field_is_sent_when_the_variable_names_an_address(self):
        result = self.run_shell(SECOPS_REPOSITORY_URL='https://gitlab.example.com/grp/proj')
        self.assertEqual(result.returncode, 0, result.stderr)
        (call,) = self.box.curl_calls()
        self.assertEqual(sent_repository(call), ['https://gitlab.example.com/grp/proj'])

    def test_userinfo_goes_up_stripped_and_the_secret_appears_nowhere_in_the_request(self):
        result = self.run_shell(SECOPS_REPOSITORY_URL=f'https://user:{SECRET}@host.example/x.git')
        self.assertEqual(result.returncode, 0, result.stderr)
        (call,) = self.box.curl_calls()
        self.assertEqual(sent_repository(call), ['https://host.example/x.git'])
        self.assertNotIn(SECRET, json.dumps(call), 'argv, stdin and the uploaded file')
        self.assertNotIn(SECRET, result.stdout + result.stderr)

    def test_the_issue_example_https_user_secret_host_x_git(self):
        result = self.run_shell(SECOPS_REPOSITORY_URL='https://user:secret@host/x.git')
        self.assertEqual(result.returncode, 0, result.stderr)
        (call,) = self.box.curl_calls()
        self.assertEqual(sent_repository(call), ['https://host/x.git'])
        self.assertNotIn('user:secret', json.dumps(call))
        self.assertNotIn('secret@', json.dumps(call))

    def test_the_field_is_absent_when_the_variable_is_empty_or_unset(self):
        for env in ({}, {'SECOPS_REPOSITORY_URL': ''}):
            with self.subTest(env=env):
                if os.path.exists(self.box.curl_log):
                    os.remove(self.box.curl_log)
                result = self.run_shell(**env)
                self.assertEqual(result.returncode, 0, result.stderr)
                (call,) = self.box.curl_calls()
                self.assertFalse([s for s in form_strings(call['argv']) if s.startswith('repository_url')])
                self.assertNotIn('repository_url', result.stderr)

    def test_every_case_of_the_matrix_under_the_shell_target(self):
        for value, expected in CASES:
            with self.subTest(value=value):
                if os.path.exists(self.box.curl_log):
                    os.remove(self.box.curl_log)
                result = self.run_shell(SECOPS_REPOSITORY_URL=value)
                self.assertEqual(result.returncode, 0, result.stderr)
                (call,) = self.box.curl_calls()
                self.assertEqual(sent_repository(call), [expected] if expected else [])
                self.assertNotIn(SECRET, json.dumps(call))
                self.assertNotIn(SECRET, result.stdout + result.stderr)
                if value and not expected:
                    self.assertIn('repository_url is not sent', result.stderr, 'the person is told, not guessed at')

    def test_a_refused_address_is_named_without_being_echoed(self):
        result = self.run_shell(SECOPS_REPOSITORY_URL=f'ssh://git:{SECRET}@host.example/x.git')
        self.assertEqual(result.returncode, 0)
        self.assertIn('SECOPS_REPOSITORY_URL is not a plain http(s) address', result.stderr)
        self.assertNotIn(SECRET, result.stderr)
        self.assertNotIn('host.example', result.stderr)

    def test_the_preflight_and_the_import_carry_the_same_address(self):
        result = self.box.run(render(gen.SHELL), {'SECOPS_API_TOKEN': 'tok',
                                                  'SECOPS_REPOSITORY_URL': f'https://u:{SECRET}@h.example/r'})
        self.assertEqual(result.returncode, 0, result.stderr)
        preflight, upload = self.box.curl_calls()
        self.assertTrue(preflight['argv'][-1].endswith('/preflight/'))
        self.assertEqual(sent_repository(preflight), ['https://h.example/r'])
        self.assertEqual(sent_repository(upload), ['https://h.example/r'])

    def test_a_value_with_a_line_break_is_joined_not_split_into_two_fields(self):
        result = self.run_shell(SECOPS_REPOSITORY_URL='https://host.example/x\nrepository_url=https://evil.example/y')
        self.assertEqual(result.returncode, 0, result.stderr)
        (call,) = self.box.curl_calls()
        self.assertEqual(len(sent_repository(call)), 1)
        self.assertNotIn('evil.example/y\n', ''.join(form_strings(call['argv'])))

    def test_the_curl_command_strips_and_sends_the_same_way(self):
        for value, expected in CASES:
            with self.subTest(value=value):
                if os.path.exists(self.box.curl_log):
                    os.remove(self.box.curl_log)
                result = self.box.run(render(gen.CURL), {'SECOPS_API_TOKEN': 'tok', 'SECOPS_REPOSITORY_URL': value})
                self.assertEqual(result.returncode, 0, result.stderr)
                (call,) = self.box.curl_calls()
                # One command cannot leave a field out after it has been named: a refused address is sent empty,
                # which the server reads as no address.
                self.assertEqual([v for v in sent_repository(call) if v], [expected] if expected else [])
                self.assertNotIn(SECRET, json.dumps(call))

    def test_the_curl_command_leaves_the_field_out_when_the_variable_is_unset(self):
        result = self.box.run(render(gen.CURL), {'SECOPS_API_TOKEN': 'tok'})
        self.assertEqual(result.returncode, 0, result.stderr)
        (call,) = self.box.curl_calls()
        self.assertEqual(sent_repository(call), [])


@unittest.skipUnless(DASH, 'dash is not installed')
class EachCiBindingTest(unittest.TestCase):
    """The upload code of each CI target, run with that CI's own variables: the field comes from the right one."""

    def setUp(self):
        self.box = Sandbox()
        self.addCleanup(self.box.cleanup)
        with open(os.path.join(self.box.work, 'trivy.json'), 'w') as f:
            f.write('{}')

    def upload(self, script, env):
        result = self.box.run(script, {'SECOPS_API_TOKEN': 'tok', 'SECOPS_NEW_STREAM': 'true', **env})
        self.assertEqual(result.returncode, 0, result.stderr)
        return result, self.box.curl_calls()[-1]

    def test_gitlab_sends_the_project_url_and_not_the_clone_url_that_carries_the_job_token(self):
        job = yaml.safe_load(render(gen.GITLAB))['secops-trivy-scan-upload']
        env = {'CI_PROJECT_URL': 'https://gitlab.example.com/grp/proj',
               'CI_REPOSITORY_URL': f'https://gitlab-ci-token:{SECRET}@gitlab.example.com/grp/proj.git',
               'CI_JOB_TOKEN': SECRET, 'CI_PIPELINE_ID': '1', 'CI_COMMIT_SHA': 'abc', 'CI_COMMIT_REF_NAME': 'main'}
        for name, value in job['variables'].items():
            env[name] = re.sub(r'\$(\w+)', lambda m: env.get(m.group(1), ''), str(value))
        result, call = self.upload('\n'.join(job['script']) + '\n', env)
        self.assertEqual(sent_repository(call), ['https://gitlab.example.com/grp/proj'])
        self.assertNotIn(SECRET, json.dumps(call))

    def test_github_composes_the_server_and_the_repository(self):
        step = github_tests.steps(render(gen.GITHUB))['Upload']
        env = {'GITHUB_SERVER_URL': 'https://github.com', 'GITHUB_REPOSITORY': 'octocat/Hello-World',
               'GITHUB_RUN_ID': '1', 'GITHUB_SHA': 'abc', 'GITHUB_REF_NAME': 'main', **github_tests._step_env(step)}
        result, call = self.upload(step['run'], env)
        self.assertEqual(sent_repository(call), ['https://github.com/octocat/Hello-World'])

    def test_github_without_the_server_or_the_repository_sends_nothing_and_says_nothing(self):
        step = github_tests.steps(render(gen.GITHUB))['Upload']
        env = {'GITHUB_SERVER_URL': 'https://github.com', 'GITHUB_RUN_ID': '1', 'GITHUB_SHA': 'abc',
               'GITHUB_REF_NAME': 'main', **github_tests._step_env(step)}
        result, call = self.upload(step['run'], env)
        self.assertEqual(sent_repository(call), [])
        self.assertNotIn('repository_url', result.stderr)

    def test_github_enterprise_sends_its_own_server(self):
        step = github_tests.steps(render(gen.GITHUB))['Upload']
        env = {'GITHUB_SERVER_URL': 'https://ghe.example.com', 'GITHUB_REPOSITORY': 'org/repo',
               'GITHUB_RUN_ID': '1', 'GITHUB_SHA': 'abc', 'GITHUB_REF_NAME': 'main', **github_tests._step_env(step)}
        result, call = self.upload(step['run'], env)
        self.assertEqual(sent_repository(call), ['https://ghe.example.com/org/repo'])

    def test_azure_strips_the_organisation_that_the_repository_uri_carries(self):
        _doc, steps = azure_jenkins.azure_steps(render(gen.AZURE))
        env = {**azure_jenkins.AZURE_ENV, 'BUILD_SOURCESDIRECTORY': self.box.work,
               'BUILD_REPOSITORY_URI': 'https://fabrikamfiber@dev.azure.com/fabrikamfiber/_git/Scripts'}
        result, call = self.upload(steps['Upload']['script'], env)
        self.assertEqual(sent_repository(call), ['https://dev.azure.com/fabrikamfiber/_git/Scripts'])
        self.assertNotIn('fabrikamfiber@', json.dumps(call))

    def test_jenkins_strips_credentials_and_skips_an_ssh_remote(self):
        ((_name, upload),) = azure_jenkins.jenkins_bodies(render(gen.JENKINS))
        base = {**azure_jenkins.JENKINS_ENV, 'WORKSPACE': self.box.work}
        result, call = self.upload(upload, {**base, 'GIT_URL': f'https://user:{SECRET}@git.example.com/team/app.git'})
        self.assertEqual(sent_repository(call), ['https://git.example.com/team/app.git'])
        self.assertNotIn(SECRET, json.dumps(call))
        os.remove(self.box.curl_log)
        result, call = self.upload(upload, {**base, 'GIT_URL': 'git@git.example.com:team/app.git'})
        self.assertEqual(sent_repository(call), [])
        self.assertIn('repository_url is not sent', result.stderr)

    def test_jenkins_without_the_git_plugin_sends_nothing(self):
        ((_name, upload),) = azure_jenkins.jenkins_bodies(render(gen.JENKINS))
        result, call = self.upload(upload, {**azure_jenkins.JENKINS_ENV, 'WORKSPACE': self.box.work})
        self.assertEqual(sent_repository(call), [])
        self.assertNotIn('repository_url', result.stderr)

    def test_a_value_the_person_sets_wins_over_the_ci_variable(self):
        ((_name, upload),) = azure_jenkins.jenkins_bodies(render(gen.JENKINS))
        env = {**azure_jenkins.JENKINS_ENV, 'WORKSPACE': self.box.work, 'GIT_URL': 'https://a.example/x',
               'SECOPS_REPOSITORY_URL': 'https://b.example/y'}
        result, call = self.upload(upload, env)
        self.assertEqual(sent_repository(call), ['https://b.example/y'])


# -- the real endpoint ---------------------------------------------------------------------------------------------

@unittest.skipUnless(HAS_CURL and DASH, 'needs curl and dash')
class EndToEndTest(unittest.TestCase):
    """The generated shell upload with the real curl against the real v3 endpoint on PostgreSQL (the CIGEN-01 pattern).

    What an upload with `repository_url` does, from `ImportService._materialize_target` -> `apply_ci_address` (SEC-14),
    which this task does not change: no address stored -> stored; the same repository (`same_address`) -> nothing;
    another repository -> the stored address stays and the sent one becomes the proposal. A new Environment carries it.
    """

    def setUp(self):
        pg_support.reset_schema()
        from werkzeug.serving import make_server
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        for target in ('services.notification_service.NotificationService.schedule_scan_notification',
                       'services.ai_review_service.trigger_batch_ai_review'):
            patcher = patch(target)
            patcher.start()
            self.addCleanup(patcher.stop)
        from models import db
        from models.native import NativeProduct
        from services.api_token_service import generate_api_token
        with self.app.app_context():
            db.session.add(NativeProduct(name='contoso'))
            db.session.commit()
            _token, self.token = generate_api_token('intg11 import', scopes='import', all_projects=True)
            db.session.remove()
        self.server = make_server('127.0.0.1', 0, self.app, threaded=True)
        self.url = f'http://127.0.0.1:{self.server.server_port}'
        self.thread = threading.Thread(target=self.server.serve_forever, name='intg11-test-server', daemon=True)
        self.thread.start()
        self.addCleanup(self._stop)
        self.box = Sandbox()
        self.addCleanup(self.box.cleanup)
        with open(os.path.join(self.box.work, 'trivy.json'), 'w') as f:
            f.write(json.dumps({'SchemaVersion': 2, 'ArtifactName': 'app:1.0', 'ArtifactType': 'container_image',
                                'Results': []}))
        self.script = generate(TRIVY, identity=cigen01.identity_for('Trivy Scan'), dashboard_url=self.url,
                               site_name='Test', overrides={}).text

    def _stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(10)

    def upload(self, address=None):
        env = {'SECOPS_API_TOKEN': self.token, 'SECOPS_NEW_STREAM': 'true'}
        if address is not None:
            env['SECOPS_REPOSITORY_URL'] = address
        result = self.box.run(self.script, env, fake_path=False)     # the real curl
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def environment(self):
        from models import db
        from models.native import NativeEnvironment
        with self.app.app_context():
            env = db.session.query(NativeEnvironment).filter_by(name='Tag Release').one()
            row = (env.source_code_management_uri, env.proposed_scm_uri, env.proposed_scm_uri_source)
            db.session.remove()
        return row

    def every_stored_text(self):
        """Everything the upload may have written that holds text: the environment's columns and the audit rows."""
        from models import AuditLog, db
        from models.native import NativeEnvironment
        with self.app.app_context():
            rows = [str(value) for env in db.session.query(NativeEnvironment).all()
                    for value in (env.source_code_management_uri, env.proposed_scm_uri, env.proposed_scm_uri_source)]
            rows += [f'{a.action} {a.detail}' for a in db.session.query(AuditLog).all()]
            db.session.remove()
        return '\n'.join(rows)

    def test_an_empty_address_is_filled_and_the_credential_never_reaches_the_database(self):
        self.upload()                                   # no address: the Environment has none
        self.assertEqual(self.environment()[:2], (None, None))
        body = self.upload(f'https://user:{SECRET}@gitlab.example.com/contoso/engine.git')
        self.assertEqual(self.environment()[:2], ('https://gitlab.example.com/contoso/engine.git', None))
        self.assertFalse([w for w in body.get('warnings', []) if 'proposal' in w])
        self.assertNotIn(SECRET, self.every_stored_text())
        self.assertNotIn(SECRET, json.dumps(body))

    def test_a_new_environment_carries_the_address(self):
        self.upload('https://gitlab.example.com/contoso/engine')
        self.assertEqual(self.environment()[:2], ('https://gitlab.example.com/contoso/engine', None))

    def test_the_same_repository_changes_nothing_even_when_written_differently(self):
        self.upload('https://gitlab.example.com/contoso/engine')
        body = self.upload(f'https://user:{SECRET}@GitLab.example.com/contoso/engine.git')
        self.assertEqual(self.environment()[:2], ('https://gitlab.example.com/contoso/engine', None))
        self.assertFalse([w for w in body.get('warnings', []) if 'proposal' in w])

    def test_another_repository_becomes_a_proposal_and_never_overwrites(self):
        self.upload('https://gitlab.example.com/contoso/engine')
        body = self.upload(f'https://ci:{SECRET}@gitlab.example.com/other-team/private-repo.git')
        stored, proposed, source = self.environment()
        self.assertEqual(stored, 'https://gitlab.example.com/contoso/engine')
        self.assertEqual(proposed, 'https://gitlab.example.com/other-team/private-repo.git')
        self.assertTrue(source)
        self.assertTrue([w for w in body['warnings'] if 'proposal' in w], body['warnings'])
        self.assertNotIn(SECRET, self.every_stored_text())

    def test_an_ssh_remote_is_not_sent_and_nothing_is_stored(self):
        self.upload('git@gitlab.example.com:contoso/engine.git')
        self.assertEqual(self.environment()[:2], (None, None))

    def test_the_curl_command_sends_a_refused_address_empty_and_the_upload_still_works(self):
        curl = generate(TRIVY, identity=cigen01.identity_for('Trivy Scan'), target=gen.CURL, dashboard_url=self.url,
                        site_name='Test', overrides={}).text
        result = self.box.run(curl, {'SECOPS_API_TOKEN': self.token,
                                     'SECOPS_REPOSITORY_URL': 'git@gitlab.example.com:contoso/engine.git'},
                              fake_path=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.environment()[:2], (None, None))

    def test_the_curl_command_fills_an_empty_address_too(self):
        curl = generate(TRIVY, identity=cigen01.identity_for('Trivy Scan'), target=gen.CURL, dashboard_url=self.url,
                        site_name='Test', overrides={}).text
        result = self.box.run(curl, {'SECOPS_API_TOKEN': self.token,
                                     'SECOPS_REPOSITORY_URL': f'https://user:{SECRET}@gitlab.example.com/a/b.git'},
                              fake_path=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.environment()[:2], ('https://gitlab.example.com/a/b.git', None))
        self.assertNotIn(SECRET, self.every_stored_text())


if __name__ == '__main__':
    unittest.main()
