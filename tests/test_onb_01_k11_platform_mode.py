"""ONB-01 K11: the CI wizard's platform-scan mode (`mode=platform`): a third way through step 3, next to "run the scanner,
then upload" and "only upload".

Plan: internal plan ONB-01 (K11). Run with `vm_pytest.sh --guard-lite <wt> onb01-k11
tests/test_onb_01_k11_platform_mode.py tests/test_cigen_03_wizard.py tests/test_onb_01_snippet.py -q -n 2`.

What is held here:

- the job is `ci_scan_trigger.gitlab_ci_snippet` byte for byte (page, download), with the wizard's runner tags and its
  never-block switch (`allow_failure: exit_codes: [75]` on, none off);
- the definitions listed are the Project's effective, turned-on ones the Environment may run: its own, the Product's
  inherited templates, minus an opt-out and a definition bound to another Environment; a scanner this installation
  cannot run is grey and a posted name of one is refused;
- a Project (or Environment) that does not exist closes the mode with the onboarding wizard's link, and a Project the
  person may not see reads exactly like one that does not exist; other CI tools get the mode off, with a reason;
- the scan token is made with the onboarding wizard's writer (scope `scan`, a row for the Project only, shown once,
  `no-store`, admin and sec_admin only, never in an audit row or a second page);
- the instructions file for a coding agent names the mode, the definitions and the variable, and holds no token;
- the band of saved definitions links into the mode for GitLab only.
"""
import html
import os
import re
import sys
import unittest
from urllib.parse import urlencode

import yaml
from werkzeug.datastructures import MultiDict

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support

URL = 'https://secops.k11.test'
HOST = 'https://gitlab.k11.test'
CODE = re.compile(r'<pre id="integrationCode"[^>]*>(.*?)</pre>', re.S)
TOKEN = re.compile(r'sec_live_[0-9a-f]{20,}')


def code_on(page):
    match = CODE.search(page)
    return html.unescape(match.group(1)) if match else None


class PlatformModeCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, CACHE=None)
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import db, User
            for user_id, role in (('k11_admin', 'admin'), ('k11_sec', 'sec_admin'), ('k11_dev', 'user')):
                user = User(id=user_id, name=user_id, email=f'{user_id}@test.com')
                user.role, user.locale = role, 'en'
                db.session.add(user)
            db.session.commit()
            db.session.remove()

    def setUp(self):
        from models import db
        from services.settings_service import SettingsService
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.client = self.app.test_client()
        self.seq = 0
        SettingsService().set('MANUAL_SCAN_SCANNERS', 'Trivy,Gitleaks')
        SettingsService().set('MANUAL_SCAN_ENABLED', 'true')
        SettingsService().set('DASHBOARD_URL', URL)
        self.product = self.make_product()
        self.project, self.environment = self.make_project(self.product)
        from models import User
        self.admin = self.db.session.get(User, 'k11_admin')
        self.login('k11_admin')

    def tearDown(self):
        from sqlalchemy import text
        self.db.session.rollback()
        self.db.session.execute(text("DELETE FROM system_setting WHERE key IN ('MANUAL_SCAN_SCANNERS', "
                                     "'MANUAL_SCAN_ENABLED', 'DASHBOARD_URL')"))
        self.db.session.commit()
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers --------------------------------------------------------------------------------------------

    def unique(self, stem):
        self.seq += 1
        return f'{stem}{os.getpid()}x{self.seq}x{id(self) % 9973}'

    def login(self, user_id):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = user_id
            sess['_fresh'] = True

    def make_product(self):
        from models.native import NativeProduct
        product = NativeProduct(name=self.unique('k11prod'))
        self.db.session.add(product)
        self.db.session.commit()
        return product

    def make_project(self, product, env_name='Development'):
        from models.native import NativeEnvironment, NativeProject
        project = NativeProject(name=self.unique('k11p'), prod_type_id=product.id)
        self.db.session.add(project)
        self.db.session.flush()
        environment = NativeEnvironment(name=env_name, product_id=project.id,
                                        source_code_management_uri=f'{HOST}/acme/{project.name}')
        self.db.session.add(environment)
        self.db.session.commit()
        return project, environment

    def define(self, name, scanner='Trivy', **kwargs):
        from services import scan_definition_service as sds
        return sds.create_definition(self.db.session, self.admin, project_id=self.project.id, name=name,
                                     scanner=scanner, options={}, **kwargs)

    def template(self, name, scanner='Trivy'):
        from services import scan_definition_service as sds
        return sds.create_definition(self.db.session, self.admin, product_type_id=self.product.id, name=name,
                                     scanner=scanner, options={})

    def grant_dev(self):
        """The developer sees the Product through another Project of it, not through the one the tests use."""
        from models.native import NativeProjectMember
        visible = self.make_project(self.product)[0]
        self.db.session.add(NativeProjectMember(product_id=visible.id, user_id='k11_dev', access_level='developer'))
        self.db.session.commit()

    def query(self, **extra):
        query = [('ci', 'gitlab'), ('mode', 'platform'), ('product_id', str(self.product.id)),
                 ('project', self.project.name), ('environment', self.environment.name), ('go', '1')]
        for key, value in extra.items():
            if value is None:
                query = [(k, v) for k, v in query if k != key]
            elif isinstance(value, (list, tuple)):
                query += [(key, v) for v in value]
            else:
                query = [(k, v) for k, v in query if k != key] + [(key, value)]
        return query

    def get(self, path='/integration', **extra):
        return self.client.get(path + '?' + urlencode(self.query(**extra)))

    def page(self, **extra):
        response = self.get(**extra)
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True)[:300])
        return response.get_data(as_text=True)

    def generated(self, names=('trivy-default',), **extra):
        return self.page(definition=['', *names], **extra)


class ListingTestCase(PlatformModeCase):

    def test_the_first_look_lists_every_runnable_definition_ticked_and_writes_no_code(self):
        self.define('trivy-default')
        self.define('gitleaks-default', 'Gitleaks')
        page = self.page()
        self.assertIn('data-step="3"', page)
        self.assertIn('data-platform-definitions', page)
        for name in ('trivy-default', 'gitleaks-default'):
            self.assertRegex(page, rf'value="{name}" checked')
        self.assertNotIn('id="integrationCode"', page)
        self.assertNotIn('Choose at least one scan definition', page)
        self.assertNotIn('is a new Project', page)           # the upload pipeline's notes do not apply

    def test_no_scanner_is_asked_for_and_one_in_the_query_changes_nothing(self):
        self.define('trivy-default')
        self.assertIn('data-platform-definitions', self.page(scanner='Semgrep'))

    def test_inherited_templates_are_offered_and_an_opt_out_or_another_environment_is_not(self):
        self.template('base-trivy')
        self.template('base-gitleaks', 'Gitleaks')
        self.define('base-gitleaks', 'Gitleaks', enabled=False)              # the Project's opt-out of that template
        from models.native import NativeEnvironment
        other = NativeEnvironment(name='Second', product_id=self.project.id,
                                  source_code_management_uri=f'{HOST}/acme/second')
        self.db.session.add(other)
        self.db.session.commit()
        self.define('bound-elsewhere', environment_id=other.id)
        self.define('own-trivy')
        page = self.page()
        self.assertIn('value="base-trivy"', page)
        self.assertIn('Inherited from the Product', page)
        self.assertIn('value="own-trivy"', page)
        self.assertNotIn('value="base-gitleaks"', page)
        self.assertNotIn('bound-elsewhere', page)

    def test_a_scanner_this_installation_cannot_run_is_grey_and_a_posted_name_is_refused(self):
        self.define('trivy-default')
        self.define('semgrep-default', 'Semgrep')                            # not in MANUAL_SCAN_SCANNERS
        page = self.page()
        self.assertRegex(page, r'value="semgrep-default"\s+disabled')
        self.assertIn('MANUAL_SCAN_SCANNERS', page)
        refused = self.generated(names=('semgrep-default',))
        self.assertIn('data-step="3"', refused)
        self.assertNotIn('id="integrationCode"', refused)

    def test_an_empty_choice_and_an_unknown_name_are_refused(self):
        self.define('trivy-default')
        page = self.page(definition=[''])
        self.assertIn('Choose at least one scan definition.', page)
        self.assertNotIn('id="integrationCode"', page)
        unknown = self.generated(names=('nope',))
        self.assertIn('not one of this Project', unknown)
        self.assertNotIn('id="integrationCode"', unknown)

    def test_no_turned_on_definition_closes_the_mode_with_a_link_to_them(self):
        page = self.page()
        self.assertIn('data-platform-gate="definitions"', page)
        self.assertIn(f'/project/{self.project.id}/scan-definitions', page)


class GateTestCase(PlatformModeCase):

    def test_a_missing_project_closes_the_mode_and_points_the_admin_to_the_onboarding_wizard(self):
        page = self.page(project='no-such-project')
        self.assertIn('Create the Project and its definitions first.', page)
        self.assertIn('data-platform-gate="project"', page)
        self.assertIn('href="/onboarding"', page)
        self.assertNotIn('id="integrationCode"', page)

    def test_a_person_who_cannot_onboard_is_told_to_ask_and_gets_no_link(self):
        self.grant_dev()
        self.login('k11_dev')
        page = self.page(project='no-such-project')
        self.assertIn('data-platform-gate="project"', page)
        self.assertNotIn('href="/onboarding"', page)

    def test_a_project_the_person_may_not_see_reads_like_one_that_does_not_exist(self):
        self.define('trivy-default')
        self.grant_dev()
        self.login('k11_dev')
        hidden = self.get().get_data(as_text=True)
        missing = self.get(project='no-such-project').get_data(as_text=True)
        for page in (hidden, missing):
            self.assertIn('Create the Project and its definitions first.', page)
            self.assertNotIn('trivy-default', page)
            self.assertNotIn('id="integrationCode"', page)

    def test_an_environment_that_does_not_exist_closes_the_mode(self):
        self.define('trivy-default')
        page = self.page(environment='Nowhere')
        self.assertIn('data-step="3"', page)
        self.assertIn('is not one of the Project', page)
        self.assertNotIn('id="integrationCode"', page)

    def test_another_ci_tool_gets_the_mode_off_with_a_reason(self):
        page = self.page(ci='github')
        self.assertIn('data-step="2"', page)
        self.assertIn('written for GitLab only', page)
        self.assertIn('data-platform-entry-off', page)
        step3 = self.client.get('/integration?' + urlencode(
            [('ci', 'github'), ('scanner', 'Trivy Scan'), ('product_id', str(self.product.id)),
             ('project', self.project.name), ('environment', self.environment.name), ('step', '3')])).get_data(as_text=True)
        self.assertRegex(step3, r'id="mode-platform"[^>]*disabled')

    def test_gitlab_offers_the_mode_in_step_two_and_in_step_three(self):
        scanner = self.client.get('/integration?ci=gitlab&step=2').get_data(as_text=True)
        self.assertIn('data-platform-entry-link', scanner)
        step3 = self.client.get('/integration?' + urlencode(
            [('ci', 'gitlab'), ('scanner', 'Trivy Scan'), ('product_id', str(self.product.id)),
             ('project', self.project.name), ('environment', self.environment.name), ('step', '3')])).get_data(as_text=True)
        self.assertRegex(step3, r'id="mode-platform"(?![^>]*disabled)')
        self.assertRegex(step3, r'id="mode-upload"[^>]*checked|id="mode-full"[^>]*checked')


class CodeTestCase(PlatformModeCase):

    def setUp(self):
        super().setUp()
        self.define('trivy-default')
        self.define('gitleaks-default', 'Gitleaks')

    def expected(self, names, **kwargs):
        from services import ci_scan_trigger
        return ci_scan_trigger.gitlab_ci_snippet(URL, self.environment.id, names, **kwargs)

    def test_the_page_shows_the_snippet_byte_for_byte(self):
        page = self.generated(names=('trivy-default', 'gitleaks-default'))
        self.assertIn('data-step="4"', page)
        text = code_on(page)
        self.assertEqual(text, self.expected(['trivy-default', 'gitleaks-default'], runner_tags='', allow_failure=True))
        self.assertIn("start_scan 'trivy-default'", text)
        self.assertIn("start_scan 'gitleaks-default'", text)
        self.assertIn(f'SECOPS_ENVIRONMENT_ID: \'{self.environment.id}\'', text)
        self.assertIn('exit_codes: [75]', text)
        job = yaml.safe_load(text)['secops-platform-scan']
        self.assertEqual(job['allow_failure'], {'exit_codes': [75]})
        self.assertNotIn('tags', job)
        self.assertIsNone(TOKEN.search(page))

    def test_a_subset_is_one_call(self):
        text = code_on(self.generated(names=('gitleaks-default',)))
        self.assertIn("start_scan 'gitleaks-default'", text)
        self.assertNotIn("start_scan 'trivy-default'", text)

    def test_never_block_off_drops_allow_failure(self):
        text = code_on(self.generated(noblock='0'))
        self.assertEqual(text, self.expected(['trivy-default'], runner_tags='', allow_failure=False))
        self.assertNotIn('allow_failure', text)
        self.assertNotIn('pipeline shows a warning', text)
        self.assertNotIn('allow_failure', yaml.safe_load(text)['secops-platform-scan'])

    def test_runner_tags_are_written_as_tags(self):
        text = code_on(self.generated(runner_tags='docker, linux'))
        job = yaml.safe_load(text)['secops-platform-scan']
        self.assertEqual(job['tags'], ['docker', 'linux'])
        self.assertEqual(text, self.expected(['trivy-default'], runner_tags='docker, linux', allow_failure=True))

    def test_a_bad_runner_tag_stops_at_step_three(self):
        page = self.generated(runner_tags='bad tag!')
        self.assertIn('data-step="3"', page)
        self.assertIn('id="err-runner_tags"', page)
        self.assertNotIn('id="integrationCode"', page)

    def test_the_download_is_the_same_text_with_the_generators_file_name(self):
        response = self.get('/integration/download', definition=['', 'trivy-default'])
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_data(as_text=True),
                         self.expected(['trivy-default'], runner_tags='', allow_failure=True))
        self.assertIn('secops-platform-scan.gitlab-ci.yml', response.headers['Content-Disposition'])

    def test_step_four_names_the_scan_variable_and_not_the_upload_one(self):
        page = self.generated()
        self.assertIn('SECOPS_SCAN_TOKEN', page)
        self.assertNotIn('SECOPS_API_TOKEN', code_on(page))
        self.assertIn('data-agent-card', page)

    def test_a_disabled_platform_scan_setting_and_a_missing_address_are_said_not_hidden(self):
        from services.settings_service import SettingsService
        SettingsService().set('MANUAL_SCAN_ENABLED', 'false')
        page = self.generated()
        self.assertIn('switched off on this installation', page)
        self.assertIn('data-step="4"', page)

    def test_the_band_of_saved_definitions_links_into_the_mode_for_gitlab_only(self):
        base = [('scanner', 'Trivy Scan'), ('product_id', str(self.product.id)), ('project', self.project.name),
                ('environment', self.environment.name), ('mode', 'upload'), ('go', '1')]
        gitlab = self.client.get('/integration?' + urlencode([('ci', 'gitlab')] + base)).get_data(as_text=True)
        self.assertIn('Start them from CI', gitlab)
        link = re.search(r'href="([^"]+)" class="status-band-link" data-start-from-ci', gitlab).group(1)
        self.assertIn('mode=platform', html.unescape(link))
        self.assertIn('ci=gitlab', html.unescape(link))
        github = self.client.get('/integration?' + urlencode([('ci', 'github')] + base)).get_data(as_text=True)
        self.assertIn('saved-definitions', github)
        self.assertNotIn('Start them from CI', github)


class TokenTestCase(PlatformModeCase):

    def setUp(self):
        super().setUp()
        self.define('trivy-default')

    def form(self, name):
        return MultiDict(self.query(definition=['', 'trivy-default']) + [('token_name', name)])

    def tokens(self, name):
        from models import ApiToken
        self.db.session.expire_all()
        return self.db.session.query(ApiToken).filter(ApiToken.name == name).all()

    def test_the_scan_token_is_scoped_to_the_project_and_shown_once(self):
        from models.dashboard import AuditLog
        name = self.unique('k11-token')
        response = self.client.post('/integration/token', data=self.form(name))
        self.assertEqual(response.status_code, 200)
        self.assertIn('no-store', response.headers.get('Cache-Control', ''))
        page = response.get_data(as_text=True)
        self.assertIn('data-token-issued', page)
        raw = TOKEN.search(page).group(0)
        rows = self.tokens(name)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].scopes, 'scan')
        from models.dashboard import ApiTokenScope
        scopes = self.db.session.query(ApiTokenScope).filter(ApiTokenScope.api_token_id == rows[0].id).all()
        self.assertEqual([(s.project_id, s.portfolio_id) for s in scopes], [(self.project.id, None)])
        audit = '\n'.join(f'{a.action} {a.target_id} {a.detail}' for a in self.db.session.query(AuditLog).all())
        self.assertIn('create_api_token', audit)
        self.assertNotIn(raw, audit)
        again = self.get(definition=['', 'trivy-default']).get_data(as_text=True)
        self.assertNotIn(raw, again)
        self.assertIn(name, again)                            # the page lists the token that now covers the Project

    def test_a_taken_name_makes_no_second_token(self):
        name = self.unique('k11-taken')
        self.client.post('/integration/token', data=self.form(name))
        second = self.client.post('/integration/token', data=self.form(name))
        self.assertEqual(second.status_code, 400)
        self.assertIn('already exists', second.get_data(as_text=True))
        self.assertEqual(len(self.tokens(name)), 1)

    def test_a_person_who_may_not_make_tokens_is_refused(self):
        self.login('k11_dev')
        name = self.unique('k11-dev')
        response = self.client.post('/integration/token', data=self.form(name))
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.tokens(name), [])

    def test_a_security_admin_may(self):
        self.login('k11_sec')
        name = self.unique('k11-sec')
        response = self.client.post('/integration/token', data=self.form(name))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(self.tokens(name)), 1)

    def test_a_missing_project_makes_no_token(self):
        name = self.unique('k11-none')
        data = MultiDict(self.query(project='no-such-project') + [('token_name', name)])
        response = self.client.post('/integration/token', data=data)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.tokens(name), [])


class AgentFileTestCase(PlatformModeCase):

    def test_the_file_names_the_mode_the_definitions_and_the_variable_and_holds_no_token(self):
        self.define('trivy-default')
        response = self.get('/integration/agent.md', definition=['', 'trivy-default'])
        self.assertEqual(response.status_code, 200)
        text = response.get_data(as_text=True)
        self.assertIn('start the platform', text)
        self.assertIn('mode', text)
        self.assertRegex(text, r'mode\s+= "platform"')
        self.assertRegex(text, r'scan_definitions\s+= \["trivy-default"\]')
        self.assertRegex(text, r'token_variable\s+= "SECOPS_SCAN_TOKEN"')
        self.assertIn('start_scan \'trivy-default\'', text)
        self.assertIn('**A platform scan writes its own stream.**', text)
        self.assertIn('closes the findings of', text)                # RUNSCAN-01: a whole-repository run closes
        self.assertIn('`read` and `scan_logs` scopes', text)      # following up needs a wider token than the job
        self.assertNotIn('Path A', text)
        self.assertIsNone(TOKEN.search(text))
        self.assertIn('mode=platform', text)                  # the regenerate address reopens this selection
        self.assertIn('secops-agent-platform-scan.md', response.headers['Content-Disposition'])

    def test_a_selection_that_does_not_generate_goes_back_to_the_wizard(self):
        response = self.get('/integration/agent.md', project='no-such-project')
        self.assertEqual(response.status_code, 302)


class SnippetOptionsTestCase(unittest.TestCase):
    """`ci_scan_trigger.gitlab_ci_snippet`'s two new options, without the application."""

    def test_the_defaults_are_the_onboarding_wizards_snippet(self):
        from services import ci_scan_trigger as trigger
        text = trigger.gitlab_ci_snippet('https://secops.example.com', 7, ['a'], overrides={})
        self.assertEqual(text, trigger.gitlab_ci_snippet('https://secops.example.com', 7, ['a'], overrides={},
                                                         runner_tags=None, allow_failure=True))
        job = yaml.safe_load(text)[trigger.JOB_NAME]
        self.assertEqual(job['allow_failure'], {'exit_codes': [75]})
        self.assertNotIn('tags', job)

    def test_a_tag_that_could_break_the_yaml_is_refused(self):
        from services import ci_generator as gen
        from services import ci_scan_trigger as trigger
        for bad in ('a: b', 'x\ny', '-'):
            with self.assertRaises(gen.GeneratorError):
                trigger.gitlab_ci_snippet('https://secops.example.com', 7, ['a'], overrides={}, runner_tags=bad)


if __name__ == '__main__':
    unittest.main()
