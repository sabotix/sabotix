"""DAST-20-C: the CI wizard offers "ask Sabotix to run the saved definition" in the ZAP recipe (`mode=zap_definition`),
beside "run ZAP in the pipeline", and the GitLab jobs that start saved definitions call a ZAP one without a `ref`.

Run with `vm_pytest.sh --guard-lite <wt> phcigen tests/test_page_head_escape.py tests/test_dast_20c_wizard.py -q -n 4`.

What is held here:

- step 3 of the ZAP Scan recipe on GitLab shows the choice; on another CI tool it is off with the reason; another scanner
  has none;
- the mode lists the ZAP definitions the Environment may run (not Trivy's, not another Environment's), picks the first
  one that can run, and writes nothing until a definition is sent;
- the text is `ci_scan_trigger.zap_platform_run` byte for byte, built from the names in the database, so a name with a
  quote or a dollar sign is written escaped; no ref and no web address is in it;
- no definition, an unknown project, a project the person may not see: no text, and the way to create a definition;
- the platform mode and the onboarding wizard's snippet call a ZAP definition with `start_dast_scan`;
- the coding-agent file is not made for this mode.
"""
import html
import os
import re
from unittest.mock import patch

from tests.test_onb_01_k11_platform_mode import PlatformModeCase

CODE = re.compile(r'<pre id="integrationCode"[^>]*>(.*?)</pre>', re.S)
ZAP_IMAGE = 'ghcr.io/zaproxy/zaproxy@sha256:' + 'e' * 64
ZAP_HOST = 'app.k11.test'


def code_on(page):
    match = CODE.search(page)
    return html.unescape(match.group(1)) if match else None


class ZapDefinitionCase(PlatformModeCase):

    def setUp(self):
        super().setUp()
        from services import dast_scan_host_service as hosts
        from services.settings_service import SettingsService
        SettingsService().set('MANUAL_SCAN_SCANNERS', 'Trivy,Gitleaks,ZAP')
        env = patch.dict(os.environ, {'MANUAL_SCAN_IMAGE__ZAP': ZAP_IMAGE})
        env.start()
        self.addCleanup(env.stop)
        hosts.add_host(self.db.session, self.admin, product_type_id=self.product.id, host=ZAP_HOST)

    def zap(self, name='dast-dev', environment='bound', project_id=None):
        from services import scan_definition_service as sds
        bound = self.environment.id if environment == 'bound' else environment
        return sds.create_definition(self.db.session, self.admin, project_id=project_id or self.project.id, name=name,
                                     scanner='ZAP', environment_id=bound,
                                     options={'target_url': f'https://{ZAP_HOST}/shop/'})

    def zap_query(self, **extra):
        extra.setdefault('mode', 'zap_definition')
        extra.setdefault('scanner', 'ZAP Scan')
        return self.query(**extra)

    def zap_page(self, **extra):
        from urllib.parse import urlencode
        response = self.client.get('/integration?' + urlencode(self.zap_query(**extra)))
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True)[:300])
        return response.get_data(as_text=True)


class ChoiceTestCase(ZapDefinitionCase):

    def test_step_three_of_the_zap_recipe_on_gitlab_offers_the_choice(self):
        page = self.zap_page(mode=None, go=None)
        self.assertIn('data-step="3"', page)
        self.assertIn('data-zap-definition-mode', page)
        self.assertRegex(page, r'id="mode-zap-definition" value="zap_definition"\s*>')
        self.assertIn('Ask Sabotix to run the saved definition', page)

    def test_another_ci_tool_gets_it_off_with_the_reason(self):
        page = self.zap_page(mode=None, go=None, ci='github')
        self.assertRegex(page, r'id="mode-zap-definition" value="zap_definition" disabled')
        self.assertIn('written for GitLab only', page)

    def test_another_scanner_has_no_such_choice(self):
        page = self.zap_page(mode=None, go=None, scanner='Trivy Scan', step='3')   # every Trivy default is valid: step 4 otherwise
        self.assertIn('data-step="3"', page)
        self.assertNotIn('data-zap-definition-mode', page)

    def test_asked_for_on_another_ci_tool_it_falls_back_to_the_upload_form_and_says_why(self):
        self.zap()
        page = self.zap_page(ci='github')
        self.assertNotIn('data-zap-definitions', page)
        self.assertIn('data-integration-target-form', page)
        self.assertIn('written for GitLab only', page)


class ListingTestCase(ZapDefinitionCase):

    def test_the_first_look_lists_the_zap_definitions_of_the_environment_and_writes_no_code(self):
        self.zap('dast-dev')
        self.zap('dast-any')
        from models.native import NativeEnvironment
        other = NativeEnvironment(name='Second', product_id=self.project.id,
                                  source_code_management_uri='https://gitlab.k11.test/acme/second')
        self.db.session.add(other)
        self.db.session.commit()
        self.zap('dast-elsewhere', environment=other.id)
        self.define('trivy-default')
        page = self.zap_page(go=None)
        self.assertIn('data-step="3"', page)
        self.assertIn('data-zap-definitions', page)
        self.assertRegex(page, r'id="definition-1" value="dast-any" checked')      # sorted by name: the first that can run
        self.assertIn('value="dast-dev"', page)
        self.assertNotIn('dast-elsewhere', page)
        self.assertNotIn('trivy-default', page)
        self.assertEqual(len(re.findall(r'name="definition"[^>]* checked', page)), 1)
        self.assertNotIn('id="integrationCode"', page)

    def test_a_definition_that_cannot_run_is_grey_and_a_posted_name_is_refused(self):
        from services.settings_service import SettingsService
        self.zap('dast-dev')
        SettingsService().set('MANUAL_SCAN_SCANNERS', 'Trivy,Gitleaks')       # ZAP is not on the list
        page = self.zap_page(definition='dast-dev')
        self.assertRegex(page, r'value="dast-dev"\s+disabled')
        self.assertIn('MANUAL_SCAN_SCANNERS', page)
        self.assertNotIn('id="integrationCode"', page)

    def test_an_empty_choice_and_an_unknown_name_are_refused(self):
        self.zap()
        empty = self.zap_page(definition='')
        self.assertIn('Choose a saved definition.', empty)
        unknown = self.zap_page(definition='nope')
        self.assertIn('not one of this Project', unknown)
        for page in (empty, unknown):
            self.assertNotIn('id="integrationCode"', page)

    def test_no_zap_definition_says_how_to_create_one_and_writes_no_text(self):
        self.define('trivy-default')                                   # a definition, but not a ZAP one
        page = self.zap_page()
        self.assertIn('data-zap-gate="definitions"', page)
        self.assertIn(f'/project/{self.project.id}/scan-definitions', page)
        self.assertIn('create a ZAP definition', page)
        self.assertNotIn('id="integrationCode"', page)
        self.assertNotIn('data-zap-definitions', page)


class GateTestCase(ZapDefinitionCase):

    def test_a_missing_project_closes_the_mode(self):
        page = self.zap_page(project='no-such-project')
        self.assertIn('data-zap-gate="project"', page)
        self.assertNotIn('id="integrationCode"', page)

    def test_a_project_the_person_may_not_see_reads_like_one_that_does_not_exist(self):
        self.zap('dast-dev')
        self.grant_dev()
        self.login('k11_dev')
        hidden = self.zap_page(definition='dast-dev')
        missing = self.zap_page(project='no-such-project', definition='dast-dev')
        for page in (hidden, missing):
            self.assertIn('data-zap-gate="project"', page)
            self.assertNotIn('value="dast-dev"', page)        # nothing is listed (the address echoes the person's own query)
            self.assertNotIn('id="integrationCode"', page)

    def test_an_environment_that_does_not_exist_closes_the_mode(self):
        self.zap()
        page = self.zap_page(environment='Nowhere', definition='dast-dev')
        self.assertIn('is not one of the Project', page)
        self.assertNotIn('id="integrationCode"', page)

    def test_the_agent_file_is_not_made_for_this_mode(self):
        self.zap()
        from urllib.parse import urlencode
        response = self.client.get('/integration/agent.md?' + urlencode(self.zap_query(definition='dast-dev')))
        self.assertEqual(response.status_code, 302)


class TextTestCase(ZapDefinitionCase):

    def test_the_text_is_the_generators_byte_for_byte_with_the_names_of_the_database(self):
        from services import ci_scan_trigger
        from services.ci_generator import Identity
        self.zap('dast-dev')
        page = self.zap_page(definition='dast-dev', product_id=str(self.product.id))
        self.assertIn('data-step="4"', page)
        expected = ci_scan_trigger.zap_platform_run(
            identity=Identity(product_name=self.product.name, project_name=self.project.name,
                              environment=self.environment.name, test_title='', service=''),
            definition='dast-dev').text
        self.assertEqual(code_on(page), expected)
        self.assertIn('"definition=dast-dev"', expected)
        lines = [line for line in expected.split('\n') if line and not line.startswith('#')]
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith('secops_scan_trigger '))
        self.assertNotIn('ref=', lines[0])
        self.assertNotIn(ZAP_HOST, expected)                          # the address stays in the definition
        self.assertNotIn('start_scan', expected)

    def test_the_download_is_the_same_text(self):
        from urllib.parse import urlencode
        self.zap('dast-dev')
        query = urlencode(self.zap_query(definition='dast-dev'))
        page = self.client.get('/integration?' + query).get_data(as_text=True)
        download = self.client.get('/integration/download?' + query)
        self.assertEqual(download.status_code, 200)
        self.assertEqual(download.get_data(as_text=True), code_on(page))

    def test_a_name_with_a_quote_or_a_dollar_sign_is_written_escaped(self):
        from models.native import NativeEnvironment
        odd = NativeEnvironment(name='Dev "x" $HOME', product_id=self.project.id,
                                source_code_management_uri='https://gitlab.k11.test/acme/odd')
        self.db.session.add(odd)
        self.db.session.commit()
        self.zap('dast-odd', environment=odd.id)
        page = self.zap_page(environment=odd.name, definition='dast-odd')
        text = code_on(page)
        self.assertIn('"environment=Dev \\"x\\" \\$HOME"', text)

    def test_a_name_the_generator_refuses_gives_a_reference_and_no_text(self):
        from models.native import NativeEnvironment
        secret = NativeEnvironment(name='glpat-' + 'a' * 30, product_id=self.project.id,
                                   source_code_management_uri='https://gitlab.k11.test/acme/secret')
        self.db.session.add(secret)
        self.db.session.commit()
        self.zap('dast-secret', environment=secret.id)
        page = self.zap_page(environment=secret.name, definition='dast-secret')
        self.assertIn('could not be generated (reference', page)
        self.assertNotIn('id="integrationCode"', page)


class OtherJobsTestCase(ZapDefinitionCase):

    def test_the_platform_mode_calls_a_zap_definition_without_a_ref(self):
        self.zap('dast-dev')
        self.define('trivy-default')
        page = self.generated(names=('dast-dev', 'trivy-default'))
        text = code_on(page)
        self.assertIn("start_dast_scan 'dast-dev'", text)
        self.assertIn("start_scan 'trivy-default'", text)

    def test_the_onboarding_snippet_calls_a_zap_definition_without_a_ref(self):
        from services import manual_scan_service as ms
        from services import onboarding_service
        self.zap('dast-dev')
        self.define('trivy-default')
        plan = onboarding_service.ci_plan(self.db.session, self.project.id, self.environment.id,
                                          settings=ms.get_settings(), dashboard_url='https://secops.k11.test')
        self.assertIsNotNone(plan.snippet, plan.error)
        self.assertIn("start_dast_scan 'dast-dev'", plan.snippet)
        self.assertIn("start_scan 'trivy-default'", plan.snippet)
