"""INV-02: the SBOM / VEX download route (`routes/components.py`, `GET /project/<id>/environments/<env_id>/sbom.cdx.json`).

Plan: internal plan INV-02, K1 a. Run with
`vm_pytest.sh --guard-lite <wt> <label> tests/test_inv_02_export_route.py tests/test_inv_02_export_budget.py -q -n 2`.

- access: a `developer` grant on the project, or admin / sec_admin; the viewer baseline (a viewer grant, or no grant at
  all) is refused and nothing is audited; a developer of another project is refused; an anonymous call goes to sign-in;
- the response: CycloneDX JSON, an attachment named from the project and the environment, `nosniff`, `no-store`;
- `?vex=0` leaves the `vulnerabilities` section out, the default carries it;
- an environment of another project answers 404 and an oversized one 413, each with a fixed reason and no audit row;
- each download writes one `sbom_export` audit row (target the environment, the counts in the detail);
- the Components page offers the download only to those the route would serve.
"""
import json
import os
import re
import sys
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.inv_support import InvUsersBase


class ExportRouteTest(InvUsersBase):

    def url(self, project=None, env=None):
        return f'/project/{project or self.project1}/environments/{env or self.env1}/sbom.cdx.json'

    def fill(self):
        self.scan([('npm', '', 'left-pad', '1.1.0'), ('npm', '', 'is-odd', '3.0.0')])
        self.scanner_finding('CVE-2024-1111', 'left-pad', '1.1.0')

    def get(self, user_id, project=None, env=None, **query):
        return self.client_as(user_id).get(self.url(project, env), query_string=query)

    def assert_refused(self, response):
        self.assertEqual(response.status_code, 302)
        self.assertNotIn('sbom', response.headers['Location'])

    # -- access (K1 a) ---------------------------------------------------------------------------------------------

    def test_a_developer_an_admin_and_a_sec_admin_are_served_and_each_download_is_audited(self):
        self.fill()
        for who in ('inv_dev', 's01_admin', 'inv_secadmin'):
            before = len(self.audit_rows('sbom_export'))
            response = self.get(who)
            self.assertEqual(response.status_code, 200, who)
            self.assertEqual(len(self.audit_rows('sbom_export')), before + 1, who)
            user, target_type, target_id, detail = self.audit_rows('sbom_export')[-1]
            self.assertEqual((user, target_type, target_id), (who, 'environment', str(self.env1)))
            self.assertEqual(detail, 'CycloneDX 1.6, 2 components, 1 vulnerabilities, vex=on')

    def test_the_viewer_baseline_is_refused_and_nothing_is_audited(self):
        self.fill()
        before = len(self.audit_rows('sbom_export'))
        for who in ('inv_viewer', 'inv_plain'):
            self.assert_refused(self.get(who))
        self.assertEqual(len(self.audit_rows('sbom_export')), before)

    def test_a_developer_of_another_project_is_refused(self):
        self.fill()
        self.scan([('npm', '', 'theirs', '1.0.0')], env=self.env2)
        self.assert_refused(self.get('inv_dev', project=self.project2, env=self.env2))

    def test_an_anonymous_call_goes_to_sign_in(self):
        response = self.app.test_client().get(self.url())
        self.assertEqual(response.status_code, 302)
        self.assertIn('/auth/login', response.headers['Location'])

    # -- the response ----------------------------------------------------------------------------------------------

    def test_the_response_is_a_cyclonedx_attachment_with_the_hardening_headers(self):
        self.fill()
        response = self.get('inv_dev')
        self.assertEqual(response.mimetype, 'application/vnd.cyclonedx+json')
        self.assertRegex(response.headers['Content-Disposition'],
                         r'^attachment; filename="s01-one--main-\d{8}\.cdx\.json"$')
        self.assertEqual(response.headers['X-Content-Type-Options'], 'nosniff')
        self.assertIn('no-store', response.headers['Cache-Control'])
        self.assertEqual(int(response.headers['Content-Length']), len(response.data))
        document = json.loads(response.data)
        self.assertEqual((document['bomFormat'], document['specVersion']), ('CycloneDX', '1.6'))
        self.assertEqual(sorted(c['name'] for c in document['components']), ['is-odd', 'left-pad'])

    def test_vex_is_in_by_default_and_out_with_vex_zero(self):
        self.fill()
        with_vex = json.loads(self.get('inv_dev').data)
        self.assertEqual(len(with_vex['vulnerabilities']), 1)
        for flag in ('0', 'false'):
            plain = json.loads(self.get('inv_dev', vex=flag).data)
            self.assertFalse(plain.get('vulnerabilities'), flag)
            self.assertEqual(len(plain['components']), 2)
        self.assertTrue(self.audit_rows('sbom_export')[-1][3].endswith('vex=off'))

    # -- refusals with a fixed reason -----------------------------------------------------------------------------

    def test_an_environment_of_another_project_is_a_404_with_a_fixed_reason(self):
        self.scan([('npm', '', 'theirs', '1.0.0')], env=self.env2)
        before = len(self.audit_rows('sbom_export'))
        response = self.get('inv_dev', project=self.project1, env=self.env2)
        self.assertEqual((response.status_code, response.get_json()['error']), (404, 'not_found'))
        self.assertNotIn('theirs', response.get_data(as_text=True))
        self.assertEqual(len(self.audit_rows('sbom_export')), before)

    def test_a_document_over_the_component_limit_is_a_413_and_never_truncated(self):
        from services import cyclonedx_export_service as svc
        self.fill()
        before = len(self.audit_rows('sbom_export'))
        with patch.object(svc, 'SBOM_EXPORT_MAX_COMPONENTS', 1):
            response = self.get('inv_dev')
        self.assertEqual((response.status_code, response.get_json()['error']), (413, 'too_large'))
        self.assertEqual(response.get_json()['detail'], svc.TOO_LARGE_MESSAGE)
        self.assertEqual(len(self.audit_rows('sbom_export')), before)

    # -- the button ------------------------------------------------------------------------------------------------

    def page(self, user_id, **query):
        return self.client_as(user_id).get(f'/project/{self.project1}/components', query_string=query)

    def test_the_components_page_offers_the_download_only_to_those_who_may_take_it(self):
        self.fill()
        for who in ('inv_dev', 's01_admin', 'inv_secadmin'):
            body = self.page(who).get_data(as_text=True)
            self.assertIn('data-sbom-menu', body, who)
            self.assertIn(f'/project/{self.project1}/environments/{self.env1}/sbom.cdx.json', body, who)
            self.assertIn('vex=0', body, who)
        for who in ('inv_viewer', 'inv_plain'):
            body = self.page(who).get_data(as_text=True)
            self.assertNotIn('data-sbom-menu', body, who)
            self.assertNotIn('sbom.cdx.json', body, who)

    def test_a_selected_environment_offers_only_its_own_download(self):
        self.fill()
        body = self.page('inv_dev', environment_id=self.env1).get_data(as_text=True)
        self.assertEqual(len(re.findall(r'data-sbom-link="', body)), 1)
