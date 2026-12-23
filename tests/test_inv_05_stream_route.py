"""INV-05 part 2: the scan stream SBOM route (`routes/components.py`,
`GET /project/<id>/environments/<env_id>/streams/<test_id>/sbom.cdx.json`) and the SBOM menu's stream rows.

Plan: internal plan INV-05. Run with
`vm_pytest.sh --guard-lite <wt> inv05 tests/test_inv_05_stream_route.py tests/test_inv_02_export_budget.py
tests/test_inv_01_component_budget.py -q -n 2`.

- access is the environment download's: a `developer` grant, admin or sec_admin; the viewer baseline and a developer of
  another project are refused and nothing is audited;
- a stream id from another project or another environment is a 404 with a fixed reason and no audit row, so is a test
  that does not exist and a stream with no list;
- the response is the environment download's (attachment named after the stream, `nosniff`, `no-store`), `?vex=0`
  leaves the VEX section out, an oversized document is a 413;
- each download writes one `sbom_export` audit row on the environment, and `detail` names the stream;
- the menu: stream rows only under an environment with two or more streams, only the selected environment's when one is.
"""
import json
import os
import re
import sys
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text

from tests.inv_support import InvUsersBase
from tests.inventory_match_support import DC, TRIVY

PAYMENTS = [('npm', '', 'left-pad', '1.1.0'), ('npm', '', 'is-odd', '3.0.0')]
LEDGER = [('npm', '', 'express', '4.18.2')]


class StreamRouteTest(InvUsersBase):

    def url(self, test_id, project=None, env=None):
        return (f'/project/{project or self.project1}/environments/{env or self.env1}/streams/{test_id}'
                '/sbom.cdx.json')

    def get(self, user_id, test_id, project=None, env=None, **query):
        return self.client_as(user_id).get(self.url(test_id, project, env), query_string=query)

    def stream(self, components, tool, service, title='report', env=None):
        test = self.scan(components, env=env, tool=tool, title=title)
        test.service = service
        self.db.session.commit()
        return test

    def fill(self):
        """Two streams in environment one: Trivy's payments (with a finding) and Dependency-Check's ledger."""
        self.payments = self.stream(PAYMENTS, TRIVY, 'payments', title='trivy fs')
        self.ledger = self.stream(LEDGER, DC, 'ledger', title='dependency-check')
        self.scanner_finding('CVE-2024-1111', 'left-pad', '1.1.0', tool=TRIVY, title='trivy fs')

    def assert_refused(self, response):
        self.assertEqual(response.status_code, 302)
        self.assertNotIn('sbom', response.headers['Location'])

    def second_environment(self):
        """A second environment of project one, removed again with its tests."""
        from models.native import NativeEnvironment
        env = NativeEnvironment(name='Staging', product_id=self.project1)
        self.db.session.add(env)
        self.db.session.commit()
        env_id, engine = env.id, self.db.engine

        def remove():
            with engine.begin() as conn:
                conn.execute(text('DELETE FROM n_test WHERE environment_id = :e'), {'e': env_id})
                conn.execute(text('DELETE FROM n_environment WHERE id = :e'), {'e': env_id})
        self.addCleanup(remove)
        return env_id

    # -- access ------------------------------------------------------------------------------------------------------

    def test_a_developer_an_admin_and_a_sec_admin_are_served_and_each_download_is_audited(self):
        self.fill()
        for who in ('inv_dev', 's01_admin', 'inv_secadmin'):
            before = len(self.audit_rows('sbom_export'))
            response = self.get(who, self.payments.id)
            self.assertEqual(response.status_code, 200, who)
            rows = self.audit_rows('sbom_export')
            self.assertEqual(len(rows), before + 1, who)
            user, target_type, target_id, detail = rows[-1]
            self.assertEqual((user, target_type, target_id), (who, 'environment', str(self.env1)))
            self.assertEqual(detail, f'CycloneDX 1.6, 2 components, 1 vulnerabilities, vex=on, '
                                     f'stream={self.payments.id} ({TRIVY} · trivy fs · payments)')

    def test_the_viewer_baseline_is_refused_and_nothing_is_audited(self):
        self.fill()
        before = len(self.audit_rows('sbom_export'))
        for who in ('inv_viewer', 'inv_plain'):
            self.assert_refused(self.get(who, self.payments.id))
        self.assertEqual(len(self.audit_rows('sbom_export')), before)

    def test_a_developer_of_another_project_is_refused(self):
        self.fill()
        theirs = self.stream([('npm', '', 'theirs', '1.0.0')], TRIVY, 'x', env=self.env2)
        self.assert_refused(self.get('inv_dev', theirs.id, project=self.project2, env=self.env2))

    def test_an_anonymous_call_goes_to_sign_in(self):
        self.fill()
        response = self.app.test_client().get(self.url(self.payments.id))
        self.assertEqual(response.status_code, 302)
        self.assertIn('/auth/login', response.headers['Location'])

    # -- a stream that is not this environment's ------------------------------------------------------------------

    def assert_not_found(self, response, leaked=()):
        self.assertEqual((response.status_code, response.get_json()['error']), (404, 'not_found'))
        for word in leaked:
            self.assertNotIn(word, response.get_data(as_text=True))

    def test_a_stream_id_of_another_project_or_environment_is_a_404_and_not_audited(self):
        self.fill()
        theirs = self.stream([('npm', '', 'theirs', '1.0.0')], TRIVY, 'theirs-svc', env=self.env2)
        staging = self.second_environment()
        sibling = self.stream([('npm', '', 'staging-only', '1.0.0')], TRIVY, 'sib', env=staging)
        before = len(self.audit_rows('sbom_export'))
        # another project's test under this project's environment, then under that project's own url
        self.assert_not_found(self.get('inv_dev', theirs.id), leaked=('theirs',))
        self.assert_not_found(self.get('s01_admin', theirs.id, project=self.project1, env=self.env2),
                              leaked=('theirs',))
        self.assert_not_found(self.get('s01_admin', self.payments.id, project=self.project2, env=self.env1))
        # a sibling environment of the same project
        self.assert_not_found(self.get('inv_dev', sibling.id), leaked=('staging-only',))
        self.assert_not_found(self.get('inv_dev', self.payments.id, env=staging), leaked=('left-pad',))
        self.assertEqual(len(self.audit_rows('sbom_export')), before)

    def test_a_test_that_does_not_exist_and_a_stream_with_no_list_are_a_404(self):
        from models.native import NativeScanComponent
        self.fill()
        self.assert_not_found(self.get('inv_dev', 987654321))
        self.db.session.query(NativeScanComponent).filter_by(test_id=self.ledger.id).delete()
        self.db.session.commit()
        before = len(self.audit_rows('sbom_export'))
        response = self.get('inv_dev', self.ledger.id)
        self.assert_not_found(response)
        self.assertEqual(response.get_json()['detail'], 'This scan stream has no component list.')
        self.assertEqual(len(self.audit_rows('sbom_export')), before)

    # -- the response ------------------------------------------------------------------------------------------------

    def test_the_response_is_the_streams_document_as_an_attachment(self):
        self.fill()
        response = self.get('inv_dev', self.payments.id)
        self.assertEqual(response.mimetype, 'application/vnd.cyclonedx+json')
        self.assertRegex(response.headers['Content-Disposition'],
                         r'^attachment; filename="s01-one--main--trivy-scan-trivy-fs-payments-\d{8}\.cdx\.json"$')
        self.assertEqual(response.headers['X-Content-Type-Options'], 'nosniff')
        self.assertIn('no-store', response.headers['Cache-Control'])
        self.assertEqual(int(response.headers['Content-Length']), len(response.data))
        document = json.loads(response.data)
        self.assertEqual(sorted(c['name'] for c in document['components']), ['is-odd', 'left-pad'])
        self.assertEqual(len(document['vulnerabilities']), 1)
        self.assertEqual(document['metadata']['component']['name'], 'payments')
        other = json.loads(self.get('inv_dev', self.ledger.id).data)
        self.assertEqual([c['name'] for c in other['components']], ['express'])
        self.assertEqual(other['vulnerabilities'], [])

    def test_vex_zero_leaves_the_section_out(self):
        self.fill()
        for flag in ('0', 'false'):
            plain = json.loads(self.get('inv_dev', self.payments.id, vex=flag).data)
            self.assertNotIn('vulnerabilities', plain, flag)
            self.assertEqual(len(plain['components']), 2)
        self.assertTrue(self.audit_rows('sbom_export')[-1][3].endswith(f'vex=off, stream={self.payments.id} '
                                                                       f'({TRIVY} · trivy fs · payments)'))

    def test_a_document_over_the_component_limit_is_a_413_and_not_audited(self):
        from services import cyclonedx_export_service as svc
        self.fill()
        before = len(self.audit_rows('sbom_export'))
        with patch.object(svc, 'SBOM_EXPORT_MAX_COMPONENTS', 1):
            response = self.get('inv_dev', self.payments.id)
        self.assertEqual((response.status_code, response.get_json()['error']), (413, 'too_large'))
        self.assertEqual(len(self.audit_rows('sbom_export')), before)

    def test_the_environment_download_still_works_and_is_audited_as_before(self):
        self.fill()
        response = self.client_as('inv_dev').get(f'/project/{self.project1}/environments/{self.env1}/sbom.cdx.json')
        self.assertEqual(response.status_code, 200)
        detail = self.audit_rows('sbom_export')[-1][3]
        self.assertEqual(detail, 'CycloneDX 1.6, 3 components, 1 vulnerabilities, vex=on')

    # -- the menu ----------------------------------------------------------------------------------------------------

    def page(self, user_id, **query):
        return self.client_as(user_id).get(f'/project/{self.project1}/components', query_string=query)

    def test_the_menu_lists_the_streams_after_the_whole_environment_row(self):
        self.fill()
        body = self.page('inv_dev').get_data(as_text=True)
        whole = body.index('data-sbom-link="')
        divider = body.index('dropdown-divider', whole)
        rows = [m.start() for m in re.finditer(r'data-sbom-stream="', body)]
        self.assertEqual(len(rows), 2)
        self.assertTrue(whole < divider < min(rows))
        for test, label in ((self.ledger, f'{DC} · dependency-check · ledger'),
                            (self.payments, f'{TRIVY} · trivy fs · payments')):
            self.assertIn(self.url(test.id), body)
            self.assertIn(self.url(test.id) + '?vex=0', body)
            self.assertIn(label, body)
        self.assertLess(body.index(f'data-sbom-stream="{self.ledger.id}"'),
                        body.index(f'data-sbom-stream="{self.payments.id}"'), 'ordered by service')

    def test_a_single_stream_environment_has_no_stream_row(self):
        self.stream(PAYMENTS, TRIVY, 'payments', title='trivy fs')
        body = self.page('inv_dev').get_data(as_text=True)
        self.assertIn('data-sbom-link="', body)
        self.assertNotIn('data-sbom-stream', body)
        self.assertNotIn('/streams/', body)

    def test_a_selected_environment_lists_only_its_own_streams(self):
        self.fill()
        staging = self.second_environment()
        one = self.stream(PAYMENTS, TRIVY, 'a-svc', title='trivy fs', env=staging)
        two = self.stream(LEDGER, DC, 'b-svc', title='dependency-check', env=staging)
        everything = self.page('inv_dev').get_data(as_text=True)
        self.assertEqual(len(re.findall(r'data-sbom-stream="', everything)), 4)
        only = self.page('inv_dev', environment_id=staging).get_data(as_text=True)
        self.assertEqual(sorted(re.findall(r'data-sbom-stream="(\d+)"', only)), sorted([str(one.id), str(two.id)]))
        self.assertNotIn(self.url(self.payments.id), only)

    def test_those_who_may_not_download_see_no_menu_and_no_stream_link(self):
        self.fill()
        for who in ('inv_viewer', 'inv_plain'):
            body = self.page(who).get_data(as_text=True)
            self.assertNotIn('data-sbom-menu', body, who)
            self.assertNotIn('/streams/', body, who)
        self.assertNotIn('<fieldset', self.page('inv_dev').get_data(as_text=True).split('data-sbom-menu')[1][:6000])
