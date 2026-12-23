"""INTG-06 part D: the binding's validation shows a Jira Data Center's version (plan §3.4 item 5, organizer's answer to
part B's open question 1).

With a database and the Data Center-shaped server of `tests/integrations/fake_jira.py` (no real Jira):

- `validate_target` for a bound Data Center connection reads `GET /serverInfo` the way the connection test does
  (without the token first, then with it where an installation answers it only behind a login) and adds the fact
  `jira_version` ("10.3.4 (Data Center)"); below `JIRA_DC_WARN_BELOW` it adds the warning `jira_version_old`.
- Reading the version never decides the validation: an answer that cannot be read leaves out the fact and the warning,
  and a Jira Cloud connection sends no `serverInfo` request at all.
- The section's Validate answer draws the fact and the warning (`<dt>Jira version</dt>`).
Nothing here reaches another host.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.integrations.fake_jira import FakeJiraServer  # noqa: E402
from tests.intg02c_support import PartCCase  # noqa: E402
from tests.test_intg_05_jira_cloud import EMAIL, TOKEN, _BoundCase  # noqa: E402

PAT = 'NjE2ODQyNzk4MjE0OklOVEcwNkREQkZBS0VQQVQwMDAwMDAwMDAw'
JSON = {'Accept': 'application/json'}


def _quiet_proxies(test_case):
    values = {name: '' for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy',
                                    'all_proxy', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE')}
    values.update(NO_PROXY='127.0.0.1,localhost', no_proxy='127.0.0.1,localhost')
    patcher = patch.dict(os.environ, values)
    patcher.start()
    test_case.addCleanup(patcher.stop)


class _DcBoundCase(PartCCase):
    """A saved Jira Data Center connection (Issues on, a personal access token) to the fake server at `/jira`, and a
    project `SEC`."""

    version = '10.3.4'

    def setUp(self):
        super().setUp()
        _quiet_proxies(self)
        self.server = FakeJiraServer(mode='data_center', context_path='/jira', pats=(PAT,), version=self.version)
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.server.add_project('SEC')
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.jira = self.make_connection()
        self.ensure_project()

    def make_connection(self):
        from models.native import NativeIntegrationConnection
        from services.integrations.connections import secret_key_for
        row = NativeIntegrationConnection(provider='jira', edition='self_hosted', name='Corp Jira',
                                          web_url=self.server.web_url, host='127.0.0.1', auth_kind='pat',
                                          enabled=True, issues_enabled=True, scm_enabled=False)
        self.db.session.add(row)
        self.db.session.flush()
        row.secret_setting_key = secret_key_for(row.id)
        self.db.session.commit()
        self.settings.set(row.secret_setting_key, PAT)
        return row

    def validate(self, target='SEC'):
        from services.issue_binding_service import validate_target
        return validate_target(self.jira, target, fields={})

    def requests_to(self, suffix):
        return [seen for seen in self.server.seen if seen.method == 'GET' and seen.path.endswith(suffix)]


class VersionFactTest(_DcBoundCase):

    def test_the_version_is_a_fact_and_a_current_one_has_no_warning(self):
        validation = self.validate()
        self.assertTrue(validation.ok, validation)
        self.assertEqual(dict(validation.facts)['jira_version'], '10.3.4 (Data Center)')
        self.assertNotIn('jira_version_old', validation.warnings)

    def test_it_is_read_without_the_token_as_the_connection_test_reads_it(self):
        self.validate()
        reads = self.requests_to('/serverInfo')
        self.assertEqual(len(reads), 1)
        self.assertNotIn('authorization', reads[0].headers)
        project = self.requests_to('/project/SEC')
        self.assertEqual(project[0].headers.get('authorization'), f'Bearer {PAT}')

    def test_an_installation_that_answers_only_behind_a_login_is_asked_with_the_token(self):
        self.server.on('GET', '/jira/rest/api/2/serverInfo', 401, {'message': 'login required'}, times=1)
        validation = self.validate()
        self.assertEqual(dict(validation.facts)['jira_version'], '10.3.4 (Data Center)')
        reads = self.requests_to('/serverInfo')
        self.assertEqual([('authorization' in seen.headers) for seen in reads], [False, True])

    def test_a_version_below_10_3_is_a_warning_and_never_blocks(self):
        self.server.version = '9.12.21'
        validation = self.validate()
        self.assertTrue(validation.ok, validation)
        self.assertEqual(dict(validation.facts)['jira_version'], '9.12.21 (Data Center)')
        self.assertIn('jira_version_old', validation.warnings)

    def test_a_version_that_cannot_be_read_leaves_the_fact_out_and_blocks_nothing(self):
        self.server.on('GET', '/jira/rest/api/2/serverInfo', 500, {'message': 'down'}, times=None)
        validation = self.validate()
        self.assertTrue(validation.ok, validation)
        self.assertNotIn('jira_version', dict(validation.facts))
        self.assertNotIn('jira_version_old', validation.warnings)
        self.server.seen.clear()
        self.server.on('GET', '/jira/rest/api/2/serverInfo', 200, {'deploymentType': 'DataCenter'}, times=None)
        validation = self.validate()
        self.assertTrue(validation.ok, validation)
        self.assertNotIn('jira_version', dict(validation.facts))

    def test_a_missing_project_still_ends_before_the_version_is_asked(self):
        validation = self.validate('NOPE')
        self.assertFalse(validation.ok)
        self.assertEqual(self.requests_to('/serverInfo'), [])

    def test_the_fact_is_not_a_secret_and_carries_no_address(self):
        validation = self.validate()
        text = repr(validation)
        self.assertNotIn(PAT, text)
        self.assertNotIn('127.0.0.1', dict(validation.facts)['jira_version'])


class PageTest(_DcBoundCase):

    def post_validate(self, **form):
        data = {'binding_connection_id': str(self.jira.id), 'binding_target_ref': 'SEC', 'binding_enabled': '1'}
        data.update(form)
        client = self.client_for(self.admin)
        return client.post(f'/project/{self.project_id}/issue-tracker/validate', data=data, headers=JSON)

    def test_validate_draws_the_version(self):
        body = self.post_validate().get_json()
        self.assertTrue(body['ok'], body['message'])
        self.assertIn('<dt>Jira version</dt><dd>10.3.4 (Data Center)</dd>', body['html'])
        self.assertNotIn('Atlassian support for it', body['html'])

    def test_validate_draws_the_below_warning(self):
        self.server.version = '9.12.21'
        body = self.post_validate().get_json()
        self.assertIn('<dt>Jira version</dt><dd>9.12.21 (Data Center)</dd>', body['html'])
        self.assertIn('older than Jira Data Center 10.3', body['html'])


class CloudHasNoVersionFactTest(_BoundCase):

    def test_a_cloud_connection_asks_no_server_info(self):
        from services.issue_binding_service import validate_target
        validation = validate_target(self.jira, 'SEC', fields={})
        self.assertTrue(validation.ok, validation)
        self.assertNotIn('jira_version', dict(validation.facts))
        self.assertNotIn('jira_version_old', validation.warnings)
        self.assertEqual([seen.path for seen in self.server.seen if seen.path.endswith('/serverInfo')], [])


if __name__ == '__main__':
    unittest.main()
