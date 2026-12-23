"""INTG-06 part B: Jira Data Center (plan §3.5, §3.8, D2, D3, D10-D13, D19, D20; K21 a, K22 a, K23 a).

Against a Jira Data Center-shaped server on 127.0.0.1 (`tests/integrations/fake_jira.py`, `mode='data_center'`, the
context path `/jira`; K2 a: no real Jira), through the connection's `IntegrationHttp`:

- The edition: a saved `self_hosted` Jira connection is Data Center (`jira_dialect.dialect_of`); its API address is
  `<address>/rest/api/2` with the context path kept; the legacy `JIRA_URL` connection keeps the Cloud dialect.
- The credential: a personal access token only (K21 a), sent as `Authorization: Bearer`; never in a log, a repr, a
  page, the audit or the test's JSON.
- The dialect: the body is wiki markup (text, never ADF), an assignee is `{name}` found with `username=`, the marker
  search pages with `startAt`/`total`, createmeta's `values` pages, a 429 with Data Center's bucket headers.
- Close and reopen through the INTG-06 part A engine unchanged: `resolution` from the close reason with Data Center's
  names, a policy field, no `includeUnavailableTransitions` (Data Center has none).
- The connection test (D12): `serverInfo` without the token, the version floor (8.13 refused before the token is
  sent, 9.12 and 8.14 a warning, 10.3 fine; K22 a), a Cloud site refused, a missing context path hinted, `myself`, a
  project visible, the rate-limit fact.
- With a database: `connections.save_jira` (the service every Jira save goes through), the form (edition radios, the
  personal access token, the context path), the Test button's JSON, the list's labels.
Nothing here reaches another host.
"""
import base64
import logging
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support  # noqa: E402
from tests.integrations.fake_jira import FakeJiraServer  # noqa: E402
from tests.integrations.recorder import Answer, Recorder  # noqa: E402
from tests.intg02c_support import FakeSettings  # noqa: E402

PAT = 'NjE2ODQyNzk4MjE0OklOVEcwNkJEQ0ZBS0VQQVQwMDAwMDAwMDAw'
OTHER_PAT = 'NjE2ODQyNzk4MjE0OldST05HUEFUMDAwMDAwMDAwMDAwMDAwMDAw'
SECRET_KEY = 'INTEGRATION_CONNECTION_601_SECRET'
SECRET_BODY = 'INTG06B-JIRA-DC-BODY-TEXT'
DASHBOARD = 'https://dash.example.com'
PUBLIC_ADDRESS = '203.0.113.61'
PRIVATE_ADDRESS = '10.20.4.17'
LEGACY_ENV = ('GITLAB_URL', 'GITLAB_API_TOKEN', 'GITHUB_API_TOKEN', 'JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN',
              'AZURE_DEVOPS_TOKEN')
BUCKET = {'X-RateLimit-Limit': '500', 'X-RateLimit-Remaining': '497', 'X-RateLimit-Interval-Seconds': '60',
          'X-RateLimit-FillRate': '500'}


def _quiet_proxies(test_case):
    values = {name: '' for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy',
                                    'all_proxy', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE')}
    values.update(NO_PROXY='127.0.0.1,localhost', no_proxy='127.0.0.1,localhost')
    patcher = patch.dict(os.environ, values)
    patcher.start()
    test_case.addCleanup(patcher.stop)


def _connection(server, *, connection_id=601, ca_bundle_pem=None, web_url=None, api_url=None):
    """A saved Jira Data Center connection to the fake server (its shape, without a database row)."""
    return SimpleNamespace(provider='jira', id=connection_id, key=str(connection_id), edition='self_hosted',
                           web_url=web_url or server.web_url, api_url=None,
                           effective_api_url=api_url or server.api_url, auth_kind='pat', username=None,
                           ca_bundle_pem=ca_bundle_pem, legacy=False, secret_setting_key=SECRET_KEY,
                           name='Corp Jira', host='127.0.0.1', enabled=True, issues_enabled=True, scm_enabled=False)


def _bearer(token=PAT):
    return f'Bearer {token}'


def resolving_to(*addresses):
    import socket

    def resolve(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (a, port or 443)) for a in addresses]
    return resolve


# -- the provider row, the address, the dialect (no server) -------------------------------------------------------------

class EditionTest(unittest.TestCase):

    def test_the_row_has_both_editions_and_a_kind_each(self):
        from services.integrations.providers import JIRA_AUTH_KINDS_BY_EDITION, provider
        jira = provider('jira')
        self.assertEqual((jira.editions, jira.auth_kinds), (('cloud', 'self_hosted'), ('basic_email_token', 'pat')))
        self.assertEqual(JIRA_AUTH_KINDS_BY_EDITION, {'cloud': ('basic_email_token',), 'self_hosted': ('pat',)})
        self.assertEqual(jira.capabilities, frozenset({'issues'}))

    def test_the_api_address_follows_the_edition_and_keeps_the_context_path(self):
        from services.integrations.providers import api_url
        self.assertEqual(api_url('jira', 'self_hosted', 'https://jira.corp.example/jira/'),
                         'https://jira.corp.example/jira/rest/api/2')
        self.assertEqual(api_url('jira', 'self_hosted', 'https://jira.corp.example'),
                         'https://jira.corp.example/rest/api/2')
        self.assertEqual(api_url('jira', 'cloud', 'https://acme.atlassian.net'), 'https://acme.atlassian.net/rest/api/3')

    def test_the_dialect_of_a_connection(self):
        from services.integrations.connections import legacy_jira_connection
        from services.issue_tracker.jira_dialect import CLOUD, DATA_CENTER, dialect_of
        self.assertIs(dialect_of(SimpleNamespace(edition='self_hosted', legacy=False)), DATA_CENTER)
        self.assertIs(dialect_of(SimpleNamespace(edition='cloud', legacy=False)), CLOUD)
        self.assertIs(dialect_of(None), CLOUD)
        legacy = legacy_jira_connection(FakeSettings({'JIRA_URL': 'https://jira.corp.example/jira'}))
        self.assertEqual((legacy.edition, legacy.api_url), ('self_hosted', 'https://jira.corp.example/jira/rest/api/3'))
        self.assertIs(dialect_of(legacy), CLOUD, 'the legacy links keep the requests they were opened with')

    def test_a_pat_is_a_bearer_token(self):
        from services.integrations.http import credential_header
        self.assertEqual(credential_header('pat', PAT), ('Authorization', _bearer()))


# -- the adapter against a fake Data Center ---------------------------------------------------------------------------

class _DcCase(unittest.TestCase):
    """A fake Jira Data Center at `/jira` with `SEC` (Done needs nothing), `SAFE` (Resolve requires `resolution`),
    `REQ` (also a required custom field) and `HID` (Done hidden by a condition), and a connection to it."""

    version = '10.3.4'

    def setUp(self):
        _quiet_proxies(self)
        self.server = FakeJiraServer(mode='data_center', context_path='/jira', pats=(PAT,), version=self.version)
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.server.add_project('SEC')
        self.server.add_project('SAFE', workflow='resolution')
        self.server.add_project('REQ', workflow='required_field')
        self.server.add_project('HID', workflow='hidden')
        self.connection = _connection(self.server)

    def tracker(self, connection=None, secret=PAT, **kwargs):
        from services.issue_tracker.jira import JiraTrackerService
        return JiraTrackerService(FakeSettings({SECRET_KEY: secret}), connection=connection or self.connection,
                                  **kwargs)

    def requests_of(self, method, suffix=None):
        return [seen for seen in self.server.seen
                if seen.method == method and (suffix is None or seen.path.endswith(suffix))]


class CredentialAndAddressTest(_DcCase):

    def test_every_request_is_bearer_under_the_context_path_and_rest_api_2(self):
        tracker = self.tracker()
        self.assertEqual(tracker.dialect.name, 'data_center')
        ok, created = tracker.create_issue('SEC', 'T', 'Body')
        self.assertTrue(ok, created)
        tracker.get_issue_state('SEC', created['number'])
        tracker.add_comment('SEC', created['number'], 'Finding mitigated.')
        self.assertTrue(self.server.seen)
        for seen in self.server.seen:
            with self.subTest(path=seen.path):
                self.assertTrue(seen.path.startswith('/jira/rest/api/2/'), seen.path)
                self.assertTrue(seen.headers.get('authorization') == _bearer(), 'Bearer <PAT>')
        self.assertEqual(created['url'], f'{self.server.url}/jira/browse/{created["number"]}')

    def test_a_wrong_pat_is_auth_and_never_reaches_a_log_or_a_repr(self):
        ok, result = self.tracker(secret=OTHER_PAT).create_issue('SEC', 'T', 'B')
        self.assertFalse(ok)
        self.assertEqual(result['error'].error_class, 'auth')
        from services.integrations import connections
        http = connections.http_for(self.connection, secret=PAT)
        self.addCleanup(http.close)
        for text in (repr(http), repr(vars(http)), repr(http._session.auth), repr(vars(http._session))):
            self.assertNotIn(PAT, text)
        self.server.on('POST', '/jira/rest/api/2/issue', 400, {'errorMessages': [f'{SECRET_BODY} {PAT}']})
        with self.assertLogs(level='DEBUG') as logs:
            ok, result = self.tracker().create_issue('SEC', 'T', 'B')
        self.assertFalse(ok)
        joined = '\n'.join(logs.output)
        self.assertIn(SECRET_BODY, joined, "Jira's answer is in the log, under the reference")
        self.assertNotIn(PAT, joined)
        self.assertNotIn(SECRET_BODY, str(result['error']))

    def test_the_corporate_ca_bundle_verifies_the_server(self):
        from tests.intel_feed_http_support import make_certificates
        holder = tempfile.TemporaryDirectory(prefix='intg06b-ca-')
        self.addCleanup(holder.cleanup)
        directory = holder.name
        ca_file, cert_file, key_file = make_certificates(Path(directory))
        server = FakeJiraServer(mode='data_center', context_path='/jira', pats=(PAT,), tls=(cert_file, key_file))
        server.__enter__()
        self.addCleanup(server.__exit__, None, None, None)
        server.add_project('SEC')
        pem = Path(ca_file).read_text(encoding='utf-8')
        ok, created = self.tracker(connection=_connection(server, ca_bundle_pem=pem)).create_issue('SEC', 'T', 'B')
        self.assertTrue(ok, created)
        self.assertTrue(server.api_url.startswith('https://'))
        ok, result = self.tracker(connection=_connection(server)).create_issue('SEC', 'T', 'B')
        self.assertFalse(ok, 'without the bundle the certificate is not trusted')
        self.assertEqual(result['error'].error_class, 'transient')


class BodyAndIdentityTest(_DcCase):

    def body(self):
        from services.issue_tracker.render import IssueBody
        return IssueBody(title='SQLi [~admin] in *login*', severity='High', source='flask 2.0.1',
                         description='Line one {noformat}\n!http://evil.example/x.png! h1. not a heading',
                         mitigation='Upgrade.', references='https://nvd.nist.gov/vuln/detail/CVE-2026-0001',
                         finding_url=f'{DASHBOARD}/finding/41', marker='secops-finding:41')

    def test_the_body_is_wiki_text_and_the_assignee_a_name(self):
        self.server.add_user('dev@corp.example', name='Dev Person')
        ok, created = self.tracker().create_issue('SEC', 'SQLi in login', 'ignored', assignee_email='dev@corp.example',
                                                  issue_fields={'issue_type_id': '10004', 'body': self.body(),
                                                                'priority': 'High', 'security_level_id': '10100',
                                                                'dashboard_url': DASHBOARD})
        self.assertTrue(ok, created)
        fields = self.requests_of('POST', '/issue')[0].json['fields']
        self.assertIsInstance(fields['description'], str)
        self.assertEqual(fields['assignee'], {'name': 'dev'})
        self.assertEqual((fields['priority'], fields['security'], fields['issuetype']),
                         ({'name': 'High'}, {'id': '10100'}, {'id': '10004'}))
        description = fields['description']
        self.assertTrue(description.endswith('{{secops-finding:41}}'), description[-60:])
        self.assertIn(f'[Dashboard|{DASHBOARD}/finding/41]', description)
        self.assertNotIn('[~', description)
        self.assertEqual(description.count('{noformat}'), 6, 'three blocks, the hostile one kept closed')
        search = self.requests_of('GET', '/user/assignable/search')[0]
        self.assertEqual(search.query, {'project': 'SEC', 'username': 'dev@corp.example', 'maxResults': '5'})

    def test_a_masked_or_ambiguous_e_mail_assigns_nobody(self):
        self.server.add_user('hidden@corp.example', visible=False)
        self.server.add_user('twin@corp.example')
        self.server.add_user('twin@corp.example.tr')
        tracker = self.tracker()
        self.assertIsNone(tracker.get_user_by_email('hidden@corp.example', project_ref='SEC'))
        self.assertIsNone(tracker.get_user_by_email('twin@corp.example', project_ref='SEC'))
        self.assertIsNone(tracker.get_user_by_email('nobody@corp.example', project_ref='SEC'))

    def test_an_edited_description_and_a_comment_are_wiki_text(self):
        tracker = self.tracker()
        ok, created = tracker.create_issue('SEC', 'T', '## Edited\n\n* one\n* two [x](https://evil.example)'
                                           '\n\nsecops-finding:7', issue_fields={'dashboard_url': DASHBOARD})
        self.assertTrue(ok, created)
        description = self.requests_of('POST', '/issue')[0].json['fields']['description']
        self.assertTrue(description.startswith('h2. Edited'), description)
        self.assertIn('* one', description)
        self.assertNotIn('[x|', description)
        self.assertTrue(description.endswith('{{secops-finding:7}}'))
        with patch('services.settings_service.get_dashboard_url', return_value=DASHBOARD):
            ok, error = tracker.add_comment('SEC', created['number'], f'Closed: see {DASHBOARD}/finding/7')
        self.assertTrue(ok, error)
        body = self.requests_of('POST', '/comment')[0].json['body']
        self.assertIsInstance(body, str)
        self.assertIn(f'|{DASHBOARD}/finding/7]', body)

    def test_createmeta_v2_pages_with_values(self):
        self.server.createmeta_page = 2
        tracker = self.tracker()
        types, failed = tracker.create_meta_issue_types('SEC')
        self.assertIsNone(failed)
        self.assertEqual([item['name'] for item in types], ['Task', 'Bug', 'Sub-task', 'Incident'])
        fields, failed = tracker.create_meta_fields('SEC', '10004')
        self.assertIsNone(failed)
        self.assertIn('security', {item['fieldId'] for item in fields})
        paths = [seen.path for seen in self.requests_of('GET')]
        self.assertIn('/jira/rest/api/2/issue/createmeta/SEC/issuetypes', paths)
        self.assertIn('/jira/rest/api/2/issue/createmeta/SEC/issuetypes/10004', paths)


class WorkflowOnDataCenterTest(_DcCase):
    """The INTG-06 part A engine, unchanged, on Data Center's answers."""

    def test_close_fills_the_resolution_from_the_reason_and_reopen_clears_it(self):
        key = self.server.add_issue('SAFE', description_text='x')
        tracker = self.tracker()
        self.assertEqual(tracker.close_issue('SAFE', key, reason='false_p'), (True, ''))
        post = self.server.transition_posts[-1]
        self.assertEqual(post[2], {'transition': {'id': '51'}, 'fields': {'resolution': {'id': '2'}}},
                         "false positive -> Won't Fix, Data Center's name")
        self.assertEqual(self.server.issue(key)['_status'], 'Done')
        self.assertEqual(tracker.reopen_issue('SAFE', key), (True, ''))
        self.assertEqual(self.server.issue(key)['_status'], 'To Do')
        self.assertIsNone(self.server.issue(key)['fields'].get('resolution'))
        self.assertTrue(all(seen.path.startswith('/jira/rest/api/2/') for seen in self.server.seen))

    def test_a_policy_field_is_filled_and_a_missing_one_is_settled(self):
        from services.issue_tracker import jira_workflow as wf
        key = self.server.add_issue('REQ')
        ok, failure = self.tracker().close_issue('REQ', key, reason='mitigated')
        self.assertFalse(ok)
        self.assertTrue(failure.settled)
        self.assertIn('Affected service', str(failure))
        policy = wf.Policy.from_json({'fields': {'customfield_10432': {'kind': 'string', 'value': 'Security scan'}}})
        self.assertEqual(self.tracker(policy=policy).close_issue('REQ', key, reason='mitigated'), (True, ''))
        sent = self.server.transition_posts[-1][2]['fields']
        self.assertEqual(sent, {'resolution': {'id': '10000'}, 'customfield_10432': 'Security scan'},
                         "mitigated -> Done, the first of K19's names this Data Center offers")

    def test_no_unavailable_transitions_are_asked_for(self):
        key = self.server.add_issue('HID')
        ok, failure = self.tracker().close_issue('HID', key, reason='mitigated')
        self.assertFalse(ok)
        self.assertEqual(failure.error_class, 'rejected')
        reads = self.requests_of('GET', '/transitions')
        self.assertTrue(reads)
        self.assertTrue(all('includeUnavailableTransitions' not in seen.query for seen in reads))


class SearchAndRateLimitTest(_DcCase):

    def test_the_marker_search_pages_with_start_at_and_total(self):
        for number in range(12):
            self.server.add_issue('SEC', description_text=f'h1. T\n\n{{{{secops-finding:{41 if number < 11 else 412}}}}}')
        ok, found = self.tracker().find_issues_by_marker('SEC', 'secops-finding:41')
        self.assertTrue(ok, found)
        self.assertEqual(len(found), 11, 'the whole token: 412 is not 41')
        posts = self.requests_of('POST', '/search')
        self.assertEqual([seen.path for seen in posts], ['/jira/rest/api/2/search'] * 2)
        self.assertEqual([seen.json['startAt'] for seen in posts], [0, 10])
        self.assertNotIn('nextPageToken', posts[0].json)

    def test_a_429_is_rate_limited_and_its_bucket_logged(self):
        self.server.on('POST', '/jira/rest/api/2/issue', 429, {'errorMessages': ['Rate limit exceeded.']},
                       headers=dict(BUCKET, **{'X-RateLimit-Remaining': '0', 'retry-after': '7'}))
        with self.assertLogs('services.issue_tracker.jira', level='INFO') as logs:
            ok, result = self.tracker().create_issue('SEC', 'T', 'B')
        self.assertFalse(ok)
        self.assertEqual((result['error'].error_class, result['error'].retry_after), ('rate_limited', 7))
        self.assertTrue(any('limit 500, interval 60 s, fill rate 500' in line for line in logs.output), logs.output)

    def test_the_bucket_headers_are_kept(self):
        self.server.rate_headers = dict(BUCKET)
        tracker = self.tracker()
        tracker.get_issue_state('SEC', self.server.add_issue('SEC'))
        self.assertEqual(tracker.rate_limit_facts, {'limit': 500, 'remaining': 497, 'interval': 60, 'fill_rate': 500})


# -- the connection test (D12) ----------------------------------------------------------------------------------------

class _ConnectionTestCase(_DcCase):

    def run_test(self, connection=None, secret=PAT):
        from services.integrations import connections
        allowed = SimpleNamespace(ok=True, reason=None, message='')
        with patch('services.integrations.connections.netcheck.check_admin_address', return_value=allowed):
            return connections.run_test(connection or self.connection, secret=secret)

    def steps(self, result):
        return [(step['key'], step['ok']) for step in result.info['steps']]

    def payload(self, result):
        from app import create_app
        from routes.integration_connections import result_payload
        pg_support.reset_schema()
        app = create_app()
        try:
            with app.test_request_context():
                return result_payload(result)
        finally:
            from models import db
            with app.app_context():
                db.session.remove()


class ConnectionTestTest(_ConnectionTestCase):

    def test_server_info_without_the_token_then_myself_and_a_project(self):
        self.server.rate_headers = dict(BUCKET)
        result = self.run_test()
        self.assertTrue(result.ok, result)
        self.assertEqual(self.steps(result), [('jira_server', True), ('jira_myself', True), ('projects', True)])
        self.assertEqual([seen.path for seen in self.server.seen],
                         ['/jira/rest/api/2/serverInfo', '/jira/rest/api/2/myself', '/jira/rest/api/2/project'])
        self.assertIsNone(self.server.seen[0].headers.get('authorization'), 'the version is read without the token')
        self.assertTrue(all(seen.headers.get('authorization') == _bearer() for seen in self.server.seen[1:]))
        server_step = result.info['steps'][0]
        self.assertEqual((server_step['deployment_type'], server_step['version'], server_step['warning']),
                         ('DataCenter', '10.3.4', False))
        self.assertEqual(result.info['steps'][1]['user_name'], 'svc-secops')
        payload = self.payload(result)
        self.assertEqual([step['title'] for step in payload['steps']],
                         ['Site answered', 'Credential accepted', 'Projects visible'])
        self.assertIn('no credential sent', payload['steps'][0]['detail'])
        self.assertIn('signed in as Service account SecOps', payload['steps'][1]['detail'])
        self.assertIn(['Rate limit', '497 of 500 remaining · refills 500 every 60 s'], payload['facts'])
        self.assertNotIn(PAT, repr(payload))

    def test_a_rejected_pat_stops_at_myself_with_the_expiry_hint(self):
        result = self.run_test(secret=OTHER_PAT)
        self.assertFalse(result.ok)
        self.assertEqual((result.error_class, result.status), ('auth', 401))
        self.assertEqual(self.steps(result), [('jira_server', True), ('jira_myself', False)])
        self.assertIn('the token may have expired', self.payload(result)['steps'][1]['detail'])

    def test_a_missing_context_path_is_hinted(self):
        connection = _connection(self.server, web_url=self.server.url, api_url=f'{self.server.url}/rest/api/2')
        result = self.run_test(connection)
        self.assertFalse(result.ok)
        self.assertEqual(result.error_class, 'rejected')
        self.assertTrue(result.info.get('context_path_hint'))
        facts = dict(self.payload(result)['facts'])
        self.assertIn('https://host/jira', facts['Hint'])

    def test_a_jira_cloud_site_is_refused_for_data_center(self):
        self.server.on('GET', '/jira/rest/api/2/serverInfo', 200,
                       {'deploymentType': 'Cloud', 'version': '1001.0.0', 'versionNumbers': [1001, 0, 0]})
        result = self.run_test()
        self.assertFalse(result.ok)
        self.assertEqual(result.error_class, 'rejected')
        self.assertIn('choose Jira Cloud', result.message)
        self.assertEqual(len(self.server.seen), 1)


class OldVersionTest(_ConnectionTestCase):
    version = '8.13.5'

    def test_below_8_14_is_refused_before_the_token_is_sent(self):
        result = self.run_test()
        self.assertFalse(result.ok)
        self.assertEqual(result.error_class, 'rejected')
        self.assertIn('older than 8.14', result.message)
        self.assertEqual(self.steps(result), [('jira_server', False)])
        self.assertEqual([seen.path for seen in self.server.seen], ['/jira/rest/api/2/serverInfo'])
        self.assertTrue(all(not seen.headers.get('authorization') for seen in self.server.seen))
        payload = self.payload(result)
        self.assertEqual(payload['steps'][0]['title'], 'Version not supported')
        self.assertIn('older than 8.14', payload['steps'][0]['detail'])


class WarnedVersionTest(_ConnectionTestCase):
    version = '9.12.21'

    def test_below_10_3_is_a_warning_and_the_connection_works(self):
        result = self.run_test()
        self.assertTrue(result.ok, result)
        self.assertTrue(result.info['steps'][0]['warning'])
        self.assertTrue(result.info['jira_version_warning'])
        payload = self.payload(result)
        self.assertIn('below 10.3', payload['steps'][0]['detail'])
        self.assertIn('Version', dict(payload['facts']))

    def test_8_14_itself_is_taken_with_the_warning(self):
        self.server.version = '8.14.0'
        result = self.run_test()
        self.assertTrue(result.ok, result)
        self.assertTrue(result.info['steps'][0]['warning'])


class CloudServerInfoTest(unittest.TestCase):

    def test_a_data_center_behind_a_cloud_connection_is_refused(self):
        from services.integrations import connections
        _quiet_proxies(self)
        email, token = 'bot@example.com', 'ATATT3xFfGF0INTG06BCLOUDTOKEN000000000000000000aaaa'
        server = FakeJiraServer(accounts={email: token})
        server.__enter__()
        self.addCleanup(server.__exit__, None, None, None)
        server.on('GET', '/rest/api/3/serverInfo', 200, {'deploymentType': 'DataCenter', 'version': '10.3.4'})
        connection = SimpleNamespace(provider='jira', id=602, key='602', edition='cloud', web_url=server.url,
                                     api_url=None, effective_api_url=server.api_url, auth_kind='basic_email_token',
                                     username=email, ca_bundle_pem=None, legacy=False, secret_setting_key='x',
                                     name='Acme', host='127.0.0.1', enabled=True, issues_enabled=True,
                                     scm_enabled=False)
        allowed = SimpleNamespace(ok=True, reason=None, message='')
        with patch('services.integrations.connections.netcheck.check_admin_address', return_value=allowed):
            result = connections.run_test(connection, secret=token)
        self.assertFalse(result.ok)
        self.assertIn('choose Jira Data Center', result.message)


# -- saving, the form, the Test button, the list (database) --------------------------------------------------------

def values(**overrides):
    base = {'edition': 'self_hosted', 'name': 'Corp Jira', 'web_url': 'https://jira.corp.example/jira/',
            'api_url': 'https://elsewhere.example/api', 'auth_kind': 'pat', 'username': 'someone@corp.example',
            'ca_bundle_pem': '', 'scm_enabled': True, 'issues_enabled': True, 'enabled': True}
    base.update(overrides)
    return base


class _PageCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        cls._env = patch.dict(os.environ, {})
        cls._env.start()
        for key in LEGACY_ENV:
            os.environ.pop(key, None)
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            from models import db
            db.session.remove()
            db.drop_all()
        cls._env.stop()

    def setUp(self):
        from models import User, db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self._clean()
        user = db.session.get(User, 'intg06b-admin')
        if user is None:
            user = User(id='intg06b-admin', name='intg06b-admin', email='intg06b-admin@test.example')
            user.role = 'admin'
            db.session.add(user)
        db.session.commit()
        self.user = user
        resolver = patch('services.integrations.netcheck.socket.getaddrinfo', side_effect=resolving_to(PRIVATE_ADDRESS))
        resolver.start()
        self.addCleanup(resolver.stop)

    def tearDown(self):
        self.db.session.rollback()
        self._clean()
        self.db.session.remove()
        self.ctx.pop()

    def _clean(self):
        from models import AuditLog, IssueLink, SystemSetting
        from models.native import NativeIntegrationConnection
        self.db.session.query(IssueLink).delete()
        self.db.session.query(NativeIntegrationConnection).delete()
        self.db.session.query(SystemSetting).filter(
            SystemSetting.key.like('INTEGRATION_CONNECTION_%') | SystemSetting.key.in_(LEGACY_ENV)).delete(
            synchronize_session=False)
        self.db.session.query(AuditLog).filter(AuditLog.target_type == 'integration_connection').delete()
        self.db.session.commit()

    def save(self, secret=PAT, connection=None, **overrides):
        from services.integrations import connections
        from utils.audit import human_actor
        return connections.save_jira(values(**overrides), secret, connection=connection, actor=human_actor(self.user))

    def refused(self, secret=PAT, connection=None, **overrides):
        from services.integrations import connections
        from utils.audit import human_actor
        with self.assertRaises(connections.ConnectionRefused) as caught:
            connections.save_jira(values(**overrides), secret, connection=connection, actor=human_actor(self.user))
        self.db.session.rollback()
        return ' | '.join(caught.exception.problems)

    def admin(self):
        from flask import g
        g.pop('_settings_request_memo', None)
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = 'intg06b-admin'
            sess['_fresh'] = True
        return client

    def audit(self, connection_id):
        from models import AuditLog
        return (AuditLog.query.filter(AuditLog.target_type == 'integration_connection',
                                      AuditLog.target_id == str(connection_id)).order_by(AuditLog.id).all())


class SaveJiraTest(_PageCase):

    def test_a_data_center_connection_keeps_its_context_path_and_no_user_name(self):
        saved = self.save()
        connection = saved.connection
        self.assertEqual((connection.provider, connection.edition, connection.host, connection.web_url,
                          connection.api_url, connection.auth_kind, connection.username, connection.scm_enabled,
                          connection.issues_enabled),
                         ('jira', 'self_hosted', 'jira.corp.example', 'https://jira.corp.example/jira', None, 'pat',
                          None, False, True))
        self.assertEqual(connection.effective_api_url, 'https://jira.corp.example/jira/rest/api/2')
        self.assertEqual(saved.notes, ())
        details = ' '.join(row.detail for row in self.audit(connection.id))
        self.assertIn('secret: ***', details)
        self.assertIn('edition: self_hosted', details)
        self.assertNotIn(PAT, details)

    def test_a_typed_api_tail_is_cut_with_a_note(self):
        saved = self.save(web_url='https://jira.corp.example/jira/rest/api/2/')
        self.assertEqual(saved.connection.web_url, 'https://jira.corp.example/jira')
        self.assertTrue(any('without the API path' in note for note in saved.notes))

    def test_the_credential_kind_follows_the_edition(self):
        self.assertIn('personal access token', self.refused(auth_kind='basic_email_token'))
        self.assertIn("Jira Data Center's", self.refused(edition='cloud', auth_kind='pat',
                                                         web_url='https://acme.atlassian.net'))
        self.assertIn('Choose Jira Cloud or Jira Data Center', self.refused(edition='server'))

    def test_a_cloud_site_is_refused_for_data_center_and_a_custom_cloud_domain_noted(self):
        self.assertIn('choose Jira Cloud', self.refused(web_url='https://acme.atlassian.net'))
        saved = self.save(edition='cloud', auth_kind='basic_email_token', web_url='https://jira.acme.example',
                          username='bot@acme.example', secret='ATATT3xFfGF0INTG06BCLOUD000000000000000aaaa')
        self.assertEqual(saved.connection.effective_api_url, 'https://jira.acme.example/rest/api/3')
        self.assertTrue(any('not an atlassian.net address' in note for note in saved.notes))

    def test_a_pat_is_required_and_a_switch_of_kind_needs_a_new_one(self):
        self.assertIn('Enter the credential', self.refused(secret=''))
        self.assertIn('one line', self.refused(secret='two words'))
        cloud = self.save(edition='cloud', auth_kind='basic_email_token', web_url='https://acme.atlassian.net',
                          username='bot@acme.example', secret='ATATT3xFfGF0INTG06BCLOUD000000000000000aaaa').connection
        problems = self.refused(secret='', connection=cloud, web_url='https://jira.corp.example/jira')
        self.assertIn('the stored one is of another kind', problems)

    def test_one_connection_per_host(self):
        self.save()
        self.assertIn('one connection per host', self.refused(name='Second', web_url='https://JIRA.corp.example/other'))


class FormTest(_PageCase):

    def form(self, **overrides):
        data = {'provider': 'jira', 'edition': 'self_hosted', 'name': 'Corp Jira',
                'web_url': 'https://jira.corp.example/jira', 'api_url': '', 'auth_kind': 'pat', 'secret': PAT,
                'ca_bundle_pem': '', 'issues_enabled': '1', 'enabled': '1'}
        data.update(overrides)
        return {k: v for k, v in data.items() if v is not None}

    def test_the_new_form_offers_both_editions_and_the_pat(self):
        page = self.admin().get('/config/integrations/new').get_data(as_text=True)
        self.assertIn('id="jira-edition-cloud" value="cloud"', page)
        self.assertIn('id="jira-edition-self_hosted" value="self_hosted"', page)
        self.assertIn('id="jira-auth-pat" value="pat"', page)
        self.assertIn('(&lt;site&gt;.atlassian.net, or a custom domain)', page)
        self.assertIn('data-placeholder-jira-self-hosted="https://jira.example.com/jira"', page)
        self.assertIn('data-jira-version-policy', page)
        self.assertNotIn('Jira Data Center comes with a later release', page)
        self.assertIn('"self_hosted": "\\u003caddress\\u003e/rest/api/2"', page)

    def test_a_data_center_connection_is_saved_shown_and_tested(self):
        client = self.admin()
        response = client.post('/config/integrations/new', data=self.form())
        self.assertEqual(response.status_code, 302, response.get_data(as_text=True)[:2000])
        from models.native import NativeIntegrationConnection
        connection = self.db.session.query(NativeIntegrationConnection).one()
        self.assertEqual((connection.edition, connection.auth_kind, connection.web_url),
                         ('self_hosted', 'pat', 'https://jira.corp.example/jira'))
        page = client.get(f'/config/integrations/{connection.id}/edit').get_data(as_text=True)
        self.assertNotIn(PAT, page)
        self.assertIn('GET /rest/api/2/serverInfo', page)
        self.assertIn('https://jira.corp.example/jira/rest/api/2', page)
        self.assertRegex(page, r'id="jira-edition-self_hosted" value="self_hosted" data-connection-edition checked')
        self.assertRegex(page, r'id="jira-auth-pat" value="pat" data-connection-auth checked')

        recorder = Recorder().install(self)
        recorder.on('GET', '/jira/rest/api/2/serverInfo',
                    Answer(200, {'deploymentType': 'DataCenter', 'version': '10.3.4', 'versionNumbers': [10, 3, 4]}))
        recorder.on('GET', '/jira/rest/api/2/myself', Answer(200, {'name': 'svc-secops', 'displayName': 'Svc'}))
        recorder.on('GET', '/jira/rest/api/2/project', Answer(200, [{'id': '1', 'key': 'SEC'}], BUCKET))
        result = client.post(f'/config/integrations/{connection.id}/test').get_json()
        self.assertTrue(result['ok'], result)
        self.assertEqual([step['title'] for step in result['steps']],
                         ['Site answered', 'Credential accepted', 'Projects visible'])
        self.assertEqual([(call.host, call.path) for call in recorder.calls],
                         [('jira.corp.example', '/jira/rest/api/2/serverInfo'),
                          ('jira.corp.example', '/jira/rest/api/2/myself'),
                          ('jira.corp.example', '/jira/rest/api/2/project')])
        self.assertIsNone(recorder.calls[0].credential_header())
        self.assertTrue(all(call.credential_is('Authorization', _bearer()) for call in recorder.calls[1:]))
        self.assertNotIn(PAT, repr(result))

        listing = client.get('/config/integrations/').get_data(as_text=True)
        row = listing.split(f'data-connection-row="{connection.id}"', 1)[1].split('</tr>', 1)[0]
        self.assertIn('Jira Data Center', row)
        self.assertIn('Personal access token (Authorization: Bearer)', row)
        self.assertNotIn('Fine-grained', row)
        self.assertNotIn(PAT, listing)

    def test_a_refused_form_keeps_the_edition_and_does_not_echo_the_pat(self):
        response = self.admin().post('/config/integrations/new', data=self.form(auth_kind='basic_email_token'))
        self.assertEqual(response.status_code, 400)
        page = response.get_data(as_text=True)
        self.assertNotIn(PAT, page)
        self.assertRegex(page, r'id="jira-edition-self_hosted" value="self_hosted" data-connection-edition checked')


if __name__ == '__main__':
    unittest.main()
