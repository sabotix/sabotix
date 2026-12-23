"""INTG-05 part C: Jira Cloud issues through a connection (services/issue_tracker/jira.py, plan §3.4, D6-D8).

Against a Jira Cloud-shaped server on 127.0.0.1 (`tests/integrations/fake_jira.py`; K2 a: no real Jira), through the
connection's `IntegrationHttp` with `basic_email_token`:

- C-1: every request carries `Authorization: Basic <e-mail:API token>` from the connection's user name and secret; no
  log line, repr or sentence carries the token or the encoded header.
- C-2: the API version is in the API address (`<site>/rest/api/3`); the legacy `JIRA_URL` connection reaches the same
  addresses as before part C.
- Validation (createmeta): a type that is there or not, a type with a required field nobody fills, a priority name
  the project does not have (no priority is then sent), security levels, the statuses by category (C-3), paging.
- Creation: the issue type id, the ADF body, the priority, the security level, the three assignee cases (D7), the
  remote link's body and its upsert (D8).
- Close by the Done category, the C-4 short-circuit; reopen to `new` (else `indeterminate`). Since INTG-06 part A a
  required `resolution` is filled from the close reason and a field nothing fills is `rejected` and settled; legacy
  links close by category too (the close-transition setting is no longer read; `test_intg_06_jira_*` hold the rest).
- The marker search (`search/jql`, `nextPageToken`, the whole token), the due date, a 429's class.
- C-5: the connection test (`GET /myself`, `GET /serverInfo`) through `connections.run_test`.
- With a database: a binding is saved from the fake server's createmeta, an issue for a bound project carries the
  binding's fields and names its connection, and the sync closes it by category.
Nothing here reaches another host.
"""
import base64
import logging
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.integrations.fake_jira import FakeJiraServer, fixture  # noqa: E402
from tests.intg02c_support import FakeSettings, FakeUrlopen, PartCCase  # noqa: E402

EMAIL = 'security-bot@example.com'
TOKEN = 'ATATT3xFfGF0INTG05CFAKETOKEN0000000000aaaaaaaaaaaa'
SECRET_KEY = 'INTEGRATION_CONNECTION_501_SECRET'
SECRET_BODY = 'INTG05C-JIRA-BODY-TEXT'
DASHBOARD = 'https://dash.example.com'


def _quiet_proxies(test_case):
    values = {name: '' for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy',
                                    'all_proxy', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE')}
    values.update(NO_PROXY='127.0.0.1,localhost', no_proxy='127.0.0.1,localhost')
    patcher = patch.dict(os.environ, values)
    patcher.start()
    test_case.addCleanup(patcher.stop)


def _connection(server, *, connection_id=501, username=EMAIL):
    """A saved Jira Cloud connection to the fake server (its shape, without a database row)."""
    return SimpleNamespace(provider='jira', id=connection_id, key=str(connection_id), edition='cloud',
                           web_url=server.url, api_url=None, effective_api_url=server.api_url,
                           auth_kind='basic_email_token', username=username, ca_bundle_pem=None, legacy=False,
                           secret_setting_key=SECRET_KEY, name='Acme Jira', host='127.0.0.1', enabled=True,
                           issues_enabled=True, scm_enabled=False)


def _basic(email=EMAIL, token=TOKEN):
    return 'Basic ' + base64.b64encode(f'{email}:{token}'.encode()).decode()


class _ServerCase(unittest.TestCase):
    """A fake Jira Cloud with three projects (`SEC`: a workflow whose Done needs nothing; `SAFE`: Done requires
    `resolution`; `NOTODO`: reopening only goes to In Progress) and a connection to it."""

    def setUp(self):
        _quiet_proxies(self)
        self.server = FakeJiraServer(accounts={EMAIL: TOKEN})
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.server.add_project('SEC')
        self.server.add_project('SAFE', workflow='resolution')
        self.server.add_project('NOTODO', workflow='no_todo')
        self.connection = _connection(self.server)

    def tracker(self, connection=None, secret=TOKEN):
        from services.issue_tracker.jira import JiraTrackerService
        return JiraTrackerService(FakeSettings({SECRET_KEY: secret}), connection=connection or self.connection)

    def http(self):
        from services.integrations import connections
        http = connections.http_for(self.connection, secret=TOKEN)
        self.addCleanup(http.close)
        return http

    def requests_of(self, method, suffix=None):
        return [seen for seen in self.server.seen
                if seen.method == method and (suffix is None or seen.path.endswith(suffix))]


# -- C-1, C-2 ---------------------------------------------------------------------------------------------------------

class CredentialTest(_ServerCase):

    def test_every_request_is_basic_e_mail_and_token_under_rest_api_3(self):
        tracker = self.tracker()
        ok, created = tracker.create_issue('SEC', 'T', 'Body')
        self.assertTrue(ok, created)
        tracker.get_issue_state('SEC', created['number'])
        self.assertTrue(self.server.seen)
        for seen in self.server.seen:
            with self.subTest(path=seen.path):
                self.assertTrue(seen.path.startswith('/rest/api/3/'), seen.path)
                self.assertTrue(seen.headers.get('authorization') == _basic(), 'Basic <e-mail:token>')
                self.assertEqual(seen.headers.get('accept'), 'application/json')

    def test_the_header_needs_the_e_mail_and_never_reaches_a_log_or_a_repr(self):
        from services.integrations.http import credential_header
        self.assertEqual(credential_header('basic_email_token', TOKEN, EMAIL), ('Authorization', _basic()))
        for username in (None, '', 'a:b@example.com', 'two words@example.com'):
            with self.subTest(username=username), self.assertRaises(ValueError):
                credential_header('basic_email_token', TOKEN, username)
        tracker = self.tracker(connection=_connection(self.server, username=None))
        ok, result = tracker.create_issue('SEC', 'T', 'B')
        self.assertFalse(ok)
        self.assertEqual(result['error'].error_class, 'not_configured')
        self.assertNotIn(TOKEN, str(result['error']))
        self.assertEqual(self.server.seen, [], 'no e-mail: nothing is sent')

        http = self.http()
        encoded = _basic()[len('Basic '):]
        for text in (repr(http), repr(vars(http)), repr(http._session.auth), repr(vars(http._session))):
            self.assertNotIn(TOKEN, text)
            self.assertNotIn(encoded, text)
        self.server.on('POST', '/rest/api/3/issue', 400, {'errorMessages': [f'{SECRET_BODY} {TOKEN} {encoded}']})
        with self.assertLogs(level='DEBUG') as logs:
            ok, result = self.tracker().create_issue('SEC', 'T', 'B')
        self.assertFalse(ok)
        joined = '\n'.join(logs.output)
        self.assertIn(SECRET_BODY, joined, "Jira's answer is in the log, under the reference")
        self.assertNotIn(TOKEN, joined)
        self.assertNotIn(encoded, joined)
        self.assertNotIn(SECRET_BODY, result['error'])

    def test_a_wrong_token_is_auth(self):
        ok, result = self.tracker(secret='ATATT-wrong-token-000000000000').create_issue('SEC', 'T', 'B')
        self.assertFalse(ok)
        self.assertEqual(result['error'].error_class, 'auth')
        self.assertTrue(result['error'].startswith('Jira rejected the configured credential'))

    def test_the_api_address_carries_the_version(self):
        from services.integrations.connections import legacy_jira_connection
        from services.integrations.providers import api_url
        self.assertEqual(api_url('jira', 'cloud', 'https://acme.atlassian.net'),
                         'https://acme.atlassian.net/rest/api/3')
        legacy = legacy_jira_connection(FakeSettings({'JIRA_URL': 'https://acme.atlassian.net/', 'JIRA_EMAIL': EMAIL}))
        self.assertEqual((legacy.web_url, legacy.api_url, legacy.username, legacy.auth_kind),
                         ('https://acme.atlassian.net', 'https://acme.atlassian.net/rest/api/3', EMAIL,
                          'basic_email_token'))
        self.assertIsNone(legacy_jira_connection(FakeSettings({})))
        self.assertEqual(self.tracker().build_issue_url('SEC', 'SEC-7'), f'{self.server.url}/browse/SEC-7')


class HeaderUrlopen(FakeUrlopen):
    """`FakeUrlopen` that also keeps each request's headers (urllib capitalises their names)."""

    def __init__(self, script):
        super().__init__(script)
        self.headers = []

    def __call__(self, req, timeout=None):
        self.headers.append(dict(req.header_items()))
        return super().__call__(req, timeout=timeout)


class LegacyConnectionTest(unittest.TestCase):
    """A link without a saved connection keeps `JIRA_URL`'s request: urllib, the same addresses, Basic."""

    SETTINGS = {'JIRA_URL': 'https://jira.example.com', 'JIRA_EMAIL': EMAIL, 'JIRA_API_TOKEN': TOKEN}

    def tracker(self, **extra):
        from services.issue_tracker.jira import JiraTrackerService
        return JiraTrackerService(settings_service=FakeSettings(dict(self.SETTINGS, **extra)))

    def test_the_legacy_requests_go_where_they_went(self):
        http = HeaderUrlopen([(201, {'id': '10001', 'key': 'SEC-9'}),
                              (200, {'key': 'SEC-9', 'fields': {'status': {'statusCategory': {'key': 'new'}}}})])
        with patch('services.issue_tracker.no_redirect.urlopen', http):
            tracker = self.tracker()
            ok, created = tracker.create_issue('SEC', 'T', 'B', labels=['Status: Open'])
            self.assertTrue(ok)
            ok, state = tracker.get_issue_state('SEC', 'SEC-9')
            self.assertEqual((ok, state['state']), (True, 'opened'))     # INTG-09 follow-up: detail fields too
        # The single read asks for the fields the poll's batch read has (and `updated`, the fallback change time).
        self.assertEqual([(r['method'], r['url']) for r in http.requests],
                         [('POST', 'https://jira.example.com/rest/api/3/issue'),
                          ('GET', 'https://jira.example.com/rest/api/3/issue/SEC-9?fields=status%2Cresolution%2C'
                                  'resolutiondate%2Cstatuscategorychangedate%2Cupdated')])
        self.assertEqual(http.requests[0]['json']['fields']['issuetype'], {'name': 'Bug'})
        self.assertNotIn('priority', http.requests[0]['json']['fields'])
        self.assertEqual(http.requests[0]['json']['fields']['description']['type'], 'doc')
        self.assertEqual(created['url'], 'https://jira.example.com/browse/SEC-9')
        self.assertTrue(all(headers.get('Authorization') == _basic() for headers in http.headers))
        self.assertIsNone(tracker.connection_id)
        self.assertEqual(tracker.connection_key, 'jira')

    def test_no_url_or_token_no_call(self):
        from services.issue_tracker.jira import JiraTrackerService
        http = FakeUrlopen([])
        with patch('services.issue_tracker.no_redirect.urlopen', http):
            for values in ({}, {'JIRA_URL': 'https://jira.example.com'}):
                tracker = JiraTrackerService(settings_service=FakeSettings(values))
                self.assertFalse(tracker.is_configured())
                self.assertEqual(tracker.close_issue('SEC', 'SEC-1')[1].error_class, 'not_configured')
        self.assertEqual(http.requests, [])

    def test_a_legacy_link_closes_by_category_and_the_old_setting_is_not_read(self):
        """INTG-06 part A (D14): the `JIRA_CLOSE_TRANSITION_ID` bridge is gone. A legacy link closes through the first
        transition into Done like every other link, even with the old setting still in the table."""
        state = (200, {'key': 'SEC-9', 'fields': {'status': {'name': 'To Do', 'statusCategory': {'key': 'new'}}}})
        for extra in ({}, {'JIRA_CLOSE_TRANSITION_ID': ' 71 '}):
            with self.subTest(extra=extra):
                http = FakeUrlopen([state, (200, fixture('transitions_simple')), (204, None)])
                with patch('services.issue_tracker.no_redirect.urlopen', http):
                    self.assertEqual(self.tracker(**extra).close_issue('SEC', 'SEC-9'), (True, ''))
                self.assertEqual([(r['method'], r['url']) for r in http.requests],
                                 [('GET', 'https://jira.example.com/rest/api/3/issue/SEC-9?fields=status'),
                                  ('GET', 'https://jira.example.com/rest/api/3/issue/SEC-9/transitions'
                                          '?expand=transitions.fields'),
                                  ('POST', 'https://jira.example.com/rest/api/3/issue/SEC-9/transitions')])
                self.assertEqual(http.requests[2]['json'], {'transition': {'id': '31'}})


class BridgeIsLegacyOnlyTest(_ServerCase):

    def test_a_saved_connection_ignores_the_transition_setting(self):
        from services.issue_tracker.jira import JiraTrackerService
        key = self.server.add_issue('SEC')
        settings = FakeSettings({SECRET_KEY: TOKEN, 'JIRA_CLOSE_TRANSITION_ID': '71'})
        tracker = JiraTrackerService(settings, connection=self.connection)
        self.assertEqual(tracker.close_issue('SEC', key), (True, ''))
        self.assertEqual([post[1] for post in self.server.transition_posts], ['31'])


# -- validation -------------------------------------------------------------------------------------------------------

class CreateMetaValidationTest(_ServerCase):

    def validate(self, ref='SEC', **fields):
        from services.issue_binding_service import validate_target
        return validate_target(self.connection, ref, http=self.http(), fields=fields)

    def test_the_default_type_is_bug_with_the_project_s_lists(self):
        validation = self.validate()
        self.assertTrue(validation.ok, validation)
        self.assertEqual((validation.external_id, validation.name), ('10200', 'SEC · Security'))
        choices = validation.choices
        self.assertEqual((choices['issue_type_id'], choices['issue_type']), ('10004', 'Bug'))
        self.assertEqual([(t['name'], t['subtask']) for t in choices['issue_types']],
                         [('Task', False), ('Bug', False), ('Sub-task', True), ('Incident', False)])
        self.assertEqual(choices['priorities'], ['Highest', 'High', 'Medium', 'Low', 'Lowest'])
        self.assertEqual([level['id'] for level in choices['security_levels']], ['10000', '10001'])
        self.assertIsNone(choices['priority_map'], 'all five default names exist: nothing to store')
        facts = dict(validation.facts)
        self.assertEqual(facts['issue_type'], 'Bug (10004)')
        # C-3: statuses by category, read without an issue; no transition row.
        self.assertEqual(facts['statuses'], 'To Do: To Do · In Progress: In Progress · Done: Done')
        self.assertNotIn('transitions', facts)
        self.assertEqual(validation.warnings, ('no_security_level',))
        self.assertEqual([seen.path for seen in self.server.seen],
                         ['/rest/api/3/project/SEC', '/rest/api/3/issue/createmeta/SEC/issuetypes',
                          '/rest/api/3/issue/createmeta/SEC/issuetypes/10004', '/rest/api/3/project/SEC/statuses'])

    def test_a_type_that_is_not_there_is_refused(self):
        for type_id in ('99999', '10003'):     # unknown; a sub-task
            with self.subTest(type_id=type_id):
                validation = self.validate(issue_type_id=type_id)
                self.assertTrue(validation.blocking)
                self.assertEqual((validation.error_class, validation.reason), ('rejected', 'issue_type_missing'))

    def test_a_type_with_a_required_field_nobody_fills_is_refused_with_its_name(self):
        validation = self.validate(issue_type_id='10010')
        self.assertTrue(validation.blocking)
        self.assertEqual(validation.reason, 'issue_type_fields')
        self.assertEqual(dict(validation.facts)['required'], 'Affected service')

    def test_a_missing_project_is_target_missing(self):
        validation = self.validate('NOPE')
        self.assertEqual((validation.error_class, validation.status), ('target_missing', 404))
        self.assertTrue(validation.blocking)

    def test_a_priority_name_the_project_lacks_sends_no_priority(self):
        fields = fixture('createmeta_fields_bug')['fields']
        priority = next(item for item in fields if item['fieldId'] == 'priority')
        priority['allowedValues'] = [value for value in priority['allowedValues'] if value['name'] != 'Lowest']
        self.server.add_project('LOW', fields={'10004': fields})
        validation = self.validate('LOW', priority_map={'High': 'Highest'})
        self.assertTrue(validation.ok)
        self.assertIn('priority_missing', validation.warnings)
        self.assertEqual(validation.choices['priority_map'], {'High': 'Highest', 'Info': None})
        self.assertEqual(dict(validation.facts)['no_priority'], 'Info')

        from services.issue_tracker.jira import priority_for
        stored = validation.choices['priority_map']
        tracker = self.tracker()
        for severity, expected in (('Info', None), ('High', 'Highest'), ('Critical', 'Highest')):
            with self.subTest(severity=severity):
                self.assertEqual(priority_for(severity, stored), expected)
                ok, _created = tracker.create_issue('LOW', 'T', 'B', issue_fields={
                    'issue_type_id': '10004', 'priority': priority_for(severity, stored)})
                self.assertTrue(ok)
                sent = self.requests_of('POST', '/issue')[-1].json['fields']
                if expected is None:
                    self.assertNotIn('priority', sent, 'no priority field at all: the project default applies')
                else:
                    self.assertEqual(sent['priority'], {'name': expected})

    def test_no_priority_chosen_on_purpose_is_not_a_warning(self):
        validation = self.validate(priority_map={'Info': None}, security_level_id='10000')
        self.assertTrue(validation.ok)
        self.assertEqual(validation.warnings, ())
        self.assertEqual(validation.choices['priority_map'], {'Info': None})
        self.assertNotIn('no_priority', dict(validation.facts))

    def test_priority_off_the_screen_is_a_warning_and_no_priority(self):
        fields = [item for item in fixture('createmeta_fields_bug')['fields'] if item['fieldId'] != 'priority']
        self.server.add_project('NOPRIO', fields={'10004': fields})
        validation = self.validate('NOPRIO')
        self.assertTrue(validation.ok)
        self.assertIn('priority_not_on_screen', validation.warnings)
        self.assertEqual(validation.choices['priority_map'],
                         {severity: None for severity in ('Critical', 'High', 'Medium', 'Low', 'Info')})

    def test_a_security_level_is_checked_and_sent(self):
        validation = self.validate(security_level_id='10001')
        self.assertTrue(validation.ok)
        self.assertNotIn('no_security_level', validation.warnings)
        refused = self.validate(security_level_id='777')
        self.assertEqual((refused.reason, refused.blocking), ('security_level_missing', True))
        ok, created = self.tracker().create_issue('SEC', 'T', 'B', issue_fields={
            'issue_type_id': '10004', 'security_level_id': '10001'})
        self.assertTrue(ok, created)
        self.assertEqual(self.server.issue(created['number'])['fields']['security'], {'id': '10001'})

    def test_createmeta_pages_are_followed(self):
        self.server.createmeta_page = 2
        validation = self.validate()
        self.assertTrue(validation.ok)
        self.assertEqual(len(validation.choices['issue_types']), 4)
        starts = [seen.query['startAt'] for seen in self.server.seen
                  if seen.path == '/rest/api/3/issue/createmeta/SEC/issuetypes']
        self.assertEqual(starts, ['0', '2'])

    def test_a_type_without_a_done_status_warns(self):
        validation = self.validate(issue_type_id='10002')
        self.assertTrue(validation.ok)
        self.assertIn('no_done_status', validation.warnings)


# -- creation ---------------------------------------------------------------------------------------------------------

class CreateTest(_ServerCase):

    FIELDS = {'issue_type_id': '10004', 'security_level_id': '10000', 'priority': 'High', 'finding_id': 41,
              'finding_url': f'{DASHBOARD}/finding/41', 'finding_title': 'SQLi in login', 'severity': 'High',
              'project_name': 'contoso-anomaly-engine', 'site_name': 'Acme SecOps', 'dashboard_url': DASHBOARD}

    def test_the_issue_carries_the_binding_s_fields_and_an_adf_body(self):
        from services.issue_tracker import render
        ok, created = self.tracker().create_issue(
            'SEC', 'SQLi in login', f'# SQLi\n\nSee **this**.\n\n**Dashboard:** {DASHBOARD}/finding/41\n\nsecops-finding:41',
            labels=['Vulnerability', 'Security', 'High', 'Status: Open', 'team a'], due_date='2026-12-31',
            issue_fields=self.FIELDS)
        self.assertTrue(ok, created)
        self.assertEqual((created['number'], created['issue_id']), ('SEC-1', '10001'))
        self.assertEqual(created['url'], f'{self.server.url}/browse/SEC-1')
        fields = self.requests_of('POST', '/rest/api/3/issue')[0].json['fields']
        self.assertEqual(fields['issuetype'], {'id': '10004'})
        self.assertEqual(fields['priority'], {'name': 'High'})
        self.assertEqual(fields['security'], {'id': '10000'})
        self.assertEqual(fields['labels'], ['Vulnerability', 'Security', 'High', 'Status-Open', 'team-a'])
        self.assertEqual(fields['duedate'], '2026-12-31')
        document = fields['description']
        self.assertEqual((document['type'], document['version']), ('doc', 1))
        self.assertEqual(document['content'][0]['type'], 'heading')
        self.assertEqual(render.adf_links(document), [f'{DASHBOARD}/finding/41'])
        self.assertEqual(render.adf_text(document['content'][-1]).strip(), 'secops-finding:41', 'marker last')

    def test_the_default_body_keeps_scanner_text_as_text(self):
        from services.issue_tracker import render
        body = render.IssueBody(title='T', severity='High', source='lib 1.0',
                                description='**not bold** [x](https://evil.example)', finding_url=f'{DASHBOARD}/finding/41',
                                marker='secops-finding:41')
        ok, created = self.tracker().create_issue('SEC', 'T', 'ignored markdown', issue_fields=dict(self.FIELDS,
                                                                                                    body=body))
        self.assertTrue(ok, created)
        document = self.requests_of('POST', '/rest/api/3/issue')[0].json['fields']['description']
        self.assertIn('**not bold** [x](https://evil.example)', render.adf_text(document))
        self.assertEqual(render.adf_links(document), [f'{DASHBOARD}/finding/41'])

    def test_the_remote_link_body_and_its_upsert(self):
        ok, created = self.tracker().create_issue('SEC', 'T', 'B', issue_fields=self.FIELDS)
        self.assertTrue(ok)
        (link,) = self.requests_of('POST', '/remotelink')
        self.assertEqual(link.path, '/rest/api/3/issue/SEC-1/remotelink')
        self.assertEqual(link.json, {
            'globalId': 'dash.example.com:finding:41',
            'application': {'type': 'security-dashboard', 'name': 'Acme SecOps'},
            'relationship': 'tracks',
            'object': {'url': f'{DASHBOARD}/finding/41', 'title': 'SQLi in login',
                       'summary': 'High · contoso-anomaly-engine'}})
        # Posting it again updates the same link (Jira's upsert by globalId).
        tracker = self.tracker()
        self.assertTrue(tracker._remote_link('SEC', 'SEC-1', self.FIELDS))
        self.assertEqual(len(self.server.remote_links), 1)

    def test_a_refused_remote_link_does_not_fail_the_creation(self):
        self.server.on('POST', '/rest/api/3/issue/SEC-1/remotelink', 500, {'errorMessages': [SECRET_BODY]})
        with self.assertLogs('services.issue_tracker.jira', level='INFO') as logs:
            ok, created = self.tracker().create_issue('SEC', 'T', 'B', issue_fields=self.FIELDS)
        self.assertTrue(ok, created)
        self.assertIn('remote link of Jira issue SEC-1 was not written', '\n'.join(logs.output))

    def test_no_dashboard_address_no_remote_link(self):
        ok, _created = self.tracker().create_issue('SEC', 'T', 'B', issue_fields=dict(
            self.FIELDS, finding_url='/finding/41'))
        self.assertTrue(ok)
        self.assertEqual(self.requests_of('POST', '/remotelink'), [])

    def test_a_bad_key_is_refused_without_a_request(self):
        for ref in ('sec', 'SEC/1', '../SEC', ''):
            with self.subTest(ref=ref):
                ok, result = self.tracker().create_issue(ref, 'T', 'B')
                self.assertFalse(ok)
                self.assertEqual(result['error'].error_class, 'rejected')
        self.assertEqual(self.server.seen, [])


class AssigneeTest(_ServerCase):
    """D7: an assignee only on an exact match of a visible e-mail; else nobody, with an INFO line and no address."""

    def create(self, email):
        with self.assertLogs('services.issue_tracker.jira', level='INFO') as logs:
            logging.getLogger('services.issue_tracker.jira').info('start')
            ok, _created = self.tracker().create_issue('SEC', 'T', 'B', assignee_email=email)
        self.assertTrue(ok)
        return self.requests_of('POST', '/rest/api/3/issue')[-1].json['fields'], '\n'.join(logs.output)

    def test_one_visible_exact_match_is_assigned(self):
        user = self.server.add_user('dev@example.com')
        fields, _log = self.create('DEV@example.com')
        self.assertEqual(fields['assignee'], {'accountId': user['accountId']})
        (search,) = self.requests_of('GET', '/user/assignable/search')
        self.assertEqual(search.query, {'project': 'SEC', 'query': 'DEV@example.com', 'maxResults': '5'})

    def test_a_hidden_e_mail_assigns_nobody(self):
        self.server.add_user('hidden@example.com', visible=False)
        fields, log = self.create('hidden@example.com')
        self.assertNotIn('assignee', fields)
        self.assertIn('hidden or does not match', log)
        self.assertNotIn('hidden@example.com', log)

    def test_several_or_no_matches_assign_nobody(self):
        self.server.add_user('dev@example.com')
        self.server.add_user('dev@example.com.tr')
        fields, log = self.create('dev@example.com')
        self.assertNotIn('assignee', fields)
        self.assertIn('2 users matched', log)
        fields, log = self.create('nobody@example.com')
        self.assertNotIn('assignee', fields)
        self.assertIn('0 users matched', log)


# -- close and reopen ---------------------------------------------------------------------------------------------------

class TransitionTest(_ServerCase):

    def test_close_by_the_done_category_and_reopen_to_new(self):
        tracker = self.tracker()
        key = self.server.add_issue('SEC')
        self.assertEqual(tracker.close_issue('SEC', key, reason='mitigated'), (True, ''))
        self.assertEqual(self.server.issue(key)['_status'], 'Done')
        ok, state = tracker.get_issue_state('SEC', key)
        self.assertEqual((ok, state['state'], state['detail']), (True, 'closed', 'Done'))
        self.assertEqual(tracker.reopen_issue('SEC', key), (True, ''))
        self.assertEqual(self.server.issue(key)['_status'], 'To Do')
        self.assertEqual([post[1] for post in self.server.transition_posts], ['31', '41'])
        transitions = [seen for seen in self.server.seen if seen.path.endswith('/transitions') and seen.method == 'GET']
        self.assertEqual({seen.query.get('expand') for seen in transitions}, {'transitions.fields'})

    def test_reopen_falls_back_to_in_progress(self):
        key = self.server.add_issue('NOTODO', status='Done')
        self.assertEqual(self.tracker().reopen_issue('NOTODO', key), (True, ''))
        self.assertEqual(self.server.issue(key)['_status'], 'In Progress')
        self.assertEqual([post[1] for post in self.server.transition_posts], ['61'])

    def test_a_required_resolution_is_filled_and_a_field_nothing_fills_is_rejected_with_its_name(self):
        """INTG-06 part A changed this: `resolution` comes from the close reason (no reason: `inactive`, Done); a
        field nothing fills is still `rejected`, now settled."""
        key = self.server.add_issue('SAFE')
        self.assertEqual(self.tracker().close_issue('SAFE', key), (True, ''))
        self.assertEqual(self.server.transition_posts[-1][2],
                         {'transition': {'id': '51'}, 'fields': {'resolution': {'id': '10000'}}})
        self.server.add_project('REQ', workflow='required_field')
        key = self.server.add_issue('REQ')
        ok, failure = self.tracker().close_issue('REQ', key)
        self.assertFalse(ok)
        self.assertEqual((failure.error_class, failure.settled), ('rejected', True))
        self.assertIn('Affected service', failure)
        self.assertEqual(len(self.server.transition_posts), 1, 'nothing is posted that Jira would refuse')
        self.assertEqual(self.server.issue(key)['_status'], 'To Do')

    def test_c4_an_issue_already_there_is_left_alone(self):
        done = self.server.add_issue('SAFE', status='Done')
        open_one = self.server.add_issue('SEC')
        tracker = self.tracker()
        self.assertEqual(tracker.close_issue('SAFE', done), (True, ''))
        self.assertEqual(tracker.reopen_issue('SEC', open_one), (True, ''))
        self.assertEqual([seen for seen in self.server.seen if '/transitions' in seen.path], [],
                         'no transition is looked for: a Done issue would have none into Done')

    def test_no_transition_into_done_is_rejected(self):
        self.server.add_project('STUCK')
        key = self.server.add_issue('STUCK')
        self.server.on('GET', f'/rest/api/3/issue/{key}/transitions', 200,
                       {'transitions': [fixture('transitions_simple')['transitions'][0]]})
        ok, failure = self.tracker().close_issue('STUCK', key)
        self.assertFalse(ok)
        self.assertEqual(failure.error_class, 'rejected')
        self.assertIn('done', failure)

    def test_a_deleted_issue_is_a_404_for_the_caller_to_classify(self):
        ok, failure = self.tracker().close_issue('SEC', 'SEC-404')
        self.assertFalse(ok)
        self.assertEqual((failure.status, failure.error_class), (404, 'not_found'))

    def test_the_due_date_and_a_comment(self):
        from services.issue_delivery_service import supports_due_date
        self.assertTrue(supports_due_date('jira'))
        key = self.server.add_issue('SEC')
        tracker = self.tracker()
        self.assertEqual(tracker.update_issue_due_date('SEC', key, '2027-01-31'), (True, ''))
        self.assertEqual(self.server.issue(key)['fields']['duedate'], '2027-01-31')
        self.assertEqual(tracker.update_issue_due_date('SEC', key, None), (True, ''))
        self.assertIsNone(self.server.issue(key)['fields']['duedate'])
        self.assertEqual(tracker.add_comment('SEC', key, '**Auto-closed**: mitigated'), (True, ''))
        (comment,) = self.server.issue(key)['_comments']
        self.assertEqual(comment['type'], 'doc')
        self.assertEqual(comment['content'][0]['content'][0]['marks'], [{'type': 'strong'}])


# -- recovery, rate limit -----------------------------------------------------------------------------------------------

class MarkerSearchTest(_ServerCase):

    def setUp(self):
        super().setUp()
        for marker in ('secops-finding:412', 'secops-finding:41', 'secops-finding:4', 'secops-finding:41'):
            self.server.add_issue('SEC', description_text=f'Body\n{marker}')
        self.server.add_issue('SAFE', description_text='secops-finding:41')

    def test_the_whole_token_in_the_project_oldest_first(self):
        ok, found = self.tracker().find_issues_by_marker('SEC', 'secops-finding:41')
        self.assertTrue(ok, found)
        self.assertEqual([issue['number'] for issue in found], ['SEC-2', 'SEC-4'])
        self.assertEqual(found[0]['url'], f'{self.server.url}/browse/SEC-2')
        (search,) = self.requests_of('POST', '/search/jql')
        self.assertEqual(search.json['jql'], 'project = "SEC" AND text ~ "\\"secops-finding:41\\"" ORDER BY created ASC')
        self.assertNotIn('nextPageToken', search.json)

    def test_next_page_tokens_are_followed(self):
        with patch('services.issue_tracker.jira.MARKER_SEARCH_PAGE', 1):
            ok, found = self.tracker().find_issues_by_marker('SEC', 'secops-finding:41')
        self.assertTrue(ok)
        self.assertEqual([issue['number'] for issue in found], ['SEC-2', 'SEC-4'])
        searches = self.requests_of('POST', '/search/jql')
        self.assertEqual(len(searches), 3, 'three matching issues (412 included), one a page')
        self.assertNotIn('nextPageToken', searches[0].json)
        self.assertTrue(searches[1].json['nextPageToken'])

    def test_nothing_indexed_yet_reads_the_issues_created_since_the_claim(self):
        self.server.on('POST', '/rest/api/3/search/jql', 200, {'issues': [], 'isLast': True})
        since = datetime.now(timezone.utc) - timedelta(minutes=5)
        ok, found = self.tracker().find_issues_by_marker('SEC', 'secops-finding:4', created_after=since)
        self.assertTrue(ok, found)
        self.assertEqual([issue['number'] for issue in found], ['SEC-3'])
        listing = self.requests_of('POST', '/search/jql')[-1]
        self.assertRegex(listing.json['jql'], r'^project = "SEC" AND created >= -[0-9]+m ORDER BY created ASC$')
        self.assertIn(int(listing.json['jql'].split('-')[1].split('m')[0]), (7, 8))

    def test_at_most_ten_requests_per_adapter(self):
        from services.issue_tracker.jira import MARKER_SEARCH_PER_RUN
        tracker = self.tracker()
        self.assertEqual(MARKER_SEARCH_PER_RUN, 10)
        for _ in range(MARKER_SEARCH_PER_RUN):
            self.assertTrue(tracker.find_issues_by_marker('SEC', 'secops-finding:9')[0])
        ok, sentence = tracker.find_issues_by_marker('SEC', 'secops-finding:9')
        self.assertFalse(ok)
        self.assertIn('next one', sentence)
        self.assertEqual(len(self.requests_of('POST', '/search/jql')), MARKER_SEARCH_PER_RUN)


class RateLimitTest(_ServerCase):

    def test_a_429_is_rate_limited_with_retry_after_and_its_reason_logged(self):
        self.server.on('POST', '/rest/api/3/issue', 429, {'errorMessages': [SECRET_BODY]},
                       headers={'Retry-After': '30', 'RateLimit-Reason': 'jira-burst-based'})
        with self.assertLogs('services.issue_tracker.jira', level='INFO') as logs:
            ok, result = self.tracker().create_issue('SEC', 'T', 'B')
        self.assertFalse(ok)
        error = result['error']
        self.assertEqual((error.error_class, error.retry_after, error.status), ('rate_limited', 30, 429))
        self.assertNotIn(SECRET_BODY, error)
        self.assertIn('jira-burst-based', '\n'.join(logs.output))

    def test_the_delivery_paces_jira_at_sixty_a_minute(self):
        from services.issue_delivery_service import WRITES_PER_MINUTE
        self.assertEqual(WRITES_PER_MINUTE['jira'], 60)


# -- C-5: the connection test -------------------------------------------------------------------------------------------

class ConnectionTestTest(_ServerCase):

    def run_test(self, connection=None, secret=TOKEN):
        from services.integrations import connections
        allowed = SimpleNamespace(ok=True, reason=None, message='')
        with patch('services.integrations.connections.netcheck.check_admin_address', return_value=allowed):
            return connections.run_test(connection or self.connection, secret=secret)

    def test_myself_and_server_info(self):
        result = self.run_test()
        self.assertTrue(result.ok, result)
        self.assertEqual([(s['key'], s['ok'], s['request'], s['status']) for s in result.info['steps']],
                         [('jira_myself', True, 'GET /myself', 200), ('jira_server', True, 'GET /serverInfo', 200)])
        self.assertEqual(result.info['steps'][0]['display_name'], 'Security Bot')
        self.assertEqual(result.info['steps'][1]['deployment_type'], 'Cloud')
        self.assertEqual([seen.path for seen in self.server.seen], ['/rest/api/3/myself', '/rest/api/3/serverInfo'])
        self.assertTrue(all(seen.headers.get('authorization') == _basic() for seen in self.server.seen))

    def test_a_rejected_token_stops_at_the_first_step(self):
        result = self.run_test(secret='ATATT-wrong-000000000000000000')
        self.assertFalse(result.ok)
        self.assertEqual((result.error_class, result.status), ('auth', 401))
        self.assertEqual([(s['key'], s['ok']) for s in result.info['steps']], [('jira_myself', False)])
        self.assertRegex(result.message, r'\(reference [0-9a-f]{12}\)\.$')

    def test_the_address_rules_apply(self):
        from services.integrations import connections
        connection = _connection(self.server)
        connection.web_url = 'http://acme.atlassian.net'
        connection.effective_api_url = 'http://acme.atlassian.net/rest/api/3'
        result = connections.run_test(connection, secret=TOKEN)
        self.assertEqual((result.ok, result.error_class), (False, 'rejected'))
        self.assertIn('address', result.info)
        self.assertEqual(self.server.seen, [])

    def test_the_result_card_names_the_steps(self):
        from routes.integration_connections import result_payload
        from app import create_app
        from tests import pg_support
        pg_support.reset_schema()
        app = create_app()
        with app.test_request_context():
            payload = result_payload(self.run_test())
        self.assertEqual([step['title'] for step in payload['steps']], ['Credential accepted', 'Site answered'])
        self.assertIn('signed in as Security Bot', payload['steps'][0]['detail'])
        self.assertIn('Cloud 1001.0.0-SNAPSHOT', payload['steps'][1]['detail'])
        from models import db
        with app.app_context():
            db.session.remove()


# -- with a database ----------------------------------------------------------------------------------------------------

class _BoundCase(PartCCase):
    """A saved Jira Cloud connection (Issues on) to the fake server, and a project."""

    def setUp(self):
        super().setUp()
        _quiet_proxies(self)
        self.server = FakeJiraServer(accounts={EMAIL: TOKEN})
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.server.add_project('SEC')
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.jira = self.make_connection()
        self.ensure_project()

    def make_connection(self, *, issues=True, enabled=True):
        from models.native import NativeIntegrationConnection
        from services.integrations.connections import secret_key_for
        row = NativeIntegrationConnection(provider='jira', edition='cloud', name='Acme Jira', web_url=self.server.url,
                                          host='127.0.0.1', auth_kind='basic_email_token', username=EMAIL,
                                          enabled=enabled, issues_enabled=issues, scm_enabled=False)
        self.db.session.add(row)
        self.db.session.flush()
        row.secret_setting_key = secret_key_for(row.id)
        self.db.session.commit()
        self.settings.set(row.secret_setting_key, TOKEN)
        return row


class BoundJiraTest(_BoundCase):

    def test_a_jira_connection_with_issues_on_can_be_bound(self):
        from services.integrations import connections
        from services.issue_binding_service import connection_choices, takes_issues
        self.assertTrue(takes_issues(self.jira))
        self.assertIn((self.jira, True), connection_choices())
        self.assertEqual(self.jira.effective_api_url, f'{self.server.url}/rest/api/3')
        self.assertEqual(connections.http_for(self.jira).connection.username, EMAIL)

    def test_save_keeps_the_type_the_level_and_the_priorities_that_differ(self):
        from services.issue_binding_service import save_binding
        binding, validation, created = save_binding(
            self.project_id, self.jira.id, 'SEC', labels='team a, backend',
            jira={'issue_type_id': None, 'security_level_id': '10000', 'priority_map': {'Info': 'Low',
                                                                                        'Low': 'Low'}})
        self.assertTrue(created and validation.ok, validation)
        self.assertEqual((binding.issue_type_id, binding.issue_type, binding.security_level_id),
                         ('10004', 'Bug', '10000'))
        self.assertEqual(binding.priority_map, {'Info': 'Low'})
        self.assertEqual(binding.labels, 'team a, backend')
        self.assertEqual((binding.target_external_id, binding.target_name), ('10200', 'SEC · Security'))

    def test_a_refused_type_is_not_saved(self):
        from services.issue_binding_service import BindingRefused, binding_for, save_binding
        with self.assertRaises(BindingRefused) as refused:
            save_binding(self.project_id, self.jira.id, 'SEC',
                         jira={'issue_type_id': '10010', 'security_level_id': None, 'priority_map': {}})
        self.db.session.rollback()
        self.assertEqual(refused.exception.validation.reason, 'issue_type_fields')
        self.assertIsNone(binding_for(self.project_id))

    def test_a_bound_project_s_issue_carries_the_binding_and_names_the_connection(self):
        from models.native import NativeIssueTrackerBinding
        from services.issue_creation_service import CREATED, create_issue_for_finding
        self.use_fake_findings_service()
        self.db.session.add(NativeIssueTrackerBinding(
            project_id=self.project_id, connection_id=self.jira.id, target_ref='SEC', enabled=True,
            issue_type_id='10004', issue_type='Bug', security_level_id='10001', priority_map={'High': 'Highest'},
            labels='team-a'))
        self.db.session.commit()
        fid = self.finding()
        outcome = create_issue_for_finding(fid, 'SEC', 'jira', dashboard_url=DASHBOARD)
        self.assertEqual(outcome.status, CREATED, outcome)
        link = self.link_of(fid)
        self.assertEqual((link.tracker_type, link.tracker_project_ref, link.connection_id, link.issue_number),
                         ('jira', 'SEC', self.jira.id, 'SEC-1'))
        self.assertEqual(link.issue_url, f'{self.server.url}/browse/SEC-1')
        fields = self.server.issue('SEC-1')['fields']
        self.assertEqual(fields['issuetype'], {'id': '10004'})
        self.assertEqual(fields['priority'], {'name': 'Highest'})
        self.assertEqual(fields['security'], {'id': '10001'})
        self.assertEqual(fields['labels'], ['Vulnerability', 'Security', 'High', 'Status-Open', 'team-a'])
        from services.issue_tracker import render
        self.assertEqual(render.adf_links(fields['description']), [f'{DASHBOARD}/finding/{fid}'])
        self.assertEqual(render.adf_text(fields['description']['content'][-1]).strip(), f'secops-finding:{fid}')
        ((_key, global_id), link_body), = self.server.remote_links.items()
        self.assertEqual(global_id, f'dash.example.com:finding:{fid}')
        self.assertEqual(link_body['object']['summary'], 'High · intg02c-project')

    def test_the_sync_closes_by_category_and_reopens(self):
        from models.dashboard import IssueLink
        from services.issue_sync_service import SYNC_CLOSED, SYNC_REOPENED, sync_single_finding
        self.use_fake_findings_service()
        fixed = self.finding('fixed', mitigated=True)
        key = self.server.add_issue('SEC')
        self.db.session.add(IssueLink(finding_id=fixed, tracker_type='jira', issue_number=key,
                                      tracker_project_ref='SEC', status='opened', link_state='linked',
                                      connection_id=self.jira.id, issue_url=f'{self.server.url}/browse/{key}'))
        self.db.session.commit()
        self.assertEqual(sync_single_finding(self.app, fixed), SYNC_CLOSED)
        self.assertEqual(self.server.issue(key)['_status'], 'Done')

        again = self.finding('active again')
        reopened = self.server.add_issue('SEC', status='Done')
        self.db.session.add(IssueLink(finding_id=again, tracker_type='jira', issue_number=reopened,
                                      tracker_project_ref='SEC', status='closed', link_state='linked',
                                      connection_id=self.jira.id, closed_at=datetime.now(timezone.utc),
                                      issue_url=f'{self.server.url}/browse/{reopened}'))
        self.db.session.commit()
        self.assertEqual(sync_single_finding(self.app, again), SYNC_REOPENED)
        self.assertEqual(self.server.issue(reopened)['_status'], 'To Do')
        self.assertIsNone(self.link_of(again).last_error_class, 'a reopen is no longer "unsupported" on Jira')

    def test_a_disabled_connection_answers_not_configured_and_calls_nobody(self):
        from services.issue_tracker.registry import get_tracker
        self.jira.issues_enabled = False
        self.db.session.commit()
        tracker = get_tracker('jira', connection_id=self.jira.id)
        self.assertEqual(tracker.close_issue('SEC', 'SEC-1')[1].error_class, 'not_configured')
        self.assertEqual(self.server.seen, [])

    def test_the_connected_features_row_names_the_connection_s_api_address(self):
        from services.outbound_registry import BY_KEY, evaluate
        row = next(r for r in evaluate() if r['key'] == 'jira')
        self.assertEqual(row['state'], 'on')
        self.assertIn('127.0.0.1', row['destination'])
        self.assertIn('/rest/api/3', row['destination'])
        self.assertIn('services/issue_tracker/jira.py:JiraTrackerService._legacy_send', BY_KEY['jira'].callers)

    def test_a_stale_claim_is_recovered_by_its_marker(self):
        from models.dashboard import IssueLink, LINK_CREATING
        from services.issue_creation_service import CLAIM_RECOVERED, recover_claim
        self.use_fake_findings_service()
        fid = self.finding()
        key = self.server.add_issue('SEC', description_text=f'Body\nsecops-finding:{fid}')
        link = IssueLink(finding_id=fid, tracker_type='jira', tracker_project_ref='SEC', link_state=LINK_CREATING,
                         status='opened', connection_id=self.jira.id,
                         created_at=datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=1))
        self.db.session.add(link)
        self.db.session.commit()
        self.assertEqual(recover_claim(link), CLAIM_RECOVERED)
        self.assertEqual(self.link_of(fid).issue_number, key)


if __name__ == '__main__':
    unittest.main()
