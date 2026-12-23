"""INTG-05 part D: Azure Boards (Services) work items through a connection (services/issue_tracker/azure_devops.py,
plan §3.5, D9-D11).

Against an Azure DevOps-shaped server on 127.0.0.1 (`tests/integrations/fake_azure_devops.py`; K2 a: no real Azure
DevOps, no Microsoft Entra), through the connection's shared client (`azure_devops_auth.application_http`):

- The credential: a personal access token is `Basic base64(":" + PAT)`; an Entra service principal's client secret is
  traded for a token, which each request carries as `Bearer`. Every request names the connection's `api-version`. No
  secret, token or encoded header reaches a log line, a repr or a sentence.
- Creation: the work item type from the binding (`$Bug`, `$Issue`), `application/json-patch+json`, an HTML body
  (`render.to_html`), `System.Tags` joined by semicolons, the area and iteration paths, the priority (Critical 1 ...
  Info 4), a hyperlink relation back to the finding; an old `org/project` ref of the connection's own organization.
- Close and reopen by state name, read back by category (D9): Agile Bug `Closed`/`New`, Basic Issue `Done`/`To Do`,
  Scrum Bug `Done`/`New`; a work item already there is left alone; a refused state re-reads the states once.
- Comments through `7.1-preview.4` with `format=html` (Server 7.0: `7.0-preview.3`, no `format`).
- WIQL marker search (the whole token; the listing since the claim); a 429's class and `Retry-After`; a 200 with
  `Retry-After` holds the connection's next paced write.
- Validation: the project, the work item types, the type's states and a `validateOnly` create; an area path the
  project does not have is refused.
- The legacy `AZURE_DEVOPS_TOKEN` path (links without a connection): urllib through `no_redirect`, `Resolved` on
  close, reopen to `New` or `unsupported`.
- With a database: an Azure DevOps connection with Issues on takes issues and replaces the virtual connection; a
  binding is saved from the server's answers; a bound project's issue names its connection; the sync closes and
  reopens; a stale claim is recovered by its marker.
Nothing here reaches another host.
"""
import base64
import logging
import os
import re
import sys
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests.integrations.fake_azure_devops import FakeAzureDevOpsServer  # noqa: E402
from tests.intg02c_support import FakeSettings, FakeUrlopen, PartCCase  # noqa: E402

PAT = 'INTG05DboardsPersonalAccessToken0123456789abcdefghijklmnopqrstuvwxyzABCDEFG' + 'AZDO' + 'q7Zt'
TENANT_ID = '72f988bf-86f1-41af-91ab-2d7cd011db47'
CLIENT_ID = '6731de76-14a6-49ae-97bc-6eba6914391e'
CLIENT_SECRET = 'Qx08Q~INTG05DboardsSecretValue.abcdefghijklmnopq'
SECRET_KEY = 'INTEGRATION_CONNECTION_705_SECRET'
SECRET_BODY = 'INTG05D-ADO-PROVIDER-TEXT'
DASHBOARD = 'https://dash.example.com'
MARKER = 'secops-finding:41'


def _quiet_proxies(test_case):
    values = {name: '' for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy',
                                    'all_proxy', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE')}
    values.update(NO_PROXY='127.0.0.1,localhost', no_proxy='127.0.0.1,localhost')
    patcher = patch.dict(os.environ, values)
    patcher.start()
    test_case.addCleanup(patcher.stop)


def _connection(server, *, connection_id=705, auth_kind='basic_pat', edition='cloud', api_version=None):
    """A saved Azure DevOps connection to the fake server (its shape, without a database row)."""
    return SimpleNamespace(provider='azure_devops', id=connection_id, key=str(connection_id), edition=edition,
                           web_url=server.web_url, api_url=None, effective_api_url=server.web_url,
                           auth_kind=auth_kind, tenant_id=TENANT_ID if auth_kind.startswith('entra') else None,
                           app_id=CLIENT_ID if auth_kind.startswith('entra') else None, api_version=api_version,
                           ca_bundle_pem=None, legacy=False, secret_setting_key=SECRET_KEY, name='Fabrikam',
                           host='127.0.0.1', enabled=True, issues_enabled=True, scm_enabled=False, updated_at=None)


def _basic(pat=PAT):
    return 'Basic ' + base64.b64encode(f':{pat}'.encode()).decode()


def _fields(**extra):
    """What the issue creation hands a bound Azure DevOps adapter (`issue_fields_for`)."""
    from services.issue_tracker.render import IssueBody
    finding = {'title': 'SQLi in login', 'severity': 'High', 'component_name': 'flask', 'component_version': '2.0.1',
               'description': 'Bad <b>input</b> [x](https://evil.example/x)', 'mitigation': 'Upgrade.',
               'refs': 'https://nvd.nist.gov/vuln/detail/CVE-2026-0001'}
    fields = {'finding_id': 41, 'finding_url': f'{DASHBOARD}/finding/41', 'finding_title': 'SQLi in login',
              'severity': 'High', 'dashboard_url': DASHBOARD, 'site_name': 'Sabotix', 'project_name': 'payments',
              'body': IssueBody.from_finding(finding, 41, DASHBOARD, marker=MARKER), 'issue_type': 'Bug',
              'area_path': None, 'iteration_path': None, 'send_priority': True}
    fields.update(extra)
    return fields


LABELS = ['Vulnerability', 'Security', 'High', 'Status: Open']


class _ServerCase(unittest.TestCase):
    """A fake Azure DevOps Services organization `fabrikam` with three projects: `Payments` (Agile, with area
    `Payments\\Security` and iteration `Payments\\Sprint 1`), `Tasks` (Basic) and `Board` (Scrum)."""

    SERVER = {}

    def setUp(self):
        _quiet_proxies(self)
        from services.integrations import azure_devops_auth
        azure_devops_auth.forget_tokens()
        self.addCleanup(azure_devops_auth.forget_tokens)
        self.server = FakeAzureDevOpsServer(pats=(PAT,), client_secret=CLIENT_SECRET, tenant_id=TENANT_ID,
                                            client_id=CLIENT_ID, **self.SERVER)
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.server.add_project('Payments', process='agile', areas=('Security',), iterations=('Sprint 1',))
        self.server.add_project('Tasks', process='basic')
        self.server.add_project('Board', process='scrum')
        self.connection = _connection(self.server)

    def tracker(self, connection=None, secret=PAT, **kwargs):
        from services.issue_tracker.azure_devops import AzureDevOpsTrackerService
        return AzureDevOpsTrackerService(FakeSettings({SECRET_KEY: secret}), connection=connection or self.connection,
                                         **kwargs)

    def http(self, connection=None):
        from services.integrations import azure_devops_auth
        http = azure_devops_auth.application_http(connection or self.connection, PAT, retries=0)
        self.addCleanup(http.close)
        return http

    def requests_of(self, method, suffix=None):
        return [seen for seen in self.server.seen
                if seen.method == method and (suffix is None or seen.path.endswith(suffix))]

    def created(self, tracker=None, project='Payments', **fields):
        ok, created = (tracker or self.tracker()).create_issue(project, 'SQLi in login', 'ignored',
                                                               labels=LABELS, issue_fields=_fields(**fields))
        self.assertTrue(ok, created)
        return created


# -- the credential -----------------------------------------------------------------------------------------------------

class CredentialTest(_ServerCase):

    def test_a_pat_is_basic_and_every_request_names_the_api_version(self):
        tracker = self.tracker()
        created = self.created(tracker)
        tracker.close_issue('Payments', created['number'])
        tracker.add_comment('Payments', created['number'], 'Closed by the dashboard.')
        self.assertTrue(self.server.seen)
        for seen in self.server.seen:
            with self.subTest(method=seen.method, path=seen.path):
                self.assertEqual(seen.headers.get('authorization'), _basic())
                self.assertTrue(seen.path.startswith('/fabrikam/'), seen.path)
                self.assertIn(seen.query.get('api-version'), ('7.1', '7.1-preview.4'))

    def test_an_entra_service_principal_s_token_is_a_bearer_header(self):
        from services.integrations import azure_devops_auth
        connection = _connection(self.server, auth_kind='entra_secret')
        with patch.object(azure_devops_auth, 'ENTRA_AUTHORITY', self.server.url), \
                self.assertLogs(level='DEBUG') as logs:
            tracker = self.tracker(connection, secret=CLIENT_SECRET)
            created = self.created(tracker)
            ok, state = tracker.get_issue_state('Payments', created['number'])
            self.assertEqual((ok, state['state']), (True, 'opened'))     # INTG-09 follow-up: the answer has detail too
        self.assertEqual(self.server.token_requests_made(), 1, 'one token, kept in the process')
        [token] = list(self.server.tokens)
        boards = [seen for seen in self.server.seen if '/_apis/' in seen.path]
        self.assertTrue(boards)
        self.assertTrue(all(seen.headers.get('authorization') == f'Bearer {token}' for seen in boards))
        joined = '\n'.join(logs.output)
        self.assertNotIn(CLIENT_SECRET, joined)
        self.assertNotIn(token, joined)
        self.assertNotIn(CLIENT_SECRET, repr(tracker))
        self.assertNotIn(CLIENT_SECRET, repr(vars(tracker)))

    def test_no_secret_reaches_a_log_a_repr_or_a_sentence(self):
        self.server.on('POST', '/fabrikam/Payments/_apis/wit/workitems/$Bug', 400,
                       {'message': f'{SECRET_BODY} {PAT} {_basic()}', 'typeKey': 'x'})
        with self.assertLogs(level='DEBUG') as logs:
            ok, result = self.tracker().create_issue('Payments', 'T', 'B', labels=LABELS, issue_fields=_fields())
        self.assertFalse(ok)
        error = result['error']
        self.assertEqual(error.error_class, 'rejected')
        joined = '\n'.join(logs.output)
        self.assertIn(SECRET_BODY, joined, "Azure DevOps' answer is in the log, under the reference")
        self.assertNotIn(PAT, joined)
        self.assertNotIn(_basic()[len('Basic '):], joined)
        self.assertNotIn(SECRET_BODY, error)
        self.assertRegex(error, r'reference [0-9a-f]{12}')
        tracker = self.tracker()
        self.assertNotIn(PAT, repr(tracker))
        self.assertNotIn(PAT, repr(vars(tracker)))

    def test_a_wrong_pat_is_auth_and_no_secret_no_call(self):
        ok, result = self.tracker(secret='wrong-pat-0000000000000000000000').create_issue(
            'Payments', 'T', 'B', issue_fields=_fields())
        self.assertFalse(ok)
        self.assertEqual(result['error'].error_class, 'auth')
        self.server.seen.clear()
        tracker = self.tracker(secret='')
        self.assertFalse(tracker.is_configured())
        ok, result = tracker.create_issue('Payments', 'T', 'B', issue_fields=_fields())
        self.assertEqual((ok, result['error'].error_class), (False, 'not_configured'))
        self.assertEqual(self.server.seen, [])


class ServerVersionTest(_ServerCase):
    """An Azure DevOps Server connection names its own `api-version`; its comments use `<v>-preview.3`."""

    SERVER = {'mode': 'server', 'api_versions': ('7.0',)}

    def test_server_7_0(self):
        tracker = self.tracker(_connection(self.server, edition='self_hosted', api_version='7.0'))
        created = self.created(tracker)
        ok, error = tracker.add_comment('Payments', created['number'], 'Hello')
        self.assertTrue(ok, error)
        [comment] = self.requests_of('POST', '/comments')
        self.assertEqual(comment.query.get('api-version'), '7.0-preview.3')
        self.assertNotIn('format', comment.query)
        self.assertTrue(all(seen.query.get('api-version', '').startswith('7.0') for seen in self.server.seen))


# -- creation -----------------------------------------------------------------------------------------------------------

class CreateTest(_ServerCase):

    def test_the_work_item_carries_the_binding_s_fields_and_an_html_body(self):
        tracker = self.tracker()
        created = self.created(tracker, area_path='Payments\\Security', iteration_path='Payments\\Sprint 1')
        number = created['number']
        self.assertEqual(created['url'], f'{self.server.web_url}/Payments/_workitems/edit/{number}')
        self.assertEqual(created['issue_id'], number)
        [post] = self.requests_of('POST', '/workitems/$Bug')
        self.assertEqual(post.headers.get('content-type'), 'application/json-patch+json')
        fields = self.server.work_item(number)['fields']
        self.assertEqual(fields['System.Title'], 'SQLi in login')
        self.assertEqual(fields['System.Tags'], 'Vulnerability; Security; High; Status: Open')
        self.assertEqual(fields['System.AreaPath'], 'Payments\\Security')
        self.assertEqual(fields['System.IterationPath'], 'Payments\\Sprint 1')
        self.assertEqual(fields['Microsoft.VSTS.Common.Priority'], 2)
        description = fields['System.Description']
        self.assertIn('<h1>SQLi in login</h1>', description)
        self.assertIn('Bad &lt;b&gt;input&lt;/b&gt;', description)
        self.assertEqual(re.findall(r'<a\b[^>]*href="([^"]+)"', description), [f'{DASHBOARD}/finding/41'])
        self.assertTrue(description.rstrip().endswith(f'<p><code>{MARKER}</code></p>'))
        [relation] = self.server.work_item(number)['relations']
        self.assertEqual(relation, {'rel': 'Hyperlink', 'url': f'{DASHBOARD}/finding/41',
                                    'attributes': {'comment': 'Sabotix finding #41'}})

    def test_the_priority_follows_the_severity(self):
        from services.issue_tracker.azure_devops import ADO_PRIORITY_MAP, priority_for
        self.assertEqual(ADO_PRIORITY_MAP, {'Critical': 1, 'High': 2, 'Medium': 3, 'Low': 4, 'Info': 4})
        for severity, expected in (('Critical', 1), ('high', 2), ('Medium', 3), ('Low', 4), ('Info', 4),
                                   ('Unknown', None), (None, None)):
            with self.subTest(severity=severity):
                self.assertEqual(priority_for(severity), expected)
        number = self.created(severity='Critical')['number']
        self.assertEqual(self.server.work_item(number)['fields']['Microsoft.VSTS.Common.Priority'], 1)
        number = self.created(send_priority=False)['number']
        self.assertNotIn('Microsoft.VSTS.Common.Priority', self.server.work_item(number)['fields'])

    def test_tags_are_joined_by_semicolons_once_each_and_without_separators(self):
        from services.issue_tracker.azure_devops import AzureDevOpsTrackerService
        self.assertEqual(AzureDevOpsTrackerService.tags_value(
            ['Vulnerability', 'Security', 'High', 'Status: Open', 'team;a', 'b,c', 'security', ' ', 'x' * 500]),
            'Vulnerability; Security; High; Status: Open; team a; b c; ' + 'x' * 400)
        self.assertIsNone(AzureDevOpsTrackerService.tags_value([]))

    def test_a_basic_project_s_issue_type(self):
        number = self.created(project='Tasks', issue_type='Issue')['number']
        self.assertEqual(self.server.work_item(number)['fields']['System.WorkItemType'], 'Issue')
        self.assertEqual(len(self.requests_of('POST', '/workitems/$Issue')), 1)

    def test_an_edited_markdown_body_is_html_with_the_marker_last(self):
        tracker = self.tracker()
        description = tracker.embed_marker('# Edited\n\n<script>x</script> [evil](https://evil.example/a) and '
                                           f'{DASHBOARD}/finding/41', MARKER)
        ok, created = tracker.create_issue('Payments', 'T', description, issue_fields=_fields(body=None))
        self.assertTrue(ok, created)
        html = self.server.work_item(created['number'])['fields']['System.Description']
        self.assertIn('<h1>Edited</h1>', html)
        self.assertNotIn('<script', html)
        self.assertEqual(re.findall(r'<a\b[^>]*href="([^"]+)"', html), [f'{DASHBOARD}/finding/41'])
        self.assertIn('evil (https://evil.example/a)', html)
        self.assertTrue(html.rstrip().endswith(f'<p><code>{MARKER}</code></p>'))

    def test_the_old_org_project_ref(self):
        tracker = self.tracker()
        created = self.created(tracker, project='fabrikam/Payments')
        self.assertEqual(created['url'], f'{self.server.web_url}/Payments/_workitems/edit/{created["number"]}')
        ok, state = tracker.get_issue_state('Fabrikam/Payments', created['number'])
        self.assertEqual((ok, state['state']), (True, 'opened'))     # INTG-09 follow-up: the answer has detail too
        self.server.seen.clear()
        ok, result = tracker.create_issue('contoso/Payments', 'T', 'B', issue_fields=_fields())
        self.assertFalse(ok)
        self.assertEqual(result['error'].error_class, 'rejected')
        ok, result = tracker.create_issue('Pay\\ments/x/y', 'T', 'B', issue_fields=_fields())
        self.assertFalse(ok)
        self.assertEqual(self.server.seen, [], 'another organization is not asked')


# -- close, reopen, read back (D9) --------------------------------------------------------------------------------------

class CloseReopenTest(_ServerCase):

    def cycle(self, project, work_item_type, closed, reopened):
        tracker = self.tracker()
        number = str(self.server.add_work_item(project, work_item_type=work_item_type))
        self.assertEqual(tracker.close_issue(project, number), (True, ''))
        self.assertEqual(self.server.work_item(number)['fields']['System.State'], closed)
        ok, state = tracker.get_issue_state(project, number)
        self.assertEqual((ok, state['state'], state['detail'].split(' (')[0]), (True, 'closed', closed))
        self.assertEqual(tracker.reopen_issue(project, number), (True, ''))
        self.assertEqual(self.server.work_item(number)['fields']['System.State'], reopened)
        ok, state = tracker.get_issue_state(project, number)
        self.assertEqual((ok, state['state'], state['detail'].split(' (')[0]), (True, 'opened', reopened))
        return tracker

    def test_agile_bug_closed_and_new(self):
        self.cycle('Payments', 'Bug', 'Closed', 'New')
        self.assertEqual(len(self.requests_of('GET', '/workitemtypes/Bug/states')), 1, 'read once per run')

    def test_basic_issue_done_and_to_do(self):
        self.cycle('Tasks', 'Issue', 'Done', 'To Do')

    def test_scrum_bug_done_and_new(self):
        self.cycle('Board', 'Bug', 'Done', 'New')

    def test_resolved_reads_as_closed_and_closing_it_moves_it_to_closed(self):
        tracker = self.tracker()
        number = str(self.server.add_work_item('Payments', state='Resolved'))
        ok, state = tracker.get_issue_state('Payments', number)
        self.assertEqual((ok, state['state'], state['detail'].split(' (')[0]), (True, 'closed', 'Resolved'))
        self.assertEqual(tracker.close_issue('Payments', number), (True, ''))
        self.assertEqual(self.server.work_item(number)['fields']['System.State'], 'Closed')

    def test_a_work_item_already_there_is_left_alone(self):
        tracker = self.tracker()
        closed = str(self.server.add_work_item('Payments', state='Closed'))
        opened = str(self.server.add_work_item('Payments', state='Active'))
        self.assertEqual(tracker.close_issue('Payments', closed), (True, ''))
        self.assertEqual(tracker.reopen_issue('Payments', opened), (True, ''))
        self.assertEqual(self.requests_of('PATCH'), [])

    def test_the_binding_s_state_names_are_used_and_a_refusal_reads_the_states_once_more(self):
        stored = {'type': 'Issue', 'close': 'Closed', 'reopen': 'New', 'closed': ['Closed']}
        tracker = self.tracker(state_names=lambda project, work_item_type: stored)
        number = str(self.server.add_work_item('Tasks', work_item_type='Issue'))
        self.assertEqual(tracker.close_issue('Tasks', number), (True, ''))
        self.assertEqual([seen.json[0]['value'] for seen in self.requests_of('PATCH')], ['Closed', 'Done'])
        self.assertEqual(self.server.work_item(number)['fields']['System.State'], 'Done')

    def test_a_state_the_process_refuses_twice_is_rejected(self):
        number = str(self.server.add_work_item('Payments'))
        self.server.on('PATCH', f'/fabrikam/Payments/_apis/wit/workitems/{number}', 400,
                       {'message': 'TF401320: Rule Error for field State.', 'typeKey': 'RuleValidationException'},
                       times=None)
        ok, error = self.tracker().close_issue('Payments', number)
        self.assertFalse(ok)
        self.assertEqual(error.error_class, 'rejected')
        self.assertEqual(len(self.requests_of('GET', '/workitemtypes/Bug/states')), 2)

    def test_a_deleted_work_item_is_a_404(self):
        ok, error = self.tracker().close_issue('Payments', '999')
        self.assertFalse(ok)
        self.assertEqual(error.status, 404)
        self.assertEqual(self.tracker().target_exists('Payments'), True)
        self.assertEqual(self.tracker().target_exists('Nope'), False)

    def test_the_capabilities(self):
        from services.issue_tracker.azure_devops import AzureDevOpsTrackerService
        self.assertEqual(AzureDevOpsTrackerService.capabilities,
                         frozenset({'reopen', 'labels', 'area_path', 'issue_type', 'priority', 'remote_link',
                                    'read_back', 'marker_lookup', 'batch_read'}))
        self.assertTrue(AzureDevOpsTrackerService.SUPPORTS_MARKER_LOOKUP)
        self.assertTrue(AzureDevOpsTrackerService.SUPPORTS_READ_BACK)
        self.assertFalse(AzureDevOpsTrackerService.SUPPORTS_DUE_DATE)


class CommentTest(_ServerCase):

    def test_a_comment_is_html_through_preview_4(self):
        number = str(self.server.add_work_item('Payments'))
        with patch('services.settings_service.get_dashboard_url', return_value=DASHBOARD):
            ok, error = self.tracker().add_comment(
                'Payments', number, f'**Auto-closed** <img src=x onerror=alert(1)> see {DASHBOARD}/finding/41 '
                                    'and https://evil.example/x')
        self.assertTrue(ok, error)
        [seen] = self.requests_of('POST', '/comments')
        self.assertEqual((seen.query.get('api-version'), seen.query.get('format')), ('7.1-preview.4', 'html'))
        [comment] = self.server.work_item(number)['comments']
        self.assertIn('<strong>Auto-closed</strong>', comment['text'])
        self.assertNotIn('<img', comment['text'])
        self.assertEqual(re.findall(r'<a\b[^>]*href="([^"]+)"', comment['text']), [f'{DASHBOARD}/finding/41'])


# -- recovery -------------------------------------------------------------------------------------------------------

class MarkerSearchTest(_ServerCase):

    def test_the_whole_token_in_the_project_oldest_first(self):
        other = self.server.add_work_item('Payments', description='<p><code>secops-finding:412</code></p>',
                                          created='2026-10-01T10:00:00.000Z')
        second = self.server.add_work_item('Payments', description=f'<p><code>{MARKER}</code></p>',
                                           created='2026-10-02T10:00:00.000Z')
        first = self.server.add_work_item('Payments', description=f'x <p><code>{MARKER}</code></p>',
                                          created='2026-10-01T09:00:00.000Z')
        self.server.add_work_item('Tasks', description=f'<code>{MARKER}</code>')
        ok, found = self.tracker().find_issues_by_marker('Payments', MARKER)
        self.assertTrue(ok, found)
        self.assertEqual([item['number'] for item in found], [str(first), str(second)])
        self.assertNotIn(str(other), [item['number'] for item in found])
        [wiql] = self.requests_of('POST', '/wiql')
        self.assertIn(f"CONTAINS WORDS '{MARKER}'", wiql.json['query'])
        self.assertIn('[System.TeamProject] = @project', wiql.json['query'])
        self.assertEqual(wiql.query.get('$top'), '10')

    def test_nothing_indexed_yet_reads_the_work_items_created_since_the_claim(self):
        number = self.server.add_work_item('Payments', description=f'<p><code>{MARKER}</code></p>')
        self.server.on('POST', '/fabrikam/Payments/_apis/wit/wiql', 200, {'workItems': []})
        ok, found = self.tracker().find_issues_by_marker(
            'Payments', MARKER, created_after=datetime.now(timezone.utc) - timedelta(minutes=5))
        self.assertTrue(ok, found)
        self.assertEqual([item['number'] for item in found], [str(number)])
        self.assertIn('[System.CreatedDate] >=', self.requests_of('POST', '/wiql')[-1].json['query'])

    def test_at_most_ten_searches_per_adapter(self):
        tracker = self.tracker()
        for _ in range(10):
            self.assertTrue(tracker.find_issues_by_marker('Payments', MARKER)[0])
        ok, sentence = tracker.find_issues_by_marker('Payments', MARKER)
        self.assertFalse(ok)
        self.assertIn('10', sentence)
        self.assertEqual(len(self.requests_of('POST', '/wiql')), 10)

    def test_a_marker_that_cannot_be_searched_is_refused(self):
        ok, _sentence = self.tracker().find_issues_by_marker('Payments', "x' OR 1=1")
        self.assertFalse(ok)
        self.assertEqual(self.server.seen, [])


# -- rate limits -------------------------------------------------------------------------------------------------------

class RateLimitTest(_ServerCase):

    def test_a_429_is_rate_limited_with_its_retry_after(self):
        self.server.on('POST', '/fabrikam/Payments/_apis/wit/workitems/$Bug', 429, {'message': SECRET_BODY},
                       headers={'Retry-After': '30'})
        ok, result = self.tracker().create_issue('Payments', 'T', 'B', issue_fields=_fields())
        self.assertFalse(ok)
        error = result['error']
        self.assertEqual((error.error_class, error.retry_after, error.status), ('rate_limited', 30, 429))
        self.assertNotIn(SECRET_BODY, error)

    def test_a_200_with_retry_after_is_kept_for_the_delivery(self):
        self.server.retry_after = 7
        tracker = self.tracker()
        self.created(tracker)
        self.assertEqual(tracker.take_retry_after(), 7)
        self.assertIsNone(tracker.take_retry_after(), 'taken once')

    def test_the_delivery_waits_for_a_200_s_retry_after(self):
        from services.issue_delivery_service import WRITES_PER_MINUTE, PacedTracker, Pacer
        self.assertEqual(WRITES_PER_MINUTE['azure_devops'], 30)
        now = [1000.0]
        slept = []

        def sleep(seconds):
            slept.append(seconds)
            now[0] += seconds
        pacer = Pacer(clock=lambda: now[0], sleep=sleep)
        self.server.retry_after = 5
        paced = PacedTracker(self.tracker(), 'azure_devops', pacer)
        number = str(self.server.add_work_item('Payments'))
        self.assertEqual(paced.close_issue('Payments', number), (True, ''))
        self.assertEqual(slept, [])
        self.assertEqual(paced.reopen_issue('Payments', number), (True, ''))
        self.assertEqual(slept, [5.0], "the next write waits for the answer's Retry-After (more than 2 s)")
        self.assertIsNone(paced.hour_refusal())

    def test_a_long_retry_after_hands_the_connection_s_work_back(self):
        from services.issue_delivery_service import RETRY_AFTER_WAIT_MAX_SECONDS, PacedTracker, Pacer
        now = [1000.0]
        pacer = Pacer(clock=lambda: now[0], sleep=lambda seconds: None)
        self.server.retry_after = RETRY_AFTER_WAIT_MAX_SECONDS + 60
        paced = PacedTracker(self.tracker(), 'azure_devops', pacer)
        number = str(self.server.add_work_item('Payments'))
        self.assertEqual(paced.close_issue('Payments', number), (True, ''))
        refusal = paced.hour_refusal()
        self.assertEqual((refusal.error_class, refusal.retry_after), ('rate_limited', RETRY_AFTER_WAIT_MAX_SECONDS + 60))
        self.server.seen.clear()
        ok, error = paced.reopen_issue('Payments', number)
        self.assertEqual((ok, error.error_class), (False, 'rate_limited'))
        self.assertEqual(self.server.seen, [], 'nothing is sent while the connection waits')


# -- validation (plan §3.2) ---------------------------------------------------------------------------------------------

class ValidationTest(_ServerCase):

    def validate(self, ref='Payments', **fields):
        from services.issue_binding_service import validate_target
        return validate_target(self.connection, ref, http=self.http(), fields=fields)

    def test_an_agile_project_defaults_to_bug_with_its_state_names(self):
        validation = self.validate(area_path='Payments\\Security', iteration_path='Payments\\Sprint 1')
        self.assertTrue(validation.ok, validation)
        self.assertEqual((validation.external_id, validation.name), (self.server.projects['Payments']['id'],
                                                                    'Payments'))
        choices = validation.choices
        self.assertEqual(choices['issue_type'], 'Bug')
        self.assertIn('Bug', choices['work_item_types'])
        self.assertEqual(choices['ado'], {'type': 'Bug', 'close': 'Closed', 'reopen': 'New',
                                          'closed': ['Resolved', 'Closed', 'Removed'], 'done': ['Closed', 'Removed'],
                                          'priority': True})
        facts = dict(validation.facts)
        self.assertEqual(facts['work_item_type'], 'Bug')
        self.assertEqual(facts['ado_states'], 'Close: Closed · Reopen: New')
        self.assertEqual(validation.warnings, ())
        [checked] = self.server.validated
        self.assertEqual(checked['fields']['System.AreaPath'], 'Payments\\Security')
        self.assertEqual(self.server.work_items, {}, 'validateOnly creates nothing')
        self.assertEqual(self.requests_of('POST', '/workitems/$Bug')[0].query.get('validateOnly'), 'true')

    def test_a_basic_project_defaults_to_issue_and_warns_without_an_area_path(self):
        validation = self.validate('Tasks')
        self.assertTrue(validation.ok, validation)
        self.assertEqual(validation.choices['issue_type'], 'Issue')
        self.assertEqual(validation.choices['ado']['close'], 'Done')
        self.assertEqual(validation.choices['ado']['reopen'], 'To Do')
        self.assertEqual(validation.warnings, ('no_area_path',))

    def test_validate_only_refuses_an_area_path(self):
        validation = self.validate(area_path='Payments\\Nowhere')
        self.assertTrue(validation.blocking)
        self.assertEqual((validation.error_class, validation.reason), ('rejected', 'area_path_invalid'))
        validation = self.validate(area_path='Payments\\Security', iteration_path='Payments\\Sprint 9')
        self.assertEqual((validation.error_class, validation.reason), ('rejected', 'iteration_path_invalid'))
        self.assertEqual(self.server.work_items, {})

    def test_a_type_the_project_does_not_have_is_refused(self):
        validation = self.validate('Tasks', issue_type='Bug')
        self.assertTrue(validation.blocking)
        self.assertEqual(validation.reason, 'work_item_type_missing')

    def test_a_missing_project_is_target_missing(self):
        validation = self.validate('Nope')
        self.assertEqual((validation.error_class, validation.status), ('target_missing', 404))
        self.assertTrue(validation.blocking)

    def test_a_type_without_priority_drops_it_with_a_warning(self):
        self.server.add_project('Plain', process='agile', priority=False)
        validation = self.validate('Plain')
        self.assertTrue(validation.ok, validation)
        self.assertIn('priority_not_in_type', validation.warnings)
        self.assertFalse(validation.choices['ado']['priority'])
        self.assertEqual(len(self.server.validated), 1)


# -- the legacy AZURE_DEVOPS_TOKEN path -----------------------------------------------------------------------------------

class LegacyTest(unittest.TestCase):
    """Links without a saved connection (`connection_id` NULL) keep `AZURE_DEVOPS_TOKEN`: urllib through
    `no_redirect.urlopen`, `https://dev.azure.com/<org>/<project>`, Basic `:<token>`, `api-version=7.1`."""

    def tracker(self, token='ado-legacy-token'):
        from services.issue_tracker.azure_devops import AzureDevOpsTrackerService
        return AzureDevOpsTrackerService(settings_service=FakeSettings({'AZURE_DEVOPS_TOKEN': token}))

    def test_create_close_comment_and_reopen(self):
        http = FakeUrlopen([(200, {'id': 7}), (200, {'id': 7}), (200, {'id': 1}),
                            (400, {'message': 'TF401320: Rule Error for field State.'})]).install(self)
        tracker = self.tracker()
        ok, created = tracker.create_issue('fabrikam/Payments', 'T', 'Body\n\nsecops-finding:7', labels=LABELS,
                                           issue_fields=_fields(issue_type=None, body=None, finding_id=7,
                                                                finding_url=f'{DASHBOARD}/finding/7'))
        self.assertTrue(ok, created)
        self.assertEqual(created['url'], 'https://dev.azure.com/fabrikam/Payments/_workitems/edit/7')
        self.assertEqual(tracker.close_issue('fabrikam/Payments', '7'), (True, ''))
        self.assertEqual(tracker.add_comment('fabrikam/Payments', '7', 'Closed.'), (True, ''))
        ok, error = tracker.reopen_issue('fabrikam/Payments', '7')
        self.assertFalse(ok)
        self.assertEqual(error.error_class, 'unsupported')
        create, close, comment, reopen = http.requests
        self.assertEqual((create['method'], create['url']),
                         ('POST', 'https://dev.azure.com/fabrikam/Payments/_apis/wit/workitems/$Bug?api-version=7.1'))
        ops = {op['path']: op['value'] for op in create['json']}
        self.assertTrue(ops['/fields/System.Description'].endswith('<p><code>secops-finding:7</code></p>'))
        self.assertEqual(ops['/fields/System.Tags'], 'Vulnerability; Security; High; Status: Open')
        self.assertNotIn('/fields/System.AreaPath', ops)
        self.assertEqual(close['json'], [{'op': 'add', 'path': '/fields/System.State', 'value': 'Resolved'}])
        self.assertEqual(comment['url'], 'https://dev.azure.com/fabrikam/Payments/_apis/wit/workitems/7/comments'
                                         '?format=html&api-version=7.1-preview.4')
        self.assertEqual(reopen['json'], [{'op': 'add', 'path': '/fields/System.State', 'value': 'New'}])
        self.assertIsNone(tracker.connection_id)
        self.assertEqual(tracker.connection_key, 'azure_devops')

    def test_read_back_keeps_today_s_closed_states(self):
        FakeUrlopen([(200, {'fields': {'System.State': 'Done'}}),
                     (200, {'fields': {'System.State': 'Active'}})]).install(self)
        tracker = self.tracker()
        ok, state = tracker.get_issue_state('fabrikam/Payments', '7')
        self.assertEqual((ok, state['state'], state['detail']), (True, 'closed', 'Done'))
        ok, state = tracker.get_issue_state('fabrikam/Payments', '7')
        self.assertEqual((ok, state['state'], state['detail']), (True, 'opened', 'Active'))

    def test_no_token_no_call(self):
        http = FakeUrlopen([]).install(self)
        tracker = self.tracker(token='')
        self.assertFalse(tracker.is_configured())
        self.assertEqual(http.requests, [])


# -- with a database ------------------------------------------------------------------------------------------------------

class _BoundCase(PartCCase):
    """A saved Azure DevOps connection (PAT, Issues on) to the fake server, and a project."""

    def setUp(self):
        super().setUp()
        _quiet_proxies(self)
        self.server = FakeAzureDevOpsServer(pats=(PAT,))
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.server.add_project('Payments', process='agile', areas=('Security',))
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.ado = self.make_connection()
        self.ensure_project()

    def make_connection(self, *, issues=True, enabled=True, host='127.0.0.1', web_url=None):
        from models.native import NativeIntegrationConnection
        from services.integrations.connections import secret_key_for
        row = NativeIntegrationConnection(provider='azure_devops', edition='cloud', name=f'Fabrikam {host}',
                                          web_url=web_url or self.server.web_url, host=host, auth_kind='basic_pat',
                                          enabled=enabled, issues_enabled=issues, scm_enabled=False)
        self.db.session.add(row)
        self.db.session.flush()
        row.secret_setting_key = secret_key_for(row.id)
        self.db.session.commit()
        self.settings.set(row.secret_setting_key, PAT)
        return row


class BoundAzureBoardsTest(_BoundCase):

    def test_an_azure_devops_connection_with_issues_on_can_be_bound(self):
        from services.issue_binding_service import connection_choices, takes_issues
        from services.issue_tracker.registry import CONNECTION_TRACKERS, get_tracker
        self.assertIn('azure_devops', CONNECTION_TRACKERS)
        self.assertTrue(takes_issues(self.ado))
        self.assertIn((self.ado, True), connection_choices())
        tracker = get_tracker('azure_devops', connection_id=self.ado.id)
        self.assertEqual((tracker.connection_id, tracker.connection_key), (self.ado.id, f'azure_devops#{self.ado.id}'))

    def test_a_saved_connection_with_issues_on_replaces_the_virtual_one(self):
        from services.integrations import connections
        with patch.dict(os.environ, {'AZURE_DEVOPS_TOKEN': 'ado-legacy-token'}):
            self.assertIn('azure_devops', [c.provider for c in connections.legacy_virtual_connections()])
            row = self.make_connection(issues=False, host='dev.azure.com', web_url='https://dev.azure.com/fabrikam')
            self.assertIn('azure_devops', [c.provider for c in connections.legacy_virtual_connections()],
                          'Issues off: the virtual connection still serves Boards')
            row.issues_enabled = True
            self.db.session.commit()
            self.assertNotIn('azure_devops', [c.provider for c in connections.legacy_virtual_connections()])
            self.assertIn('AZURE_DEVOPS_TOKEN', connections.legacy_shadowed_keys())

    def test_save_keeps_the_type_the_paths_and_the_state_names(self):
        from services.issue_binding_service import save_binding
        binding, validation, created = save_binding(
            self.project_id, self.ado.id, 'Payments', labels='team-a',
            ado={'issue_type': None, 'area_path': 'Payments\\Security', 'iteration_path': None})
        self.assertTrue(created and validation.ok, validation)
        self.assertEqual((binding.issue_type, binding.area_path, binding.iteration_path, binding.labels),
                         ('Bug', 'Payments\\Security', None, 'team-a'))
        self.assertEqual(binding.state_names['azure_devops']['close'], 'Closed')
        self.assertEqual((binding.target_external_id, binding.target_name),
                         (self.server.projects['Payments']['id'], 'Payments'))
        self.assertIsNone(binding.issue_type_id)

    def test_a_refused_area_path_is_not_saved(self):
        from services.issue_binding_service import BindingRefused, binding_for, save_binding
        with self.assertRaises(BindingRefused) as refused:
            save_binding(self.project_id, self.ado.id, 'Payments',
                         ado={'issue_type': None, 'area_path': 'Payments\\Nowhere', 'iteration_path': None})
        self.db.session.rollback()
        self.assertEqual(refused.exception.validation.reason, 'area_path_invalid')
        self.assertIsNone(binding_for(self.project_id))

    def test_a_bound_project_s_work_item_carries_the_binding_and_names_the_connection(self):
        from models.native import NativeIssueTrackerBinding
        from services.issue_creation_service import CREATED, create_issue_for_finding
        self.use_fake_findings_service()
        self.db.session.add(NativeIssueTrackerBinding(
            project_id=self.project_id, connection_id=self.ado.id, target_ref='Payments', enabled=True,
            issue_type='Bug', area_path='Payments\\Security', labels='team-a',
            state_names={'azure_devops': {'type': 'Bug', 'close': 'Closed', 'reopen': 'New',
                                          'closed': ['Resolved', 'Closed', 'Removed'], 'priority': True}}))
        self.db.session.commit()
        fid = self.finding()
        outcome = create_issue_for_finding(fid, 'Payments', 'azure_devops', dashboard_url=DASHBOARD)
        self.assertEqual(outcome.status, CREATED, outcome)
        link = self.link_of(fid)
        self.assertEqual((link.tracker_type, link.tracker_project_ref, link.connection_id),
                         ('azure_devops', 'Payments', self.ado.id))
        item = self.server.work_item(link.issue_number)
        self.assertEqual(link.issue_url, f'{self.server.web_url}/Payments/_workitems/edit/{link.issue_number}')
        fields = item['fields']
        self.assertEqual(fields['System.Tags'], 'Vulnerability; Security; High; Status: Open; team-a')
        self.assertEqual(fields['System.AreaPath'], 'Payments\\Security')
        self.assertEqual(fields['Microsoft.VSTS.Common.Priority'], 2)
        self.assertTrue(fields['System.Description'].rstrip().endswith(f'<p><code>secops-finding:{fid}</code></p>'))
        self.assertEqual(item['relations'][0]['url'], f'{DASHBOARD}/finding/{fid}')

    def test_the_sync_closes_and_reopens_by_state_name(self):
        from models.dashboard import IssueLink
        from services.issue_sync_service import SYNC_CLOSED, SYNC_REOPENED, sync_single_finding
        self.use_fake_findings_service()
        fixed = self.finding('fixed', mitigated=True)
        number = str(self.server.add_work_item('Payments'))
        self.db.session.add(IssueLink(finding_id=fixed, tracker_type='azure_devops', issue_number=number,
                                      tracker_project_ref='Payments', status='opened', link_state='linked',
                                      connection_id=self.ado.id))
        self.db.session.commit()
        self.assertEqual(sync_single_finding(self.app, fixed), SYNC_CLOSED)
        self.assertEqual(self.server.work_item(number)['fields']['System.State'], 'Closed')

        again = self.finding('active again')
        reopened = str(self.server.add_work_item('Payments', state='Closed'))
        self.db.session.add(IssueLink(finding_id=again, tracker_type='azure_devops', issue_number=reopened,
                                      tracker_project_ref='Payments', status='closed', link_state='linked',
                                      connection_id=self.ado.id, closed_at=datetime.now(timezone.utc)))
        self.db.session.commit()
        self.assertEqual(sync_single_finding(self.app, again), SYNC_REOPENED)
        self.assertEqual(self.server.work_item(reopened)['fields']['System.State'], 'New')
        self.assertIsNone(self.link_of(again).last_error_class, 'a reopen is no longer "unsupported" on Boards')

    def test_a_disabled_connection_answers_not_configured_and_calls_nobody(self):
        from services.issue_tracker.registry import get_tracker
        self.ado.issues_enabled = False
        self.db.session.commit()
        tracker = get_tracker('azure_devops', connection_id=self.ado.id)
        self.assertEqual(tracker.close_issue('Payments', '1')[1].error_class, 'not_configured')
        self.assertEqual(self.server.seen, [])

    def test_the_connected_features_row_names_the_connection(self):
        from services.outbound_registry import BY_KEY, evaluate
        row = next(r for r in evaluate() if r['key'] == 'azure_devops')
        self.assertEqual(row['state'], 'on')
        self.assertIn(f'127.0.0.1:{self.server.port}/fabrikam', row['destination'])
        self.assertIn('services/issue_tracker/azure_devops.py:AzureDevOpsTrackerService._send', BY_KEY['azure_devops'].callers)
        self.assertIn('services/integrations/http.py:IntegrationHttp._new_session', BY_KEY['azure_devops'].callers)

    def test_a_stale_claim_is_recovered_by_its_marker(self):
        from models.dashboard import IssueLink, LINK_CREATING
        from services.issue_creation_service import CLAIM_RECOVERED, recover_claim
        self.use_fake_findings_service()
        fid = self.finding()
        number = self.server.add_work_item('Payments', description=f'<p><code>secops-finding:{fid}</code></p>')
        link = IssueLink(finding_id=fid, tracker_type='azure_devops', tracker_project_ref='Payments',
                         link_state=LINK_CREATING, status='opened', connection_id=self.ado.id,
                         created_at=datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=1))
        self.db.session.add(link)
        self.db.session.commit()
        self.assertEqual(recover_claim(link), CLAIM_RECOVERED)
        self.assertEqual(self.link_of(fid).issue_number, str(number))


if __name__ == '__main__':
    logging.basicConfig()
    unittest.main()
