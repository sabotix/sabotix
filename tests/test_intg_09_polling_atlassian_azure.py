"""INTG-09 part A2: the tracker poll's batch readers for Jira and Azure Boards.

Part A1 gave the poll its change lane (the provider's batch read) for GitLab and GitHub; Jira and Azure Boards were read
by the verification lane alone, five links a poll. This part adds their batch reads, through the existing adapters and
their `IntegrationHttp` (no redirect is followed, nothing is sent to another host):

- **Jira Cloud:** `POST /rest/api/3/issue/bulkfetch`, up to 100 keys a request, only the fields the state model reads
  (`status`, `resolution`, `resolutiondate`, `statuscategorychangedate`). Closed is the Done status category, the
  rule `get_issue_state` already had; the detail is the status name with the resolution; a key Jira does not answer
  for is left out (the verification lane settles it); a moved or renamed issue answers under its new key and the link
  follows its project.
- **Jira Data Center:** `POST /rest/api/2/search` with `key in ("SEC-1", ...)`, 100 keys, paged by `startAt`; an
  unknown key makes Jira refuse the whole query, so the key it names is dropped and the query sent again (at most
  `BATCH_UNKNOWN_RETRIES` times).
- **Azure Boards:** `POST _apis/wit/workitemsbatch`, organization-level, up to 200 ids, `errorPolicy: Omit` (a deleted
  work item is a `null`, left out); the closed rule is the type's state categories (`Resolved`, `Completed`, `Removed`),
  so the type's states are read once per type and run (the binding's names first).
- **Common:** the adapter reports how many requests the call took (`last_batch_requests`; Data Center's pages, its
  retries and Azure's state reads count), the poll spends them from the connection's hourly budget and stops asking
  when it is spent; a 401 pauses the connection until the end of its hour, a 429 for `Retry-After`; every key and id
  is validated before it goes into a body or a JQL string, and one that is not valid never reaches a request.

Against the Jira-shaped and Azure DevOps-shaped servers on 127.0.0.1 (`tests/integrations/fake_jira.py`,
`fake_azure_devops.py`). Nothing here reaches another host.
"""
import json
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import test_intg_09_polling as base  # noqa: E402
from tests.integrations.fake_azure_devops import FakeAzureDevOpsServer  # noqa: E402
from tests.integrations.fake_jira import FakeJiraServer  # noqa: E402
from tests.intg02c_support import FakeSettings  # noqa: E402

JIRA_EMAIL = 'poll-bot@example.com'
JIRA_TOKEN = 'ATATT3xFfGF0INTG09A2FAKETOKEN0000000000aaaaaaaaaaaa'
JIRA_PAT = 'NjE2ODQyNzk4MjE0OklOVEcwOUEyUEFUMDAwMDAwMDAwMDAw'
ADO_PAT = 'INTG09A2PersonalAccessToken0123456789abcdefghijklmnopqrstuvwxyzABCDEFGAZDOq7Zt'
CLOUD_KEY, DC_KEY, ADO_KEY = ('INTEGRATION_CONNECTION_91_SECRET', 'INTEGRATION_CONNECTION_92_SECRET',
                              'INTEGRATION_CONNECTION_93_SECRET')
BATCH_FIELDS = ['status', 'resolution', 'resolutiondate', 'statuscategorychangedate']
ADO_FIELDS = ['System.State', 'System.Reason', 'System.WorkItemType', 'Microsoft.VSTS.Common.StateChangeDate']


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _cloud_connection(server):
    return SimpleNamespace(provider='jira', id=91, key='91', edition='cloud', web_url=server.url, api_url=None,
                           effective_api_url=server.api_url, auth_kind='basic_email_token', username=JIRA_EMAIL,
                           ca_bundle_pem=None, legacy=False, secret_setting_key=CLOUD_KEY, name='Acme Jira',
                           host='127.0.0.1', enabled=True, issues_enabled=True, scm_enabled=False)


def _dc_connection(server):
    return SimpleNamespace(provider='jira', id=92, key='92', edition='self_hosted', web_url=server.web_url,
                           api_url=None, effective_api_url=server.api_url, auth_kind='pat', username=None,
                           ca_bundle_pem=None, legacy=False, secret_setting_key=DC_KEY, name='Corp Jira',
                           host='127.0.0.1', enabled=True, issues_enabled=True, scm_enabled=False)


def _ado_connection(server):
    return SimpleNamespace(provider='azure_devops', id=93, key='93', edition='cloud', web_url=server.web_url,
                           api_url=None, effective_api_url=server.web_url, auth_kind='basic_pat', tenant_id=None,
                           app_id=None, api_version=None, ca_bundle_pem=None, legacy=False,
                           secret_setting_key=ADO_KEY, name='Fabrikam', host='127.0.0.1', enabled=True,
                           issues_enabled=True, scm_enabled=False, updated_at=None)


def _jira(connection, secret):
    from services.issue_tracker.jira import JiraTrackerService
    return JiraTrackerService(FakeSettings({connection.secret_setting_key: secret}), connection=connection)


def _ado(connection, secret=ADO_PAT):
    from services.issue_tracker.azure_devops import AzureDevOpsTrackerService
    return AzureDevOpsTrackerService(FakeSettings({connection.secret_setting_key: secret}), connection=connection)


# -- Jira Cloud: bulkfetch ---------------------------------------------------------------------------------------------

class JiraCloudBatchTest(unittest.TestCase):

    def setUp(self):
        base._quiet_proxies(self)
        self.server = FakeJiraServer(accounts={JIRA_EMAIL: JIRA_TOKEN})
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.server.add_project('SEC')
        self.connection = _cloud_connection(self.server)
        self.tracker = _jira(self.connection, JIRA_TOKEN)

    def posts(self):
        return [seen for seen in self.server.seen if seen.method == 'POST']

    def test_the_capability_and_the_contract(self):
        self.assertIn('batch_read', self.tracker.capabilities)
        self.assertNotIn('since_read', self.tracker.capabilities)

    def test_one_bulkfetch_answers_up_to_a_hundred_keys_with_the_fields_the_state_model_reads(self):
        todo = self.server.add_issue('SEC', changed='2026-10-01T08:00:00.000+0000')
        done = self.server.add_issue('SEC')
        self.server.close_directly(done, resolution='Won\'t Fix', at='2026-10-03T14:12:00.000+0000')
        review = self.server.add_issue('SEC', status='In Review')

        ok, states = self.tracker.get_issue_states('SEC', [todo, done, review])

        self.assertTrue(ok, states)
        (post,) = self.posts()
        self.assertEqual(post.path, '/rest/api/3/issue/bulkfetch')
        self.assertEqual(json.loads(post.body), {'issueIdsOrKeys': [todo, done, review], 'fields': BATCH_FIELDS})
        self.assertEqual(self.tracker.last_batch_requests, 1)
        self.assertEqual(states[todo], {'state': 'opened', 'detail': 'To Do',
                                        'changed_at': '2026-10-01T08:00:00.000+0000', 'moved_to': None})
        self.assertEqual((states[done]['state'], states[done]['detail'], states[done]['changed_at']),
                         ('closed', "Done (Won't Fix)", '2026-10-03T14:12:00.000+0000'))
        self.assertEqual((states[review]['state'], states[review]['detail']), ('opened', 'In Review'),
                         'a status of any category but Done is open, whatever the workflow names it')

    def test_a_closed_issue_without_a_resolution_date_uses_the_status_category_change_date(self):
        done = self.server.add_issue('SEC', status='Done', changed='2026-10-02T09:30:00.000+0000')
        ok, states = self.tracker.get_issue_states('SEC', [done])
        self.assertTrue(ok, states)
        self.assertEqual((states[done]['state'], states[done]['detail'], states[done]['changed_at']),
                         ('closed', 'Done', '2026-10-02T09:30:00.000+0000'))

    def test_a_key_jira_does_not_answer_for_is_absent_and_the_rest_are_read(self):
        present = self.server.add_issue('SEC')
        ok, states = self.tracker.get_issue_states('SEC', [present, 'SEC-999', 'GONE-1'])
        self.assertTrue(ok, states)
        self.assertEqual(list(states), [present])
        self.assertEqual(len(self.posts()), 1)

    def test_a_moved_issue_answers_under_its_new_key_and_the_link_follows_its_project(self):
        moved = self.server.add_issue('SEC')
        other = self.server.add_issue('SEC')
        self.server.add_project('NEW')
        new_key = self.server.move_issue(moved, 'NEW-7')

        ok, states = self.tracker.get_issue_states('SEC', [moved, other])

        self.assertTrue(ok, states)
        self.assertEqual(set(states), {moved, other}, 'the answer is keyed by the key we asked for')
        self.assertEqual((states[moved]['state'], states[moved]['moved_to']), ('opened', 'NEW'))
        self.assertIsNone(states[other]['moved_to'])
        self.assertEqual(new_key, 'NEW-7')

    def test_two_moved_issues_cannot_be_told_apart_and_are_left_to_the_verification_lane(self):
        first, second = self.server.add_issue('SEC'), self.server.add_issue('SEC')
        self.server.move_issue(first, 'NEW-1')
        self.server.move_issue(second, 'NEW-2')
        ok, states = self.tracker.get_issue_states('SEC', [first, second])
        self.assertTrue(ok, states)
        self.assertEqual(states, {}, 'the pairing is ambiguous, so neither is guessed')

    def test_more_than_a_hundred_keys_are_sent_in_requests_of_a_hundred(self):
        keys = [self.server.add_issue('SEC') for _ in range(150)]
        ok, states = self.tracker.get_issue_states('SEC', keys)
        self.assertTrue(ok, states)
        self.assertEqual(len(states), 150)
        sizes = [len(json.loads(post.body)['issueIdsOrKeys']) for post in self.posts()]
        self.assertEqual(sizes, [100, 50])
        self.assertEqual(self.tracker.last_batch_requests, 2)

    def test_max_requests_stops_the_calls_and_what_was_not_asked_is_absent(self):
        keys = [self.server.add_issue('SEC') for _ in range(150)]
        ok, states = self.tracker.get_issue_states('SEC', keys, max_requests=1)
        self.assertTrue(ok, states)
        self.assertEqual((len(self.posts()), len(states), self.tracker.last_batch_requests), (1, 100, 1))
        self.assertEqual(set(states), set(keys[:100]))

    def test_a_key_that_is_not_a_jira_issue_key_never_reaches_a_request(self):
        good = self.server.add_issue('SEC')
        hostile = ['SEC-1"); DROP', 'sec-1', 'SEC-1 OR project = X', 'SEC-١٢', '', ' ', 'SEC-', '12', '../SEC-1',
                   'SEC-1\nSEC-2', None]
        ok, states = self.tracker.get_issue_states('SEC', hostile + [good])
        self.assertTrue(ok, states)
        self.assertEqual(list(states), [good])
        (post,) = self.posts()
        self.assertEqual(json.loads(post.body)['issueIdsOrKeys'], [good])

    def test_no_valid_key_means_no_request(self):
        ok, states = self.tracker.get_issue_states('SEC', ['nope', 'SEC-1"', ''])
        self.assertEqual((ok, states, self.tracker.last_batch_requests), (True, {}, 0))
        self.assertEqual(self.server.seen, [])

    def test_a_rejected_credential_is_an_auth_failure_after_one_request(self):
        from services.issue_tracker.errors import AUTH, error_class_of
        self.server.accounts[JIRA_EMAIL] = 'another'
        ok, failure = self.tracker.get_issue_states('SEC', ['SEC-1'])
        self.assertFalse(ok)
        self.assertEqual(error_class_of(failure), AUTH)
        self.assertEqual(self.tracker.last_batch_requests, 1)
        self.assertNotIn(JIRA_TOKEN, str(failure))

    def test_a_rate_limit_keeps_its_retry_after(self):
        from services.issue_tracker.errors import RATE_LIMITED, error_class_of, retry_after_of
        self.server.on('POST', '/rest/api/3/issue/bulkfetch', 429, {'errorMessages': ['slow down'], 'errors': {}},
                       headers={'Retry-After': '45'})
        ok, failure = self.tracker.get_issue_states('SEC', ['SEC-1'])
        self.assertFalse(ok)
        self.assertEqual((error_class_of(failure), retry_after_of(failure)), (RATE_LIMITED, 45))

    def test_an_unavailable_adapter_calls_nobody(self):
        from services.issue_tracker.errors import not_configured
        from services.issue_tracker.jira import JiraTrackerService
        tracker = JiraTrackerService(FakeSettings({}), unavailable=not_configured('no connection'))
        ok, failure = tracker.get_issue_states('SEC', ['SEC-1'])
        self.assertFalse(ok)
        self.assertEqual(tracker.last_batch_requests, 0)
        self.assertEqual(self.server.seen, [])

    def test_a_redirect_is_not_followed_with_the_credential(self):
        self.server.on('POST', '/rest/api/3/issue/bulkfetch', 302, None,
                       headers={'Location': 'https://evil.example.com/steal'})
        ok, failure = self.tracker.get_issue_states('SEC', ['SEC-1'])
        self.assertFalse(ok)
        self.assertEqual(len(self.posts()), 1, 'the redirect target was not requested')


# -- Jira Data Center: search key in ----------------------------------------------------------------------------------

class JiraDataCenterBatchTest(unittest.TestCase):

    def setUp(self, **server_options):
        base._quiet_proxies(self)
        self.server = FakeJiraServer(mode='data_center', context_path='/jira', pats=(JIRA_PAT,), **server_options)
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.server.add_project('SEC')
        self.connection = _dc_connection(self.server)
        self.tracker = _jira(self.connection, JIRA_PAT)

    def searches(self):
        return [seen for seen in self.server.seen if seen.method == 'POST' and seen.path == '/jira/rest/api/2/search']

    def test_one_search_by_key_with_the_fields_the_state_model_reads(self):
        todo = self.server.add_issue('SEC')
        done = self.server.add_issue('SEC')
        self.server.close_directly(done, resolution='Fixed')

        ok, states = self.tracker.get_issue_states('SEC', [todo, done])

        self.assertTrue(ok, states)
        (search,) = self.searches()
        payload = json.loads(search.body)
        self.assertEqual(payload, {'jql': f'key in ("{todo}", "{done}")', 'fields': BATCH_FIELDS, 'maxResults': 100,
                                   'startAt': 0})
        self.assertEqual([seen.path for seen in self.server.seen if seen.path.endswith('bulkfetch')], [],
                         'Data Center has no bulkfetch')
        self.assertEqual(self.tracker.last_batch_requests, 1)
        self.assertEqual((states[todo]['state'], states[todo]['detail']), ('opened', 'To Do'))
        self.assertEqual((states[done]['state'], states[done]['detail']), ('closed', 'Done (Fixed)'))

    def test_a_search_answer_in_pages_is_read_to_the_end_and_every_page_is_a_request(self):
        self.server.search_page_cap = 2
        keys = [self.server.add_issue('SEC') for _ in range(5)]
        ok, states = self.tracker.get_issue_states('SEC', keys)
        self.assertTrue(ok, states)
        self.assertEqual(set(states), set(keys))
        self.assertEqual([json.loads(s.body)['startAt'] for s in self.searches()], [0, 2, 4])
        self.assertEqual(self.tracker.last_batch_requests, 3)

    def test_the_pages_stop_at_max_requests(self):
        self.server.search_page_cap = 2
        keys = [self.server.add_issue('SEC') for _ in range(5)]
        ok, states = self.tracker.get_issue_states('SEC', keys, max_requests=2)
        self.assertTrue(ok, states)
        self.assertEqual((len(self.searches()), len(states)), (2, 4))
        self.assertEqual(self.tracker.last_batch_requests, 2)

    def test_more_than_a_hundred_keys_are_searched_in_chunks_of_a_hundred(self):
        keys = [self.server.add_issue('SEC') for _ in range(130)]
        ok, states = self.tracker.get_issue_states('SEC', keys)
        self.assertTrue(ok, states)
        self.assertEqual(len(states), 130)
        jqls = [json.loads(s.body)['jql'] for s in self.searches()]
        self.assertEqual([jql.count('SEC-') for jql in jqls], [100, 30])

    def test_an_unknown_key_is_dropped_from_the_query_and_the_query_sent_again(self):
        keys = [self.server.add_issue('SEC') for _ in range(3)]
        ok, states = self.tracker.get_issue_states('SEC', [keys[0], 'SEC-998', keys[1], keys[2]])
        self.assertTrue(ok, states)
        self.assertEqual(set(states), set(keys))
        jqls = [json.loads(s.body)['jql'] for s in self.searches()]
        self.assertEqual(len(jqls), 2)
        self.assertIn('SEC-998', jqls[0])
        self.assertNotIn('SEC-998', jqls[1])
        self.assertEqual(self.tracker.last_batch_requests, 2)

    def test_the_resends_are_bounded_and_then_the_chunk_is_a_failure_for_the_poll_to_verify(self):
        from services.issue_tracker.errors import REJECTED, error_class_of
        from services.issue_tracker.jira import BATCH_UNKNOWN_RETRIES
        present = self.server.add_issue('SEC')
        unknown = [f'SEC-{900 + n}' for n in range(BATCH_UNKNOWN_RETRIES + 2)]
        ok, failure = self.tracker.get_issue_states('SEC', unknown + [present])
        self.assertFalse(ok)
        self.assertEqual(error_class_of(failure), REJECTED)
        self.assertEqual(len(self.searches()), BATCH_UNKNOWN_RETRIES + 1)
        self.assertEqual(self.tracker.last_batch_requests, BATCH_UNKNOWN_RETRIES + 1)

    def test_a_400_that_names_no_key_of_ours_is_a_failure_and_is_not_sent_again(self):
        from services.issue_tracker.errors import REJECTED, error_class_of
        key = self.server.add_issue('SEC')
        self.server.on('POST', '/jira/rest/api/2/search', 400, {'errorMessages': ['Something else is wrong.'],
                                                               'errors': {}})
        ok, failure = self.tracker.get_issue_states('SEC', [key])
        self.assertFalse(ok)
        self.assertEqual(error_class_of(failure), REJECTED)
        self.assertEqual(len(self.searches()), 1)

    def test_a_key_in_the_error_that_we_did_not_ask_for_is_not_trusted(self):
        key = self.server.add_issue('SEC')
        self.server.on('POST', '/jira/rest/api/2/search', 400,
                       {'errorMessages': ["An issue with key 'OTHER-1' does not exist for field 'key'."], 'errors': {}})
        ok, failure = self.tracker.get_issue_states('SEC', [key])
        self.assertFalse(ok)
        self.assertEqual(len(self.searches()), 1)

    def test_a_key_that_is_not_a_jira_issue_key_never_reaches_the_jql(self):
        good = self.server.add_issue('SEC')
        hostile = ['SEC-1") OR project = "X', 'SEC-1)', 'sec-1', 'SEC-١', 'SEC-1\n', '"', '', None, 'SEC-1 --']
        ok, states = self.tracker.get_issue_states('SEC', hostile + [good])
        self.assertTrue(ok, states)
        (search,) = self.searches()
        self.assertEqual(json.loads(search.body)['jql'], f'key in ("{good}")')

    def test_a_rejected_credential_and_a_rate_limit(self):
        from services.issue_tracker.errors import AUTH, RATE_LIMITED, error_class_of, retry_after_of
        self.server.on('POST', '/jira/rest/api/2/search', 429, {'errorMessages': ['slow'], 'errors': {}},
                       headers={'Retry-After': '30'})
        ok, failure = self.tracker.get_issue_states('SEC', ['SEC-1'])
        self.assertEqual((ok, error_class_of(failure), retry_after_of(failure)), (False, RATE_LIMITED, 30))
        self.server.pats.clear()
        ok, failure = self.tracker.get_issue_states('SEC', ['SEC-1'])
        self.assertEqual((ok, error_class_of(failure)), (False, AUTH))
        self.assertEqual(self.tracker.last_batch_requests, 1)


# -- Azure Boards: workitemsbatch --------------------------------------------------------------------------------------

class AzureBatchTest(unittest.TestCase):

    def setUp(self):
        base._quiet_proxies(self)
        from services.integrations import azure_devops_auth
        azure_devops_auth.forget_tokens()
        self.addCleanup(azure_devops_auth.forget_tokens)
        self.server = FakeAzureDevOpsServer(pats=(ADO_PAT,))
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.server.add_project('Payments', process='agile')
        self.connection = _ado_connection(self.server)
        self.tracker = _ado(self.connection)
        self.batch_path = f'{self.server.prefix}/_apis/wit/workitemsbatch'

    def batches(self):
        return [seen for seen in self.server.seen if seen.method == 'POST' and seen.path == self.batch_path]

    def state_reads(self):
        return [seen for seen in self.server.seen if seen.path.endswith('/states')]

    def test_the_capability(self):
        self.assertIn('batch_read', self.tracker.capabilities)

    def test_one_organization_level_batch_with_omit_and_the_fields_the_state_model_reads(self):
        new = self.server.add_work_item('Payments', work_item_type='Bug', state='New')
        closed = self.server.add_work_item('Payments', work_item_type='Bug')
        self.server.set_state(closed, 'Closed', reason='Fixed', at='2026-10-03T14:12:00.000Z')

        ok, states = self.tracker.get_issue_states('Payments', [str(new), str(closed)])

        self.assertTrue(ok, states)
        (batch,) = self.batches()
        self.assertEqual(batch.query['api-version'], '7.1')
        self.assertEqual(json.loads(batch.body), {'ids': [new, closed], 'fields': ADO_FIELDS, 'errorPolicy': 'Omit'})
        self.assertEqual((states[str(new)]['state'], states[str(new)]['detail']), ('opened', 'New'))
        self.assertEqual((states[str(closed)]['state'], states[str(closed)]['detail'],
                          states[str(closed)]['changed_at']), ('closed', 'Closed (Fixed)', '2026-10-03T14:12:00.000Z'))
        # The batch, and one read of the Bug type's states (the closed rule is the state's category).
        self.assertEqual(len(self.state_reads()), 1)
        self.assertEqual(self.tracker.last_batch_requests, 2)

    def test_a_second_batch_on_the_same_adapter_reads_no_states_again(self):
        item = self.server.add_work_item('Payments', work_item_type='Bug')
        self.tracker.get_issue_states('Payments', [str(item)])
        self.tracker.get_issue_states('Payments', [str(item)])
        self.assertEqual(len(self.state_reads()), 1)
        self.assertEqual(self.tracker.last_batch_requests, 1)

    def test_resolved_and_removed_read_as_closed_and_every_type_has_its_own_states(self):
        bug = self.server.add_work_item('Payments', work_item_type='Bug')
        removed = self.server.add_work_item('Payments', work_item_type='Bug')
        issue = self.server.add_work_item('Payments', work_item_type='Issue', state='Doing')
        done_issue = self.server.add_work_item('Payments', work_item_type='Issue', state='Done')
        self.server.set_state(bug, 'Resolved', reason='Fixed')
        self.server.set_state(removed, 'Removed', reason='Removed from the backlog')

        ok, states = self.tracker.get_issue_states('Payments', [str(n) for n in (bug, removed, issue, done_issue)])

        self.assertTrue(ok, states)
        self.assertEqual({n: s['state'] for n, s in states.items()},
                         {str(bug): 'closed', str(removed): 'closed', str(issue): 'opened',
                          str(done_issue): 'closed'})
        self.assertEqual(states[str(removed)]['detail'], 'Removed (Removed from the backlog)')
        self.assertEqual(len(self.state_reads()), 2, 'one per type, not per work item')
        self.assertEqual(self.tracker.last_batch_requests, 3)

    def test_a_deleted_or_unknown_work_item_is_a_null_and_is_left_out(self):
        present = self.server.add_work_item('Payments', work_item_type='Bug')
        deleted = self.server.add_work_item('Payments', work_item_type='Bug')
        self.server.delete_work_item(deleted)
        ok, states = self.tracker.get_issue_states('Payments', [str(present), str(deleted), '999999'])
        self.assertTrue(ok, states)
        self.assertEqual(list(states), [str(present)])

    def test_more_than_two_hundred_ids_are_sent_in_batches_of_two_hundred(self):
        items = [self.server.add_work_item('Payments', work_item_type='Bug') for _ in range(250)]
        ok, states = self.tracker.get_issue_states('Payments', [str(n) for n in items])
        self.assertTrue(ok, states)
        self.assertEqual(len(states), 250)
        self.assertEqual([len(json.loads(b.body)['ids']) for b in self.batches()], [200, 50])
        self.assertEqual(self.tracker.last_batch_requests, 3, 'two batches and the Bug states')

    def test_max_requests_leaves_out_what_would_need_another_request(self):
        items = [self.server.add_work_item('Payments', work_item_type='Bug') for _ in range(250)]
        ok, states = self.tracker.get_issue_states('Payments', [str(n) for n in items], max_requests=1)
        self.assertTrue(ok, states)
        self.assertEqual((len(self.batches()), self.tracker.last_batch_requests), (1, 1))
        self.assertEqual(states, {}, 'the type states needed a second request, which the budget did not allow')

    def test_the_bindings_state_names_need_no_request(self):
        item = self.server.add_work_item('Payments', work_item_type='Bug')
        self.server.set_state(item, 'Closed')
        names = {'type': 'Bug', 'close': 'Closed', 'closed': ['Resolved', 'Closed', 'Removed'],
                 'done': ['Closed', 'Removed']}
        tracker = _ado(self.connection)
        tracker._state_names = names
        ok, states = tracker.get_issue_states('Payments', [str(item)])
        self.assertTrue(ok, states)
        self.assertEqual(states[str(item)]['state'], 'closed')
        self.assertEqual((self.state_reads(), tracker.last_batch_requests), ([], 1))

    def test_an_id_that_is_not_a_work_item_id_never_reaches_a_request(self):
        good = self.server.add_work_item('Payments', work_item_type='Bug')
        hostile = ['12; DROP', '0x1f', '-5', '', ' ', '١٢', '1e3', '12.5', '../1', '1\n2', None, '9' * 40]
        ok, states = self.tracker.get_issue_states('Payments', hostile + [str(good)])
        self.assertTrue(ok, states)
        self.assertEqual(list(states), [str(good)])
        (batch,) = self.batches()
        self.assertEqual(json.loads(batch.body)['ids'], [good])

    def test_no_valid_id_means_no_request(self):
        ok, states = self.tracker.get_issue_states('Payments', ['x', '-1', ''])
        self.assertEqual((ok, states, self.tracker.last_batch_requests), (True, {}, 0))
        self.assertEqual(self.server.seen, [])

    def test_a_project_that_is_not_an_azure_devops_project_sends_nothing(self):
        from services.issue_tracker.errors import REJECTED, error_class_of
        ok, failure = self.tracker.get_issue_states('other-org/Payments', ['1'])
        self.assertFalse(ok)
        self.assertEqual(error_class_of(failure), REJECTED)
        self.assertEqual(self.server.seen, [])

    def test_a_rejected_credential_a_rate_limit_and_a_throttle_are_failures_after_one_request(self):
        from services.issue_tracker.errors import AUTH, RATE_LIMITED, error_class_of, retry_after_of
        self.server.on('POST', self.batch_path, 429, {'message': 'TF400733: slow'}, headers={'Retry-After': '40'})
        ok, failure = self.tracker.get_issue_states('Payments', ['1'])
        self.assertEqual((ok, error_class_of(failure), retry_after_of(failure)), (False, RATE_LIMITED, 40))
        self.assertEqual(self.tracker.last_batch_requests, 1)
        self.server.pats.clear()
        ok, failure = self.tracker.get_issue_states('Payments', ['1'])
        self.assertEqual((ok, error_class_of(failure)), (False, AUTH))
        self.assertNotIn(ADO_PAT, str(failure))

    def test_a_failure_reading_the_states_of_a_type_that_concerns_the_connection_is_the_batchs_failure(self):
        from services.issue_tracker.errors import RATE_LIMITED, error_class_of
        item = self.server.add_work_item('Payments', work_item_type='Bug')
        self.server.on('GET', f'{self.server.prefix}/Payments/_apis/wit/workitemtypes/Bug/states', 429,
                       {'message': 'TF400733: slow'}, headers={'Retry-After': '20'})
        ok, failure = self.tracker.get_issue_states('Payments', [str(item)])
        self.assertEqual((ok, error_class_of(failure)), (False, RATE_LIMITED))
        self.assertEqual(self.tracker.last_batch_requests, 2)

    def test_a_type_whose_states_cannot_be_read_leaves_only_its_items_out(self):
        bug = self.server.add_work_item('Payments', work_item_type='Bug')
        issue = self.server.add_work_item('Payments', work_item_type='Issue', state='Done')
        self.server.on('GET', f'{self.server.prefix}/Payments/_apis/wit/workitemtypes/Bug/states', 404,
                       {'message': 'TF401326: Invalid work item type'})
        ok, states = self.tracker.get_issue_states('Payments', [str(bug), str(issue)])
        self.assertTrue(ok, states)
        self.assertEqual(list(states), [str(issue)])

    def test_the_legacy_token_path_reads_with_its_fixed_names(self):
        item = self.server.add_work_item('Payments', work_item_type='Bug')
        self.server.set_state(item, 'Resolved', reason='Fixed')
        calls = base.FakeUrlopen([(200, {'count': 1, 'value': [
            {'id': item, 'fields': {'System.State': 'Resolved', 'System.Reason': 'Fixed',
                                    'System.WorkItemType': 'Bug'}}]})]).install(self)
        from services.issue_tracker.azure_devops import AzureDevOpsTrackerService
        tracker = AzureDevOpsTrackerService(FakeSettings({'AZURE_DEVOPS_TOKEN': ADO_PAT}))
        ok, states = tracker.get_issue_states('fabrikam/Payments', [str(item)])
        self.assertTrue(ok, states)
        self.assertEqual((states[str(item)]['state'], states[str(item)]['detail']), ('closed', 'Resolved (Fixed)'))
        (call,) = calls.requests
        self.assertEqual(call['method'], 'POST')
        self.assertTrue(call['url'].startswith('https://dev.azure.com/fabrikam/_apis/wit/workitemsbatch?'))
        self.assertEqual(call['json']['ids'], [item])
        self.assertEqual(tracker.last_batch_requests, 1)


# -- the poll over a database ----------------------------------------------------------------------------------------

class _AtlassianAzurePollCase(base._PollCase):

    def save_tracker(self, provider, *, host, web_url, edition, auth_kind, secret, username=None, name=None):
        from models.native import NativeIntegrationConnection
        from services.integrations.connections import secret_key_for
        row = NativeIntegrationConnection(provider=provider, edition=edition, name=name or f'{provider} {host}',
                                          web_url=web_url, host=host, auth_kind=auth_kind, username=username,
                                          enabled=True, issues_enabled=True, scm_enabled=False)
        self.db.session.add(row)
        self.db.session.flush()
        row.secret_setting_key = secret_key_for(row.id)
        self.db.session.commit()
        self.settings.set(row.secret_setting_key, secret, is_secret=True)
        return row

    def set_connection(self, **values):
        from models.native import NativeIntegrationConnection
        self.db.session.execute(self.db.update(NativeIntegrationConnection)
                                .where(NativeIntegrationConnection.id == self.connection.id).values(**values))
        self.db.session.commit()

    def tracker_link(self, tracker_type, number, project_ref, *, status='opened', title=None):
        fid = self.finding(title or f'{tracker_type} {number}')
        self.link(fid, status=status, tracker_type=tracker_type, number=str(number), project_ref=project_ref)
        self.set_link(fid, connection_id=self.connection.id)
        return fid


class JiraCloudPollTest(_AtlassianAzurePollCase):

    def setUp(self):
        super().setUp()
        base._quiet_proxies(self)
        self.server = FakeJiraServer(accounts={JIRA_EMAIL: JIRA_TOKEN})
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.server.add_project('SEC')
        self.connection = self.save_tracker('jira', host='127.0.0.1', web_url=self.server.url, edition='cloud',
                                            auth_kind='basic_email_token', secret=JIRA_TOKEN, username=JIRA_EMAIL)

    def linked(self, key, **kwargs):
        return self.tracker_link('jira', key, 'SEC', **kwargs)

    def bulk(self):
        return [s for s in self.server.seen if s.method == 'POST' and s.path.endswith('/issue/bulkfetch')]

    def singles(self):
        return [s for s in self.server.seen if s.method == 'GET' and '/issue/' in s.path]

    def test_the_links_of_a_project_are_read_by_one_bulkfetch(self):
        from models.native import NativeFinding
        open_key = self.server.add_issue('SEC')
        done_key = self.server.add_issue('SEC')
        self.server.close_directly(done_key, resolution='Fixed')
        opened, closed_on_jira = self.linked(open_key), self.linked(done_key)

        report, outcome = self.poll()

        (post,) = self.bulk()
        self.assertEqual(sorted(json.loads(post.body)['issueIdsOrKeys']), sorted([open_key, done_key]))
        self.assertEqual(self.singles(), [], 'a link the batch answered is not read again')
        link = self.link_of(closed_on_jira)
        self.assertEqual((link.status, link.tracker_state, link.tracker_state_detail, link.tracker_state_source),
                         ('opened', 'closed', 'Done (Fixed)', 'poll'))
        self.assertEqual(link.tracker_state_changed_at, datetime(2026, 10, 3, 14, 12))
        self.assertEqual(self.link_of(opened).tracker_state, 'opened')
        self.assertTrue(self.db.session.get(NativeFinding, closed_on_jira).active, 'K8 a: the finding never changes')
        self.assertEqual((report['connections_polled'], report['requests'], report['links_read'], report['drift']),
                         (1, 1, 2, 1))
        row = self.connection_row(self.connection.id)
        self.assertEqual((row.poll_last_status, row.poll_last_requests, row.poll_hour_requests), ('ok', 1, 1))
        self.assertEqual(outcome.status(False), 'success')

    def test_a_key_jira_does_not_answer_for_is_verified_and_a_deleted_issue_orphans_the_link(self):
        present = self.linked(self.server.add_issue('SEC'))
        deleted = self.linked('SEC-777')

        report, outcome = self.poll()

        self.assertEqual(len(self.bulk()), 1)
        (read,) = self.singles()
        self.assertTrue(read.path.endswith('/issue/SEC-777'), read.path)
        link = self.link_of(deleted)
        self.assertEqual((link.link_state, link.last_error_class), ('orphaned', 'issue_missing'))
        self.assertEqual(self.link_of(present).tracker_state, 'opened')
        # The batch, the single read, and `target_exists` for the project the single read could not tell about.
        self.assertEqual((report['orphaned'], report['verified'], report['requests']), (1, 1, 3))

    def test_a_moved_issue_keeps_its_link_and_the_link_follows_the_project(self):
        self.server.add_project('NEW')
        key = self.server.add_issue('SEC')
        fid = self.linked(key)
        self.server.move_issue(key, 'NEW-3')

        self.poll()

        link = self.link_of(fid)
        self.assertEqual((link.tracker_project_ref, link.issue_number, link.link_state, link.tracker_state),
                         ('NEW', key, 'linked', 'opened'))
        self.assertEqual(self.singles(), [])

    def test_more_than_a_hundred_links_are_two_requests(self):
        keys = [self.server.add_issue('SEC') for _ in range(120)]
        for key in keys:
            self.linked(key)

        report, _outcome = self.poll()

        self.assertEqual([len(json.loads(p.body)['issueIdsOrKeys']) for p in self.bulk()], [100, 20])
        self.assertEqual((report['requests'], report['links_read'], report['verified']), (2, 120, 0))
        row = self.connection_row(self.connection.id)
        self.assertEqual((row.poll_last_status, row.poll_last_requests, row.poll_hour_requests), ('ok', 2, 2))

    def test_the_hourly_budget_stops_the_second_request(self):
        for _ in range(120):
            self.linked(self.server.add_issue('SEC'))
        with patch.dict('services.tracker_poll_service.POLL_REQUESTS_PER_HOUR', {'jira': 1}):
            report, outcome = self.poll()
        self.assertEqual(len(self.bulk()), 1)
        row = self.connection_row(self.connection.id)
        self.assertEqual((row.poll_last_status, row.poll_last_error_class), ('partial', 'budget'))
        self.assertEqual((report['links_read'], report['not_read'], report['requests']), (100, 20, 1))

    def test_a_connection_over_its_budget_is_skipped_without_a_request(self):
        self.linked(self.server.add_issue('SEC'))
        self.set_connection(poll_hour_started_at=_now() - timedelta(minutes=20), poll_hour_requests=300)
        report, _outcome = self.poll()
        self.assertEqual(self.server.seen, [])
        row = self.connection_row(self.connection.id)
        self.assertEqual((row.poll_last_status, row.poll_last_error_class), ('skipped', 'budget'))
        self.assertEqual(report['connections_skipped'], 1)

    def test_a_rejected_credential_pauses_the_connection_until_the_end_of_its_hour(self):
        self.linked(self.server.add_issue('SEC'))
        self.server.accounts[JIRA_EMAIL] = 'revoked'
        report, outcome = self.poll()
        self.assertEqual((len(self.bulk()), self.singles()), (1, []))
        row = self.connection_row(self.connection.id)
        self.assertEqual((row.poll_last_status, row.poll_last_error_class), ('failed', 'auth'))
        self.assertTrue(timedelta(minutes=55) <= row.poll_paused_until - _now() <= timedelta(minutes=61))
        self.assertEqual((report['connections_paused'], outcome.status(False)), (1, 'failed'))
        before = len(self.server.seen)
        report, _outcome = self.poll()
        self.assertEqual((len(self.server.seen), report['connections_skipped']), (before, 1))

    def test_a_rate_limit_pauses_the_connection_for_retry_after(self):
        self.linked(self.server.add_issue('SEC'))
        self.server.on('POST', '/rest/api/3/issue/bulkfetch', 429, {'errorMessages': ['slow'], 'errors': {}},
                       headers={'Retry-After': '120'})
        self.poll()
        row = self.connection_row(self.connection.id)
        self.assertEqual(row.poll_last_error_class, 'rate_limited')
        self.assertTrue(timedelta(seconds=100) <= row.poll_paused_until - _now() <= timedelta(seconds=121))
        self.assertEqual(self.singles(), [])

    def test_an_outage_ends_the_run_for_the_connection_without_pausing_it(self):
        self.linked(self.server.add_issue('SEC'))
        self.server.on('POST', '/rest/api/3/issue/bulkfetch', 503, {'errorMessages': ['down'], 'errors': {}})
        report, _outcome = self.poll()
        row = self.connection_row(self.connection.id)
        self.assertEqual((row.poll_last_status, row.poll_last_error_class), ('failed', 'transient'))
        self.assertIsNone(row.poll_paused_until)
        self.assertEqual(report['connections_paused'], 0)

    def test_a_link_whose_key_is_not_a_jira_key_is_never_sent_and_is_not_orphaned_for_it(self):
        good = self.linked(self.server.add_issue('SEC'))
        bad = self.linked('SEC-1"); DROP')
        self.poll()
        sent = b' '.join(s.body for s in self.server.seen) + b' '.join(s.path.encode() for s in self.server.seen)
        self.assertNotIn(b'DROP', sent)
        self.assertEqual(self.link_of(good).tracker_state, 'opened')
        self.assertEqual(self.link_of(bad).link_state, 'linked', 'a refusal without a request orphans nothing')


class JiraDataCenterPollTest(_AtlassianAzurePollCase):

    def setUp(self):
        super().setUp()
        base._quiet_proxies(self)
        self.server = FakeJiraServer(mode='data_center', context_path='/jira', pats=(JIRA_PAT,))
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.server.add_project('SEC')
        self.connection = self.save_tracker('jira', host='127.0.0.1', web_url=self.server.web_url,
                                            edition='self_hosted', auth_kind='pat', secret=JIRA_PAT)

    def linked(self, key, **kwargs):
        return self.tracker_link('jira', key, 'SEC', **kwargs)

    def searches(self):
        return [s for s in self.server.seen if s.method == 'POST' and s.path == '/jira/rest/api/2/search']

    def test_the_links_are_read_by_a_key_search_and_its_pages_count_as_requests(self):
        self.server.search_page_cap = 2
        keys = [self.server.add_issue('SEC') for _ in range(5)]
        self.server.close_directly(keys[0], resolution='Fixed')
        fids = [self.linked(key) for key in keys]

        report, outcome = self.poll()

        self.assertEqual([json.loads(s.body)['startAt'] for s in self.searches()], [0, 2, 4])
        self.assertEqual((report['requests'], report['links_read'], report['drift'], report['verified']), (3, 5, 1, 0))
        link = self.link_of(fids[0])
        self.assertEqual((link.tracker_state, link.tracker_state_detail), ('closed', 'Done (Fixed)'))
        row = self.connection_row(self.connection.id)
        self.assertEqual((row.poll_last_status, row.poll_last_requests, row.poll_hour_requests), ('ok', 3, 3))
        self.assertEqual(outcome.status(False), 'success')

    def test_a_deleted_issue_costs_a_resend_and_is_orphaned_by_the_verification_lane(self):
        present = self.linked(self.server.add_issue('SEC'))
        deleted = self.linked('SEC-888')

        report, _outcome = self.poll()

        self.assertEqual(len(self.searches()), 2, 'the query with the unknown key was refused, then sent without it')
        self.assertEqual(self.link_of(present).tracker_state, 'opened')
        link = self.link_of(deleted)
        self.assertEqual((link.link_state, link.last_error_class), ('orphaned', 'issue_missing'))
        # Two searches, the single read of the missing key, and `target_exists`.
        self.assertEqual((report['requests'], report['orphaned']), (4, 1))

    def test_the_budget_caps_the_pages(self):
        self.server.search_page_cap = 1
        for _ in range(4):
            self.linked(self.server.add_issue('SEC'))
        with patch.dict('services.tracker_poll_service.POLL_REQUESTS_PER_HOUR', {'jira': 2}):
            report, _outcome = self.poll()
        self.assertEqual(len(self.searches()), 2)
        row = self.connection_row(self.connection.id)
        self.assertEqual(row.poll_last_requests, 2)
        self.assertEqual(row.poll_last_error_class, 'budget')
        self.assertEqual(report['links_read'], 2)

    def test_a_rate_limit_pauses_the_connection(self):
        self.linked(self.server.add_issue('SEC'))
        self.server.on('POST', '/jira/rest/api/2/search', 429, {'errorMessages': ['slow'], 'errors': {}},
                       headers={'Retry-After': '90'})
        self.poll()
        row = self.connection_row(self.connection.id)
        self.assertEqual(row.poll_last_error_class, 'rate_limited')
        self.assertTrue(timedelta(seconds=70) <= row.poll_paused_until - _now() <= timedelta(seconds=91))


class AzureBoardsPollTest(_AtlassianAzurePollCase):

    def setUp(self):
        super().setUp()
        base._quiet_proxies(self)
        from services.integrations import azure_devops_auth
        azure_devops_auth.forget_tokens()
        self.addCleanup(azure_devops_auth.forget_tokens)
        self.server = FakeAzureDevOpsServer(pats=(ADO_PAT,))
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.server.add_project('Payments', process='agile')
        self.connection = self.save_tracker('azure_devops', host='127.0.0.1', web_url=self.server.web_url,
                                            edition='cloud', auth_kind='basic_pat', secret=ADO_PAT)
        self.batch_path = f'{self.server.prefix}/_apis/wit/workitemsbatch'

    def linked(self, number, **kwargs):
        return self.tracker_link('azure_devops', number, 'Payments', **kwargs)

    def batches(self):
        return [s for s in self.server.seen if s.method == 'POST' and s.path == self.batch_path]

    def singles(self):
        return [s for s in self.server.seen if s.method == 'GET' and '/_apis/wit/workitems/' in s.path]

    def test_the_links_are_read_by_one_batch_and_the_type_states_count_as_a_request(self):
        from models.native import NativeFinding
        new = self.server.add_work_item('Payments', work_item_type='Bug')
        closed = self.server.add_work_item('Payments', work_item_type='Bug')
        self.server.set_state(closed, 'Closed', reason='Fixed', at='2026-10-03T14:12:00.000Z')
        removed = self.server.add_work_item('Payments', work_item_type='Bug')
        self.server.set_state(removed, 'Removed', reason='Obsolete')
        f_new, f_closed, f_removed = self.linked(new), self.linked(closed), self.linked(removed)

        report, outcome = self.poll()

        (batch,) = self.batches()
        self.assertEqual(sorted(json.loads(batch.body)['ids']), sorted([new, closed, removed]))
        self.assertEqual(self.singles(), [])
        link = self.link_of(f_closed)
        self.assertEqual((link.tracker_state, link.tracker_state_detail, link.tracker_state_source),
                         ('closed', 'Closed (Fixed)', 'poll'))
        self.assertEqual(link.tracker_state_changed_at, datetime(2026, 10, 3, 14, 12))
        self.assertEqual((self.link_of(f_removed).tracker_state, self.link_of(f_removed).tracker_state_detail),
                         ('closed', 'Removed (Obsolete)'))
        self.assertEqual(self.link_of(f_new).tracker_state, 'opened')
        self.assertTrue(self.db.session.get(NativeFinding, f_closed).active, 'K8 a: the finding never changes')
        self.assertEqual((report['requests'], report['links_read'], report['drift']), (2, 3, 2))
        row = self.connection_row(self.connection.id)
        self.assertEqual((row.poll_last_status, row.poll_last_requests, row.poll_hour_requests), ('ok', 2, 2))
        self.assertEqual(outcome.status(False), 'success')

    def test_a_deleted_work_item_goes_to_the_verification_lane_and_orphans_the_link(self):
        present = self.server.add_work_item('Payments', work_item_type='Bug')
        deleted = self.server.add_work_item('Payments', work_item_type='Bug')
        f_present, f_deleted = self.linked(present), self.linked(deleted)
        self.server.delete_work_item(deleted)

        report, _outcome = self.poll()

        self.assertEqual(len(self.batches()), 1)
        (read,) = self.singles()
        self.assertTrue(read.path.endswith(f'/Payments/_apis/wit/workitems/{deleted}'), read.path)
        link = self.link_of(f_deleted)
        self.assertEqual((link.link_state, link.last_error_class), ('orphaned', 'issue_missing'))
        self.assertEqual(self.link_of(f_present).tracker_state, 'opened')
        # The batch, the states of Bug, the single read, and `target_exists`.
        self.assertEqual((report['requests'], report['orphaned'], report['verified']), (4, 1, 1))

    def test_more_than_two_hundred_links_are_two_batches(self):
        items = [self.server.add_work_item('Payments', work_item_type='Bug') for _ in range(210)]
        for number in items:
            self.linked(number)

        report, _outcome = self.poll()

        self.assertEqual([len(json.loads(b.body)['ids']) for b in self.batches()], [200, 10])
        self.assertEqual((report['requests'], report['links_read'], report['verified']), (3, 210, 0))

    def test_the_hourly_budget_cannot_be_overspent_by_the_type_states(self):
        for _ in range(3):
            self.linked(self.server.add_work_item('Payments', work_item_type='Bug'))
        with patch.dict('services.tracker_poll_service.POLL_REQUESTS_PER_HOUR', {'azure_devops': 1}):
            report, _outcome = self.poll()
        self.assertEqual(len(self.batches()), 1)
        self.assertEqual([s for s in self.server.seen if s.path.endswith('/states')], [])
        row = self.connection_row(self.connection.id)
        self.assertEqual((row.poll_last_requests, row.poll_last_error_class), (1, 'budget'))
        self.assertEqual(report['links_read'], 0)

    def test_a_rejected_credential_pauses_the_connection_until_the_end_of_its_hour(self):
        self.linked(self.server.add_work_item('Payments', work_item_type='Bug'))
        self.server.pats.clear()
        report, outcome = self.poll()
        self.assertEqual((len(self.batches()), self.singles()), (1, []))
        row = self.connection_row(self.connection.id)
        self.assertEqual((row.poll_last_status, row.poll_last_error_class), ('failed', 'auth'))
        self.assertTrue(timedelta(minutes=55) <= row.poll_paused_until - _now() <= timedelta(minutes=61))
        self.assertEqual(outcome.status(False), 'failed')

    def test_a_rate_limit_pauses_the_connection_for_retry_after(self):
        self.linked(self.server.add_work_item('Payments', work_item_type='Bug'))
        self.server.on('POST', self.batch_path, 429, {'message': 'TF400733: slow'}, headers={'Retry-After': '100'})
        self.poll()
        row = self.connection_row(self.connection.id)
        self.assertEqual(row.poll_last_error_class, 'rate_limited')
        self.assertTrue(timedelta(seconds=80) <= row.poll_paused_until - _now() <= timedelta(seconds=101))
        self.assertEqual(self.singles(), [])

    def test_a_link_whose_id_is_not_a_work_item_id_is_never_sent(self):
        good = self.linked(self.server.add_work_item('Payments', work_item_type='Bug'))
        bad = self.linked('12; DROP')
        self.poll()
        sent = b' '.join(s.body for s in self.server.seen) + b' '.join(s.target.encode() for s in self.server.seen)
        self.assertNotIn(b'DROP', sent)
        self.assertEqual(self.link_of(good).tracker_state, 'opened')
        self.assertEqual(self.link_of(bad).link_state, 'linked')


# -- the contract every batch reader keeps ----------------------------------------------------------------------------

class BatchContractTest(unittest.TestCase):

    def test_the_capabilities_name_the_batch_read_of_jira_and_azure_and_no_since_read(self):
        from services.issue_tracker.registry import capabilities_of
        for provider in ('gitlab', 'jira', 'azure_devops'):
            self.assertIn('batch_read', capabilities_of(provider), provider)
        for provider in ('jira', 'azure_devops'):
            self.assertNotIn('since_read', capabilities_of(provider), provider)

    def test_the_batch_sizes_are_the_providers_maxima(self):
        from services.issue_tracker import azure_devops, jira
        from services.tracker_poll_service import BATCH
        self.assertEqual((jira.BATCH_SIZE, azure_devops.BATCH_SIZE), (100, 200))
        self.assertEqual((BATCH['jira'], BATCH['azure_devops']), (jira.BATCH_SIZE, azure_devops.BATCH_SIZE))

    def test_the_base_adapter_and_gitlab_take_max_requests(self):
        import inspect
        from services.issue_tracker.base import BaseIssueTrackerService
        from services.issue_tracker.gitlab import GitLabTrackerService
        for cls in (BaseIssueTrackerService, GitLabTrackerService):
            self.assertIn('max_requests', inspect.signature(cls.get_issue_states).parameters, cls.__name__)


if __name__ == '__main__':
    unittest.main()
