"""INTG-09 follow-ups (2026-10-05, the 0.8.3 train):

1. **Azure state names, cached an hour.** When no binding holds a type's state names, a poll read `…/states` once per
   project and work item type, every run. They are now kept for an hour in `app.config['CACHE']` (Valkey in
   production, so every pod shares them), keyed by connection id, project and type, and forgotten when the connection
   is saved.
2. **The single read carries the batch reader's fields.** `get_issue_state` of Jira and Azure Boards answered
   `{'state': ...}` alone, so the verification lane and "Check now" wrote an empty detail and change time while the
   batch lane filled them. The single read now gives the same dict as `get_issue_states` (`state`, `detail`,
   `changed_at`, `moved_to`).
3. **The Integrations list's "Last test" time** is written in the zone and format of the Polling card and the Test
   result card.

Against the Jira-shaped and Azure DevOps-shaped servers on 127.0.0.1; nothing here reaches another host.
"""
import os
import re
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import test_intg_09_connection_sync as sync_tests  # noqa: E402
from tests import test_intg_09_polling as base  # noqa: E402
from tests import test_intg_09_polling_atlassian_azure as atl  # noqa: E402
from tests.integrations.fake_azure_devops import FakeAzureDevOpsServer  # noqa: E402
from tests.integrations.fake_jira import FakeJiraServer  # noqa: E402


class DictCache:
    """The two calls the follow-up uses, over a dict (the app's `CACHE` is Valkey in production)."""

    def __init__(self):
        self.values, self.timeouts = {}, {}

    def get(self, key):
        return self.values.get(key)

    def set(self, key, value, timeout=None):
        self.values[key], self.timeouts[key] = value, timeout
        return True

    def delete(self, key):
        return self.values.pop(key, None) is not None


# -- 1. the state-name cache ----------------------------------------------------------------------------------------------

class AzureStateCacheTest(atl._AtlassianAzurePollCase):

    def setUp(self):
        super().setUp()
        base._quiet_proxies(self)
        from services.integrations import azure_devops_auth
        azure_devops_auth.forget_tokens()
        self.addCleanup(azure_devops_auth.forget_tokens)
        self.cache = DictCache()
        self.app.config['CACHE'] = self.cache
        self.server = FakeAzureDevOpsServer(pats=(atl.ADO_PAT,))
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.server.add_project('Payments', process='agile')
        self.connection = self.save_tracker('azure_devops', host='127.0.0.1', web_url=self.server.web_url,
                                            edition='cloud', auth_kind='basic_pat', secret=atl.ADO_PAT)
        self.number = self.server.add_work_item('Payments', work_item_type='Bug')
        self.linked(self.number)

    def linked(self, number):
        return self.tracker_link('azure_devops', number, 'Payments')

    def state_reads(self):
        return [seen for seen in self.server.seen if seen.path.endswith('/states')]

    def poll_at(self, minutes):
        return self.poll(now=atl._now() + timedelta(minutes=minutes))

    def test_a_second_poll_in_the_hour_reads_no_states(self):
        self.poll_at(0)
        self.assertEqual(len(self.state_reads()), 1, 'the first poll reads the type once')
        report, _outcome = self.poll_at(30)
        self.assertEqual(len(self.state_reads()), 1, 'the second poll answers from the cache')
        self.assertEqual(report['links_read'], 1)
        self.assertEqual(report['requests'], 1, 'the batch alone: a cache hit costs no request')

    def test_the_cache_is_shared_through_app_config_and_keyed_by_connection_project_and_type(self):
        self.poll_at(0)
        states_keys = [key for key in self.cache.values if str(key).startswith('tracker_poll:ado_states:')]
        self.assertEqual(len(states_keys), 1)
        key = states_keys[0]
        self.assertIn(f':{self.connection.id}:', key)
        self.assertIn('payments', key.casefold())
        self.assertIn('bug', key.casefold())
        self.assertEqual(self.cache.timeouts[key], 3600, 'one hour')

    def test_another_work_item_type_is_its_own_entry(self):
        task = self.server.add_work_item('Payments', work_item_type='Issue', state='Doing')
        self.linked(task)
        self.poll_at(0)
        self.assertEqual(len(self.state_reads()), 2, 'Bug and Issue')
        self.poll_at(30)
        self.assertEqual(len(self.state_reads()), 2)

    def test_the_hour_ends(self):
        self.poll_at(0)
        for key in [k for k in self.cache.values if str(k).startswith('tracker_poll:ado_states:')]:
            self.cache.delete(key)          # what Valkey does when the hour is up
        self.poll_at(61)
        self.assertEqual(len(self.state_reads()), 2)

    def test_a_failed_read_of_the_states_is_not_cached(self):
        self.server.on('GET', f'{self.server.prefix}/Payments/_apis/wit/workitemtypes/Bug/states', 500, {})
        self.poll_at(0)
        self.assertEqual([k for k in self.cache.values if str(k).startswith('tracker_poll:ado_states:')], [])

    def test_the_bindings_names_are_not_cached(self):
        names = {'type': 'Bug', 'close': 'Closed', 'closed': ['Closed'], 'done': ['Closed'], 'reopen': 'New'}
        with patch('services.issue_binding_service.ado_state_names_for', return_value=names):
            self.poll_at(0)
        self.assertEqual(self.state_reads(), [])
        self.assertEqual([k for k in self.cache.values if str(k).startswith('tracker_poll:ado_states:')], [])

    def test_saving_the_connection_clears_the_cache(self):
        from services.integrations import connections
        self.poll_at(0)
        self.assertEqual(len(self.state_reads()), 1)
        row = self.connection_row(self.connection.id)
        values = {'edition': 'cloud', 'name': row.name, 'web_url': row.web_url, 'auth_kind': 'basic_pat',
                  'tenant_id': '', 'app_id': '', 'api_version': '', 'ca_bundle_pem': '', 'scm_enabled': False,
                  'issues_enabled': True, 'enabled': True}
        # The validation and the row write are the connection tests' business (a fake server's address is not a valid
        # Azure DevOps one); what is under test is that a save ends with the cache forgotten.
        with patch('services.integrations.connections.validate_azure_devops', return_value=([], [])), \
                patch('services.integrations.connections._write_connection', return_value=row):
            connections.save_azure_devops(values, '', connection=row)
        self.poll_at(30)
        self.assertEqual(len(self.state_reads()), 2, 'the save made the next poll read the states again')

    def test_forgetting_one_connection_leaves_another_alone(self):
        from services.issue_tracker import azure_devops
        self.poll_at(0)
        other = [k for k in self.cache.values if str(k).startswith('tracker_poll:ado_states:')]
        azure_devops.forget_cached_states(self.connection.id + 1000)
        self.poll_at(30)
        self.assertEqual(len(self.state_reads()), 1)
        self.assertEqual(other, [k for k in self.cache.values if str(k).startswith('tracker_poll:ado_states:')])

    def test_no_cache_means_a_read_every_poll_and_no_failure(self):
        self.app.config['CACHE'] = None
        self.poll_at(0)
        self.poll_at(30)
        self.assertEqual(len(self.state_reads()), 2)

    def test_a_cache_outage_is_no_failure(self):
        class Broken(DictCache):
            def get(self, key):
                raise OSError('valkey is away')

            def set(self, key, value, timeout=None):
                raise OSError('valkey is away')
        self.app.config['CACHE'] = Broken()
        report, _outcome = self.poll_at(0)
        self.assertEqual(report['links_read'], 1)
        self.assertEqual(len(self.state_reads()), 1)


# -- 2. the single read -------------------------------------------------------------------------------------------------

class JiraSingleReadTest(unittest.TestCase):

    def make_server(self):
        self.server = FakeJiraServer(accounts={atl.JIRA_EMAIL: atl.JIRA_TOKEN})
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.server.add_project('SEC')
        self.connection = atl._cloud_connection(self.server)
        self.tracker = atl._jira(self.connection, atl.JIRA_TOKEN)

    def setUp(self):
        base._quiet_proxies(self)
        self.make_server()

    def reads(self):
        return [seen for seen in self.server.seen if seen.method == 'GET' and '/issue/' in seen.path]

    def test_an_open_issue_carries_its_status_and_the_category_change_date(self):
        key = self.server.add_issue('SEC', changed='2026-10-01T08:00:00.000+0000')
        ok, state = self.tracker.get_issue_state('SEC', key)
        self.assertTrue(ok, state)
        self.assertEqual(state, {'state': 'opened', 'detail': 'To Do', 'changed_at': '2026-10-01T08:00:00.000+0000',
                                 'moved_to': None})

    def test_a_closed_issue_carries_the_resolution_and_its_date(self):
        key = self.server.add_issue('SEC')
        self.server.close_directly(key, resolution="Won't Fix", at='2026-10-03T14:12:00.000+0000')
        ok, state = self.tracker.get_issue_state('SEC', key)
        self.assertTrue(ok, state)
        self.assertEqual((state['state'], state['detail'], state['changed_at']),
                         ('closed', "Done (Won't Fix)", '2026-10-03T14:12:00.000+0000'))

    def test_without_a_category_change_date_the_updated_date_is_the_change_time(self):
        key = self.server.add_issue('SEC')
        self.server.issue(key)['fields']['updated'] = '2026-10-02T07:30:00.000+0000'
        ok, state = self.tracker.get_issue_state('SEC', key)
        self.assertTrue(ok, state)
        self.assertEqual(state['changed_at'], '2026-10-02T07:30:00.000+0000')

    def test_the_request_asks_for_the_fields_the_state_model_reads_and_nothing_more(self):
        key = self.server.add_issue('SEC')
        self.tracker.get_issue_state('SEC', key)
        (read,) = self.reads()
        self.assertEqual(read.query['fields'].split(','), atl.BATCH_FIELDS + ['updated'])

    def test_a_moved_issue_names_its_new_project(self):
        key = self.server.add_issue('SEC')
        self.server.add_project('OPS')
        self.server.move_issue(key, 'OPS-1')
        ok, state = self.tracker.get_issue_state('SEC', key)
        self.assertTrue(ok, state)
        self.assertEqual(state['moved_to'], 'OPS')

    def test_an_issue_read_under_its_own_key_is_not_moved(self):
        key = self.server.add_issue('SEC')
        self.assertIsNone(self.tracker.get_issue_state('SEC', key)[1]['moved_to'])

    def test_the_single_read_and_the_batch_read_give_the_same_dict(self):
        todo = self.server.add_issue('SEC', changed='2026-10-01T08:00:00.000+0000')
        done = self.server.add_issue('SEC')
        self.server.close_directly(done, resolution='Fixed', at='2026-10-03T14:12:00.000+0000')
        ok, batch = self.tracker.get_issue_states('SEC', [todo, done])
        self.assertTrue(ok, batch)
        for key in (todo, done):
            with self.subTest(key=key):
                self.assertEqual(self.tracker.get_issue_state('SEC', key), (True, batch[key]))


class JiraDataCenterSingleReadTest(JiraSingleReadTest):

    def make_server(self):
        self.server = FakeJiraServer(mode='data_center', context_path='/jira', pats=(atl.JIRA_PAT,))
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.server.add_project('SEC')
        self.connection = atl._dc_connection(self.server)
        self.tracker = atl._jira(self.connection, atl.JIRA_PAT)


class AzureSingleReadTest(unittest.TestCase):

    def setUp(self):
        base._quiet_proxies(self)
        from services.integrations import azure_devops_auth
        azure_devops_auth.forget_tokens()
        self.addCleanup(azure_devops_auth.forget_tokens)
        self.server = FakeAzureDevOpsServer(pats=(atl.ADO_PAT,))
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.server.add_project('Payments', process='agile')
        self.connection = atl._ado_connection(self.server)
        self.tracker = atl._ado(self.connection)

    def reads(self):
        return [seen for seen in self.server.seen if seen.method == 'GET' and '/workitems/' in seen.path.lower()]

    def test_an_open_work_item_carries_its_state_and_the_state_change_date(self):
        number = self.server.add_work_item('Payments', work_item_type='Bug', state='New')
        self.server.set_state(number, 'New', reason='New defect reported', at='2026-10-01T08:00:00.000Z')
        ok, state = self.tracker.get_issue_state('Payments', str(number))
        self.assertTrue(ok, state)
        self.assertEqual(state, {'state': 'opened', 'detail': 'New (New defect reported)',
                                 'changed_at': '2026-10-01T08:00:00.000Z', 'moved_to': None})

    def test_a_closed_work_item_carries_state_and_reason(self):
        number = self.server.add_work_item('Payments', work_item_type='Bug')
        self.server.set_state(number, 'Closed', reason='Fixed', at='2026-10-03T14:12:00.000Z')
        ok, state = self.tracker.get_issue_state('Payments', str(number))
        self.assertTrue(ok, state)
        self.assertEqual((state['state'], state['detail'], state['changed_at']),
                         ('closed', 'Closed (Fixed)', '2026-10-03T14:12:00.000Z'))

    def test_the_request_asks_for_the_type_and_the_fields_the_detail_is_made_of(self):
        number = self.server.add_work_item('Payments', work_item_type='Bug')
        self.tracker.get_issue_state('Payments', str(number))
        (read,) = self.reads()
        self.assertEqual(read.query['fields'].split(','),
                         ['System.State', 'System.WorkItemType', 'System.Reason',
                          'Microsoft.VSTS.Common.StateChangeDate'])

    def test_a_close_still_reads_only_the_state_and_the_type(self):
        number = self.server.add_work_item('Payments', work_item_type='Bug')
        self.assertEqual(self.tracker.close_issue('Payments', str(number)), (True, ''))
        reads = self.reads()
        self.assertEqual([r.query['fields'] for r in reads if r.method == 'GET'][0], 'System.State,System.WorkItemType')

    def test_the_single_read_and_the_batch_read_give_the_same_dict(self):
        new = self.server.add_work_item('Payments', work_item_type='Bug', state='New')
        closed = self.server.add_work_item('Payments', work_item_type='Bug')
        self.server.set_state(closed, 'Closed', reason='Fixed', at='2026-10-03T14:12:00.000Z')
        ok, batch = self.tracker.get_issue_states('Payments', [str(new), str(closed)])
        self.assertTrue(ok, batch)
        for number in (new, closed):
            with self.subTest(number=number):
                self.assertEqual(self.tracker.get_issue_state('Payments', str(number)), (True, batch[str(number)]))


# -- 3. the Integrations list --------------------------------------------------------------------------------------------

class ListTimesTest(sync_tests._SyncCase):

    def cell(self):
        response = self.admin_client().get('/config/integrations/')
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        # INTG-CONN-TABLE-01: the last test sits in the name cell (a div), read up to the end of that cell.
        match = re.search(r'data-integration-test-result="%s">.*?</td>' % re.escape(self.connection.key), html,
                          re.S)
        self.assertIsNotNone(match, 'the connection has a Last test cell')
        return match.group(0)

    def test_the_last_test_time_is_in_the_polling_cards_zone_and_format(self):
        self.set_connection(last_ok_at=datetime(2026, 10, 5, 9, 48, 7))
        cell = self.cell()
        self.assertIn('2026-10-05 12:48:07', cell)
        self.assertNotIn('09:48', cell)

    def test_a_failure_is_shown_the_same_way(self):
        self.set_connection(last_ok_at=datetime(2026, 10, 5, 8, 1, 2), last_error_at=datetime(2026, 10, 5, 9, 48, 7),
                            last_error_class='auth')
        cell = self.cell()
        self.assertIn('2026-10-05 12:48:07', cell)

    def test_the_list_and_the_connection_page_agree(self):
        self.set_connection(last_ok_at=datetime(2026, 10, 5, 9, 48, 7))
        page = self.page()
        self.assertIn('2026-10-05 12:48:07', page)
        self.assertIn('2026-10-05 12:48:07', self.cell())


if __name__ == '__main__':
    unittest.main()
